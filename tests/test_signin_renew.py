"""A Claude sign-in is renewed while its sessions work (helper feature signin_renew, fleet.Renewal).

Real tmux on a socket of this test, and a stand-in for Claude Code in every window: its sign-in, its status command, one
request, and sessions that work and ask a stand-in of Claude's servers on 127.0.0.1 (class Claude). No hub (its answers
are the class Hub), no other address, no account and no AI call. What the stand-in does at a sign-in is what Claude Code
2.1.352 did in a probe with made-up accounts on 28 December 2026: the old sign-in stays until the code is answered, the
new one is there 0.1 s later, an answer for another organization is saved like any other, a write that fails is tried
again for 15 s and ends with exit code 1, and a program that was held still for a while goes on as before. With no
organization in its settings its window shows a short link without a state (30 December 2026, no account).

**These tests stop and end processes on a machine where real agents work.** The helper finds the sessions to pause in
the list of the user's processes, so each test gives it a list with the processes of its own tmux server only, and no
signal leaves this process for another one (Machine.own, Machine.setUp; class NothingElse shows both).

The second half of these tests is test_signin_renew_stops.py, and a switch to another account has test_signin_switch.py
and test_signin_switch_wrong_account.py: they use the classes of this file, because one file with all of them runs longer
than CI gives a file.
"""
import contextlib
import errno
import http.server
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from types import SimpleNamespace
from unittest.mock import Mock, patch

import claude_runner
import fleet
import runner_io
from leftovers import scratch_home, tmux_socket

SOCKET = tmux_socket("fleet-renew-test")
WORKER = {"role": "worker", "runtime": "claude", "machine": "mac-studio", "can": ["shell"]}
ORG, OTHER_ORG = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
ENDS = 1_801_000_000                    # when the sign-in that is renewed ends
PAT = {"email": "pat@example.com", "org": ORG}
SAM = {"email": "sam@example.com", "org": ORG}
MARK = "MARKED"                         # in each code, state and challenge of the stand-in: no log and no row has it
CODE = MARK + "CODE"                    # in each code only, and the same however a link or a file encodes the code
GOOD = f"-{CODE}+/=%25&code"            # a code with a "-" first and with characters that a link must encode

STAND_IN = r'''
import http.server, json, os, signal, subprocess, sys, threading, time, urllib.parse, urllib.request
HOME = os.environ["HOME"]
HERE, STORE = os.path.join(HOME, "stand-in"), os.path.join(HOME, ".claude", "store")


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def log(what, **more):
    with open(os.path.join(HERE, "log"), "a") as f:
        f.write(json.dumps(dict(more, what=what, pid=os.getpid(), at=time.time())) + "\n")


def save(kept):
    with open(STORE + ".new", "w") as f:
        json.dump(kept, f)
    os.replace(STORE + ".new", STORE)


def end(code, words=""):
    print(words, flush=True)
    os._exit(code)


args, settings, plan = sys.argv[1:], {}, load(os.path.join(HERE, "plan")) or {}
while args[:1] in (["--setting-sources"], ["--settings"]):
    if args[0] == "--settings":
        settings = json.loads(args[1]) if args[1].startswith("{") else load(args[1])
    del args[:2]
for env in ((load(os.path.join(HOME, ".claude.json")) or {}).get("env"), settings.get("env")):
    os.environ.update(env or {})
kept = load(STORE)

if args[:2] == ["auth", "status"]:
    said = {"loggedIn": bool(kept), "authMethod": "claude.ai" if kept else "none"}
    if os.environ.get("ANTHROPIC_API_KEY"):
        said = {"loggedIn": True, "authMethod": "api_key", "loginExpiresAt": None}
    elif kept:
        said.update(email=kept["email"], orgId=kept["org"],
                    loginExpiresAt=time.strftime("%Y-%m-%dT%H:%M:%S.250Z", time.gmtime(kept["ends"])))
        used = load(os.path.join(HERE, "nameless")) or 0
        if used < plan.get("nameless", 0):          # so many readings name no account
            with open(os.path.join(HERE, "nameless"), "w") as f:
                json.dump(used + 1, f)
            del said["email"]
    log("status", email=said.get("email"), org=said.get("orgId"))     # before it answers: sessions can go on after it
    end(0 if said["loggedIn"] else 1, json.dumps(said))

if args[:2] == ["auth", "login"]:
    signal.signal(signal.SIGHUP, signal.SIG_IGN)        # the end of its window alone does not end it
    state, got, done = "MARKED" + os.urandom(8).hex(), [], threading.Event()

    class Back(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            page = urllib.parse.urlsplit(self.path)
            asked = urllib.parse.parse_qs(page.query)
            good = page.path == "/callback" and asked.get("state") == [state] and len(asked.get("code", [])) == 1
            self.send_response(200 if good else 400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            if good:
                got.append(asked["code"][0])
                done.set()

        def log_message(self, *_):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Back)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def link(to):
        org, more = settings.get("forceLoginOrgUUID"), plan.get("link_more", "")
        if not org and "localhost" not in to:       # the window's own link is a short one then
            return "https://claude.ai/oauth/authorize?z-MARKEDchallenge" + more
        asked = {"code": "true", "client_id": "example", "response_type": "code", "redirect_uri": to, "scope": "a b",
                 "code_challenge": "MARKEDchallenge", "code_challenge_method": "S256", "state": state}
        if "--email" in args:
            asked["login_hint"] = args[args.index("--email") + 1]
        if org:
            asked["orgUUID"] = org
        return "https://claude.com/cai/oauth/authorize?" + urllib.parse.urlencode(asked) + more

    log("login", words=args, method=settings.get("forceLoginMethod"),
        env={n: os.environ.get(n) for n in ("BROWSER", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "OF_THE_SESSION")})
    if plan.get("stops"):
        end(1, "Couldn't start")
    if not plan.get("no_browser"):
        subprocess.run([os.environ["BROWSER"], link("http://localhost:%d/callback" % server.server_port)])
    print("If the browser didn't open, visit: " + link("https://platform.claude.com/oauth/code/callback"))
    print("Paste code here if prompted > ", end="", flush=True)

    def typed():
        line = sys.stdin.readline().strip()
        if line:
            got.append(line.partition("#")[0])
            done.set()

    threading.Thread(target=typed, daemon=True).start()
    done.wait()
    plan = load(os.path.join(HERE, "plan"))
    time.sleep(0.1)
    who, how = plan["codes"].get(got[0]), plan.get("save")
    if how == "hangs":                  # it tries again for a while, and could save much later
        log("hangs")
        time.sleep(9)                   # clearly longer than the helper takes to end it (end_sign_in_window)
    if not who or how == "closed":
        log("not saved")
        end(1, "Couldn't log in")
    if kept and (how == "lost" or who["email"] != kept["email"]):       # another account: the old one goes first
        os.unlink(STORE)
        time.sleep(0.01)
    if how == "lost":
        log("lost")
        end(1, "Couldn't save your login")
    save(who)
    log("saved", email=who["email"])
    end(0, "Login successful.")

if "-p" in args:
    how = plan.get("request", "ok")
    log("request", email=kept and kept["email"], org=settings.get("forceLoginOrgUUID"))
    print(json.dumps({"type": "system", "subtype": "init", "apiKeySource": plan.get("source", "none")}))
    if how == "limit":
        print(json.dumps({"type": "rate_limit_event",
                          "rate_limit_info": {"status": "rejected", "resetsAt": plan.get("reset")}}))
    print(json.dumps({"type": "result", "subtype": "success", "is_error": how != "ok",
                      "api_error_status": {"ok": None, "limit": 429}.get(how, 401)}))
    if plan.get("old_back"):
        save(plan["old_back"])
    end(0 if how == "ok" else 1)

if args[:1] == ["work"]:                # a session: each request is numbered, and so is its answer
    session, kind, mine = args[1], args[2], kept

    def ask(what, n, wait):
        for tries in range(40):
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d/%s/%s/%d/%s/%s" % (
                        plan["port"], what, session, n, wait, mine["email"]), timeout=60) as r:
                    return int(r.read())
            except OSError:
                # On an agent's machine the outgoing gate resets each new connection above a rate, also on 127.0.0.1
                # (vault.py, EGRESS_NEW_RATE), when another test of that user makes many. So it is asked again. One
                # that the server had taken would be there twice, which Machine.results sees.
                if tries == 39:
                    raise
                time.sleep(0.05)

    log("begins", session=session)
    tool = subprocess.Popen(["sleep", "1"]) if kind == "tool" else None
    n = 0
    while not os.path.exists(os.path.join(HERE, "end-work")):
        n, mine = n + 1, load(STORE) or mine
        if kind == "refresh" and os.path.exists(STORE):
            # It renews its sign-in and writes into the file that it began with. A new sign-in is another file, so this
            # session never writes over it, wherever the pause stops it.
            with open(STORE, "ab", 0) as own:
                ask("refresh", n, 0.4)
                own.write(b"\n")
        log("answer", session=session, n=ask("request", n, 0.5 if kind == "slow" else 0))
        time.sleep(0.05)
    log("result", session=session, tool=tool.wait() if tool else None)
    end(0)

log("other", words=args)
'''


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet or ~/.claude (leftovers.scratch_home)


class Claude(http.server.ThreadingHTTPServer):
    """Claude's servers: which request came on which account, and when. Each gets its own number back."""
    daemon_threads, request_queue_size = True, 64

    def __init__(self):
        self.asked = []                 # (time, "request" or "refresh", session, n, email)
        super().__init__(("127.0.0.1", 0), self.Answer)
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    class Answer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            what, session, n, wait, email = self.path.strip("/").split("/")
            self.server.asked.append((time.time(), what, session, int(n), email))
            time.sleep(float(wait))
            with contextlib.suppress(OSError):          # a session that the test ended
                self.send_response(200)
                self.send_header("Content-Length", str(len(n)))
                self.end_headers()
                self.wfile.write(n.encode())

        def log_message(self, *_):
            pass


class Stopped(BaseException):
    """The helper ends here, as a stop of its service ends it: no handler of its code runs after it."""


def state_of(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["state"][0]


def returns(code=GOOD):
    """The owner approves in the app, whose browser brings Claude Code's own return."""
    return lambda links: {"code": f"{code}#{state_of(links['return_url'])}", "via": "return"}


def pastes(code=GOOD):
    """The owner approves elsewhere and pastes what Claude's page shows."""
    return lambda links: {"code": f"{code}#{state_of(links['url'])}", "via": "paste"}


def browser(links, then=None):
    """The owner approves in a browser of the machine itself, which returns to Claude Code's listener. Comes back when
    the return waits there: the sign-in program stands still. then: the hub's answer from now on."""
    port = urllib.parse.urlsplit(urllib.parse.parse_qs(urllib.parse.urlsplit(links["return_url"]).query)
                                 ["redirect_uri"][0]).port

    def back():
        with contextlib.suppress(OSError):              # a listener that ended with its program
            urllib.request.urlopen(f"http://127.0.0.1:{port}/callback?" + urllib.parse.urlencode(
                {"code": GOOD, "state": state_of(links["return_url"])}), timeout=30).close()
    threading.Thread(target=back, daemon=True).start()
    end = time.monotonic() + 10
    while not fleet.listener_reached(port):
        assert time.monotonic() < end, "the return did not reach the listener"
        time.sleep(0.02)
    return then


class Hub:
    """The hub's half of one renewal, and the owner, who answers its link (`owner`)."""

    def __init__(self, order):
        self.order, self.posts, self.state, self.says, self.owner = order, [], "starting", {}, None
        self.at_post = self.at_look = None      # called first: a status other than None is the hub's answer
        self.other = []                         # what went to the hub beside the sign-in
        self.answers = {}                       # {path: what the hub answers there}

    def __call__(self, method, path, data=None, timeout=40):
        if not path.startswith("/helper/login/"):
            self.other.append((path, data))
            return 200, self.answers.get(path, {})
        assert path == "/helper/login/studio/7", path
        if method == "GET":
            if self.at_look:
                self.at_look()
            return 200, dict({"state": self.state, "renew": True}, **self.says)
        refused = self.at_post(data) if self.at_post else None
        if refused:
            return refused, {"error": "no"}
        self.posts.append(data)
        self.order.append(data["state"] + ("/" + data["phase"] if data.get("phase") else ""))
        self.state = data["state"]
        # a cancel that comes after the machine took the code: too late, the renewal goes on
        self.says = (self.owner(data) if self.owner else None) or {} if self.state == "needs_owner" else {"stop": True}
        return 200, {}


@unittest.skipUnless(shutil.which("tmux"), "tmux is not installed")
class Machine(unittest.TestCase):
    """One machine with one Claude sign-in (PAT's) and one helper."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="fleet-renew-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.table, self.kill, self.killpg = fleet.process_table, os.kill, os.killpg
        self.pid, self.strayed = os.getpid(), []
        self.addCleanup(lambda: self.assertEqual(self.strayed, [], "signals for a process that is not this test's"))
        for p in (patch.object(fleet, "process_table", self.own_table), patch.object(os, "kill", self.kill_own),
                  patch.object(os, "killpg", self.killpg_own)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.end_programs)
        for folder in ("stand-in", ".claude", "bin", "real", "kit"):
            os.makedirs(self.at(folder))
        # the program's first word is ".../claude", as Claude Code's is in a process list
        os.symlink(sys.executable, self.at("real", "claude"))
        self.write("stand_in.py", STAND_IN)
        self.write("bin/claude", f"#!/bin/sh\nexec {shlex.quote(self.at('real', 'claude'))} -B "
                                 f"{shlex.quote(self.at('stand_in.py'))} \"$@\"\n", 0o700)
        self.write("kit/claude_runner.py",
                   "import subprocess, sys\nassert sys.argv[1] == '--runner-dir'\n"
                   "sys.exit(subprocess.call(sys.argv[3:], start_new_session=True))\n")
        self.claude = Claude()
        self.addCleanup(self.claude.server_close)
        self.addCleanup(self.claude.shutdown)
        self.order, self.said = [], []
        self.hub = Hub(self.order)
        real, path = fleet.tmux, os.pathsep.join((self.at("bin"), os.path.dirname(shutil.which("tmux")),
                                                  "/usr/bin", "/bin"))
        for p in (patch.object(fleet, "tmux", lambda *args, **kw: real("-S", SOCKET, *args, **kw)),
                  patch.dict(os.environ, {"HOME": self.tmp, "PATH": path}),
                  patch.object(fleet, "HOME", self.at(".fleet")), patch.object(fleet, "KIT", self.at("kit")),
                  patch.object(fleet, "SESSIONS", self.at(".fleet", "sessions")),
                  patch.object(fleet, "HUB", "http://127.0.0.1:9"),          # never a real hub
                  patch.object(fleet, "http", lambda *args, **kw: self.hub(*args, **kw)),
                  patch.multiple(fleet, RENEW_LINK_GAP=1, RENEW_READ_GAPS=(0.05, 0.1), RENEW_PAUSE_READ=0.1,
                                 RENEW_REQUEST_GAP=0.05, RENEW_LOCK_WAIT=5, LOGIN_URL_WAIT=20)):
            p.start()
            self.addCleanup(p.stop)
        self.store(PAT, ENDS)
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 86400)})
        self.helper = self.new_helper()
        self.hub.owner = returns()

    def new_helper(self, agent="studio", **conf):
        helper = fleet.Helper(agent, dict(WORKER, **conf))
        helper.say = self.said.append
        helper.send_status = lambda: self.order.append("status")
        helper.restart_after_login = lambda: self.order.append("restart")
        return helper

    # ---- no other process than this test's own

    def server(self):
        """The process of this test's tmux server, or None."""
        said = subprocess.run(["tmux", "-S", SOCKET, "display-message", "-p", "#{pid}"], capture_output=True,
                              text=True).stdout.strip()
        return int(said) if said.isdigit() else None

    def own(self, rows):
        """The PIDs of this test in a process list: its tmux server with all below it, and each program whose command
        names this test's folder, which also finds one that lost its parent."""
        server = self.server()
        return {pid for pid, _, args, _ in rows if self.tmp in args} | (
            {server} | fleet.descendants(rows, server) if server else set())

    def own_table(self, *words):
        """fleet.process_table with the rows of this test only."""
        rows = self.table(*words)
        own = self.own(rows)
        return fleet.Rows(row for row in rows if row[0] in own)

    @staticmethod
    def over(pid):
        """It has ended. One that its parent collects just now is X (dead) for a moment, after Z."""
        return fleet.process_marks([pid]).get(pid, "X")[0] == "X"

    def ours(self, pid, sign):
        rows, end = self.table("", ""), time.monotonic() + 2
        # one that ends just now has a state for a moment longer than its place and its words in the list
        while sign and pid not in [row[0] for row in rows if row[2]] and not self.over(pid) and \
                time.monotonic() < end:
            time.sleep(0.01)
        if sign and self.over(pid):
            raise ProcessLookupError(errno.ESRCH, "it has ended", str(pid))     # as the system itself says it
        if sign and pid not in self.own(rows) | fleet.descendants(rows, self.pid):
            self.strayed.append((pid, int(sign)))
            raise AssertionError(f"a signal {int(sign)} for the process {pid}, which is not this test's")

    def kill_own(self, pid, sign):
        self.ours(pid, sign)
        self.kill(pid, sign)

    def killpg_own(self, group, sign):
        self.ours(group, sign)
        self.killpg(group, sign)

    # ---- the machine

    def at(self, *parts):
        return os.path.join(self.tmp, *parts)

    def write(self, name, text, mode=0o600):
        with open(self.at(name), "w") as f:
            f.write(text)
        os.chmod(self.at(name), mode)

    def store(self, who, ends):
        self.write(".claude/store", json.dumps(dict(who, ends=ends)))

    def stored(self):
        try:
            with open(self.at(".claude", "store")) as f:
                kept = json.load(f)
        except FileNotFoundError:
            return None
        return kept["email"], kept["org"], kept["ends"]

    def plan(self, **what):
        self.write("stand-in/plan", json.dumps(dict(what, port=self.claude.server_port)))

    def log(self, *kinds):
        try:
            with open(self.at("stand-in", "log")) as f:
                rows = [json.loads(line) for line in f if line.endswith("\n")]
        except FileNotFoundError:
            rows = []
        return [row for row in rows if not kinds or row["what"] in kinds]

    def until(self, what, wait=15):
        end = time.monotonic() + wait
        while not what():
            self.assertLess(time.monotonic(), end, "it did not happen in time")
            time.sleep(0.02)

    def end_programs(self):
        """Nothing of this test stays: a paused session goes on, ends, and its tmux server with it."""
        with open(self.at("stand-in", "end-work"), "w"):
            pass
        pids, end = self.own(self.table("", "")), time.monotonic() + 10
        programs = [[pid, mark[1]] for pid, mark in fleet.process_marks(sorted(pids)).items()]
        fleet.signal_marked(programs, signal.SIGCONT)
        subprocess.run(["tmux", "-S", SOCKET, "kill-server"], capture_output=True)
        while time.monotonic() < end and not all(map(fleet.process_gone, pids)):
            time.sleep(0.02)
        left = [p for p in programs if not fleet.process_gone(p[0])]
        if left:
            fleet.signal_marked(left, signal.SIGKILL)

    # ---- its sessions

    def work(self, window, kind="stream", runner="kit", program="claude"):
        """A session in a window, below the runner of Fleet (runner=False: a person's own terminal). Its process."""
        self.begin(window, kind, runner, program)
        return self.begun(window)

    def begin(self, window, kind="stream", runner="kit", program="claude"):
        self.helper.keep_session()
        words = [sys.executable, self.at(runner, "claude_runner.py"), *fleet.runner_words("studio", window)] \
            if runner else []
        fleet.start_window(self.helper.session, window, shlex.join([*words, self.at("bin", program), "work", window,
                                                                    kind]))

    def begun(self, window):
        self.until(lambda: self.sent(window))
        return next(row["pid"] for row in self.log("begins") if row["session"] == window)

    def stalled(self, window):
        """A session whose runner said that it starts its Claude Code (Runner.start_again), and then stands still until
        the file `go` is there."""
        os.makedirs(self.at("stalled"))
        self.write("stalled/claude_runner.py",
                   f"import os, subprocess, sys, time\nsys.path.insert(0, {os.path.dirname(fleet.__file__)!r})\n"
                   "import runner_io\nstate = runner_io.State(sys.argv[2], 'claude', starts=True)\n"
                   f"while not os.path.exists({self.at('go')!r}):\n    time.sleep(0.02)\n"
                   "program = subprocess.Popen(sys.argv[3:], start_new_session=True)\nstate.set(starts=False)\n"
                   "sys.exit(program.wait())\n")
        folder = fleet.runner_folder("studio", window)
        runner_io.reset(folder)
        self.begin(window, runner="stalled")
        self.until(lambda: (runner_io.read_state(folder) or {}).get("starts"))

    def sent(self, window):
        """The requests of a session, as (time, number, email)."""
        return [(at, n, email) for at, what, session, n, email in list(self.claude.asked)
                if (what, session) == ("request", window)]

    def goes_on(self, window):
        """Whether the session sends now: three more requests, which take about 0.15 s. The wait is long because a busy
        machine stalls for a moment, and a session that is paused by mistake still sends nothing in it."""
        before, end = len(self.sent(window)), time.monotonic() + 5
        while time.monotonic() < end and len(self.sent(window)) <= before + 2:
            time.sleep(0.02)
        return len(self.sent(window)) > before + 2

    def still(self, *pids):
        """Whether each of these processes is there and stands still: one that has ended has no mark."""
        marks = fleet.process_marks(pids)
        return len(marks) == len(pids) and {mark[0] for mark in marks.values()} == {"T"}

    def results(self, **pids):
        """End the sessions {window: its process}. Each is the process that began, gave one result, got the answer of
        each request once and in its order, and sent nothing on another account than PAT's."""
        with open(self.at("stand-in", "end-work"), "w"):
            pass
        for window, pid in pids.items():
            name = window.replace("_", "-")
            rows = lambda what: [row for row in self.log(what) if row["session"] == name]
            self.until(lambda: rows("result"))
            self.assertEqual([[row["pid"] for row in rows(what)] for what in ("begins", "result")],
                             [[pid], [pid]], name)
            numbers = [row["n"] for row in rows("answer")]
            self.assertEqual(numbers, list(range(1, len(numbers) + 1)), name)
            self.assertEqual([n for _, n, _ in self.sent(name)], numbers, name)
        self.assertEqual({email for *_, session, _, email in self.claude.asked if session != "mine"}, {PAT["email"]})

    def quiet_save(self):
        """No session asked Claude anything from just before the new sign-in was saved until Claude Code named the right
        account, or until now when it has not named it. Right after that answer they go on, which on a fast machine is
        within 0.05 s of the save."""
        saved = self.log("saved", "lost")[-1]["at"]
        named = [row["at"] for row in self.log("status") if row["at"] > saved and
                 {"email": row["email"], "org": row["org"]} == PAT]
        until = min(named, default=float("inf"))
        near = [asked for asked in self.claude.asked if saved - 0.05 < asked[0] < until and asked[2] != "mine"]
        self.assertEqual(near, [])

    # ---- the renewal

    def event(self, **more):
        return dict({"login": 7, "runtime": "claude", "renew": True, "unit": "example", "expect": dict(PAT)}, **more)

    def renew(self, helper=None, **more):
        """One renewal, as the helper's sign-in thread runs it. Its last report."""
        if not os.path.exists(self.at(".fleet", "signin-renew", "7")):      # a new one: the hub has no word on it yet
            self.hub.state, self.hub.says = "starting", {}
        fleet.Renewal(helper or self.helper, self.event(**more)).run()
        return self.hub.posts[-1] if self.hub.posts else None

    def again(self, **plan):
        """The same machine before another renewal, with its first sign-in and no session."""
        fleet.release_hold()
        self.store(PAT, ENDS)
        self.plan(**dict({"codes": {GOOD: dict(PAT, ends=ENDS + 86400)}}, **plan))
        self.claude.asked.clear()
        for name in ("log", "nameless", "end-work"):
            if os.path.exists(self.at("stand-in", name)):
                os.unlink(self.at("stand-in", name))
        self.order.clear()
        self.hub = Hub(self.order)
        self.hub.owner = returns()

    def failed(self, reason, body, **fields):
        self.assertEqual((body["state"], body["reason"], body["held"], body["timed_out"]),
                         ("failed", reason, fields.pop("held", False), reason == "timed_out"), body)
        self.assertEqual({name: body.get(name) for name in fields}, fields)
        self.assertTrue(body["detail"])
        # the machine's status goes first, but with `held` the hub hears that before it reads the machine
        self.assertEqual(self.order[-2:], ["failed", "status"] if body["held"] else ["status", "failed"])
        self.nothing_open()

    def nothing_open(self):
        """No window, no program and no file of a renewal that ended."""
        self.assertFalse(fleet.tmux("has-session", "-t", "=fleet-login-studio:").returncode == 0)
        for row in self.log("login"):
            self.until(lambda row=row: fleet.process_gone(row["pid"]))
        self.assertEqual([n for n in os.listdir(self.at(".fleet", "signin-renew")) if n.isdigit()], [])

    def nothing_paused(self):
        self.assertIsNone(fleet.held_sign_in())
        for row in self.log("begins"):
            self.assertFalse(self.still(row["pid"]), row)


class NothingElse(Machine):
    def decoy(self):
        """A program that looks like a real session of an agent on this machine, a Claude Code below a runner of Fleet,
        and that belongs to no test: no parent, no tmux server and no folder of this one. (runner, program, count)"""
        folder = os.path.realpath(tempfile.mkdtemp(prefix="fleet-other-"))
        at = lambda name: os.path.join(folder, name)

        def end():
            with open(at("end"), "w"):
                pass
            self.until(lambda: not any(folder in args for _, _, args, _ in self.table("", "")))
            shutil.rmtree(folder)
        self.addCleanup(end)
        os.symlink(sys.executable, at("claude"))
        with open(at("work.py"), "w") as f:
            f.write("import os, time\nend = time.time() + 120\n"
                    f"while time.time() < end and not os.path.exists({at('end')!r}):\n"
                    f"    with open({at('count')!r}, 'a') as f:\n        f.write('.')\n    time.sleep(0.02)\n")
        shutil.copy(self.at("kit", "claude_runner.py"), at("claude_runner.py"))
        subprocess.run(["/bin/sh", "-c", '"$@" >/dev/null 2>&1 &', "sh", sys.executable, "-B", at("claude_runner.py"),
                        "--runner-dir", at("runner"), at("claude"), "-B", at("work.py")], check=True,
                       start_new_session=True)
        count = lambda: os.path.getsize(at("count")) if os.path.exists(at("count")) else 0
        self.until(count)
        rows = [row for row in self.table("", "") if folder in row[2]]
        runner, = [row for row in rows if "claude_runner.py" in row[2]]
        program, = [row for row in rows if row[1] == runner[0]]
        return runner, program, count

    def test_a_session_of_another_agent_on_this_machine_is_never_signalled(self):
        """The run of this file beside real sessions: the search and the signals stay inside the test's own programs."""
        runner, program, count = self.decoy()
        with patch.object(fleet, "process_table", lambda *_: [runner, program]):
            self.assertEqual(fleet.claude_programs(), ([program[0]], False))    # without the bound it would be paused
        self.assertNotIn(program[0], [row[0] for row in fleet.process_table("", "")])
        began, sent, real = fleet.process_marks([program[0]])[program[0]][1], [], self.kill
        self.kill = lambda pid, sign: sent.append((pid, sign)) or real(pid, sign)
        pid = self.work("T-1")
        self.plan(codes={GOOD: dict(SAM, ends=ENDS + 9)})
        self.failed("other_account", self.renew(), held=True)
        self.assertEqual(fleet.claude_programs(), ([pid], False))
        self.assertTrue(self.still(pid))
        self.assertFalse(self.still(program[0]))
        before = count()
        self.until(lambda: count() > before + 3)                # it works while the test's own session stands still
        fleet.release_hold()
        self.nothing_paused()
        self.assertIn((pid, signal.SIGSTOP), sent)
        self.assertEqual([one for one in sent if one[0] in (runner[0], program[0])], [])
        # and a fault of the search alone would not reach it
        for reach in (lambda: fleet.signal_marked([[program[0], began]], signal.SIGSTOP),
                      lambda: os.killpg(program[0], signal.SIGKILL)):
            with self.assertRaises(AssertionError):
                reach()
        self.assertEqual([one[0] for one in self.strayed], [program[0]] * 2)
        self.strayed.clear()
        before = count()
        self.until(lambda: count() > before + 3)
        self.assertEqual(fleet.process_marks([program[0]])[program[0]][1], began)


class DuringWork(Machine):
    def renewed(self, owner):
        """A renewal beside sessions of each kind. The first report of the hub: its links."""
        pids = {f"T_{n}": self.work(f"T-{n}", kind) for n, kind in enumerate(("stream", "slow", "refresh", "tool"), 1)}
        self.hub.owner, seen = owner, {}
        self.hub.at_post = lambda body: seen.update({body.get("phase"): (self.stored(), self.still(pids["T_1"]))})
        body = self.renew()
        self.assertEqual(self.order, ["needs_owner", "signing_in/saving", "signing_in/checking", "status", "done"])
        # the hub took it before the code went in, and before any session stood still; they went on before the proof
        self.assertEqual([seen["saving"], seen["checking"][1]], [((*PAT.values(), ENDS), False), False])
        self.assertEqual({k: v for k, v in body.items() if k != "detail"},
                         {"state": "done", "account": dict(PAT, verified=True),
                          "renewed": {"ends_before": ENDS, "ends_after": ENDS + 86400, "request_ok": True}})
        self.assertEqual([(row["what"], row.get("email")) for row in self.log("login", "saved", "request", "other")],
                         [("login", None), ("saved", PAT["email"]), ("request", PAT["email"])])     # no sign-out
        self.assertEqual(self.log("login")[0]["words"], ["auth", "login", "--claudeai", "--email", PAT["email"]])
        self.assertEqual((self.log("login")[0]["method"], self.log("request")[0]["org"]), ("claudeai", ORG))
        self.nothing_open()
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.quiet_save()
        paused = [re.search(r"so 4 paused programs go on after ([0-9.]+) s", line) for line in self.said]
        self.assertLess([float(found[1]) for found in paused if found], [3.0])
        self.results(**pids)
        return self.hub.posts[0]

    def test_a_renewal_by_the_return_of_the_app_leaves_working_sessions_alone(self):
        """The owner's one step is the approval. A session that sends every 50 ms, one whose answer is on its way, one
        in the middle of its own refresh and one that waits for its tool are paused under three seconds, keep their
        process and give one result each, with no sign-out, no restart and no second start. The later end is reported
        only after the same account and a fresh request."""
        links = self.renewed(returns())
        self.assertEqual(set(links), {"state", "url", "return_url", "shows_code", "wants_code"})
        to = lambda url: urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["redirect_uri"]
        self.assertEqual(to(links["url"]), ["https://platform.claude.com/oauth/code/callback"])
        self.assertRegex(to(links["return_url"])[0], r"^http://localhost:\d+/callback$")

    def test_a_renewal_by_a_pasted_code_does_the_same(self):
        self.renewed(pastes())

    def test_an_approval_in_a_browser_of_this_machine_waits_for_the_hub_and_the_pause(self):
        """Claude Code's own listener gets that return without the helper. Its program stands still while it waits, so
        the return waits in the listener until the hub took `saving` and the sessions are paused."""
        self.renewed(browser)

    def test_a_session_that_was_starting_is_paused_too(self):
        """Its start began before the pause, so the approval waits until its Claude Code shows, and that one stands
        still before the approval goes in."""
        inside, late = threading.Event(), []

        def start():
            with fleet.sign_in_gate():
                inside.set()
                time.sleep(0.6)
                late.append(self.work("T-2"))
        thread = threading.Thread(target=start)
        self.hub.at_post = lambda body: body.get("phase") == "saving" and (thread.start(), inside.wait(5)) and None
        pid = self.work("T-1")
        self.assertEqual(self.renew()["state"], "done")
        thread.join(10)
        self.assertTrue(any("so 2 paused programs go on" in line for line in self.said), self.said)
        self.quiet_save()
        self.results(T_1=pid, T_2=late[0])

    def test_a_session_that_does_not_stand_still_keeps_the_approval_out(self):
        pid, real = self.work("T-1"), fleet.signal_marked
        moves = lambda programs, sign: real([p for p in programs if p[0] != pid or sign != signal.SIGSTOP], sign)
        with patch.object(fleet, "signal_marked", moves), patch.object(fleet, "RENEW_STOP_WAIT", 0.5):
            body = self.renew()
        self.failed("refused", body, signed_in=True)
        self.assertIn("could not be paused", body["detail"])
        self.assertEqual((self.log("saved", "not saved"), self.stored()), ([], (*PAT.values(), ENDS)))
        self.nothing_paused()
        self.results(T_1=pid)

    def test_a_start_that_is_still_under_way_at_the_end_keeps_the_approval_out(self):
        """Its runner said that it starts a Claude Code, looked at the hold before there was one, and stood still since:
        that program would begin after the approval, on an account that nobody read."""
        pid = self.work("T-1")
        self.stalled("T-2")
        with patch.multiple(fleet, RENEW_START_WAIT=0.3, RENEW_STOP_WAIT=0.5):
            body = self.renew()
        self.failed("refused", body, signed_in=True)
        self.assertIn("was starting", body["detail"])
        self.assertEqual((self.log("saved", "not saved"), self.stored()), ([], (*PAT.values(), ENDS)))
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.write("go", "")
        self.results(T_1=pid, T_2=self.begun("T-2"))            # it begins on the sign-in that stayed

    def test_a_start_that_ends_in_the_last_look_is_paused_and_renewed_too(self):
        """The approval waits for the program of a slow start also after the time for starts, while the others stand
        still already."""
        pid = self.work("T-1")
        self.stalled("T-2")
        real, pause, looks, there = fleet.hold_round, fleet.Renewal.pause, [], []

        def look():
            looks.append(real())
            if looks.count((0, True)) == 2:             # nothing moves, and the start is still under way
                self.write("go", "")
            return looks[-1]

        def paused(renewal):
            pause(renewal)
            there.append(fleet.claude_programs())       # just before the approval goes in
        with patch.object(fleet, "hold_round", look), patch.object(fleet.Renewal, "pause", paused), \
                patch.multiple(fleet, RENEW_START_WAIT=0.1, RENEW_STOP_WAIT=10):
            self.assertEqual(self.renew()["state"], "done")
        self.assertEqual([(len(pids), pid in pids, starting) for pids, starting in there], [(2, True, False)])
        self.assertTrue(any("so 2 paused programs go on" in line for line in self.said), self.said)
        self.nothing_paused()
        self.quiet_save()
        self.results(T_1=pid, T_2=self.begun("T-2"))

    def test_a_machine_that_does_not_list_its_processes_keeps_the_approval_out(self):
        real = fleet.Renewal.pause

        def pause(renewal):
            with patch.object(fleet, "process_table", side_effect=fleet.Silent("no answer")):
                real(renewal)
        with patch.object(fleet.Renewal, "pause", pause), \
                patch.multiple(fleet, RENEW_STOP_WAIT=0.2, RENEW_START_WAIT=0.5):
            self.failed("refused", self.renew(), signed_in=True)
        self.assertEqual(self.log("saved", "not saved"), [])
        self.nothing_paused()

    def test_a_list_that_fails_once_while_the_sign_in_program_stops_is_asked_for_again(self):
        real, failed = fleet.Renewal.stand_still, []

        def stand_still(renewal):
            table = fleet.process_table

            def once(*words):
                if not failed:
                    failed.append(True)
                    raise fleet.Silent("no answer")
                return table(*words)
            with patch.object(fleet, "process_table", once):
                real(renewal)
        with patch.object(fleet.Renewal, "stand_still", stand_still):
            self.assertEqual(self.renew()["state"], "done")
        self.assertEqual(failed, [True])

    def test_without_a_return_link_the_owner_pastes_the_code(self):
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 1)}, no_browser=True)
        self.hub.owner = pastes()
        self.assertEqual(self.renew()["state"], "done")
        self.assertIsNone(self.hub.posts[0]["return_url"])


class NotApproved(Machine):
    def test_a_cancel_before_the_approval_saves_nothing_and_ends_the_program(self):
        self.hub.owner = lambda _links: {"stop": True, "why": "canceled"}
        self.renew()
        self.assertEqual((self.order, self.stored()), (["needs_owner", "status"], (*PAT.values(), ENDS)))
        self.nothing_open()

    def test_a_cancel_while_the_hub_holds_the_code_saves_nothing(self):
        """The hub refuses `saving`: the code goes nowhere, also not to Claude Code's window."""
        self.hub.at_post = lambda body: 409 if body.get("phase") == "saving" else None
        self.renew()
        self.assertEqual((self.order, self.stored()), (["needs_owner", "status"], (*PAT.values(), ENDS)))
        self.assertEqual(self.log("saved", "not saved"), [])
        self.nothing_open()

    def test_a_return_that_waits_is_never_saved_after_a_cancel(self):
        """The owner approved in a browser of this machine, and its return waits in the listener of Claude Code's
        program, which stands still. A cancel, a hub that refuses `saving` and the end of the owner's time end that
        program while it stands still: let go on for its end, it would save."""
        pid, reached = self.work("T-1"), fleet.listener_reached
        for how in ("cancel", "refused", "time", "restart"):
            waits, stood = [], []
            # time, restart: the return came right after this machine looked for it, so its next word is the hub's
            unseen = patch.object(fleet, "listener_reached", lambda port, waits=waits: not waits and reached(port))
            with self.subTest(how=how), unseen if how in ("time", "restart") else contextlib.nullcontext():

                def owner(links):
                    waits.append(browser(links))
                    stood.append(self.still(self.log("login")[-1]["pid"]))
                    return {"stop": True, "why": "canceled"} if how == "cancel" else None
                self.hub.owner = owner
                self.hub.at_post = lambda body: 409 if body.get("phase") == "saving" else None
                if how == "time":
                    with patch.object(self.helper, "login_look", lambda *_: (200, {"state": "starting"}) if not waits
                                      else (None, None)):
                        self.assertEqual(self.renew()["reason"], "timed_out")
                elif how == "restart":          # the helper stops while the return waits, and the hub says stop
                    self.hub.at_look = lambda: waits and self.stop_now()
                    with self.assertRaises(Stopped):
                        self.renew()
                    self.assertTrue(self.still(self.log("login")[-1]["pid"]))
                    self.hub.at_look, self.hub.says = None, {"stop": True}
                    fleet.Renewal(self.new_helper(), dict(self.event())).run()
                else:
                    self.renew()
                self.assertEqual((len(waits), stood), (1, [True]))
                self.nothing_open()
                time.sleep(0.4)
                self.assertEqual((self.log("saved", "not saved"), self.stored()), ([], (*PAT.values(), ENDS)))
                self.nothing_paused()
        self.results(T_1=pid)

    @staticmethod
    def stop_now():
        raise Stopped()

    def test_a_code_of_another_renewal_never_reaches_claude_code(self):
        """Another state, no code, no state, two `#`, and a return for a link that there is none of."""
        for via in ("return", "paste"):
            for code in (f"{GOOD}#{MARK}0123456789abcdef", "#{state}", f"{GOOD}#", GOOD, f"{GOOD}#{{state}}#x",
                         f"{GOOD} #{{state}}"):
                with self.subTest(via=via, code=code):
                    self.again()
                    self.hub.owner = lambda links: {"code": code.replace("{state}", state_of(links["url"])), "via": via}
                    self.failed("refused", self.renew(), signed_in=True)
                    self.assertEqual(self.log("saved", "not saved"), [])
        self.again(no_browser=True, codes={GOOD: dict(PAT, ends=ENDS + 1)})
        self.hub.owner = lambda links: dict(pastes()(links), via="return")
        self.failed("refused", self.renew(), signed_in=True)

    def test_a_sign_in_that_changed_meanwhile_keeps_the_approval_out(self):
        """In the minutes of the approval somebody signed in with another account here, or the machine cannot read its
        sign-in any more (a Mac with a locked keychain). The code goes nowhere and no session is paused for it."""
        self.work("T-1")
        unread = "does not read its sign-in on this machine now"
        for how, system, words, signed_in in (("other", sys.platform, "is signed in with " + SAM["email"], True),
                                              ("none", "linux", unread, False), ("nameless", "linux", unread, True),
                                              ("none", "darwin", "Is the keychain of this Mac locked?", False)):
            with self.subTest(how=how, system=system):
                self.again()

                def owner(links, how=how):
                    if how == "other":
                        self.store(SAM, ENDS + 5)
                    elif how == "none":
                        os.unlink(self.at(".claude", "store"))
                    else:
                        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 9)}, nameless=99)
                    return returns()(links)
                self.hub.owner = owner
                real = fleet.Renewal.still_so

                def still_so(renewal, system=system, real=real):
                    with patch.object(fleet.sys, "platform", system):
                        real(renewal)
                with patch.object(fleet, "hold_change", side_effect=AssertionError("a pause")), \
                        patch.object(fleet.Renewal, "still_so", still_so):
                    body = self.renew()
                self.failed("refused", body, signed_in=signed_in)
                self.assertIn(words, body["detail"])
                self.assertEqual(self.order, ["needs_owner", "status", "failed"])
                self.assertEqual(self.log("saved", "not saved"), [])
                self.store(PAT, ENDS)
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))

    def test_an_approval_that_claude_refuses_changes_nothing(self):
        self.plan(codes={})
        self.failed("refused", self.renew(), signed_in=True)
        self.nothing_paused()
        self.assertEqual(self.stored(), (*PAT.values(), ENDS))

    def test_no_approval_in_time_ends_the_program(self):
        self.hub.owner = None
        with patch.object(fleet, "LOGIN_CODE_WAIT", 2):
            self.failed("timed_out", self.renew(), signed_in=True)

    def test_a_renewal_starts_only_for_the_account_that_is_signed_in(self):
        """Another person, another organization, nobody, and a sign-in that names no end: nothing starts."""
        for who in (SAM, dict(PAT, org=OTHER_ORG), None):
            with self.subTest(who=who):
                self.again()
                self.store(who, ENDS) if who else os.unlink(self.at(".claude", "store"))
                self.failed("refused", self.renew(), signed_in=bool(who))
                self.assertEqual(self.log("login"), [])
        self.again()
        for expect in ({"email": None, "org": ORG}, {"email": PAT["email"], "org": "example"}, None):
            with self.subTest(expect=expect):
                self.failed("refused", self.renew(expect=expect))

    def test_two_renewals_of_one_os_user_do_not_run_at_once(self):
        with patch.object(fleet, "RENEW_LOCK_WAIT", 0.2), fleet.renew_lock("lock", 0):
            body = self.renew()
        self.assertEqual((body["reason"], self.log("login")), ("refused", []))


class NotSaved(Machine):
    def test_a_machine_that_cannot_save_starts_no_renewal(self):
        """Claude takes a code once, so a full disk and a closed folder are found before it."""
        full = OSError(errno.ENOSPC, "No space left on device")
        with patch.object(fleet.os, "fsync", side_effect=full):
            body = self.renew()
        self.failed("refused", body, signed_in=True)
        self.assertIn("disk is full", body["detail"])
        self.assertEqual((self.log("login"), os.listdir(self.at(".claude"))), ([], ["store"]))

    @unittest.skipIf(os.geteuid() == 0, "root writes into a closed folder")
    def test_a_folder_that_closes_before_the_approval_keeps_the_code_out(self):
        self.addCleanup(os.chmod, self.at(".claude"), 0o700)

        def owner(links):
            os.chmod(self.at(".claude"), 0o500)
            return returns()(links)
        self.hub.owner = owner
        body = self.renew()
        self.failed("refused", body, signed_in=True)
        self.assertIn("closed for writing", body["detail"])
        self.assertEqual(self.log("not saved"), [])

    @unittest.skipIf(os.geteuid() == 0, "root writes into a closed folder")
    def test_a_write_that_failed_with_the_old_sign_in_kept_is_said_so(self):
        self.addCleanup(os.chmod, self.at(".claude"), 0o700)
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 1)}, save="closed")
        self.hub.at_post = lambda body: os.chmod(self.at(".claude"), 0o500) if body.get("phase") == "saving" else None
        self.failed("save_failed", self.renew(), signed_in=True)
        self.nothing_paused()

    def test_a_save_that_lasts_too_long_is_ended_before_the_account_is_read(self):
        """Claude Code tries a write again for a while. It ends before the reading, so nothing is saved after it."""
        pid = self.work("T-1")
        self.plan(codes={GOOD: dict(SAM, ends=ENDS + 1)}, save="hangs")
        real, gone = fleet.claude_account_now, []

        def read():
            gone.extend(fleet.process_gone(row["pid"]) for row in self.log("hangs"))
            return real()
        with patch.object(fleet, "RENEW_SAVE_WAIT", 1), patch.object(fleet, "claude_account_now", read):
            self.failed("save_failed", self.renew(), signed_in=True)
        self.assertEqual(set(gone), {True})     # at each reading after the approval the hanging program had ended
        self.nothing_paused()
        self.assertEqual((self.log("saved"), self.stored()), ([], (*PAT.values(), ENDS)))
        self.results(T_1=pid)

    def test_a_save_that_left_no_sign_in_says_signed_out_and_holds_the_work(self):
        """The hub then opens the ordinary sign-in of that machine."""
        pid = self.work("T-1")
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 1)}, save="lost")
        self.failed("save_failed", self.renew(), held=True, signed_in=False)
        self.assertTrue(self.still(pid))
        self.quiet_save()
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 1)})       # a new renewal finds nobody signed in, and may go on
        self.assertEqual(self.renew()["state"], "done")
        self.nothing_paused()
        self.results(T_1=pid)


class WrongAccount(Machine):
    """Another person or organization was approved, and Claude Code saved it."""

    def approve(self, who):
        self.plan(codes={GOOD: dict(who, ends=ENDS + 86400)})
        return self.renew()

    def test_no_request_goes_out_on_it_and_all_go_on_after_the_right_one(self):
        for who in (SAM, dict(PAT, org=OTHER_ORG)):
            with self.subTest(**who):
                self.again()
                pids = {f"T_{n}": self.work(f"T-{n}", kind) for n, kind in enumerate(("stream", "slow", "refresh"), 1)}
                self.work("mine", runner=False)
                asked = len(self.claude.asked)
                body = self.approve(who)
                self.failed("other_account", body, held=True, signed_in=True, account=dict(who, verified=True))
                self.assertGreater(len(self.claude.asked), asked)
                self.assertTrue(self.still(*pids.values()))
                self.assertTrue(self.goes_on("mine"))           # a person's own terminal is theirs
                self.assertEqual(self.log("request"), [])
                self.quiet_save()
                # the owner approves the right account now: the end before is that of the first sign-in
                self.hub.posts.clear()
                self.plan(codes={GOOD: dict(PAT, ends=ENDS + 60)})
                body = self.renew()
                self.assertEqual((body["state"], body.get("renewed", {}).get("ends_before")), ("done", ENDS), body)
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))
                self.results(**pids)                            # none of them ever asked as the other account
                self.until(lambda: len(self.log("result")) == 4)

    def test_a_session_on_the_kept_program_of_closed_sessions_is_paused_too(self):
        """A closed session runs the version that Fleet keeps for it, whose file is named claude-<version>
        (closed_program). It is Claude Code like any other: it stands still before the approval goes in, sends nothing
        on the account that was approved by mistake, and nothing waits for a program that does not show."""
        kept = self.at(".fleet", "runtimes", "claude-2.1.312")
        os.makedirs(os.path.dirname(kept))
        os.symlink(sys.executable, kept)
        self.write("bin/kept", f"#!/bin/sh\nexec {shlex.quote(kept)} -B {shlex.quote(self.at('stand_in.py'))} "
                               f"\"$@\"\n", 0o700)
        pid, began = self.work("T-1", program="kept"), time.monotonic()
        self.failed("other_account", self.approve(SAM), held=True, signed_in=True)
        self.assertLess(time.monotonic() - began, 30)           # and not the 60 s of a session that only starts
        self.assertTrue(self.still(pid))
        self.quiet_save()
        self.hub.posts.clear()
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 60)})
        self.assertEqual(self.renew()["state"], "done")
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.results(T_1=pid)

    def test_a_renewal_of_another_account_changes_nothing_for_the_sessions_that_wait(self):
        """They wait for PAT's account, and SAM's is signed in by mistake. A renewal of SAM's account, whose job the hub
        made from the reading of that moment, starts no sign-in, and neither it nor a check of it lets them go on."""
        pid = self.work("T-1")
        self.approve(SAM)
        self.plan(codes={GOOD: dict(SAM, ends=ENDS + 90000)})
        for reason, more in (("refused", {}), ("not_known", {"check": True, "ends_before": ENDS})):
            with self.subTest(reason=reason):
                self.hub.posts.clear()
                body = self.renew(expect=dict(SAM), **more)
                self.failed(reason, body, held=True, signed_in=True)
                self.assertIn(f"Only {PAT['email']} can be renewed", body["detail"])
                self.assertEqual((len(self.log("login")), self.log("request")), (1, []))
                self.assertEqual((self.still(pid), fleet.held_sign_in()["expect"]), (True, PAT))

    def test_an_account_that_changed_while_the_hub_answered_keeps_the_approval_out(self):
        """The hub's word on `saving` and the pause can take long. Somebody signed in with another account in that time:
        the approval is not used, and the sessions, which stand still by then, wait for the right account."""
        pid = self.work("T-1")
        self.hub.at_post = lambda body: self.store(SAM, ENDS + 5) if body.get("phase") == "saving" else None
        body = self.renew()
        self.failed("refused", body, held=True, signed_in=True)
        self.assertIn("is signed in with " + SAM["email"], body["detail"])
        self.assertIn("wait for the right account", body["detail"])
        self.assertEqual((self.log("saved", "not saved"), self.stored()), ([], (*SAM.values(), ENDS + 5)))
        self.assertTrue(self.still(pid))
        self.store(PAT, ENDS)
        fleet.hold_look(self.helper)
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))

    def test_a_second_wrong_approval_keeps_the_hold(self):
        pid = self.work("T-1")
        self.approve(SAM)
        self.failed("other_account", self.approve(dict(PAT, org=OTHER_ORG)), held=True)
        self.assertEqual((self.still(pid), fleet.held_sign_in()["expect"]), (True, PAT))

    def test_a_restarted_helper_keeps_the_hold_and_ends_it_with_the_right_account(self):
        first = self.work("T-1")
        self.approve(SAM)
        after = self.new_helper()
        second = self.work("T-2")                   # one that began in the same moment, past the gate
        self.assertEqual(fleet.hold_round(), (1, False))
        self.until(lambda: self.still(first, second))
        read = fleet.hold_look(after)
        self.store(PAT, ENDS)
        self.assertEqual(fleet.hold_look(after, read), read)        # not at each look: the reading costs a process
        self.assertIsNotNone(fleet.held_sign_in())
        fleet.hold_look(after)
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1") and self.goes_on("T-2"))
        self.assertIsNone(fleet.hold_look(after))

    def test_the_watch_of_each_helper_keeps_the_hold_and_the_machine_s_reading_says_it(self):
        """Also for a hold that another agent's helper made. It ends with an ordinary sign-in, whose account the owner
        chose."""
        self.addCleanup(patch.stopall)
        iris, reads = self.new_helper("iris"), lambda: held() is not None and "held" or "free"
        held, iris.send_status = fleet.held_sign_in, lambda: self.order.append("iris:" + reads())
        self.approve(SAM)
        fleet.hold_change(since=int(time.time()) - 60)
        pid = self.work("T-2")
        ends, real = threading.Event(), fleet.hold_look
        look = lambda *args: sys.exit() if ends.is_set() else real(*args)
        with patch.object(fleet, "RENEW_HOLD_LOOK", 0.05), patch.object(fleet, "hold_look", look):
            thread = threading.Thread(target=fleet.hold_watch, args=(iris,), daemon=True)
            thread.start()
            self.until(lambda: self.still(pid) and "iris:held" in self.order)
            self.helper.end_hold()
            self.until(lambda: "iris:free" in self.order)
            ends.set()
            thread.join(5)
        self.nothing_paused()
        self.assertEqual([word for word in self.order if word.startswith("iris")], ["iris:held", "iris:free"])

    def test_the_watch_goes_by_what_the_last_reading_said(self):
        """The first reading of a new helper can leave before the watch's first look ends the hold, and the one of an
        agent beside can fall into the pause of a second: the hub gets the next one now, and not at the report clock."""
        iris, sent, minute = self.new_helper("iris"), [], int(time.time()) - 60
        iris.lifecycle = SimpleNamespace(said_held=False)
        iris.send_status = lambda: sent.append(fleet.held_sign_in() is not None)
        once = Mock(wraps=time, sleep=Mock(side_effect=Stopped))        # one look
        self.store(SAM, ENDS)
        for said, since, sends in ((True, None, [False]), (False, None, []), (False, minute + 60, []),
                                   (False, minute, [True]), (True, minute, [])):
            with self.subTest(said=said, since=since):
                fleet.release_hold()
                if since:
                    fleet.hold_change(begin=True, login=7, expect=PAT, since=since)
                iris.lifecycle.said_held = said
                sent.clear()
                with patch.object(fleet, "time", once), self.assertRaises(Stopped):
                    fleet.hold_watch(iris)
                self.assertEqual(sent, sends)
        fleet.release_hold()

    def test_a_renewal_after_a_canceled_sign_in_holds_another_account_again(self):
        """The owner began an ordinary sign-in in the hold, which signed the wrong account out (Helper.runtime_login),
        canceled it, and renews now. That choice is over: the renewal asks for one account, and another one is held."""
        pid = self.work("T-1")
        self.approve(SAM)
        fleet.hold_change(chosen=True)
        os.unlink(self.at(".claude", "store"))
        fleet.hold_look(self.helper)
        self.assertTrue(self.still(pid))                                # nobody is signed in
        self.plan(codes={GOOD: dict(SAM, ends=ENDS + 90000)})
        self.hub.posts.clear()
        self.failed("other_account", self.renew(), held=True, signed_in=True)
        fleet.hold_look(self.helper)
        self.assertEqual((self.still(pid), fleet.held_sign_in()["chosen"]), (True, False))
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 90000)})
        self.hub.posts.clear()
        self.assertEqual(self.renew()["state"], "done")
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.results(T_1=pid)

    def test_the_choice_of_the_owner_waits_for_a_reading_and_for_the_end_of_a_sign_in_program(self):
        pid = self.work("T-1")
        self.approve(SAM)
        self.plan(nameless=99)
        self.helper.end_hold()
        self.assertTrue(self.still(pid))                            # nobody read who is signed in
        self.plan()
        fleet.hold_change(open="fleet-login-studio")
        self.helper.end_hold()
        self.assertTrue(self.still(pid))                            # that program can still save another one
        fleet.hold_change(since=int(time.time()) - 60)
        fleet.hold_look(self.helper)
        self.nothing_paused()

    def test_a_hold_that_cannot_be_read_still_holds(self):
        pid = self.work("T-1")
        os.makedirs(self.at(".fleet", "signin-renew"))
        self.write(".fleet/signin-renew/hold", "{")
        fleet.hold_round()
        fleet.hold_look(self.helper)                                # whose account it waits for is not known
        self.assertIsNotNone(fleet.held_sign_in())
        self.assertTrue(claude_runner.sign_in_held())               # the runner of a session reads the same file
        self.until(lambda: self.still(pid))
        self.write(".fleet/signin-renew/hold", "{")
        self.assertEqual(fleet.release_hold(), 1)
        self.nothing_paused()

    def test_a_later_check_holds_only_what_this_machine_held(self):
        """Without its own record another account is one that somebody chose in between. With one, a check is the first
        reading after the save."""
        pid = self.work("T-1")
        self.store(SAM, ENDS + 9)
        self.failed("not_known", self.renew(check=True, ends_before=ENDS), signed_in=True)
        self.nothing_paused()
        fleet.hold_change(begin=True, login=7, expect=PAT, ends_before=ENDS, since=int(time.time()))
        fleet.hold_round()
        self.failed("other_account", self.renew(check=True, ends_before=ENDS), held=True,
                    account=dict(SAM, verified=True))
        self.assertTrue(self.still(pid))

    def test_only_claude_code_below_a_runner_is_paused(self):
        folder = "--runner-dir /home/a/.fleet/runners/studio/T-1"
        rows = [(10, 1, f"/usr/bin/python3 -B /kit/claude_runner.py {folder} -- claude -p", False),
                (11, 10, "/home/a/.local/bin/claude --model x", False), (12, 11, "/bin/bash -c claude", False),
                (13, 12, "/home/a/.local/share/claude/versions/2.1.352 -p", False),
                (14, 11, "python3 claude.py", False),
                (20, 1, "claude", False), (30, 1, f"python3 /kit/screen_runner.py {folder}", False),
                (31, 30, "/usr/bin/claude", False),     # the command of a session on another runtime
                (32, 30, "/x/claude-code --help", False), (40, 1, "vim /kit/x claude_runner.py", False),
                (41, 1, f"/usr/bin/python3 -B /kit/claude_runner.py {folder} -- /home/a/.fleet/runtimes/claude-2.1.312",
                 False), (42, 41, "/home/a/.fleet/runtimes/claude-2.1.312 --session-id x", False)]
        with patch.object(fleet, "process_table", lambda *_: rows):
            self.assertEqual(fleet.claude_programs(), ([11, 13, 31, 42], False))
        # a runner with no Claude Code yet is one that starts; a session's own command that names the runner is none
        python = "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python"
        for more, starting in (
                ((50, 1, f"/usr/bin/python3 -B /kit/claude_runner.py {folder} -- claude -p", False), True),
                ((50, 1, f"{python} /Users/a/a b/kit/claude_runner.py {folder} -- claude", False), True),
                ((50, 1, f"/bin/zsh -c '/a b/bin/python3.12' '/a b/kit/claude_runner.py' {folder}", False), True),
                ((50, 13, f"/bin/bash -c python3 /kit/claude_runner.py {folder}", False), False),
                ((50, 1, f"less /usr/lib/python3/claude_runner.py {folder}", False), False),
                ((50, 1, f"python3 /kit/screen_runner.py {folder} -- codex", False), False),   # another runtime's
                ((50, 1, f"/usr/bin/python3 /kit/claude_runner.pyc {folder}", False), False)):
            with self.subTest(starting=starting), patch.object(fleet, "process_table", lambda *_: [*rows, more]):
                self.assertEqual(fleet.claude_programs(), ([11, 13, 31, 42], starting))
        with patch.object(fleet, "process_table", side_effect=fleet.Silent("no answer")):
            self.assertEqual(fleet.claude_programs(), (None, True))


def own_classes(loader, names, first):
    """load_tests of both files: each class that the file with `names` makes itself, in its order (a list by hand
    forgot two). `first` is first, because it shows that the others reach no program but their own."""
    classes = [one for one in names.values() if isinstance(one, type) and issubclass(one, unittest.TestCase)
               and one.__module__ == names["__name__"]]
    suite = unittest.TestSuite()
    for cls in sorted(classes, key=lambda one: one is not first):
        suite.addTests(loader.loadTestsFromTestCase(cls))
    return suite


def load_tests(loader, _tests, _pattern):
    return own_classes(loader, globals(), NothingElse)


if __name__ == "__main__":
    unittest.main()
