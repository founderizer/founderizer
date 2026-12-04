#!/usr/bin/env python3
"""One locked Codex session in Codex's app-server; standard library only (CHAT-APPS.md 7.2, AUTONOMY.md P10).

A locked session (a closed conversation, or a task of an agent whose Shell box is off) runs Codex at a version that
passed the lockdown test, with only the Fleet tools and only the hub's text. The helper builds its start
(fleet.locked_codex_command) and writes it into a mode-600 file, which this runner reads and removes: the program, the
options that lock it, the features that Codex must give as off, and the first turn's text, if it has one. The
session's own CODEX_HOME is an argument, so that the helper's sweep keeps it while the window lives. The session
credential comes from the window's env file as FLEET_SESSION_TOKEN.

Why the app-server and not Codex's terminal UI: the terminal UI adds its own `codex_tui` tools (create_thread,
send_message_to_thread, create_worktree and more) to every thread, and no option takes them away (Codex 0.171).

The runner:
- starts the program with an environment of its own: LANG, PATH, the session's home as its HOME and its CODEX_HOME,
  and the credential, and no other variable of the window;
- starts no thread until Codex's own feature list gives each feature of the start as off, and its own reads show no
  configuration but the start's, no requirement and no MCP server but the Fleet server (check_config);
- refuses each request of the server (an approval, a question, a form, a dynamic tool call, a sign-in refresh): a
  locked session asks nobody and runs nothing;
- speaks the helper's contract of a runner (runner_io.py, architecture item R18), as screen_runner.py does: it starts
  a turn for each line of its window's inbox, in the same thread, one at a time; a cancel ends the turn that runs and
  keeps the thread; and its state file says starting, running, idle or ended, its turns, its cancels and its thread.
  Started by hand (no --runner-dir), it reads its lines from its terminal;
- appends the thread's notifications to the record file of the start, when it names one (a task's session), in the
  form of screen_runner.py, which the helper reads (threads.py, runtime "codex_app").

The bytes that run are the bytes that the helper hashed (Door's MUST 1 on the flip). The helper takes the SHA-256 of
this file and of runner_io.py when it starts (fleet.LOCKED_RUNNER_SHA), reads both again at each locked start, refuses
a start when either changed, and writes the bytes that it checked into the session's home, in SESSIONS, which no box
of a session can write. The window runs that copy with `python3 -I -S -B -X pycache_prefix=<an empty folder of the
home>`: no variable, no site folder and no .pth file of the machine, no compiled file read or written. This runner
then reads runner_io.py beside it once, as bytes, holds them to the hash in its start file and runs them with
exec(compile()) (load_runner_io): a compiled file of the checkout (an unchecked-hash .pyc, or one with the source's
time and size) never runs in its place.

Written limits (Door's read of the flip, 3 December 2026):
- A locked Codex task never starts on a Mac: the helper's Mac box takes only a command that starts with "env "
  (fleet.mac_box_command), so it fails closed there. A change of that needs a Door read of its own.
- After the sign-in's link breaks, a turn that hangs is not checked until it ends, and a SIGKILL of this runner
  writes no record. Nothing puts a refreshed token back into the agent's own file: the home keeps it for the owner.
- The auth.lock link is not checked, only the auth.json link. Two Codex versions of one agent race on the sign-in.
- The forced-call proof's look at the home leaves out ~/.codex and counts new files only.
"""
import hashlib
import json
import os
import selectors
import signal
import subprocess
import sys
import time
import types

# screen_runner.py's clip (threads.APP_TEXT, which test_conversation_lockdown holds equal): this file imports nothing of
# the checkout but runner_io.py, from its checked bytes (load_runner_io), so that the helper can run it as
# `python3 -I -S -B` from a copy of the two files whose hash it took (fleet.LOCKED_RUNNER_SHA)
APP_TEXT = 4000

# The notifications that the helper turns into thread records, as screen_runner.py records them.
RECORDED = ("item/started", "item/completed", "turn/completed", "turn/plan/updated", "error",
            "account/rateLimits/updated")
CHILD_ENV = ("LANG",)               # the only variable of the window that reaches the program, beside its own
CHECK_LIMIT = 60                    # seconds for Codex's checks and its thread's start, after which the session ends
# the "refused" of the state of a session that ended for a cause of the machine's sign-in, which its next start meets
# too (Locked.failed; fleet.LOCKED_RUNNER_REFUSALS): a configuration beside the start (a workspace's cloud layer or
# requirements, which come with the account), and a sign-in that the provider refused
REFUSED_CONFIGURATION, REFUSED_SIGN_IN = "configuration", "sign_in"


def slim(value):
    """A notification as one record line: no base64 media, and long text clipped (screen_runner.slim)."""
    if isinstance(value, dict):
        return {k: slim(v) for k, v in value.items()
                if not (k == "blob" or (k == "data" and value.get("type") in ("image", "audio")) or
                        (isinstance(v, str) and v.startswith("data:") and ";base64," in v[:200]))}
    if isinstance(value, list):
        return [slim(v) for v in value]
    return value[:APP_TEXT] + "…" if isinstance(value, str) and len(value) > APP_TEXT else value


def read_start(path):
    """The start of the helper from its mode-600 file, which this removes at once."""
    try:
        with open(path, encoding="utf-8") as f:
            start = json.load(f)
    finally:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    for key in ("program", "options", "off", "allowed_on", "auth", "runner_sha"):
        if key not in start:
            raise ValueError(f"the locked start has no {key}")
    return start


def load_runner_io(expected):
    """runner_io.py beside this file, from its bytes: read once, held to `expected` (its SHA-256 in the start, which
    the helper took of the bytes that it wrote there) and run with exec(compile()), so that no compiled file runs in
    its place and no change after the helper's hash runs (Door's MUST 1 on the flip). ValueError for other bytes."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runner_io.py")
    with open(path, "rb") as f:
        data = f.read()
    if not isinstance(expected, str) or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("runner_io.py beside the runner is not the file that the helper hashed")
    module = types.ModuleType("runner_io")
    module.__file__ = path
    sys.modules["runner_io"] = module
    exec(compile(data, path, "exec"), module.__dict__)
    return module


def append_record(path, method, params):
    """One record line into the record file of a task's session, opened with no link followed (as runner_io opens
    its files)."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)       # as screen_runner.py
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps({"timestamp": time.time(), "method": method, "params": params}) + "\n")


def child_env(home, environ):
    """The environment of the program: only what it needs, never a key or a variable of the window. Its HOME is its
    own session home too, so that no file of the user's home (~/.agents/skills, a shell's profile) is in its reach."""
    env = {name: environ[name] for name in CHILD_ENV if environ.get(name)}
    env.update(PATH="/usr/bin:/bin", CODEX_HOME=home, HOME=home)
    if environ.get("FLEET_SESSION_TOKEN"):
        env["FLEET_SESSION_TOKEN"] = environ["FLEET_SESSION_TOKEN"]
    return env


class Locked:
    def __init__(self, start, home, out=sys.stdout, folder=None, rio=None):
        """folder: the window's control folder (runner_io), or None for a runner started by hand, which reads its
        lines from its terminal. rio: the runner_io module (load_runner_io)."""
        self.start, self.home, self.out = start, home, out
        self.rio = rio or load_runner_io((start.get("runner_sha") or {}).get("runner_io.py"))
        self.inbox = self.rio.Inbox(folder) if folder else None
        self.state = self.rio.State(folder, "locked")
        self.child = self.records = None
        self.thread = self.turn = self.turn_id = None
        self.features, self.waiting, self.stopping, self.servers = [], [], False, []
        self.cancelling = self.interrupted = False
        self.turn_requests = set()
        self.next_id = 10
        self.deadline = time.monotonic() + CHECK_LIMIT     # for the checks and the thread's start (run)

    def say(self, text):
        print(self.rio.pane(text), file=self.out, flush=True)

    def send(self, message):
        self.child.stdin.write(json.dumps(message).encode() + b"\n")
        self.child.stdin.flush()

    def record(self, method, params):
        if self.records and params.get("threadId") in (None, self.thread):
            self.records.write(json.dumps({"timestamp": time.time(), "method": method, "params": slim(params)}) + "\n")
            self.records.flush()

    def failed(self, text, refused=None):
        """An end with no failed turn of the program: one record of the kind turn/completed, so that the helper gives
        the hub the reason (screen_runner.failed). refused: REFUSED_CONFIGURATION or REFUSED_SIGN_IN for an end that
        each later start on this machine meets too until its sign-in changes, which the state says (its "refused") and
        the helper's own checks cannot see (fleet.Helper.locked_runner_refused)."""
        params = {"turn": {"id": "fleet-stop", "status": "failed", "error": {"message": text}}}
        if self.thread:
            params["threadId"] = self.thread
        self.record("turn/completed", params)
        self.state.set(error=text[:300], **({"refused": refused} if refused else {}))
        return RuntimeError(text)

    def refuse(self, message):
        """Each request of the server: refused. A locked session has no approval, question, form or tool of its own
        to answer, and a refusal never runs anything."""
        self.send({"id": message["id"], "error": {"code": -32000,
                                                  "message": "a locked Fleet session refuses this request"}})
        self.say(f"Refused the request {str(message.get('method'))[:80]}.")

    def link_holds(self):
        """True while the session home's auth.json is still a link to the agent's own sign-in file (the start's
        "auth"), as fleet.locked_codex_home made it. A start without "auth" has nothing to check."""
        auth = self.start.get("auth")
        if not auth:
            return True
        path = os.path.join(self.home, "auth.json")
        return os.path.islink(path) and os.readlink(path) == auth

    def start_turn(self, text):
        self.next_id += 1
        self.turn, self.turn_id = "starting", None
        self.turn_requests.add(self.next_id)
        self.state.set(state="running")
        self.send({"id": self.next_id, "method": "turn/start",
                   "params": {"threadId": self.thread, "input": [{"type": "text", "text": text}]}})

    def take(self, text):
        """A line of the helper: a turn now, or after the turn that runs."""
        if not text:
            return
        if self.turn or not self.thread:
            if text not in self.waiting:
                self.waiting.append(text)
        else:
            self.start_turn(text)

    def message(self, message):
        """One message of the helper's inbox, before its file goes (runner_io.Inbox.take): a line is a turn, a cancel
        ends the turn that runs. "no_listing" is an ACP program's word: this runner checks the Fleet server itself."""
        if message["kind"] == "cancel":
            self.cancel_turn()
        elif message["kind"] == "line":
            self.take(message["text"].strip())
        self.state.count("taken")

    def cancel_turn(self):
        """End the turn that runs and keep the thread (chat_stop, a Pause), as screen_runner.py does. Lines that wait
        are dropped: the helper tells again what is still unread. A cancel before the thread: its first turn does not
        go, and the thread waits idle."""
        self.waiting.clear()
        if not self.thread and self.start.get("first"):
            self.start["first"] = None
            self.state.count("cancels")
            return
        if not (self.thread and self.turn):
            return
        self.cancelling = True
        self.interrupt_turn()

    def interrupt_turn(self):
        """turn/interrupt for the turn of a cancel, once: at the cancel, or when Codex names the turn after it."""
        if self.interrupted or not (self.cancelling and self.thread and self.turn_id):
            return
        self.interrupted = True
        self.next_id += 1
        self.send({"id": self.next_id, "method": "turn/interrupt",
                   "params": {"threadId": self.thread, "turnId": self.turn_id}})

    def check_features(self, message):
        """Codex's own feature list of this process must give each feature of the start as off before any thread
        starts. A feature that the list does not give, a list without an end and a refused list are no confirmation.
        True once confirmed; False while a page is on its way."""
        cursor = None
        if message is not None:
            result = message.get("result") if isinstance(message.get("result"), dict) else {}
            page, cursor = result.get("data"), result.get("nextCursor")
            if message.get("error") or not isinstance(page, list) or (not page and cursor is not None):
                raise self.failed("Codex gave no list of its features")
            if not all(isinstance(e, dict) for e in page):         # Door's S2: never skipped
                raise self.failed("Codex gave a feature of a form that this runner does not know")
            self.features.append(page)
            if cursor is None:
                found = [e for part in self.features for e in part]
                on = [name for name in self.start["off"] if not any(e.get("name") == name for e in found)
                      or any(e.get("name") == name and e.get("enabled") is not False for e in found)]
                if on:
                    raise self.failed("Codex did not confirm that these features are off: " + ", ".join(on),
                                      REFUSED_CONFIGURATION)
                allowed = self.start.get("allowed_on")
                unknown = sorted({str(e.get("name")) for e in found if e.get("enabled") is not False} -
                                 set(allowed if isinstance(allowed, list) else []))
                if unknown:
                    raise self.failed("Codex has features on that the lockdown test did not see: " +
                                      ", ".join(unknown)[:300], REFUSED_CONFIGURATION)
                return True
            if not isinstance(cursor, str) or not cursor or len(self.features) >= 20:
                raise self.failed("Codex's list of its features did not end")
        self.send({"id": 2, "method": "experimentalFeature/list",
                   "params": dict({"limit": 100}, **({"cursor": cursor} if cursor else {}))})
        return False

    def check_config(self, message):
        """Door's MUST 1: no configuration reaches the session but the start's own options. After the features, three
        reads of Codex's own: each configuration layer but the start's (sessionFlags) is empty or disabled (no system
        file, no MDM, no workspace's cloud layer, no user or project file); no requirement is set; and the only MCP
        server is the Fleet server. Any other answer, or a read that Codex refuses, ends the session before a thread.
        Returns True once all three are read and confirmed."""
        step = message.get("id")
        result = message.get("result") if isinstance(message.get("result"), dict) else None
        if message.get("error") or result is None:
            raise self.failed("Codex did not answer the check of its configuration")
        if step == 4:
            layers = result.get("layers")
            kind = lambda l: l["name"].get("type") if isinstance(l.get("name"), dict) else None
            if not isinstance(layers, list) or not all(isinstance(l, dict) for l in layers) or \
                    not any(kind(l) == "sessionFlags" for l in layers):
                raise self.failed("Codex gave no list of its configuration layers")
            # a layer whose name is of no known form counts as one outside the start
            other = [l.get("name") for l in layers if kind(l) != "sessionFlags" and l.get("config") and
                     not l.get("disabledReason")]
            if other:
                raise self.failed("Codex has configuration outside its start: " +
                                  ", ".join(json.dumps(n, sort_keys=True, default=str)[:120] for n in other),
                                  REFUSED_CONFIGURATION)
            self.send({"id": 5, "method": "configRequirements/read", "params": None})
        elif step == 5:
            # 0.171.0 says "requirements": null when none is set; an answer of another form is no such word
            if "requirements" not in result or result["requirements"] is not None:
                raise self.failed("Codex has requirements of a manager or an administrator, or did not say",
                                  REFUSED_CONFIGURATION)
            self.send({"id": 6, "method": "mcpServerStatus/list", "params": {}})
        elif step == 6:
            page, cursor = result.get("data"), result.get("nextCursor")
            if not isinstance(page, list) or (not page and cursor):
                raise self.failed("Codex gave no list of its MCP servers")
            if not all(isinstance(s, dict) for s in page):            # Door's S2: never skipped
                raise self.failed("Codex gave an MCP server of a form that this runner does not know")
            self.servers += [s.get("name") for s in page]
            if cursor:
                if len(self.servers) > 50:
                    raise self.failed("Codex's list of its MCP servers did not end")
                self.send({"id": 6, "method": "mcpServerStatus/list", "params": {"cursor": cursor}})
                return False
            if self.servers != ["fleet"]:
                raise self.failed("Codex has MCP servers beside the Fleet server: " +
                                  ", ".join(str(n)[:60] for n in self.servers if n != "fleet"), REFUSED_CONFIGURATION)
            return True
        return False

    def start_thread(self):
        params = {"cwd": self.start.get("cwd") or os.getcwd(), "approvalPolicy": "never", "sandbox": "read-only",
                  "ephemeral": True}
        if self.start.get("model"):
            params["model"] = self.start["model"]
        if self.start.get("effort"):
            params["config"] = {"model_reasoning_effort": self.start["effort"]}
        self.send({"id": 3, "method": "thread/start", "params": params})

    def handle(self, message):
        method, params = message.get("method"), message.get("params") or {}
        if method in RECORDED and "id" not in message:
            self.record(method, params)
        if method and "id" in message:
            return self.refuse(message)
        if message.get("id") == 1:
            if message.get("error"):
                raise self.failed("Codex refused to start: " + str(message["error"].get("message"))[:200])
            self.send({"method": "initialized", "params": {}})
            self.check_features(None)
        elif message.get("id") == 2:
            if self.check_features(message):
                self.send({"id": 4, "method": "config/read", "params": {"includeLayers": True}})
        elif message.get("id") in (4, 5, 6):
            if self.check_config(message):
                self.start_thread()
        elif message.get("id") == 3:
            if message.get("error"):
                raise self.failed("Codex did not start the thread: " + str(message["error"].get("message"))[:200])
            self.thread = message["result"]["thread"]["id"]
            model = message["result"].get("model")
            self.record("fleet/model", {"threadId": self.thread, "model": model,
                                        "effort": message["result"].get("reasoningEffort")})
            if self.start.get("model") and model != self.start["model"]:
                raise self.failed(f"Codex started the thread with model {model}, not {self.start['model']}")
            self.say(f"Locked Fleet session, thread {self.thread}.")
            self.state.set(session=self.thread)
            if self.start.get("first"):
                self.start_turn(self.start["first"])
            elif self.waiting:
                self.start_turn(self.waiting.pop(0))
            else:
                self.state.set(state="idle")        # it waits for the helper's first line
        elif message.get("id", 0) > 10 and "id" in message:
            if message["id"] not in self.turn_requests:
                return                              # an interrupt's answer: its turn/completed ends the turn
            self.turn_requests.discard(message["id"])
            if message.get("error"):
                raise self.failed("Codex did not start the turn: " + str(message["error"].get("message"))[:200])
            turn = (message.get("result") or {}).get("turn") or {}
            if self.turn and not self.turn_id and turn.get("id"):
                self.turn_id = turn["id"]
                self.interrupt_turn()
        elif method == "turn/started":
            turn = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            if self.turn and not self.turn_id and turn.get("id"):
                self.turn_id = turn["id"]
                self.interrupt_turn()
        elif method == "item/completed":
            item = params.get("item") or {}
            if item.get("type") == "agentMessage":
                self.say(item.get("text", ""))
            elif item.get("type") == "mcpToolCall":
                self.say("Tool " + str(item.get("tool")) + ": " + str(item.get("status")))
        elif method == "turn/completed":
            self.turn = self.turn_id = None
            self.state.count("turns")
            if self.cancelling:
                self.cancelling = self.interrupted = False
                self.state.count("cancels")
                self.waiting.clear()
            if not self.link_holds():           # Door's MUST 3: a refresh must never leave the sign-in in this home
                raise self.failed("the session's link to the agent's sign-in is no link any more: the session ends, and "
                                  "its home keeps the file for the owner's look")
            turn = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            if turn.get("error") or turn.get("status") == "failed":
                error = turn.get("error") if isinstance(turn.get("error"), dict) else {}
                kind = error.get("codexErrorInfo")
                if kind == "unauthorized" or isinstance(kind, dict) and "unauthorized" in kind:
                    # the provider refused the sign-in (a token that it revoked, which the account read has not seen
                    # yet): each turn would fail so, and the person's message waits unread. The session ends, and the
                    # helper holds this version back until a new sign-in (Chat and files' SHOULD 1 on the third piece)
                    raise self.failed("Codex's provider refused its sign-in: " + str(error.get("message"))[:200],
                                      REFUSED_SIGN_IN)
                # no replay of its own: the next line of the helper starts the next turn
                self.say("The turn failed; waiting for the next line.")
            if self.waiting:
                self.start_turn(self.waiting.pop(0))
            else:
                self.state.set(state="idle")

    def run(self, inbox=sys.stdin):
        if self.start.get("records"):
            os.makedirs(os.path.dirname(self.start["records"]), mode=0o700, exist_ok=True)     # as screen_runner.py
            fd = os.open(self.start["records"], os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            self.records = os.fdopen(fd, "a", encoding="utf-8")
        self.child = subprocess.Popen([self.start["program"], "app-server", *self.start["options"], "--stdio"],
                                      cwd=self.start.get("cwd") or None, env=child_env(self.home, os.environ),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      start_new_session=True)

        def stop(_signum, _frame):
            self.stopping = True
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, stop)
        selector = selectors.DefaultSelector()
        selector.register(self.child.stdout, selectors.EVENT_READ, "server")
        if not self.inbox:          # a runner started by hand reads its lines from its terminal
            selector.register(inbox, selectors.EVENT_READ, "inbox")
        self.send({"id": 1, "method": "initialize", "params": {
            "clientInfo": {"name": "agent_fleet_locked", "version": "1"}, "capabilities": {"experimentalApi": True}}})
        buffer = b""
        try:
            while not self.stopping:
                for key, _ in selector.select(0.1 if self.inbox else 0.5):
                    if key.data == "server":
                        part = os.read(self.child.stdout.fileno(), 65536)
                        if not part:
                            # no session of a locked runner ends by its program's own end: it ends with a record
                            # of why, also when the program ended at once (Door's S1 on round 2)
                            try:
                                code = self.child.wait(timeout=5)
                            except subprocess.TimeoutExpired:       # its end then: close() stops it
                                raise self.failed("Codex closed its output and did not end") from None
                            raise self.failed(f"Codex ended with the status {code} before the session's end")
                        buffer += part
                        while b"\n" in buffer:
                            line, buffer = buffer.split(b"\n", 1)
                            if line.strip():
                                try:
                                    self.handle(json.loads(line))
                                except (KeyError, AttributeError, TypeError, IndexError) as exc:
                                    raise self.failed("Codex gave an answer of a form that this runner does not "
                                                      f"know ({type(exc).__name__})") from None
                    else:
                        text = inbox.readline()
                        if not text:
                            selector.unregister(inbox)
                        elif text.strip():
                            self.take(text.strip())
                if self.inbox:
                    self.inbox.take(self.message)
                if not self.thread and time.monotonic() > self.deadline:
                    raise self.failed(f"Codex did not pass its checks and start its thread within {CHECK_LIMIT} "
                                      "seconds")
            return 0
        finally:
            selector.close()
            self.close()

    def close(self):
        self.state.set(state="ended")
        if not self.link_holds():
            print("The session's link to the agent's sign-in is no link any more.", file=sys.stderr, flush=True)
            if self.records and not self.records.closed:
                self.failed("the session's link to the agent's sign-in is no link any more")
        if self.records:
            self.records.close()
        if self.child and self.child.poll() is None:
            try:
                self.child.stdin.close()
            except OSError:
                pass
            try:
                self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
                    try:
                        os.killpg(self.child.pid, sig)
                        self.child.wait(timeout=wait)
                        break
                    except (ProcessLookupError, subprocess.TimeoutExpired):
                        continue


def stopped(folder, text):
    """The state of a runner that stopped before it had one (its start or runner_io.py was refused, Door's S4 on round
    2): {"runner": "locked", "state": "ended", "error": text} as state.json of the window's control folder, where the
    helper reads a locked runner's reason (Helper.conversation_may_start). Written whole, with no link followed, and
    never over a state that is there; nothing when it cannot be written."""
    try:
        at = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return
    part = f"state.json.{os.getpid()}.stopped"
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "runner": "locked", "pid": os.getpid(), "state": "ended", "turns": 0,
                       "cancels": 0, "taken": 0, "session": None, "error": text[:300], "since": time.time(),
                       "at": time.time()}, f)
        os.link(part, "state.json", src_dir_fd=at, dst_dir_fd=at, follow_symlinks=False)
    except OSError:             # a state that is there already (FileExistsError), or none can be written
        pass
    finally:
        try:
            os.unlink(part, dir_fd=at)
        except OSError:
            pass
        os.close(at)


def main():
    args = sys.argv[1:]
    if len(args) not in (4, 6) or args[0] != "--home" or args[2] != "--start" or \
            (len(args) == 6 and args[4] != "--runner-dir"):
        print("usage: locked_runner.py --home DIR --start FILE [--runner-dir DIR]", file=sys.stderr)
        return 2
    start = locked = None
    try:
        start = read_start(args[3])
        rio = load_runner_io((start.get("runner_sha") or {}).get("runner_io.py"))
        locked = Locked(start, args[1], folder=args[5] if len(args) == 6 else None, rio=rio)
        return locked.run()
    except (OSError, ValueError, RuntimeError, KeyError, AttributeError, TypeError) as exc:
        text = "The locked Fleet session stopped: " + str(exc)[:300]
        print(text, file=sys.stderr, flush=True)
        if not isinstance(exc, RuntimeError):       # Locked.failed said it in its state already
            if locked is not None:
                locked.state.set(error=text[:300])
            elif len(args) == 6:
                stopped(args[5], text)
        if isinstance(start, dict) and isinstance(start.get("records"), str) and not isinstance(exc, RuntimeError):
            # a stop before the session's own record of it (Locked.failed): the helper gives the hub the reason
            try:
                append_record(start["records"], "turn/completed", {"turn": {
                    "id": "fleet-stop", "status": "failed", "error": {"message": text}}})
            except OSError:
                pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
