#!/usr/bin/env python3
"""One Claude Code session of the fleet, driven over its structured stdio protocol; standard library only.

The helper starts this runner in the session's window (a task T-<id>, a conversation C-<id>, the owner chat or the
manager) with the command that it built for Claude Code, after "--":

    claude_runner.py --runner-dir DIR [--prompt-file FILE | --first-line LINE] -- env NAME=value ... claude <its flags>

and the runner starts Claude Code headless: `claude <its flags> -p --input-format stream-json --output-format
stream-json --verbose --replay-user-messages --permission-prompt-tool stdio`. Until architecture item R18 (1 December
2026) the session ran Claude Code's terminal interface, and the helper read its screen ("esc to interrupt", its
input line) and typed each line with tmux. Now:

- **Each prompt is one JSON message on Claude Code's stdin.** The first prompt comes from its mode-600 file, which
  the runner removes once it read it, and goes at once as the first turn, whole: no argument of a command carries
  it, so no limit of exec or of tmux cuts its middle (as fleet.fit_argument did until R18), and a session that
  starts with a signal line reads its task in that first turn, with no turn of its own to wait for. Each later line comes from the
  window's inbox (runner_io): a signal, a steer, or the helper's cancel.
- **A line that comes while a turn runs goes at once,** and Claude Code takes it in as its terminal took a typed
  line (a mid-turn steer). The runner knows each line taken by Claude Code's replay of it; a program that gives no
  replay in a whole turn gets each later line at the end of the turn that runs, merged, as acp_runner.py does.
- **A cancel ends the turn and keeps the session**: Claude Code's control request `interrupt`, then SIGINT to its
  process group when no turn end came after CANCEL_WAIT seconds, SIGTERM after as many again, and SIGKILL after as
  many again. A program that ended so starts again at the next line with --resume, on the same conversation. SIGINT to
  the runner is a cancel too; SIGTERM and SIGHUP (a window that closes) end the session and the runner.
- **A permission request** that Claude Code's own permission mode and hooks leave open (`can_use_tool`) goes to the
  task's requester through the hub (fleet.ask_permission), as the PermissionRequest hook of settings_arg does, and is
  refused for a session that is no task.
- **No prompt goes before the fleet's tools are there**: the runner asks Claude Code for its MCP servers' status
  (the control request `mcp_status`) and sends the first prompt, and each line that came meanwhile, once the fleet's
  server is connected; it asks again while that server is pending. A server that failed, or a session with none, ends
  the start with acp_programs.NO_LISTING_CAUSE and no prompt at all, and so does the helper's word that the session
  never listed the fleet's tools (acp_programs.NO_LISTING). A program that does not serve `mcp_status` gets its prompt
  at once, and its `system` event, which names its MCP servers, ends the turn and the session in the same way. The
  status names only a server's name and state in the session's log: its configuration can hold the credential.
- **The program never gets the session's credential** (FLEET_SESSION_TOKEN) or a variable of its own names that the
  start did not set (lifecycle.RUNTIMES `own_env`), as acp_runner.program_env gives it.
- **No write and no wait stops the loop.** Claude Code's stdin is non-blocking: each message waits in the runner's
  own buffer and goes as the pipe takes it, in the same loop (a selector) that reads the program's output, the inbox
  and the signals. A pipe holds 64 KiB on Linux, and until Round 2 of R18 a blocking write of a 300 KiB prompt stopped
  the loop while the program wrote more than its own pipe holds: neither read, and the turn never came. Each wait for
  the program's end has END_WAIT seconds, and then SIGTERM and SIGKILL follow, so a wedged program never holds the
  runner.

The session's records for the hub stay what Claude Code writes in its own transcript, which the helper's record
reader sends (threads.Tailer): the same shapes, subagents and background commands included, and the same token
counts for the usage collector. The runner writes its own structured events (each prompt, tool call, turn end with its
tokens and cost, compaction, rate limit, cancel and error) into the session's ring-buffered log, and its state into
the window's state file, which the helper reads in place of a screen.
"""
import argparse
import json
import os
import queue
import re
import select
import selectors
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

import runner_io

HEADLESS = ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
            "--replay-user-messages"]
PROMPT_TOOL = ["--permission-prompt-tool", "stdio"]
CANCEL_WAIT = 10            # seconds per cancel step: interrupt -> SIGINT -> SIGTERM -> SIGKILL
STATUS_AGAIN = 0.25         # seconds between two questions for the status of a fleet server that is pending
END_WAIT = 5                # seconds of each wait for the program's end: then SIGTERM, then SIGKILL
PIPE_STEP = 1 << 16         # bytes of one write to the program's stdin
ACTIVITY_LIMIT = 8          # seconds of one activity request in all, its connection and its answer (Activity)
ACTIVITY_WAITING = 500      # names of tool calls that wait for the hub at most; one more is counted as lost
ACTIVITY_END = 2            # seconds that the last activity request has at the session's end
CONNECTED = "connected"
# the statuses of an MCP server that say it will not come: "pending" is none of them
NOT_LISTED = ("failed", "needs-auth", "disabled")
NO_LISTING = "FLEET_NO_LISTING"     # acp_programs.NO_LISTING, the helper's word (no import: the runner stays small)
NO_LISTING_CAUSE = ("the program did not list the fleet's tools in its session; no prompt went to a session without "
                    "them")
NAME_VALUE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.S)


def child_env(environ, own=()):
    """The program's environment: this process's own without the session's credential and without each variable whose
    name starts with one of the program's own prefixes (own_env). The start's own words (after "env" in its command)
    set theirs again."""
    prefixes = tuple(own or ())
    env = {k: v for k, v in environ.items() if not (prefixes and k.startswith(prefixes))}
    env.pop("FLEET_SESSION_TOKEN", None)
    return env


def start_words(argv):
    """{NAME: value} of the env words of a command "env NAME=value ... program ...", and the index of its program."""
    given, at = {}, 0
    if argv[:1] == ["env"] or os.path.basename(argv[0] if argv else "") == "env":
        at = 1
        while at < len(argv) and NAME_VALUE.fullmatch(argv[at]):
            name, _, value = argv[at].partition("=")
            given[name] = value
            at += 1
    return given, at


def session_of(argv):
    """(flag, session id) of a Claude command: --session-id or --resume and its value, or (None, None)."""
    for flag, value in zip(argv, argv[1:]):
        if flag in ("--session-id", "--resume"):
            return flag, value
    return None, None


def resumed(argv, session):
    """The command that continues `session`: --resume in place of --session-id, right after the program (after its
    env words)."""
    out, skip = [], False
    for i, word in enumerate(argv):
        if skip:
            skip = False
            continue
        if word in ("--session-id", "--resume") and i + 1 < len(argv):
            skip = True
            continue
        out.append(word)
    at = start_words(out)[1] + 1
    return out[:at] + ["--resume", session] + out[at:]


def text_of(content):
    """The text of a message's content: a string, or its text blocks joined."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def same(a, b):
    return " ".join(str(a).split()) == " ".join(str(b).split())


class Activity:
    """The session's tool calls for the hub's views: each finished call goes to /hook/activity from one thread of the
    runner. Until December 2026 a PostToolUse hook started a program for each call (fleet.py, 72 MiB), and Claude Code
    ends no async hook at its timeout, so a burst of calls or a slow hub filled a server's memory.

    One request runs at a time, and all that waits goes in the next one. A request has `limit` seconds in all, whatever
    the hub does, and never goes again. At most `most` names wait. Of the calls whose result the runner read, what the
    hub did not take is counted as lost, and the runner's loop writes that down (Runner.tell_activity). A result that
    the program wrote and the runner had not read when a stop ended its loop is neither sent nor counted. The thread writes no file: it only puts (names sent,
    names lost, why) into `told`."""

    def __init__(self, hub, agent, task, context, limit=ACTIVITY_LIMIT, most=ACTIVITY_WAITING):
        self.hub, self.path = hub or "", f"/hook/activity/{agent}/{task}"
        self.key_file = os.path.join(runner_io.fleet_home(), f"agent-{agent}.key")
        self.context, self.limit, self.most = dict(context), limit, most
        self.names, self.cond = [], threading.Condition()
        self.going, self.over, self.thread = 0, False, None
        self.told = queue.Queue()

    def add(self, name):
        with self.cond:
            if self.over or len(self.names) >= self.most:
                self.told.put((0, 1, "the session ended" if self.over else "too many calls wait"))
                return
            self.names.append(str(name or "tool")[:40])
            if self.thread is None:
                thread = threading.Thread(target=self.work, daemon=True, name="activity")
                try:
                    thread.start()
                except (RuntimeError, MemoryError):     # no more threads on this system: the session goes on without
                    self.told.put((0, len(self.names), "no thread could start"))    # it, and the next call tries again
                    self.names = []
                    return
                self.thread = thread
            self.cond.notify_all()

    def work(self):
        while True:
            with self.cond:
                self.cond.wait_for(lambda: self.names or self.over)
                if self.over:
                    return
                names, self.names = self.names, []
                self.going = len(names)
            try:
                code = self.post(names)
            except Exception as e:      # its kind only: a message can hold what was sent
                code = type(e).__name__
            with self.cond:
                if self.going:          # finish has not counted them yet
                    self.told.put((len(names), 0, None) if code == 200 else (0, len(names), str(code)))
                self.going = 0
                self.cond.notify_all()

    def finish(self, wait):
        """The end of the session: what waits has `wait` seconds to go, and what did not go by then is lost."""
        with self.cond:
            self.cond.wait_for(lambda: not self.names and not self.going, timeout=wait)
            left, self.names, self.going, self.over = len(self.names) + self.going, [], 0, True
            if left:
                self.told.put((0, left, "the session ended"))
            self.cond.notify_all()

    def post(self, names):
        """The status of one request, whose newest call is its tool_name. The agent's key goes only in this request's
        header, to the hub's own address: no proxy and no redirect, as fleet.OPENER. A socket and not http.client,
        whose timeout is for each read: a hub that sends a byte at a time would hold it."""
        end = time.monotonic() + self.limit
        hub = urllib.parse.urlsplit(self.hub)
        if hub.scheme not in ("http", "https") or not hub.hostname:
            raise ValueError("no hub address")
        try:
            with open(self.key_file, encoding="utf-8") as f:
                key = f.read().strip()      # read for each request, as fleet.load_agent_key: a new key is used at once
        except OSError:
            key = ""
        if key and not re.fullmatch(r"[\x21-\x7e]+", key):
            raise ValueError("the key file holds no key")
        body = json.dumps(dict(self.context, tool_name=names[-1], tool_names=names)).encode("utf-8")
        head = [f"POST {hub.path.rstrip('/')}{self.path} HTTP/1.1", f"Host: {hub.netloc}", "Accept: application/json",
                "Content-Type: application/json", f"Content-Length: {len(body)}", "Connection: close"]
        if key:
            head.append(f"Authorization: Bearer {key}")

        def left():
            seconds = end - time.monotonic()
            if seconds <= 0:
                raise TimeoutError
            return seconds
        port = hub.port or (443 if hub.scheme == "https" else 80)
        sock = None
        for family, kind, proto, _, address in socket.getaddrinfo(hub.hostname, port, type=socket.SOCK_STREAM):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(left())
                sock.connect(address)
                break
            except OSError as e:
                sock.close()
                sock, failed = None, e
        if sock is None:
            raise failed
        try:
            if hub.scheme == "https":
                import ssl              # only for a hub that needs it: the runner stays small
                sock.settimeout(left())
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=hub.hostname)
            sock.settimeout(left())
            sock.sendall("\r\n".join(head).encode("ascii") + b"\r\n\r\n" + body)
            answer = b""
            while b"\n" not in answer and len(answer) < 1000:
                sock.settimeout(left())
                part = sock.recv(1000)
                if not part:
                    break
                answer += part
        finally:
            sock.close()
        status = re.match(rb"HTTP/1\.[01] (\d{3})[ \r\n]", answer)
        return int(status.group(1)) if status else "no HTTP answer"


def sign_in_held():
    """Whether the Claude sign-in of this OS user is paused or held now (fleet.hold_file): it is being renewed, or
    another account than the right one is signed in. The file alone says it."""
    return os.path.lexists(os.path.join(runner_io.fleet_home(), "signin-renew", "hold"))


class Runner:
    def __init__(self, argv, prompt=None, folder=None, log=None, agent="", task="", context=None, permission=None,
                 env=None, own=(), hub=None):
        """argv: Claude Code's command, without the headless flags. prompt: the first turn, or None. folder: the
        window's control folder (runner_io). log: its RingLog. task: the window, for a permission request (T-<id> or
        C-<id>; another window asks nobody). permission(tool, input) -> bool, or None for the hub's route. hub: the
        address that takes the activity of a task's session (Activity)."""
        self.argv, self.first = list(argv), prompt
        self.flag, self.session = session_of(self.argv)
        self.folder = folder
        self.inbox = runner_io.Inbox(folder) if folder else None
        self.state = runner_io.State(folder, "claude", session=self.session, starts=False)
        self.log = log or runner_io.RingLog(None)
        self.agent, self.task, self.context = agent, task, dict(context or {})
        self.permission = permission
        self.activity = Activity(hub, agent, task, self.context) if agent and task else None
        self.calls = {}             # {id: name} of the tool calls that have no result yet
        self.env = child_env(os.environ if env is None else env, own)
        self.child = None
        self.buffer = b""
        self.out = bytearray()      # what waits for room in the program's stdin (pump)
        self.stopping = threading.Event()
        self.cancel_now = threading.Event()     # SIGINT: a cancel, handled in the loop
        self.lock = threading.Lock()
        self.replies = queue.Queue()            # control responses of permission answers, written by the loop
        self.turn = False           # a turn runs
        self.sent = []              # lines written that Claude Code has not replayed yet
        self.held = []              # lines that wait for the end of the turn (a program with no replay)
        self.replays = None         # None: not known yet; True: Claude Code replays each line; False: it does not
        self.cancel = None          # (monotonic time of the request, step) of a cancel in progress
        self.respawn = False        # the program ended at a cancel: the next line starts it again with --resume
        self.waits = False          # its start waits for the end of a hold of the Claude sign-in (start_again)
        self.listed = None          # the fleet's MCP server: True connected, False not, None not said
        self.unlisted = False       # the session ends with NO_LISTING_CAUSE
        self.ready = False          # the fleet's server is connected (or the program cannot say): prompts may go
        self.before = []            # the first prompt and the lines that wait for ready, in order
        self.status = None          # the request id of the mcp_status that waits for its answer
        self.next_request = 0
        self.ended_with = None
        self.cancel_wait = CANCEL_WAIT
        self.end_wait = END_WAIT
        self.pending_at = None      # when the fleet's server was last said pending
        self.steer_wait = None      # monotonic time waiting for a post-result steer replay (AUD-12b)
        self.steer_timeout = 30.0

    # ------------------------------------------------------------ the program

    def spawn(self):
        again = bool(self.respawn and self.session)
        argv = (resumed(self.argv, self.session) if again else self.argv) + HEADLESS + PROMPT_TOOL
        self.child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr,
                                      env=self.env, start_new_session=True)
        os.set_blocking(self.child.stdout.fileno(), False)
        os.set_blocking(self.child.stdin.fileno(), False)      # written only by pump, as the pipe takes it
        self.buffer, self.respawn, self.out = b"", False, bytearray()
        self.log.write("start", program=os.path.basename(argv[0]), pid=self.child.pid, resumed=again or None)
        self.state.set(child=self.child.pid)

    def write(self, message):
        """One JSON line for the program, after what waits before it: as much as its pipe takes goes now, and the rest
        goes from the loop (pump). False when its stdin is closed."""
        if self.child is None or self.child.stdin is None or self.child.stdin.closed:
            return False
        with self.lock:
            self.out += json.dumps(message).encode("utf-8") + b"\n"
        return self.pump()

    def pump(self):
        """Write what waits for the program's stdin, as much as its pipe takes now, and never wait for room: the loop
        goes on reading the program's output meanwhile, which the program may have to write before it reads more.
        False when its stdin is closed (what waited is dropped)."""
        with self.lock:
            while self.out:
                try:
                    done = os.write(self.child.stdin.fileno(), bytes(self.out[:PIPE_STEP]))
                except BlockingIOError:
                    return True
                except (OSError, ValueError, AttributeError):    # a closed pipe or file: nothing more goes
                    self.out.clear()
                    return False
                del self.out[:done]
        return True

    def drain(self, deadline):
        """What waits for the program's stdin goes before its stdin closes (close), while its output is read, until
        the deadline at most."""
        while self.out and time.monotonic() < deadline and self.child.poll() is None:
            if not self.pump() or not self.out:
                return
            try:
                readable, _, _ = select.select([self.child.stdout], [self.child.stdin], [], 0.1)
            except (OSError, ValueError):
                return
            if readable and not self.read():
                return

    def user(self, text):
        return {"type": "user", "message": {"role": "user", "content": text}, "parent_tool_use_id": None,
                "session_id": self.session or "default"}

    def send(self, text):
        """One line to the session: at once while no turn runs or Claude Code replays its lines, else at the end of
        the turn that runs (held). Before the fleet's tools are there it waits (ready). A program that ended at a
        cancel starts again first."""
        if not text.strip():
            return
        if self.unlisted:
            return
        if not self.ready:
            if not any(same(text, b) for b in self.before):
                self.before.append(text)
            return
        if self.child is None or self.child.poll() is not None:
            if not self.respawn and self.child is not None:
                return
            self.ready = False
            self.listed = None
            self.status = None
            self.pending_at = None
            self.replays = None
            self.steer_wait = None
            self.state.set(state="starting", listed=None)
            if not any(same(text, b) for b in self.before):
                self.before.append(text)
            self.start_again()
            return
        if self.turn and self.replays is not True:
            if not any(same(text, h) for h in self.held):
                self.held.append(text)
            self.log.write("held", text=text)
            return
        if self.write(self.user(text)):
            self.steer_wait = None
            self.sent.append(text)
            self.turn = True
            self.state.set(state="running")
            self.log.write("prompt", text=text, bytes=len(text.encode("utf-8")))

    def start_again(self):
        """Start the program: the first time, and after a cancel that ended it, for the line that waits. No Claude Code
        starts under an account that was not read, and this session passed the helper's gate before that
        (fleet.sign_in_gate). So its state says first that a start is under way, and then it looks for a hold. A pause
        writes its hold first, and then looks for such a start (fleet.runner_rests): one of the two sees the other,
        however long it stood in between. No lock does it: a Mac's box closes that folder. The loop asks again until
        the hold ends."""
        self.waits = sign_in_held()
        if not self.waits:
            self.state.set(starts=True)
            self.waits = sign_in_held()
            if not self.waits:
                self.spawn()
                self.ask_status()
            self.state.set(starts=False)

    def running(self):
        """A turn of the program runs: one that a line started, or one that it started itself for a line that it held
        in its own queue, also after a cancel (its answer names such lines, still_queued)."""
        if not self.turn:
            self.turn = True
            self.state.set(state="running")

    def request(self, subtype, **fields):
        self.next_request += 1
        ident = f"fleet-{self.next_request}"
        self.write({"type": "control_request", "request_id": ident, "request": dict(fields, subtype=subtype)})
        return ident

    def ask_status(self):
        """Ask the program for its MCP servers' status; the answer decides whether prompts may go (statused)."""
        self.status = self.request("mcp_status")

    def go(self, why):
        """The fleet's tools are there, or the program cannot say: the first prompt and the lines that waited go, as
        one turn."""
        self.ready = True
        self.log.write("ready", text=why)
        waiting, self.before = self.before, []
        if waiting:
            self.send("\n".join(waiting))
        elif not self.turn:
            self.state.set(state="idle")

    def statused(self, response):
        """The answer to mcp_status: the fleet's server connected lets the prompts go, pending asks again, and failed,
        or none, ends the start with no prompt. An error (a program that does not serve it) lets them go, and the
        `system` event decides then (init)."""
        self.status = None
        if response.get("subtype") != "success":
            self.go("the program gives no status of its MCP servers")
            return
        body = response.get("response") if isinstance(response.get("response"), dict) else {}
        servers = [s for s in body.get("mcpServers") or [] if isinstance(s, dict)]
        fleet = next((s for s in servers if s.get("name") == "fleet"), None)
        self.log.write("servers", servers={str(s.get("name")): s.get("status") for s in servers})
        if fleet is not None and fleet.get("status") == CONNECTED:
            self.listed = True
            self.state.set(listed=True)
            self.go("the fleet's MCP server is connected")
        elif fleet is None or fleet.get("status") in NOT_LISTED:
            self.listed = False
            self.state.set(listed=False)
            self.no_listing(f"the fleet's MCP server is {fleet.get('status') if fleet else 'not in the session'}")
        else:
            self.pending_at = time.monotonic()      # pending: asked again after STATUS_AGAIN (run)

    def signal_child(self, sig):
        try:
            os.killpg(self.child.pid, sig)
        except (ProcessLookupError, PermissionError, AttributeError):
            pass

    # ------------------------------------------------------------ the helper's messages

    def take(self):
        if self.inbox:
            self.inbox.take(self.message)

    def message(self, message):
        """One message of the helper's, before its file leaves the inbox (runner_io.Inbox.take)."""
        kind, text = message["kind"], message["text"]
        self.log.write("inbox", text=text or kind)
        if kind == "cancel":
            self.begin_cancel()
        elif kind == "no_listing" or text.strip() == NO_LISTING:
            self.no_listing("the helper's word: no listing of the fleet's tools")
        else:
            self.send(text)
        self.state.count("taken")

    def begin_cancel(self):
        """End the turn that runs and keep the session. Lines that wait are dropped: the helper tells again what is
        still unread."""
        self.held.clear()
        if not self.ready and self.before:
            # before the fleet's tools were there: the first prompt and the lines with it do not go
            self.before.clear()
            self.state.count("cancels")
            self.state.set(state="idle")
            self.log.write("cancel", text="the first prompt does not go")
            return
        if not self.turn or self.child is None or self.child.poll() is not None:
            self.log.write("cancel", text="no turn was running")
            return
        if self.cancel is None:
            self.steer_wait = None
            self.cancel = (time.monotonic(), 0)
            self.request("interrupt")
            self.log.write("cancel", text="interrupt requested")

    def cancel_step(self):
        """The next step of a cancel whose turn did not end: SIGINT, then SIGTERM, then SIGKILL (AUD-12b)."""
        if self.cancel is None or time.monotonic() - self.cancel[0] < self.cancel_wait:
            return
        step = self.cancel[1] + 1
        if step == 1:
            self.signal_child(signal.SIGINT)
            self.log.write("cancel", text="SIGINT to the program")
        elif step == 2:
            self.signal_child(signal.SIGTERM)
            self.log.write("cancel", text="SIGTERM to the program")
        else:
            self.signal_child(signal.SIGKILL)
            self.log.write("cancel", text="SIGKILL to the program")
        self.cancel = (time.monotonic(), step)

    def cancelled(self, how):
        """The turn of a cancel ended."""
        self.cancel = None
        self.steer_wait = None
        self.sent.clear()
        self.held.clear()
        self.turn = False
        self.state.count("cancels")
        self.state.set(state="idle")
        self.log.write("cancelled", text=how)

    def no_listing(self, why):
        """The session ends with NO_LISTING_CAUSE, wherever its start is: no later prompt goes."""
        if self.unlisted:
            return
        self.unlisted = True
        self.held.clear()
        self.log.write("error", text=NO_LISTING_CAUSE, why=why)
        self.state.set(error=NO_LISTING_CAUSE)
        print("Fleet: " + NO_LISTING_CAUSE, flush=True)
        if self.turn and self.child is not None and self.child.poll() is None:
            self.request("interrupt")
        self.stopping.set()
        self.ended_with = 1

    # ------------------------------------------------------------ the program's events

    def read(self):
        """New events from the program's stdout; False when it closed its stdout."""
        try:
            part = os.read(self.child.stdout.fileno(), 1 << 16)
        except BlockingIOError:
            return True
        except OSError:
            part = b""
        if not part:
            if self.buffer.strip():
                line, self.buffer = self.buffer, b""
                try:
                    event = json.loads(line)
                except ValueError:
                    self.log.write("noise", text=line.decode("utf-8", "replace"))
                else:
                    if isinstance(event, dict):
                        self.handle(event, eof=True)
            return False
        self.buffer += part
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError:
                self.log.write("noise", text=line.decode("utf-8", "replace"))
                continue
            if isinstance(event, dict):
                self.handle(event)
        return True

    def handle(self, event, eof=False):
        kind, sub = event.get("type"), event.get("subtype")
        if isinstance(event.get("session_id"), str) and event["session_id"] and event["session_id"] != "default":
            if self.session != event["session_id"]:
                self.session = event["session_id"]
                self.state.set(session=self.session)
        if kind == "system" and sub == "init":
            self.steer_wait = None
            self.init(event)
        elif kind == "system" and sub == "compact_boundary":
            self.steer_wait = None
            meta = event.get("compact_metadata") if isinstance(event.get("compact_metadata"), dict) else {}
            self.log.write("compact", trigger=meta.get("trigger"), tokens=meta.get("pre_tokens"))
        elif kind == "system":
            self.steer_wait = None
            self.log.write("system", subtype=sub)
        elif kind == "assistant":
            self.steer_wait = None
            self.running()
            message = event.get("message") if isinstance(event.get("message"), dict) else {}
            for block in message.get("content") or []:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "text" and str(block.get("text") or "").strip():
                    self.log.write("assistant", text=block["text"], sub=event.get("parent_tool_use_id") and "subagent")
                    if not event.get("parent_tool_use_id"):
                        print(runner_io.pane(block["text"]), flush=True)
                elif block.get("type") == "tool_use":
                    self.log.write("tool", name=block.get("name"), id=block.get("id"))
                    if self.activity:
                        self.calls[block.get("id")] = block.get("name")
                        while len(self.calls) > ACTIVITY_WAITING:       # calls that got no result: the oldest goes
                            del self.calls[next(iter(self.calls))]
        elif kind == "user":
            self.user_event(event)
        elif kind == "result":
            self.result(event, eof=eof)
        elif kind == "control_request":
            self.steer_wait = None
            if not eof:
                self.control(event)
        elif kind == "control_response":
            response = event.get("response") if isinstance(event.get("response"), dict) else {}
            if self.status is not None and response.get("request_id") == self.status:
                self.statused(response)
            elif response.get("subtype") == "error":
                self.log.write("control", text=str(response.get("error") or "error"), id=response.get("request_id"))
        elif kind == "rate_limit_event":
            self.steer_wait = None
            self.log.write("rate_limit", info=event.get("rate_limit_info"))
        elif kind == "stream_event":
            self.steer_wait = None
        else:
            self.log.write("event", type=kind, subtype=sub)

    def init(self, event):
        servers = event.get("mcp_servers")
        tools = event.get("tools") if isinstance(event.get("tools"), list) else []
        self.log.write("init", model=event.get("model"), tools=len(tools),
                       servers={str(s.get("name")): s.get("status") for s in servers or [] if isinstance(s, dict)})
        if isinstance(servers, list):
            fleet = next((s for s in servers if isinstance(s, dict) and s.get("name") == "fleet"), None)
            if fleet is None or fleet.get("status") in NOT_LISTED:
                self.listed = False
                self.state.set(listed=False)
                self.no_listing(f"the fleet's MCP server is {fleet.get('status') if fleet else 'not in the session'}")
                return
            if fleet.get("status") == CONNECTED:
                self.listed = True
                self.state.set(listed=True)

    def user_event(self, event):
        message = event.get("message") if isinstance(event.get("message"), dict) else {}
        content = message.get("content")
        blocks = content if isinstance(content, list) else []
        results = [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_result"]
        if results:
            for block in results:
                self.log.write("tool_done", id=block.get("tool_use_id"), error=bool(block.get("is_error")) or None,
                               text=text_of(block.get("content")) if not isinstance(block.get("content"), str)
                               else block.get("content"))
                name = self.calls.pop(block.get("tool_use_id"), None)
                if self.activity and not block.get("is_error"):     # as PostToolUse, which a failed call does not run
                    self.activity.add(name)
            return
        text = text_of(content)
        if not event.get("parent_tool_use_id"):
            self.steer_wait = None
            if self.sent:
                idx = next((i for i, s in enumerate(self.sent) if same(text, s)), None)
                if idx is not None:
                    del self.sent[:idx + 1]     # Claude Code took this line (and any dropped earlier steer)
                    self.replays = True
                    self.log.write("took", bytes=len(text.encode("utf-8")))
                    self.running()

    def result(self, event, eof=False):
        usage = event.get("usage") if isinstance(event.get("usage"), dict) else {}
        self.log.write("result", subtype=event.get("subtype"), error=bool(event.get("is_error")) or None,
                       turns=event.get("num_turns"), ms=event.get("duration_ms"), cost=event.get("total_cost_usd"),
                       input=usage.get("input_tokens"), output=usage.get("output_tokens"),
                       cache_read=usage.get("cache_read_input_tokens"),
                       cache_write=usage.get("cache_creation_input_tokens"),
                       text=event.get("result") if event.get("is_error") else None)
        self.state.count("turns")
        if event.get("is_error") and self.cancel is None:
            # a turn that a cancel ended is no error, though Claude Code says so (2.1.312: error_during_execution)
            self.state.set(error=str(event.get("result") or event.get("subtype") or "error")[:500])
        if self.cancel is not None:
            if not eof:
                self.cancelled("the turn ended at the interrupt")
            return
        if self.replays is None:
            self.replays = False        # a whole turn and no replay: this program gives none
        if not self.replays or event.get("is_error"):
            self.sent.clear()
        self.turn = bool(self.sent)     # a line that it took in late runs a turn of its own next
        self.steer_wait = time.monotonic() if self.turn and not eof else None
        if not self.turn and self.held and not eof:
            text, self.held = "\n".join(self.held), []
            self.send(text)
        if not self.turn:
            self.state.set(state="idle")

    def control(self, event):
        """A control request of the program: a permission request is answered in a thread of its own (it can wait
        for the requester for hours), and every other kind is refused."""
        ident = event.get("request_id")
        request = event.get("request") if isinstance(event.get("request"), dict) else {}
        if request.get("subtype") != "can_use_tool":
            self.write({"type": "control_response", "response": {
                "subtype": "error", "request_id": ident, "error": f"Fleet does not serve {request.get('subtype')}"}})
            return
        tool, tool_input = str(request.get("tool_name") or "tool"), request.get("input")
        self.log.write("permission", name=tool)

        def answer(allowed, why="Fleet's requester did not allow this tool call."):
            self.log.write("permission", name=tool, allowed=allowed)
            self.replies.put({"type": "control_response", "response": {
                "subtype": "success", "request_id": ident, "response": {
                    "behavior": "allow", "updatedInput": tool_input if isinstance(tool_input, dict) else {}}
                if allowed else {"behavior": "deny", "message": why}}})

        once = threading.Lock()         # one answer: a start can fail after its thread runs

        def decide():
            if not once.acquire(blocking=False):
                return
            try:
                allowed = self.allowed(tool, tool_input if isinstance(tool_input, dict) else {})
            except Exception as e:      # a failed ask is a refusal
                self.log.write("error", text=f"permission request failed: {type(e).__name__}")
                allowed = False
            answer(allowed)
        try:
            threading.Thread(target=decide, daemon=True, name="permission").start()
        except (RuntimeError, MemoryError):     # no more threads on this system: a refusal, and the session goes on
            if once.acquire(blocking=False):
                self.log.write("error", text="permission request failed: no thread could start")
                answer(False, "Fleet could not ask the requester: this server can start no more threads now. "
                              "Try the call again in a minute.")

    def allowed(self, tool, tool_input):
        if self.permission is not None:
            return bool(self.permission(tool, tool_input))
        if not self.task:
            return False            # only a task's or a conversation's requester decides a permission
        import fleet                # the hub's route, as the PermissionRequest hook asks it
        fleet.AGENT = self.agent or None        # its calls send the agent's key (owner API 1.12)
        data = fleet.ask_permission(f"/hook/permission/{self.agent}/{self.task}",
                                    dict(self.context, tool_name=tool, tool_input=tool_input),
                                    stopped=self.stopping.is_set)
        decision = ((data or {}).get("hookSpecificOutput") or {}).get("decision") or {}
        return decision.get("behavior") == "allow"

    # ------------------------------------------------------------ the loop

    def stop(self, *_):
        self.stopping.set()

    def interrupt(self, *_):
        self.cancel_now.set()

    def reap(self):
        """The exit code of a program that closed its output: it has end_wait seconds to end, then SIGTERM and SIGKILL
        to its process group follow, each with end_wait seconds more. None when even that did not end it: the runner
        waits no longer."""
        for sig in (None, signal.SIGTERM, signal.SIGKILL):
            if sig is not None:
                self.signal_child(sig)
            try:
                return self.child.wait(timeout=self.end_wait)
            except subprocess.TimeoutExpired:
                continue
        return None

    def child_ended(self):
        """The program ended. After a cancel's signal it starts again at the next line; otherwise the session is
        over, with the program's own exit code."""
        code = self.reap()
        with self.lock:
            self.out.clear()            # nothing more goes to it
        self.log.write("exit", code=code)
        if self.cancel is not None and self.session and code is not None:
            self.respawn = True
            self.cancelled(f"the program ended at the cancel ({code}); the next line continues the conversation")
            return True
        if self.turn or code is None:
            self.state.set(error=f"the program ended in a turn ({code})" if code is not None else
                           "the program did not end after SIGKILL")
        self.ended_with = 1 if code is None else code
        return False

    def run(self):
        print("Fleet: starting Claude Code", flush=True)
        if self.first:
            self.send(self.first)       # it waits for the fleet's tools (ready)
        self.start_again()
        selector = selectors.DefaultSelector()
        # the program whose output the loop reads, the one that ended, and the stdin whose buffer waits for room
        watched = reaped = writing = None
        try:
            while not self.stopping.is_set():
                if self.child is not watched and self.child is not reaped:
                    if writing is not None:
                        selector.unregister(writing)
                        writing = None
                    if watched is not None:
                        selector.unregister(watched.stdout)
                    selector.register(self.child.stdout, selectors.EVENT_READ, "out")
                    watched = self.child
                while not self.replies.empty():
                    self.write(self.replies.get_nowait())
                if self.cancel_now.is_set():
                    self.cancel_now.clear()
                    self.begin_cancel()
                want = watched.stdin if watched is not None and self.out and not watched.stdin.closed else None
                if want is not writing:
                    if writing is not None:
                        selector.unregister(writing)
                    if want is not None:
                        selector.register(want, selectors.EVENT_WRITE, "in")
                    writing = want
                ready = selector.select(0.1) if selector.get_map() else time.sleep(0.1) or []
                closed = False
                for key, _ in ready:
                    if key.data == "in":
                        self.pump()
                    elif not self.read():
                        closed = True
                if closed:
                    if writing is not None:
                        selector.unregister(writing)
                        writing = None
                    selector.unregister(watched.stdout)
                    watched, reaped = None, self.child
                    if not self.child_ended():
                        return self.ended_with
                self.take()         # a line after a cancel's end starts the program again (send)
                if self.waits:
                    self.start_again()
                self.cancel_step()
                self.tell_activity()
                if self.steer_wait is not None and self.cancel is None and \
                        time.monotonic() - self.steer_wait >= self.steer_timeout:
                    # Dropped mid-turn steer never replayed after result: release turn so session does not wedge.
                    self.log.write("steer_timeout", dropped=len(self.sent))
                    self.steer_wait = None
                    self.sent.clear()
                    self.turn = False
                    if self.held:
                        text, self.held = "\n".join(self.held), []
                        self.send(text)
                    if not self.turn:
                        self.state.set(state="idle")
                if self.pending_at is not None and time.monotonic() - self.pending_at >= STATUS_AGAIN:
                    self.pending_at = None
                    self.ask_status()
            return self.ended_with if self.ended_with is not None else 0
        finally:
            selector.close()
            self.close()

    def tell_activity(self):
        """What became of the activity records (Activity): the counts in the state, and a log line for each loss."""
        while self.activity and not self.activity.told.empty():
            sent, lost, why = self.activity.told.get_nowait()
            # the count of the sent ones goes with the state's next write, not with one of its own for each call
            self.state.data["activity_sent"] = self.state.data.get("activity_sent", 0) + sent
            if lost:
                total = self.state.data.get("activity_lost", 0) + lost
                self.state.set(activity_lost=total)
                self.log.write("activity", lost=lost, total=total, why=why)

    def close(self):
        """The end of the session: the turn ends, the program's stdin closes, and its process group ends. Each wait
        has end_wait seconds, so a program that reads or ends no more never holds the runner."""
        if self.child is not None and self.child.poll() is None:
            if self.turn:
                self.request("interrupt")
            self.drain(time.monotonic() + self.end_wait)
            try:
                self.child.stdin.close()
            except OSError:
                pass
            try:
                self.child.wait(timeout=self.end_wait)
            except subprocess.TimeoutExpired:
                pass
        if self.child is not None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                if self.child.poll() is not None:
                    break
                self.signal_child(sig)
                try:
                    self.child.wait(timeout=self.end_wait)
                except subprocess.TimeoutExpired:
                    continue
            try:
                os.killpg(self.child.pid, signal.SIGTERM)       # what it started and left behind
            except (ProcessLookupError, PermissionError):
                pass
        if self.activity:
            self.activity.finish(ACTIVITY_END)
            self.tell_activity()
        self.state.set(state="ended")
        self.log.write("ended", code=self.ended_with)


def taken(path):
    """The first prompt from its mode-600 file, which is removed once it is read: each character as it was written."""
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    try:
        os.remove(path)
    except OSError:
        pass
    return text


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--" not in argv:
        print("usage: claude_runner.py [--prompt-file FILE | --first-line LINE] -- claude <flags>", file=sys.stderr)
        return 2
    cut = argv.index("--")
    parser = argparse.ArgumentParser(description="Run one Fleet session of Claude Code over stream-json")
    parser.add_argument("--runner-dir", help="the window's control folder (runner_io), whose name is the window's")
    given = parser.add_mutually_exclusive_group()
    given.add_argument("--prompt-file", help="the first turn, from a file that the runner removes once it read it")
    given.add_argument("--first-line", help="a short first turn: the helper's signal line")
    args = parser.parse_args(argv[:cut])
    program = argv[cut + 1:]
    if not program:
        print("claude_runner.py: no program after --", file=sys.stderr)
        return 2
    try:
        prompt = taken(args.prompt_file) if args.prompt_file else args.first_line
    except (OSError, ValueError) as e:
        print(f"Fleet: the first prompt cannot be read: {e}", file=sys.stderr, flush=True)
        return 1
    # the start's own env words name the agent, its task, its attempt and its hub, for the runner too
    os.environ.update({k: v for k, v in start_words(program)[0].items() if k.startswith("FLEET_")})
    agent = os.environ.get("FLEET_AGENT", "")
    folder = args.runner_dir or None
    window = os.path.basename(folder) if folder else os.environ.get("FLEET_TASK") or "session"
    # the route of a permission request: the task's, or "conversation" for a conversation with the agent's tools, as
    # the PermissionRequest hook of its settings names it; a session with no task asks nobody
    task = os.environ.get("FLEET_TASK") or ""
    try:
        import lifecycle
        own = lifecycle.runtime_fact("claude", "own_env") or ()
    except Exception:
        own = ()
    context = {"attempt": os.environ.get("FLEET_ATTEMPT"), "generation": os.environ.get("FLEET_GENERATION")}
    log = runner_io.RingLog(runner_io.log_path(agent, window) if agent else None, session=session_of(program)[1])
    runner = Runner(program, prompt, folder, log, agent=agent, task=task, context=context, own=own,
                    hub=os.environ.get("FLEET_HUB"))
    signal.signal(signal.SIGINT, runner.interrupt)
    for one in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(one, runner.stop)
    try:
        return runner.run()
    except OSError as e:
        print(f"Fleet: Claude Code did not start: {e}", file=sys.stderr, flush=True)
        runner.state.set(state="ended", error=f"the program did not start: {type(e).__name__}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
