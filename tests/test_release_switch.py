"""A release's restart in place while turns run (T-9166, switch_in_place): the main fleet's evening of 14 December 2026,
22:00-22:05 UTC, had 3 to 6 running turns at each of 16 samples, so a release that waited for a moment with no turn
never came (1005 and 1006 waited for hours), and a restart that does not wait cut each request still open after
DRAIN_MOST.

A real hub process on this machine's loopback, with a home and records of its own, restarts in place one time when the
file GO is there, by the route that TEST_ROUTE names. Its GET /ui/health stands for a tool call: it writes its effect
(the call's id) to a file and syncs it, and only then answers, after the delay that the call asks for, so a call that a
restart cut after its effect shows as an id with no answer, or as an id written twice when its client sends it again.
The clients here send a call again, with the same id, only when its connection ended with no answer, as a careful
client does. No systemd, no fleet of the owner's and no AI call."""
import http.client
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from leftovers import ROOT, parent_pipe, scratch_home
from test_hub_keeps_port import TEAM, free_port

KIT = Path(ROOT)
BEFORE = os.environ.get("FLEET_BEFORE_KIT")    # a checkout of the code before switch_in_place, for the contrast
WRAPPER = """
import os, sys, threading, time
sys.path.insert(0, {kit!r})
import hub

REVISION = open({revision!r}).read().strip()        # the code's revision, read at this code's start


def call(self, query):
    # a tool call: its effect first, then its answer after `delay` seconds; `check`: a read of whether an id ran
    if query.get("check"):
        try:
            ran = query["check"] in open({effects!r}).read().split()
        except OSError:
            ran = False
        return self.json(200, {{"id": None, "done": ran, "revision": REVISION, "pid": os.getpid()}})
    if query.get("id"):
        with open({effects!r}, "a") as f:
            f.write(query["id"] + "\\n")
            f.flush()
            os.fsync(f.fileno())
    time.sleep(float(query.get("delay") or 0))
    return self.json(200, {{"id": query.get("id"), "revision": REVISION, "pid": os.getpid()}})


hub.Handler.ui_health = call
real_send, real_finish, real_parse = hub.Handler.send_response, hub.Handler.finish, hub.Handler.parse_request
real_exec, real_setup = hub.exec_again, hub.Handler.setup
if os.environ["TEST_ROUTE"] == "switch":    # the comparison checkout predates this hook
    real_mark = hub.quiet_connections_mark
real_thread = hub.HubServer.process_request_thread
DROP = [os.environ.get("TEST_DROP")]     # Resends: the id of one call that the hub refuses once, before it runs


def send_response(self, *a, **k):
    self.test_answered, self.test_pending = True, False
    return real_send(self, *a, **k)


def parse_request(self):
    self.test_pending = True        # a request's line came: it is answered, or dropped (finish)
    if not real_parse(self):
        return False
    self.test_conn = self.headers.get("X-Test-Conn") or getattr(self, "test_conn", None)
    if DROP[0] and f"id={{DROP[0]}}&" in self.path:
        DROP[0] = None
        self.close_connection = True
        return False
    return True


def tag(h):
    # the client's name of its connection (X-Test-Conn): a relay (fleet-egress) changes the port that the hub sees
    return getattr(h, "test_conn", None) or f"port-{{h.client_address[1]}}"


def mark(fresh):
    # each connection that the hub ends at its quiet moment, once: its name, its state, and whether bytes had come
    with hub.CALLS:
        quiet = real_mark(fresh)
        said = [(tag(h), h.conn_state, h.asking) for h in quiet if not hasattr(h, "test_marked")]
        for h in quiet:
            if not hasattr(h, "test_marked"):
                h.test_marked = (h.conn_state, h.asking)
    for port, state, asking in said:
        print("ended:", port, state, "asking" if asking else "-", flush=True)
    return quiet


def said_end(h, why):
    # once a connection: one that ends with no answer, and a request whose bytes came and got no answer (dropped)
    with hub.CALLS:
        if getattr(h, "test_said", False):
            return
        h.test_said = True
    if not getattr(h, "test_answered", False):
        print("unanswered:", tag(h), h.conn_state, "late" if h.late else "-",
              "closing" if hub.CLOSING.is_set() else "-", "stopping" if hub.STOPPING.is_set() else "-", why, flush=True)
    if getattr(h, "test_pending", False) or h.asking:
        state, asking = getattr(h, "test_marked", (None, None))
        print("dropped:", tag(h), h.conn_state,
              "unmarked" if state is None else f"marked-{{state}}-{{'asking' if asking else 'quiet'}}",
              "late" if h.late else "-", "closing" if hub.CLOSING.is_set() else "-", why, flush=True)


def finish(self):
    if os.environ.get("TEST_FINISH_WAITS") and hub.CLOSING.is_set():
        time.sleep(30)          # the exec comes first: only exec_again's line can name this connection
    said_end(self, "finish")
    return real_finish(self)


def setup(self):
    # no finish() follows a setup that raised
    try:
        return real_setup(self)
    except BaseException:
        said_end(self, "setup")
        raise


def untaken(self, request, client_address):
    # a socket that no Handler took ends with no line of its own
    with hub.CALLS:
        taken = self.places.get(request) == "accepted"
    if not taken:
        print("unanswered:", f"port-{{client_address[1]}}", "untaken", flush=True)
    return real_thread(self, request, client_address)


def exec_again(server):
    # the exec ends each connection whose thread has not ended, with no finish()
    with hub.CALLS:
        alive = list(hub.CONNECTIONS)
    for h in alive:
        said_end(h, "exec")
    return real_exec(server)


hub.Handler.send_response, hub.Handler.finish, hub.Handler.parse_request = send_response, finish, parse_request
hub.Handler.setup, hub.HubServer.process_request_thread = setup, untaken
hub.exec_again = exec_again
if os.environ["TEST_ROUTE"] == "switch":
    hub.quiet_connections_mark = mark
if os.environ.get("TEST_RESTARTS") == "1":
    os.environ["TEST_RESTARTS"] = "0"

    def restart():
        while hub.SERVING["server"] is None or not os.path.exists({go!r}):
            time.sleep(0.02)
        if os.environ["TEST_ROUTE"] == "switch":
            print("route:", hub.switch_in_place(), flush=True)
        else:
            print("route:", hub.restart_in_place(), flush=True)
    threading.Thread(target=restart, daemon=True).start()
print("start:", os.getpid(), REVISION, flush=True)
sys.exit(hub.main())
"""
ALWAYS = 3          # turns that run for the whole test: the long ones (p99 1,357 s on the main fleet)
COMING = 3          # turns that begin and end: with ALWAYS, 3 to 6 run at each moment
LONG_CALL = 7       # seconds of the one call that is open when the restart begins: longer than DRAIN_MOST (5)


def setUpModule():
    scratch_home()


class Evening(unittest.TestCase):
    """3 to 6 turns at each moment, a release's restart in place, and every call answered once, with one effect."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-switch-"))
        self.addCleanup(shutil.rmtree, str(self.root), ignore_errors=True)
        (self.root / "team.json").write_text(json.dumps(TEAM))
        (self.root / "revision").write_text("1004")
        self.effects = self.root / "effects"
        self.go = self.root / "go"
        self.lines, self.proc = [], None
        self.rand = random.Random(9166)
        self.lock = threading.Lock()
        self.answers, self.sent, self.again, self.errors = {}, [], [], []
        self.active, self.samples, self.starts, self.reset_starts, self.waits = 0, [], [], [], []
        self.timed, self.order, self.checks = [], {}, []    # (cid, began, ended, delay, revision); turn: revisions
        self.raw_resets, self.raw_errors = [], []
        self.tags = iter(range(10 ** 9))
        self.done = threading.Event()

    def start_hub(self, route, kit=KIT, **env):
        wrapper = self.root / "start_hub.py"
        wrapper.write_text(WRAPPER.format(kit=str(kit), go=str(self.go), revision=str(self.root / "revision"),
                                          effects=str(self.effects)))
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        pipe, fds = parent_pipe(self.root)
        self.proc = subprocess.Popen([sys.executable, str(wrapper), "--host", "127.0.0.1", "--port", str(self.port),
                                      "--db", str(self.root / "hub.db"), "--team", str(self.root / "team.json"),
                                      "--tick", "60", "--parent-pipe", str(pipe)],
                                     pass_fds=fds, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, text=True,
                                     env=dict(os.environ, HOME=str(self.root), TEST_RESTARTS="1", TEST_ROUTE=route,
                                              **env))
        self.addCleanup(self.stop)
        threading.Thread(target=lambda: self.lines.extend(iter(self.proc.stdout.readline, "")), daemon=True).start()
        self.wait_for(lambda: self.said("Founderizer hub on") == 1, "the hub did not start")

    def stop(self):
        self.done.set()
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        self.proc.stdout.close()

    def said(self, words):
        return sum(1 for line in list(self.lines) if words in line)

    def wait_for(self, check, failure, most=120):
        deadline = time.monotonic() + most
        while time.monotonic() < deadline:
            if check():
                return
            self.assertIsNone(self.proc.poll(), f"the hub ended: {''.join(self.lines)}")
            time.sleep(0.05)
        self.fail(f"{failure}: {''.join(self.lines)}")

    # ---------------------------------------------------------------- the clients

    def call(self, conn, cid, delay, turn=None):
        """One tool call on the session's kept connection (as Claude Code keeps one): sent again, with its id, on a
        new connection only when the connection ended with no answer. The connection to use next."""
        path = f"/ui/health?id={cid}&delay={delay:.3f}"
        with self.lock:
            self.sent.append(cid)
        began = time.monotonic()
        for attempt in range(5):
            name, phase = None, "connect"
            try:
                if conn is None:
                    conn = self.connection(60)
                name = conn.test_tag
                if conn.sock is None:
                    conn.connect()
                phase = "request"
                conn.request("GET", path, headers=self.headers(conn))
                answer = conn.getresponse()
                body = json.loads(answer.read())
                if answer.getheader("Connection") == "close":
                    conn.close()
                    conn = None
                with self.lock:
                    self.answers.setdefault(cid, []).append((answer.status, body))
                    self.timed.append((cid, began, time.monotonic(), delay, body.get("revision")))
                    if turn:
                        self.order.setdefault(turn, []).append(body.get("revision"))
                return conn
            except (OSError, http.client.HTTPException) as e:
                with self.lock:
                    self.again.append({"cid": cid, "conn": name, "phase": phase, "error": repr(e),
                                       "at": time.monotonic()})
                if conn is not None:
                    conn.close()
                conn = None
                time.sleep(0.05)
        with self.lock:
            self.errors.append(cid)
        return conn

    def last_call(self, conn, cid, delay):
        conn = self.call(conn, cid, delay)
        if conn is not None:
            conn.close()

    def turn(self, name, rand, calls=None):
        """A turn: calls with the model's thinking between them, most short, some of a second, one in 50 longer than
        SWITCH_MOST; `calls` None: until the test ends."""
        conn, n = None, 0
        with self.lock:
            self.active += 1
        try:
            while not self.done.is_set() and (calls is None or n < calls):
                pick = rand.random()
                delay = rand.uniform(3, 6) if pick < 0.02 else rand.uniform(0.3, 1.2) if pick < 0.12 else \
                    rand.uniform(0.005, 0.15)
                conn = self.call(conn, f"{name}-{n}", delay, turn=name)
                n += 1
                time.sleep(rand.uniform(0.05, 0.6))
        finally:
            with self.lock:
                self.active -= 1
            if conn is not None:
                conn.close()

    def coming(self, name, rand):
        """A session whose turns begin and end: 2 to 8 calls, then 0.2 to 2 seconds between turns."""
        k = 0
        while not self.done.is_set():
            self.turn(f"{name}.{k}", rand, calls=rand.randint(2, 8))
            k += 1
            self.done.wait(rand.uniform(0.2, 2))

    def raw(self, path, wait=0.3):
        """A request whose client goes away before its answer (its connection's end comes after `wait` seconds): True
        when it went out. A reset before it went out is sent again, up to two times, and counted, as in starter; another
        error is kept (self.raw_errors): a request that never reached the hub read as one that did not run, [False],
        where it was the test's own error (reader B of T-9324, 2)."""
        for attempt in range(3):
            sent = False
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
                    s.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                              f"X-Test-Conn: r{next(self.tags)}\r\n"
                              f"X-Fleet-Client: founderizer-swift/1/test\r\n\r\n".encode())
                    sent = True
                    time.sleep(wait)
                return True
            except OSError as e:
                if sent:
                    return True             # its client goes away anyway
                if not isinstance(e, ConnectionResetError) or attempt == 2:
                    self.raw_errors.append(f"{path}: {e!r}")
                    return False
                self.raw_resets.append(round(time.monotonic(), 3))

    def careful(self):
        """Cases 2, 3 and 5 of the owner's AI session, while the switch waits: a call whose answer is lost after its
        effect, then a lost answer of its check, then a check that answers, and no second send of the call; and an
        operation done twice on purpose, as two calls."""
        if not self.raw("/ui/health?id=careful-0&delay=1", wait=0.3):     # lost after its commit
            self.checks.append(f"careful-0 never reached the hub: {self.raw_errors[-1]}")
            return
        time.sleep(1.5)
        self.raw("/ui/health?check=careful-0&delay=0", wait=0)     # its check's answer is lost too
        last = None
        for _ in range(20):
            try:
                _, body = self.fetch("careful-check", "/ui/health?check=careful-0")
                self.checks.append(body["done"])
                break
            except (OSError, http.client.HTTPException) as e:
                last = repr(e)
                time.sleep(0.2)
        else:
            self.checks.append(f"the check never answered: {last}")
        if self.checks[-1] is False:
            self.last_call(None, "careful-0", 0)                    # sent again only when it did not run
        conn = self.call(None, "same-1", 0.05)
        self.last_call(conn, "same-2", 0.05)                        # the same operation, wanted two times

    def overlapping(self, name, seconds):
        """Case 6: long calls that overlap without a gap for `seconds`: one of 6 s begins each second, so at each
        moment one has more than SWITCH_MOST seconds to run, also while a try holds new connections in the queue."""
        end, n, threads = time.monotonic() + seconds, 0, []
        while time.monotonic() < end:
            t = threading.Thread(target=self.last_call, args=(None, f"{name}-{n}", 6), daemon=True)
            t.start()
            threads.append(t)
            n += 1
            time.sleep(1)
        for t in threads:
            t.join(60)

    def waiter(self):
        """A long wait for news that is always open, as each helper's poll and each open app keep one: GET /ui/wait
        of 20 seconds, asked again at once when it answers (self.waits: the status of each)."""
        db = token = None
        while not self.done.is_set():
            try:
                if token is None:
                    db = self.fetch("waiter", "/ui/state")[1]["db"]
                    token = self.fetch("waiter", f"/ui/wait?db={db}&wait=0")[1]["token"]
                status, body = self.fetch("waiter", f"/ui/wait?db={db}&since={token}&wait=20", timeout=40)
                token = body.get("token")
                self.waits.append(status)
            except (OSError, http.client.HTTPException):
                time.sleep(0.05)                # asked again at once, as a helper's poll; fetch() typed it

    def fetch(self, who, path, timeout=30):
        """(status, JSON answer) of one GET on a new connection. A failure is kept in self.again with the connection's
        name and the step where it came, which resends_typed types (reader B of T-9919, 1), and raised."""
        phase = "connect"
        conn = self.connection(timeout)
        try:
            conn.connect()
            phase = "request"
            conn.request("GET", path, headers=self.headers(conn))
            answer = conn.getresponse()
            return answer.status, json.loads(answer.read())
        except (OSError, http.client.HTTPException) as e:
            with self.lock:
                self.again.append({"cid": who, "conn": conn.test_tag, "phase": phase, "error": repr(e),
                                   "at": time.monotonic()})
            raise
        finally:
            conn.close()

    def connection(self, timeout):
        """A new connection with a name (X-Test-Conn) that the hub's lines give: a relay stands between the ends."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        conn.test_tag = f"c{next(self.tags)}"
        return conn

    @staticmethod
    def headers(conn):
        return {"X-Fleet-Client": "founderizer-swift/1/test", "X-Test-Conn": conn.test_tag}

    def timed_calls(self, name, seconds):
        """The A-456 client: a call of 7 s every 10 s for `seconds`, so 3 s of each 10 free; the first 10 s after the
        evening's long call, which began 0.5 s before GO."""
        end, n, threads = time.monotonic() + seconds, 0, []
        while time.monotonic() < end and not self.done.is_set():
            t = threading.Thread(target=self.last_call, args=(None, f"{name}-{n}", 7), daemon=True)
            t.start()
            threads.append(t)
            n += 1
            time.sleep(10)
        for t in threads:
            t.join(60)

    def sampler(self):
        while not self.done.is_set():
            with self.lock:
                self.samples.append((time.monotonic(), self.active))
            time.sleep(0.05)

    def starter(self):
        """A new session's first call, on a new connection, five times a second: (moment, seconds to its answer,
        status). A reset is sent again, up to two times, on a new connection, and counted (self.reset_starts): this
        machine's loopback resets about one handshake in a hundred before the hub accepts it, with or without a
        restart and on the code before switch_in_place too (strace: connect's SO_ERROR is ECONNRESET, no accept4)."""
        while not self.done.is_set():
            began = time.monotonic()
            for attempt in range(3):
                conn, name = self.connection(30), None
                try:
                    conn.connect()
                    name = conn.test_tag                    # the hub's "unanswered:" line names it (WRAPPER)
                    conn.request("GET", "/health", headers=self.headers(conn))
                    answer = conn.getresponse()
                    answer.read()
                    status = answer.status
                    break
                except (OSError, http.client.HTTPException) as e:
                    status = f"{e!r} conn {name}"
                    if not isinstance(e, ConnectionResetError) or name is not None:
                        break
                    self.reset_starts.append(round(time.monotonic(), 3))
                finally:
                    conn.close()
            self.starts.append((began, time.monotonic() - began, status))
            time.sleep(0.2)

    def evening(self, route, before=8, after=6, kit=KIT, overlap=0, timed=0):
        """The test's evening: the turns and the starts for `before` seconds, then GO with a call of LONG_CALL
        seconds open, then until the new code answers and `after` seconds more. (moment of GO, moment the new code
        answered, or None)."""
        self.start_hub(route, kit)
        threads = [threading.Thread(target=self.turn, args=(f"always{i}", random.Random(i)), daemon=True)
                   for i in range(ALWAYS)]
        threads += [threading.Thread(target=self.coming, args=(f"coming{i}", random.Random(100 + i)), daemon=True)
                    for i in range(COMING)]
        threads += [threading.Thread(target=self.sampler, daemon=True), threading.Thread(target=self.starter,
                                                                                          daemon=True),
                    threading.Thread(target=self.waiter, daemon=True)]
        for t in threads:
            t.start()
        time.sleep(before)
        long_call = threading.Thread(target=self.last_call, args=(None, "long-0", LONG_CALL), daemon=True)
        long_call.start()                               # one call longer than the drain, open when the restart begins
        lost = socket.create_connection(("127.0.0.1", self.port))     # a client that goes away during its call
        host = f"Host: 127.0.0.1:{self.port}\r\n".encode()     # the hub answers its own Host values only
        lost.sendall(b"GET /ui/health?id=lost-0&delay=3 HTTP/1.1\r\n" + host + b"X-Fleet-Client: founderizer-swift/1/"
                     b"test\r\n\r\n")
        slow = socket.create_connection(("127.0.0.1", self.port))     # a client whose request comes in pieces
        slow.sendall(b"GET /health HTTP/1.1\r\n")
        time.sleep(0.5)
        lost.close()
        if overlap:
            chain = threading.Thread(target=self.overlapping, args=("overlap", overlap), daemon=True)
            chain.start()
            threads.append(chain)
            time.sleep(3)                               # three long calls are open from here on
        if timed:
            chain = threading.Thread(target=lambda: self.done.wait(9.5) or self.timed_calls("timed", timed),
                                     daemon=True)
            chain.start()
            threads.append(chain)
        (self.root / "revision").write_text("1005")     # the release's code is on the disk
        go = time.monotonic()
        self.go.touch()
        if route == "switch":
            careful = threading.Thread(target=self.careful, daemon=True)
            careful.start()
            threads.append(careful)
        time.sleep(3)
        slow.sendall(host + b"X-Fleet-Client: founderizer-swift/1/test\r\nConnection: close\r\n\r\n")
        served = None
        deadline = go + 240
        while time.monotonic() < deadline and served is None:
            if self.proc.poll() is not None:
                break
            if self.said("start:") >= 2 or self.said("route:") and route != "switch":
                try:
                    _, body = self.fetch("probe", "/ui/health?delay=0", timeout=10)
                    if body.get("revision") == "1005" or route != "switch":
                        served = time.monotonic()
                except (OSError, http.client.HTTPException):
                    pass                            # fetch() kept it for resends_typed
            time.sleep(0.1)
        time.sleep(after)
        self.served_at = served
        self.done.set()
        long_call.join(60)
        for t in threads:
            t.join(60)
        slow.close()
        return go, served

    def effects_of(self):
        text = self.effects.read_text() if self.effects.exists() else ""
        counts = {}
        for line in text.split():
            counts[line] = counts.get(line, 0) + 1
        return counts

    # ---------------------------------------------------------------- the tests

    KEPT_ENDED = "a kept connection that the hub ended at its quiet moment, before this request came"
    LOOPBACK = "a reset that no connection of the hub had (the loopback relay, as in starter)"
    ALLOWED = (KEPT_ENDED, LOOPBACK)

    def resends_typed(self, go):
        """Each send again (self.again) with its cause, from the hub's lines (WRAPPER). Two are allowed: a kept idle
        connection that the hub ended at its quiet moment (quiet_connections_mark), and a reset that no Handler had (no
        line names it, and none names an unnamed one; the relay accepts the connect, so it comes at either step).
        Each other one fails, and so does each request dropped after its bytes came (reader B of T-9919, 1)."""
        ended, dropped, unanswered = {}, {}, set()
        for line in list(self.lines):
            words = line.split()
            if words[:1] == ["ended:"]:
                ended[words[1]] = (words[2], words[3])
            elif words[:1] == ["dropped:"]:
                dropped[words[1]] = words[3]
            elif words[:1] == ["unanswered:"]:
                unanswered.add(words[1])
        unnamed = any(name.startswith("port-") for name in unanswered | set(dropped))
        causes, faults = [], []
        for one in self.again:
            name = str(one["conn"])
            if "ConnectionResetError" in one["error"] and (one["phase"] == "connect" or not unnamed and name not in
                                                             unanswered | set(dropped) | set(ended)):
                cause = self.LOOPBACK
            elif dropped.get(name, "marked-idle-quiet") == "marked-idle-quiet" and ended.get(name) == ("idle", "-"):
                cause = self.KEPT_ENDED
            elif name in dropped:
                cause = f"dropped before it ran ({dropped[name]})"
            else:
                cause = "ended with no answer, and no line of the hub names its connection"
            causes.append({"cid": one["cid"], "at": round(one["at"] - go, 2), "cause": cause})
            if cause not in self.ALLOWED:
                faults.append(dict(one, cause=cause, at=round(one["at"] - go, 2)))
        unsent = sorted(name for name, how in dropped.items() if how != "marked-idle-quiet" and
                        name not in {str(one["conn"]) for one in self.again})
        self.assertEqual((faults, unsent), ([], []), [line.strip() for line in self.lines if line.startswith(
            ("ended:", "dropped:", "unanswered:", "start:", "route:"))])
        return causes

    def switched(self, go, served):
        """The checks of an evening with the switch, and its report."""
        report = {"lines": [line for line in self.lines if "start:" in line or "route:" in line or "tries again" in
                            line or "still open" in line or "Traceback" in line]}
        # it installed: the same process runs the new code on the same port
        self.assertIsNotNone(served, f"the new code never answered: {''.join(self.lines)}")
        starts = [line.split() for line in self.lines if line.startswith("start:")]
        self.assertEqual([s[1:] for s in starts], [[str(self.proc.pid), "1004"], [str(self.proc.pid), "1005"]])
        self.assertEqual(self.said("Traceback"), 0, "".join(self.lines))
        self.assertEqual(self.said("The hub stops with"), 0, "a request was cut")
        tries = self.said("tries again")
        # the call longer than the drain ended on the old code before the switch: no try held it, none cut it
        long_end = [(ended, rev) for cid, _, ended, _, rev in self.timed if cid == "long-0"]
        self.assertEqual([rev for _, rev in long_end], ["1004"])
        self.assertLess(long_end[0][0], served)
        # the long waits for news (a helper's poll) took no gap away and were answered, each, with no error
        self.assertGreater(len(self.waits), 2)
        self.assertEqual({w for w in self.waits if w != 200}, set())
        # turns ran all through: 3 to 6 at each moment, also when the new code began
        busy = [n for at, n in self.samples]
        self.assertGreaterEqual(min(busy), ALWAYS)
        self.assertLessEqual(max(busy), ALWAYS + COMING)
        # every call answered once, by its own id, and its effect written once
        effects = self.effects_of()
        sent = set(self.sent)
        self.assertEqual(self.errors, [])
        self.assertEqual({cid for cid in sent if len(self.answers.get(cid, [])) != 1}, set())
        self.assertTrue(all(body["id"] == cid and status == 200 for cid, got in self.answers.items()
                            for status, body in got))
        self.assertEqual({cid: n for cid, n in effects.items() if n != 1}, {})
        self.assertEqual(set(effects) - {"lost-0", "careful-0"}, sent - {"careful-0"})
        self.assertEqual(effects.get("lost-0"), 1)          # the lost client's call ran once, with no one to read
        # case 1: a turn that calls on after the switch: its calls in their order, the old code's answers never after
        # the new code's, and each always-turn answered by the new code
        for turn, revisions in self.order.items():
            self.assertEqual(revisions, sorted(revisions), turn)
        for i in range(ALWAYS):
            self.assertIn("1005", self.order[f"always{i}"])
        lines = self.effects.read_text().split()
        for i in range(ALWAYS):
            mine = [int(x.rsplit("-", 1)[1]) for x in lines if x.startswith(f"always{i}-")]
            self.assertEqual(mine, sorted(mine))
        # cases 2 and 3: an answer lost after its commit, and its check's answer lost: the check that answered says
        # that it ran, so it was not sent again, and it ran once
        self.assertEqual((self.checks, effects.get("careful-0")), ([True], 1))
        # case 5: the same operation wanted two times ran two times
        self.assertEqual((effects.get("same-1"), effects.get("same-2")), (1, 1))
        # case 4: each send again has a cause that the switch allows, and no request was dropped before it ran
        causes = self.resends_typed(go)
        again = {}
        for one in self.again:
            again[one["cid"].rsplit("-", 1)[0]] = again.get(one["cid"].rsplit("-", 1)[0], 0) + 1
        # the starts: none refused, at most 10 seconds each, and their p95 at most 2 seconds above the time before
        before = sorted(s for at, s, _ in self.starts if at < go)
        during = sorted(s for at, s, _ in self.starts if at >= go)
        every = sorted(s for _, s, _ in self.starts)

        def p95(values):
            return values[min(len(values) - 1, int(0.95 * len(values)))]
        failed = [(round(at - go, 2), round(took, 2), status) for at, took, status in self.starts if status != 200]
        names = {str(status).rsplit(" ", 1)[1] for _, _, status in failed if str(status).split(" ")[-2:-1] == ["conn"]}
        unanswered = [line.strip() for line in self.lines if line.startswith("unanswered:") and line.split()[1] in names]
        self.assertEqual({status for _, _, status in self.starts}, {200},
                         failed + [round(served - go, 2)] + unanswered + report["lines"])
        slow = [(round(at - go, 2), round(s, 2)) for at, s, _ in self.starts if s > 6]
        self.assertLessEqual(max(every), 10, slow + [round(served - go, 2)] + report["lines"])
        self.assertLessEqual(p95(every) - p95(before), 2)
        # the wait that the switch added to a call: its time beyond its own delay, from GO to the new code's answer
        added = {}
        for cid, began, ended, delay, _ in self.timed:
            if ended >= go and began <= served:
                key = cid.rsplit("-", 1)[0]
                added[key] = added.get(key, 0) + max(0.0, ended - began - delay)
        first_use = min((ended for cid, began, ended, delay, rev in self.timed
                         if rev == "1005" and cid.startswith(("always", "coming"))), default=None)
        report.update(tries=tries, install_seconds=round(served - go, 2),
                      first_real_use_seconds=round(first_use - go, 2) if first_use else None,
                      calls=len(sent), sent_again=len(self.again), sent_again_causes=causes,
                      starts_reset_on_loopback=[round(at - go, 2) for at in self.reset_starts],
                      raw_reset_on_loopback=[round(at - go, 2) for at in self.raw_resets],
                      clients_reconnected_2_or_more=sorted(k for k, n in again.items() if n >= 2),
                      turns_min=min(busy), turns_max=max(busy), starts=len(every),
                      start_p95_before=round(p95(before), 3), start_p95_all=round(p95(every), 3),
                      start_p95_from_go=round(p95(during), 3), start_max=round(max(every), 3),
                      added_wait_most_one_client=round(max(added.values(), default=0), 2),
                      added_wait_most_one_call=round(max((max(0.0, e - b - d) for _, b, e, d, _ in self.timed
                                                          if e >= go and b <= served), default=0), 2))
        return report

    def test_the_release_switches_in_place_while_turns_run_and_loses_no_answer_and_repeats_no_effect(self):
        go, served = self.evening("switch")
        print("\nEVENING " + json.dumps(self.switched(go, served)), flush=True)

    def test_long_calls_that_overlap_without_a_gap_defer_the_switch_and_cut_nothing(self):
        """Case 6: for 20 seconds from 3 s before GO, a call of 6 s begins each second, so no try finds a moment with
        no open request: each serves on, and the first try after the overlap ends switches."""
        go, served = self.evening("switch", overlap=20)
        report = self.switched(go, served)
        self.assertGreater(served - go, 17)             # no install while the overlap lasted (to GO + 17 s)
        print("\nOVERLAP " + json.dumps(report), flush=True)

    def test_a_call_of_7_s_every_10_s_leaves_gaps_that_the_switch_takes(self):
        """A-456: a client whose call of 7 s begins every 10 s, from 0.5 s before GO, for 60 s, leaves 3 s of each 10
        free. Tries at set times can meet its calls each time; a try at a gap takes the first free 3 s."""
        go, served = self.evening("switch", timed=60)
        report = self.switched(go, served)
        self.assertLess(served - go, 20)                # in the first or second free window, not after the 60 s
        print("\nTIMED " + json.dumps(report), flush=True)

    def test_a_connection_that_the_exec_ends_before_its_thread_ends_is_named_and_its_reset_fails_the_checks(self):
        """T-10021: a connection that the exec ends before its thread does is named (exec_again), and then a reset in
        the request step fails; without the line, it reads as the relay's."""
        self.start_hub("switch", TEST_FINISH_WAITS="1")
        silent = socket.create_connection(("127.0.0.1", self.port))     # accepted, and sends nothing
        self.addCleanup(silent.close)
        time.sleep(1)
        self.go.touch()
        self.wait_for(lambda: self.said("start:") >= 2, "the hub did not start its new code")
        named = [line.split() for line in self.lines if line.startswith("unanswered:") and line.split()[-1] == "exec"]
        self.assertEqual([w[1][:5] for w in named], ["port-"], "".join(self.lines))     # no header came: no name
        self.again.append({"cid": "after-0", "conn": "c-after", "phase": "request", "at": time.monotonic(),
                           "error": "ConnectionResetError(104, 'Connection reset by peer')"})
        with self.assertRaises(AssertionError) as failed:
            self.resends_typed(time.monotonic())
        self.assertIn("ended with no answer", str(failed.exception))
        self.lines[:] = [line for line in self.lines if not line.startswith("unanswered:")]
        self.assertEqual([one["cause"] for one in self.resends_typed(time.monotonic())], [self.LOOPBACK])

    def test_a_call_that_the_hub_refuses_before_it_runs_and_answers_on_its_resend_fails_the_checks(self):
        """Reader B of T-9919, 1: the hub refuses drop-0 once before it runs (TEST_DROP); its resend is answered with
        one effect, so the answer and effect checks pass, and resends_typed fails."""
        self.start_hub("switch", TEST_DROP="drop-0")
        conn = self.call(None, "kept-0", 0)
        conn = self.call(conn, "drop-0", 0)
        if conn is not None:
            conn.close()
        self.wait_for(lambda: self.said("dropped:") == 1, "the hub said nothing of the call that it dropped")
        self.assertEqual((self.errors, len(self.answers["drop-0"]), self.effects_of().get("drop-0")), ([], 1, 1))
        self.assertEqual([one["cid"] for one in self.again], ["drop-0"])
        with self.assertRaises(AssertionError) as failed:
            self.resends_typed(time.monotonic())
        self.assertIn("dropped before it ran (unmarked)", str(failed.exception))

    @unittest.skipUnless(BEFORE, "FLEET_BEFORE_KIT names no checkout of the code before switch_in_place")
    def test_the_restart_of_before_cuts_the_call_that_is_longer_than_the_drain(self):
        """The same evening, on the code before switch_in_place (FLEET_BEFORE_KIT) and its restart in place: the call
        of LONG_CALL seconds wrote its effect, and the exec cut it after DRAIN_MOST, so its client sent it again and
        it ran twice. This is what a release that does not wait for its moment would do there."""
        self.evening("old", kit=BEFORE)
        self.wait_for(lambda: self.said("start:") >= 2, "the hub did not start its new code")
        effects = self.effects_of()
        self.assertGreaterEqual(self.said("still open after"), 1, "".join(self.lines))
        twice = {cid for cid, n in effects.items() if n > 1}
        unanswered = {cid for cid in set(self.sent) if not self.answers.get(cid)}
        self.assertIn("long-0", twice | unanswered)
        print("\nBEFORE " + json.dumps({"twice": sorted(twice), "unanswered": sorted(unanswered),
                                        "sent_again": len(self.again)}), flush=True)
