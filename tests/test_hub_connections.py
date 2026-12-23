"""The hub's own server under many connections at once (item R11 of the architecture plan, 1 December 2026).

Each connection that the hub accepts has a thread until it ends. Before, nothing bounded them: a client that opened
sockets and sent nothing, or that asked and never read its answer, held a thread each, for ever. These checks run the
hub's HubServer with its handler (test_ui_api.SourceHandler, so that a request can name its machine) in this process,
open real sockets on 127.0.0.1 only, and close each one before the server closes."""

import contextlib
import gc
import hashlib
import http.client
import io
import json
import math
import os
import resource
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
import uuid
from unittest.mock import patch

import hub
from leftovers import scratch_home
from test_ui_api import OwnerAPI, SourceHandler

FILES = 1024        # open files of this process: 250 sockets of the clients, as many of the hub's, and its own
OWNER = {"Content-Type": "application/json", "X-Fleet-Client": "founderizer-swift/1/test"}
MANAGER = "127.0.0.2"                   # the manager's machine in OwnerAPI's team
KEY = "manager-key-" + "d" * 32
HALF_HEAD = b"GET /ui/state HTTP/1.1\r\nHost: 127.0.0.1\r\n"     # a head whose end never comes

# The program of a child process that opens connections to the hub's port: `silent` that send nothing, `half` that
# send HALF_HEAD, and `readers` that send `ask` with a receive window of a few KB and read nothing. It writes "open"
# once all are open, and holds them until its input ends: at the test's close of it, or at the end of the test's
# process, so it never outlives the test.
LOAD = r"""
import json, socket, sys
port, silent, half_head, half, ask, readers = json.loads(sys.argv[1])
held = []
for n in range(silent + half + readers):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if n >= silent + half:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    sock.settimeout(10)
    sock.connect(("127.0.0.1", port))
    if n >= silent:
        sock.sendall((half_head if n < silent + half else ask).encode())
    held.append(sock)
print("open", flush=True)
sys.stdin.read()
"""


def setUpModule():
    scratch_home()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and soft < FILES:     # macOS gives a program 256; LOAD's process takes it too
        wanted = FILES if hard == resource.RLIM_INFINITY else min(FILES, hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
        unittest.addModuleCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(Connections(name) for name in Connections.__dict__ if name.startswith("test_"))


class Small(hub.HubServer):
    """The hub's server with fewer places, so that a test fills them with a few hundred sockets."""
    conn_limit, long_limit = 64, 8


class Tiny(hub.HubServer):
    """The hub's server with 8 places, each of which a long wait can hold."""
    conn_limit, long_limit = 8, 8


class Uploads(hub.HubServer):
    """The hub's server with 16 places, 4 of which the bodies of files that still come can hold."""
    conn_limit, long_limit, upload_limit = 16, 8, 4


class Ends:
    """A child process of a test (LOAD), which ends when the test closes it: its input ends."""

    def __init__(self, child):
        self.child = child

    def close(self):
        self.child.stdin.close()
        try:
            self.child.wait(10)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()
        self.child.stdout.close()


def p99(times):
    """The 99th percentile of these times (the nearest rank): of 100, the second slowest."""
    return sorted(times)[math.ceil(len(times) * 0.99) - 1]


class Connections(OwnerAPI):
    def setUp(self):
        super().setUp()
        self.raws = []
        # The hub's code is a checkout of its own, whose HEAD hub.head_commit reads with no process. Here it is not:
        # this repository's worktrees have a .git file, and the test server's copy has no .git, so each GET /ui/state
        # ran git for the knowledge catalog (knowledge_entries), 11 of its 13 ms on the owner's Mac. A checkout of the
        # test's own gives the calls that it times the hub's own cost.
        kit = os.path.join(self.tmp.name, "kit")
        for args in (("init", "-q", kit), ("-C", kit, "commit", "-q", "--allow-empty", "-m", "The hub's code")):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                           check=True, capture_output=True)
        kept = patch.dict(hub.CFG, {"artifact_repo": kit})
        kept.start()
        self.addCleanup(kept.stop)
        self.addCleanup(sys.setswitchinterval, sys.getswitchinterval())
        sys.setswitchinterval(hub.SWITCH_INTERVAL)      # as the hub's main() sets it for each of its threads
        self.serve(hub.HubServer)

    def serve(self, kind):
        """The hub's own server of this kind in place of the one that serves now."""
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.server = kind(("127.0.0.1", 0), SourceHandler)
        self.server.socket.settimeout(1)      # as in OwnerAPI.setUp
        self.server.busy, self.server.idle = 0, threading.Condition()      # OwnerAPI.tearDown waits for its requests
        self.accepts()
        self.base = "http://127.0.0.1:" + str(self.server.server_port)

    def accepts(self):
        """The server's loop of accepts, in a thread of its own."""
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def tearDown(self):
        try:
            hub.changed()               # each long wait answers now (long_wait)
            for raw in self.raws:       # before the server closes, which waits for the thread of each connection
                raw.close()
            self.assertTrue(self.until(lambda: not self.held(), 30), "a connection of the hub did not end")
        finally:                        # the server, its thread and the database end also when that check fails
            super().tearDown()

    # ---- the helpers of these checks

    def raw(self, data=b"", small=False, held=False):
        """A connection that sends `data` and then nothing. small: its client takes almost nothing of an answer (a
        receive window of a few KB, never read), so the hub's writes to it stall. held: it returns once the hub's
        thread for it began (Handler.setup), so that connections that a test opens one after the other became quiet
        in that order."""
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.raws.append(raw)
        if small:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        raw.settimeout(10)
        raw.connect(("127.0.0.1", self.server.server_port))
        if data:
            raw.sendall(data)
        if held:
            self.assertTrue(self.until(lambda: self.handler_of(raw), step=0.001))
        return raw

    def handler_of(self, raw):
        """The hub's handler of the connection of this client socket, or None."""
        port = raw.getsockname()[1]
        return next((h for h in self.held() if h.client_address[1] == port), None)

    @staticmethod
    def ended(raw):
        """True when the hub ended this connection, False while it is open."""
        raw.setblocking(False)
        try:
            return raw.recv(1) == b""
        except BlockingIOError:
            return False
        except ConnectionResetError:
            return True
        finally:
            raw.settimeout(10)

    def held(self):
        """The handlers of this server's open connections."""
        with hub.CALLS:
            return [h for h in hub.CONNECTIONS if h.server is self.server]

    @staticmethod
    def until(check, most=10, step=0.01):
        ends = time.monotonic() + most
        while True:
            value = check()
            if value or time.monotonic() > ends:
                return value
            time.sleep(step)

    def large_asks(self):
        """Sixteen requests in a row for an answer of 1 MiB: a client that sends them and reads none holds a thread
        that waits to write, once the socket's buffers are full (a few MiB)."""
        data = b"0123456789abcdef" * 65536
        sha = hashlib.sha256(data).hexdigest()
        with open(f"{hub.attachment_dir()}/{hub.attachment_disk_name(sha, 'text/plain')}", "wb") as f:
            f.write(data)
        file = hub.ins("INSERT INTO attachments(request_id,name,mime,size,sha256,created,client) "
                       "VALUES(?,?,?,?,?,?,?)", (str(uuid.uuid4()), "notes.txt", "text/plain", len(data), sha,
                                                 hub.now(), OWNER["X-Fleet-Client"]))
        return (f"GET /ui/attachments/{file}?db=test-generation HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.server.server_port}\r\nX-Fleet-Client: {OWNER['X-Fleet-Client']}\r\n\r\n"
                ).encode() * 16

    def stalled_readers(self, count):
        """`count` connections of this process that send large_asks and read nothing."""
        ask, before = self.large_asks(), self.writing()
        readers = [self.raw(ask, small=True) for _ in range(count)]
        self.assertTrue(self.until(lambda: self.writing() >= before + count), "the readers' answers did not stall")
        return readers

    def load(self, silent, half, readers):
        """`silent` connections that send nothing, `half` that send half a head, and `readers` that send large_asks
        and read nothing, from a child process (LOAD), as a client's come from a program of its own: this process
        runs only the hub and the calls that a test times. They stay open until the test's end."""
        child = subprocess.Popen([sys.executable, "-I", "-c", LOAD, json.dumps([
            self.server.server_port, silent, HALF_HEAD.decode(), half, self.large_asks().decode(), readers])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.raws.append(Ends(child))
        self.assertEqual(child.stdout.readline(), "open\n")

    def writing(self):
        return sum(h.conn_state == "busy" for h in self.held())

    def standing_token(self):
        """A credential of the manager's standing session, for its MCP route."""
        sha = hashlib.sha256(KEY.encode()).hexdigest()
        code, data = self.request("/ui/team/agents/manager/key",
                                  {"request_id": str(uuid.uuid4()), "db": "test-generation", "sha256": sha})
        self.assertEqual(code, 200, data)
        code, data = self.request("/helper/session/manager", {"generation": "test-generation", "kind": "standing"},
                                  dict(OWNER, Authorization="Bearer " + KEY), source=MANAGER)
        self.assertEqual(code, 200, data)
        return data["token"]

    def kept_calls(self, token, count=100):
        """The times of `count` quick calls of each route, by route: GET /ui/state, and as many MCP calls of the
        manager's standing session (tools/list), the two in turn, each route on one connection that its client keeps,
        as the apps and the agents' MCP clients keep theirs. The two connections open here, under the load that holds
        then; three calls of each and a collection of the garbage go before the times."""
        clients = {route: http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
                   for route in ("state", "mcp")}
        times = {"state": [], "mcp": []}
        try:
            for n in range(-6, 2 * count):
                if n == 0:
                    gc.collect()
                route = ("state", "mcp")[n % 2]
                begun = time.perf_counter()
                if route == "mcp":
                    clients[route].request("POST", "/mcp/manager", json.dumps(
                        {"jsonrpc": "2.0", "id": n, "method": "tools/list"}),
                        dict(OWNER, Authorization="Bearer " + token, **{"X-Test-Source": MANAGER}))
                else:
                    clients[route].request("GET", "/ui/state", headers=OWNER)
                answer = clients[route].getresponse()
                data = answer.read()
                if n >= 0:
                    times[route].append(time.perf_counter() - begun)
                self.assertEqual(answer.status, 200, data[:300])
                if route == "mcp":
                    self.assertIn("tools", json.loads(data).get("result", {}), data[:300])
        finally:
            for client in clients.values():
                client.close()
        return times

    def new_calls(self, count):
        """The times of `count` calls of GET /ui/state, each on a new connection."""
        times = []
        for _ in range(count):
            begun = time.perf_counter()
            code, data = self.request("/ui/state", headers=OWNER)
            times.append(time.perf_counter() - begun)
            self.assertEqual(code, 200, data)
        return times

    def long_wait(self, wait=hub.WAIT_MAX):
        """A connection with a GET /ui/wait that waits `wait` seconds for news, whose answer it never reads. tearDown
        ends each one at once (hub.changed)."""
        return self.raw(f"GET /ui/wait?db=test-generation&since={hub.change_token()}&wait={wait} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{self.server.server_port}\r\nX-Fleet-Client: {OWNER['X-Fleet-Client']}"
                        "\r\n\r\n".encode())

    # ---- the checks

    def test_a_connection_sends_with_no_delay_and_one_whose_head_stalls_ends(self):
        """Each answer leaves at once: the hub's sockets have TCP_NODELAY, so Nagle's rule holds no last small packet
        of an answer for a round trip. A client that opens a connection and sends nothing, or half a head, holds no
        thread longer than Handler.timeout, the plan's 20 seconds at most (the test makes it 0.5 s): before, such a
        socket held its thread for ever."""
        self.assertTrue(0 < hub.Handler.timeout <= 20)
        with patch.object(hub.Handler, "timeout", 0.5):
            silent, half = self.raw(), self.raw(HALF_HEAD)
            handlers = self.until(lambda: len(self.held()) == 2 and self.held())
            self.assertEqual(len(handlers or ()), 2)
            for handler in handlers:
                self.assertTrue(handler.connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))
            begun = time.monotonic()
            self.assertEqual((silent.recv(1), half.recv(1)), (b"", b""))        # the hub ended both, with no answer
            self.assertLess(time.monotonic() - begun, 5)
            self.assertTrue(self.until(lambda: not self.held()))

    def test_a_kept_connection_waits_for_its_next_request_the_time_of_a_head_and_then_ends(self):
        """A kept connection that sends no next request, or only a part of its line, holds no thread longer than
        Handler.timeout either, the plan's time for a head and for the wait between two requests (the test makes it
        0.5 s): before item R11 it held its thread for ever. A next request within that time goes on the same
        connection."""
        with patch.object(hub.Handler, "timeout", 0.5):
            for rest in (b"", b"GET /ui/sta"):
                kept = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
                self.addCleanup(kept.close)
                first = None
                for _ in range(2):
                    kept.request("GET", "/ui/state", headers=OWNER)
                    answer = kept.getresponse()
                    answer.read()
                    self.assertEqual(answer.status, 200)
                    first = first or kept.sock
                    self.assertIs(kept.sock, first)     # the same connection
                    time.sleep(0.1)
                kept.sock.sendall(rest)
                begun = time.monotonic()
                self.assertEqual(kept.sock.recv(1), b"", rest)      # the hub ended it, with no answer
                self.assertLess(time.monotonic() - begun, 5, rest)
            self.assertTrue(self.until(lambda: not self.held()))

    def test_200_silent_connections_and_50_stalled_readers_leave_quick_calls_quick(self):
        """100 connections that send nothing, 100 that send half a head, and 50 that ask for large answers and read
        none, all open at once from another process: GET /ui/state and an MCP call, each on the connection that its
        client keeps, still answer with a p99 under 50 ms each, and the hub holds one thread for each connection,
        within its places (CONN_MOST). The same calls with no load come first: a failure gives both times."""
        token = self.standing_token()
        threads = threading.active_count()
        alone = self.kept_calls(token)
        with patch.object(hub.Handler, "timeout", 60):  # no connection of the load ends by its own time meanwhile
            self.load(silent=100, half=100, readers=50)
            self.assertTrue(self.until(lambda: len(self.held()) >= 250 and self.writing() >= 50),
                            "the load did not begin")
            loaded = self.kept_calls(token)
            self.assertGreaterEqual(len(self.held()), 250)      # the whole load stayed open while the calls ran
            self.assertLessEqual(len(self.held()), self.server.conn_limit)
            self.assertLessEqual(threading.active_count(), threads + 250 + 4)
        for route, times in loaded.items():
            self.assertEqual(len(times), 100, route)
            self.assertLess(p99(times), 0.05, f"{route}: p99 {p99(times) * 1000:.1f} ms with the load, "
                                              f"{p99(alone[route]) * 1000:.1f} ms with none")

    def test_with_every_place_taken_the_quietest_connection_ends_and_long_waits_keep_their_share(self):
        """A server of 64 places and 8 long waits: 4 half heads, 200 silent connections, 50 stalled readers and 8 long
        waits never hold more threads than places, and each new one takes the place of a silent connection, the one
        quiet the longest (HubServer.conn_admitted): the half heads, older but sending, keep theirs while a silent one
        is left, and a connection whose request runs is never ended for another. A ninth long wait gets 503 at once (a
        helper asks again after a pause), so long waits never take the places of quick calls, which still answer at
        once, and the hub's output says that it is full. Each connection here lasts 20 seconds at least
        (Handler.timeout, WAIT_MAX), and the steps take a few."""
        self.serve(Small)
        threads = threading.active_count()
        heads = [self.raw(HALF_HEAD) for _ in range(4)]
        self.assertTrue(self.until(lambda: sum(h.conn_state == "head" for h in self.held()) == 4))
        silent = [self.raw(held=True) for _ in range(200)]
        self.stalled_readers(50)
        for _ in range(8):
            self.long_wait()
        self.assertTrue(self.until(lambda: self.writing() >= 58), "the long waits did not begin")
        # 64 places: 4 half heads, 58 requests that run, and the two newest silent connections
        self.assertTrue(self.until(lambda: all(self.ended(raw) for raw in silent[:198])), "an old one kept its place")
        self.assertEqual([self.ended(raw) for raw in heads + silent[198:]], [False] * 6)
        begun, said = time.monotonic(), io.StringIO()
        with contextlib.redirect_stdout(said):
            code, data = self.request(f"/ui/wait?db=test-generation&since={hub.change_token()}&wait=5", headers=OWNER)
        self.assertEqual((code, data), (503, hub.BUSY_SAID))
        self.assertLess(time.monotonic() - begun, 1)
        self.assertIn("The hub is full: a long wait got 503", said.getvalue())
        times = self.new_calls(20)
        # The middle of the 20 under 50 ms, and the slowest under 0.5 s: with no place given up, a new call waits out a
        # connection's 20 s (Handler.timeout). A test server's shared sandbox can lose one tick of some 60 ms to a call.
        middle = sorted(times)[len(times) // 2]
        self.assertLess(middle, 0.05, f"middle {middle * 1000:.1f} ms, slowest {max(times) * 1000:.1f} ms")
        self.assertLess(max(times), 0.5, f"slowest {max(times) * 1000:.1f} ms")
        self.assertLessEqual(threading.active_count(), threads + Small.conn_limit + 4)
        self.assertTrue(self.until(lambda: self.writing() == 58), "a reader or a long wait ended")

    def test_a_connection_whose_client_still_sends_ends_after_a_silent_one(self):
        """With each place taken, a new connection ends a silent one, and not one whose client sends a request: a part
        of its line, which http.server reads in one call, also when the silent one came after it; and of two heads that
        still come, the one whose client sent its last byte the longest ago. Before, a line that had not come whole
        counted as no request at all, and a head as quiet as its first line: a client that sent slowly lost its
        connection before one that sent nothing (Handler.heard). The same for a kept connection whose next line began
        in the read that took the end of its request before: that line waits in rfile's buffer, and no read of the
        socket hears it (Handler.next_request_came)."""
        self.serve(Tiny)
        for _ in range(Tiny.conn_limit - 2):
            self.long_wait()
        self.assertTrue(self.until(lambda: self.writing() == Tiny.conn_limit - 2), "the long waits did not begin")
        pipelined = f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{self.server.server_port}\r\n\r\nGET /ui/sta".encode()
        for first, other, more in ((b"GET /ui/sta", b"", b""), (pipelined, b"", b""),
                                   (HALF_HEAD, HALF_HEAD, b"Accept: */*\r\n")):
            older = self.raw(first, held=True)
            if first == pipelined:      # its first answer came, and its connection waits for the rest of its line
                answer = http.client.HTTPResponse(older)
                answer.begin()
                answer.read()
                answer.close()
                self.assertEqual(answer.status, 200)
                self.assertTrue(self.until(lambda: self.handler_of(older).conn_state == "idle"))
            self.assertTrue(self.until(lambda: self.handler_of(older).asking), f"the hub did not see {first}")
            newer = self.raw(other, held=True)
            if more:                    # the older head goes on after the newer one went silent
                self.assertTrue(self.until(lambda: self.handler_of(newer).conn_state == "head"))
                older.sendall(more)
                self.assertTrue(self.until(
                    lambda: self.handler_of(older).quiet_since > self.handler_of(newer).quiet_since),
                    f"the hub did not see {more}")
            new = self.raw(held=True)
            self.assertEqual((self.until(lambda: self.ended(newer)), self.ended(older)), (True, False), first)
            for raw in (older, new):
                raw.close()
            self.assertTrue(self.until(lambda: len(self.held()) == Tiny.conn_limit - 2))

    def test_with_every_place_busy_a_new_connection_gets_a_whole_503_at_once(self):
        """When a request that runs holds each place, a new connection ends no one of them: it gets 503 at once, whole
        (its client reads the error and asks again after Retry-After), and the hub's output says that it is full. Its
        client sent its request before the hub took the connection here, as one does on a loaded hub: the hub reads
        those bytes before it closes, so the end of the connection follows the answer, and no reset, which can take the
        answer from its client before the client reads it (RFC 9112, 9.6). The answer has the hub's words
        ({"error"}), which the apps show, but for a request that can be a HEAD, whose answer has none (RFC 9112, 6.3):
        a HEAD's first bytes, or none yet, since the hub reads no request here and only peeks at what came."""
        self.serve(Tiny)
        for _ in range(Tiny.conn_limit):
            self.long_wait()
        self.assertTrue(self.until(lambda: self.writing() == Tiny.conn_limit), "the long waits did not begin")
        said = io.StringIO()
        for sent, words in ((b"HEAD /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", b""),
                            (b"GET /ui/health?db=test-generation HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", hub.BUSY_TEXT),
                            (b"HE", b""), (b"", b"")):
            self.server.shutdown()      # no accept for a moment: the new connection waits in the queue, with its bytes
            self.thread.join()
            full = self.raw(sent)
            begun, data = time.monotonic(), b""
            with contextlib.redirect_stdout(said):
                self.accepts()
                while part := full.recv(4096):
                    data += part
            head, _, body = data.partition(b"\r\n\r\n")
            self.assertEqual((head.split(b"\r\n")[0], body), (b"HTTP/1.1 503 Service Unavailable", words), sent)
            self.assertIn(b"\r\nContent-Length: %d\r\n" % len(words), head + b"\r\n")
            self.assertIn(b"\r\nRetry-After: 2", head)
            if words:
                self.assertEqual(json.loads(body), hub.BUSY_SAID)
            self.assertLess(time.monotonic() - begun, 1, sent)
            time.sleep(0.2)             # a reset that follows the end of the connection comes within this
            self.assertEqual(full.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), 0, sent)
        self.assertIn("The hub is full: a new connection got 503", said.getvalue())
        self.assertEqual(self.writing(), Tiny.conn_limit)

    def test_a_long_wait_that_finds_no_place_gets_its_whole_503_also_after_a_body(self):
        """A POST /hook/permission (a helper's ask, which holds a long wait) that finds each place of the long waits
        taken gets 503 at once, before the hub reads its body. The hub then ends the connection as a full hub's 503
        ends it (refused_end): its client reads the whole answer and the end of the connection, and no reset, which a
        close with the body's bytes unread sent, and which can take the answer from its client before the client reads
        it (RFC 9112, 9.6). The body here is larger than what the head's read takes with it."""
        self.serve(Small)
        for _ in range(Small.long_limit):
            self.long_wait()
        self.assertTrue(self.until(lambda: self.writing() == Small.long_limit), "the long waits did not begin")
        body = json.dumps({"tool_name": "Bash", "tool_input": {"command": "x" * 32768}}).encode()
        self.server.shutdown()          # no accept for a moment: the request waits in the queue, with its whole body
        self.thread.join()
        ask = self.raw(b"POST /hook/permission/manager/1 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                       b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        said, data = io.StringIO(), b""
        with contextlib.redirect_stdout(said):
            self.accepts()
            while part := ask.recv(4096):
                data += part
        head, _, answer = data.partition(b"\r\n\r\n")
        self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.1 503 Service Unavailable")
        self.assertIn(b"\r\nRetry-After: 2", head)
        self.assertEqual(json.loads(answer), hub.BUSY_SAID)
        time.sleep(0.2)                 # a reset that follows the end of the connection comes within this
        self.assertEqual(ask.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), 0)
        self.assertIn("The hub is full: a long wait got 503", said.getvalue())

    def test_a_body_comes_whole_in_its_time_and_a_files_in_a_longer_one_after_its_head_passed(self):
        """A client that sent its body a byte now and then held its place, busy, for as long as it went on, and no new
        connection ends a busy one: a few hundred such clients took each place, and each new call got 503. A body that
        is no file's bytes (an MCP call here) now comes whole within BODY_MOST seconds (the test makes it 0.5 s), and a
        file's within that time and one second more for each UPLOAD_RATE bytes (here 2 s more for its 1000 bytes), or
        the hub ends its connection. Before, a file's body had no time of its own but a read's (BODY_IDLE). And a
        request that its head refuses gets that answer at once, before any byte of its body, so that it never waits
        for one: a Host of another name, and a file whose route refuses its sender by what the head carries (the
        owner's attachment from another address, the bridge's file from another machine, an agent's outputs from
        another one, a Google or attach_file line that is not open, also in an escaped path); before, each of them
        waited for its whole body, a file's for as long as it came."""
        port = self.server.server_port
        with patch.object(hub, "BODY_MOST", 0.5), patch.object(hub, "UPLOAD_RATE", 500):
            for path, most in (("/mcp/manager", 0.5), ("/ui/attachments?db=test-generation", 2.5)):
                raw = self.raw(f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
                               f"X-Fleet-Client: {OWNER['X-Fleet-Client']}\r\nContent-Length: 1000\r\n\r\n{{".encode())
                begun, ended = time.monotonic(), False
                while not ended and time.monotonic() - begun < most + 5:
                    time.sleep(0.05)
                    with contextlib.suppress(OSError):
                        raw.sendall(b" ")       # a byte now and then: never BODY_IDLE of silence
                    ended = self.ended(raw)
                took = time.monotonic() - begun
                self.assertTrue(ended, path)
                self.assertTrue(most - 0.3 < took < most + 3, f"{path}: ended after {took:.2f} s")
                raw.close()
            for path, host, source, status in (
                    ("/mcp/manager", "rebind-test.example", "", 421),
                    ("/ui/attachments?db=test-generation", "127.0.0.1", "127.0.0.9", 403),
                    ("/bridge/files?account=a&chat=c&item=i", "127.0.0.1", "", 403),
                    ("/helper/outputs/manager", "127.0.0.1", "", 403),
                    ("/helper/outputs/nobody", "127.0.0.1", "", 404),
                    ("/google/file/no-such-link", "127.0.0.1", "", 404),
                    ("/attachment/file/no-such-line", "127.0.0.1", "", 404),
                    ("/%61ttachment/file/no-such-line", "127.0.0.1", "", 404)):
                raw = self.raw(f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nX-Test-Source: {source or '127.0.0.1'}"
                               f"\r\nX-Fleet-Client: {OWNER['X-Fleet-Client']}\r\nContent-Length: 1000\r\n\r\n".encode())
                raw.settimeout(2)       # the body's time is 120 s, and the 1000 bytes never come
                answer = http.client.HTTPResponse(raw)
                answer.begin()
                answer.read()
                self.assertEqual(answer.status, status, path)
                raw.close()

    def test_a_fault_in_a_check_before_the_body_ends_the_connection_and_no_byte_of_the_body_runs(self):
        """The second reader's finding 2 of round 5 (1 December 2026): the checks of a POST's head run before its body
        is read, and some of them write to the database (the log of a refused Host, a device's last contact, the
        bridge's). When such a write failed (a full disk, a locked database), the 500 went on a kept connection with
        the body still unread, and the hub read the body's bytes as the next request: a request that a stranger put in
        a body ran with its own Host, past the check that had refused the first one. Now the connection ends after the
        500, which says Connection: close, for a check that refuses (a Host of another name, whose log fails) and for
        one that passes (the owner's attachment, whose record of the owner's presence fails here), and no request of
        the body runs: no answer of it comes, and its file is not kept."""
        port = self.server.server_port
        inner = (f"POST /ui/attachments?db=test-generation HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                 f"Content-Type: text/plain\r\nX-Fleet-Client: {OWNER['X-Fleet-Client']}\r\n"
                 "X-Fleet-Name: smuggled.txt\r\nX-Fleet-Request-Id: {}\r\nContent-Length: 6\r\n\r\nnotes\n")
        logged = hub.log

        def log(agent, what):
            if what.startswith("REFUSED a request from"):
                raise sqlite3.OperationalError("database is locked")
            return logged(agent, what)

        def present(*_):
            raise sqlite3.OperationalError("database is locked")

        for case, host, extra, fault in (
                ("a check that refuses", f"rebind-{uuid.uuid4().hex[:8]}.example", "", patch.object(hub, "log", log)),
                ("a check that passes", "127.0.0.1", f"{hub.PRESENCE_HEADER}: 1\r\n",
                 patch.object(hub, "owner_seen_present", present))):
            body = inner.format(uuid.uuid4()).encode()
            raw = self.raw()
            with fault, contextlib.redirect_stderr(io.StringIO()):
                raw.sendall(f"POST /ui/attachments?db=test-generation HTTP/1.1\r\nHost: {host}:{port}\r\n"
                            f"Content-Type: text/plain\r\nX-Fleet-Client: {OWNER['X-Fleet-Client']}\r\n"
                            f"X-Fleet-Name: outer.txt\r\nX-Fleet-Request-Id: {uuid.uuid4()}\r\n{extra}"
                            f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                raw.settimeout(3)       # a request of the body that runs answers within this, and its connection stays
                data, ended = b"", False
                try:
                    while part := raw.recv(65536):
                        data += part
                    ended = True
                except ConnectionResetError:
                    ended = True
                except OSError:         # no end in that time: the connection stayed open
                    pass
            head, _, rest = data.partition(b"\r\n\r\n")
            self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.1 500 Internal Server Error", (case, data[:300]))
            self.assertIn(b"\r\nConnection: close", head, case)
            self.assertEqual(data.count(b"HTTP/1.1 "), 1, (case, data[:600]))       # one answer alone
            self.assertTrue(ended, f"{case}: the connection stayed open")
            self.assertIsNone(hub.q1("SELECT id FROM attachments WHERE name='smuggled.txt'"), case)
            self.assertEqual(json.loads(rest), {"error": "Founderizer error"}, case)
            raw.close()

    def test_file_bodies_that_trickle_hold_only_their_share_of_the_places(self):
        """The second reader's case of 1 December 2026: clients that send a file's body a byte now and then held a place
        each, busy, for as long as they went on, and no new connection ends a busy one. As many of them as places took
        each one, and each new call got the full hub's 503: GET /ui/health and the agents' MCP calls too. Now the bodies
        of files that still come hold `upload_limit` places at most: one more gets 503 at once, whole, with the hub's
        words, and its connection ends. So twice as many as the places leave GET /ui/health and an MCP call their 200,
        and once those bodies end, a file comes whole again: each place of an upload comes back."""
        token = self.standing_token()
        self.serve(Uploads)
        port, said, trickles = self.server.server_port, io.StringIO(), []
        head = (f"POST /ui/attachments?db=test-generation HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Content-Type: text/plain\r\nX-Fleet-Client: {OWNER['X-Fleet-Client']}\r\nX-Fleet-Name: notes.txt\r\n"
                "X-Fleet-Request-Id: {}\r\nContent-Length: {}\r\n\r\n")
        with contextlib.redirect_stdout(said):
            for n in range(2 * Uploads.conn_limit):
                raw = self.raw(head.format(uuid.uuid4(), 1000000).encode() + b"notes")
                if n < Uploads.upload_limit:
                    trickles.append(raw)
                    self.assertTrue(self.until(lambda: self.writing() == n + 1), f"upload {n} did not begin")
                    continue
                answer = http.client.HTTPResponse(raw)
                answer.begin()
                self.assertEqual((answer.status, answer.getheader("Retry-After"), json.loads(answer.read())),
                                 (503, "2", hub.BUSY_SAID), n)
                self.assertEqual(raw.recv(1), b"", n)       # its connection ended
            for raw in trickles:
                raw.sendall(b" notes")                      # still sending
            self.assertTrue(self.until(lambda: len(self.held()) == Uploads.upload_limit), "a refused upload stayed")
            code, data = self.request("/ui/health?db=test-generation", headers=OWNER)
            self.assertEqual(code, 200, data)
            code, data = self.request("/mcp/manager", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                                      dict(OWNER, Authorization="Bearer " + token), source=MANAGER)
            self.assertEqual(code, 200, data)
            self.assertIn("tools", data.get("result", {}), data)
        self.assertIn("The hub is full: an upload got 503", said.getvalue())
        self.assertNotIn("a new connection got 503", said.getvalue())
        for raw in trickles:
            raw.close()
        self.assertTrue(self.until(lambda: not self.held()), "an upload did not end")
        self.assertEqual(self.server.upload_slots._value, Uploads.upload_limit)      # each place came back
        for _ in range(Uploads.upload_limit + 1):
            raw = self.raw(head.format(uuid.uuid4(), 6).encode() + b"notes\n")
            answer = http.client.HTTPResponse(raw)
            answer.begin()
            self.assertEqual((answer.status, json.loads(answer.read())["name"]), (200, "notes.txt"))
            raw.close()

    def test_an_interrupt_at_any_step_of_an_accept_gives_its_place_and_its_count_back_once(self):
        """An interrupt (SIGINT on a hub started by hand) can come at each step of HubServer.process_request: in the
        store of the connection's place, after its count among the fresh connections began, or in Thread.start's wait,
        before its thread began or after. Its place (its entry in `places`) and that count (its socket in CALLS_FRESH)
        then come back once, from its own thread or from the accepting one, and only a thread that took the place
        serves the connection. Before, a place whose store raised stayed taken for ever, a count that began before the
        record of it stayed above none, and when both threads gave a place back, the second release raised
        ValueError."""
        start, faults, served = threading.Thread.start, [], []

        class Serves(SourceHandler):
            def setup(self):
                served.append(self)
                super().setup()

        class Unstored(dict):           # the store of the connection's place raises before it stores
            def __setitem__(self, key, value):
                raise KeyboardInterrupt

        class Counted(set):             # the count began, and then the interrupt came
            def add(self, item):
                super().add(item)
                raise KeyboardInterrupt

        for step, serves in (("store", 0), ("count", 0), ("thread began", 1), ("thread did not begin", 0)):
            threads, fresh = [], Counted() if step == "count" else hub.CALLS_FRESH
            served.clear()

            def interrupted(thread):
                threads.append(thread)
                if step == "thread began":      # its thread began, and here it also ended
                    start(thread)
                    thread.join()
                raise KeyboardInterrupt

            server = Tiny(("127.0.0.1", 0), Serves)
            self.addCleanup(server.server_close)
            server.busy, server.idle = 0, threading.Condition()
            if step == "store":
                server.places = Unstored()
            before = set(fresh)
            client = socket.create_connection(server.server_address, timeout=10)
            request, address = server.get_request()
            client.close()
            with patch.object(threading, "excepthook", faults.append), patch.object(hub, "CALLS_FRESH", fresh):
                with patch.object(threading.Thread, "start", interrupted), self.assertRaises(KeyboardInterrupt):
                    server.process_request(request, address)
                if step == "thread did not begin":      # it begins after the accepting thread gave its place back
                    start(threads[0])
                    threads[0].join()
            request.close()
            self.assertEqual((dict(server.places), fresh, len(served)), ({}, before, serves), step)
        self.assertEqual(faults, [])

    def test_a_long_wait_runs_its_whole_time_past_the_socket_time(self):
        """A long wait reads nothing from its socket while it waits, so Handler.timeout never cuts it: GET /ui/wait
        and GET /events/<agent> with a wait of three times that time answer 200 at the wait's end."""
        with patch.object(hub.Handler, "timeout", 0.3):
            begun = time.monotonic()
            code, data = self.request(f"/ui/wait?db=test-generation&since={hub.change_token()}&wait=1", headers=OWNER)
            self.assertEqual((code, data.get("token")), (200, hub.change_token()))
            self.assertGreaterEqual(time.monotonic() - begun, 0.9)
            begun = time.monotonic()
            code, data = self.request("/events/manager?after=0&wait=1", headers=OWNER, source=MANAGER)
            self.assertEqual((code, data.get("events")), (200, []), data)
            self.assertGreaterEqual(time.monotonic() - begun, 0.9)


if __name__ == "__main__":
    unittest.main()
