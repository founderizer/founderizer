"""gate.py, the program that faces the Internet for the remote MCP address, and `hubsetup.py connect on|off`, its root
step. The gate runs on a free port of 127.0.0.1 in front of a stand-in hub on a Unix socket in a temporary folder. No
Tailscale, no root, no systemd: the root step runs against a stand-in shell. Example names only.

python3 -m unittest -v test_connect_gate
"""

import ast
import hashlib
import http.server
import json
import os
from pathlib import Path
import select
import shlex
import subprocess
import shutil
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import gate
import hubsetup
from leftovers import ROOT

N = "hub-1.tail0000.ts.net"
HERE = Path(ROOT)
ROUTES = [("GET", "/.well-known/oauth-protected-resource"), ("GET", "/.well-known/oauth-protected-resource/mcp"),
          ("GET", "/.well-known/oauth-authorization-server"), ("GET", "/authorize?client_id=x&state=y"),
          ("POST", "/authorize"), ("POST", "/token"), ("POST", "/register"), ("POST", "/revoke"), ("GET", "/mcp"),
          ("POST", "/mcp"), ("DELETE", "/mcp")]


class StandInHub(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path):
        self.seen = []
        super().__init__(path, Seen)


class Seen(http.server.BaseHTTPRequestHandler):
    def handle_one(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(size) if size else b""
        self.server.seen.append({"method": self.command, "path": self.path, "headers": list(self.headers.items()),
                                 "body": body})
        out = json.dumps({"ok": True, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_DELETE = handle_one

    def address_string(self):
        return "hub.sock"

    def log_message(self, *args):
        pass


def ask(port, raw, wait=5):
    """The whole answer of the gate to raw bytes, read until it closes."""
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as s:
        try:
            s.sendall(raw)
        except OSError:
            pass
        out = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return out
                out += chunk
        except (ConnectionResetError, socket.timeout):
            return out


def status(answer):
    return int(answer.split(b" ", 2)[1]) if answer.startswith(b"HTTP/1.") else None


def request(method="GET", target="/mcp", host=N, headers=(), body=b"", length=True):
    lines = [f"{method} {target} HTTP/1.1"] + ([f"Host: {host}"] if host is not None else []) + list(headers)
    if body and length:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


class WithGate(unittest.TestCase):
    connections = 4
    gate_limits = {}            # a class's own limits beside the fixture's short times

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="gate-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.sock = os.path.join(self.dir, "hub.sock")
        self.hub = StandInHub(self.sock)
        # a short poll: the cleanup's shutdown() waits for the loop's next look, which was up to 0.5 s in each test
        threading.Thread(target=self.hub.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.hub.server_close)
        self.addCleanup(self.hub.shutdown)
        self.lines = []
        limits = {"head_time": 1, "body_time": 1, **self.gate_limits}
        self.gate = gate.Gate(N, socket_path=self.sock, port=0, connections=self.connections, hub_time=5,
                              log=self.lines.append, **limits)
        self.thread = threading.Thread(target=self.gate.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_gate)

    def stop_gate(self):
        """Linux keeps a thread that waits in accept() there when another one closes the socket: without the shutdown
        each test waited the join's whole 5 seconds."""
        try:
            self.gate.sock.shutdown(socket.SHUT_RDWR)
        except OSError:                 # macOS: a listener has no connection to end
            pass
        self.gate.close()
        self.thread.join(5)

    def send(self, raw, wait=5):
        return ask(self.gate.port, raw, wait)


class Forwarding(WithGate):
    gate_limits = {"head_time": 10, "body_time": 10}    # no test here is about time: a busy server's pause is no 408

    def test_each_route_is_forwarded(self):
        for method, target in ROUTES:
            body = b'{"jsonrpc": "2.0"}' if method == "POST" else b""
            got = self.send(request(method, target, body=body))
            self.assertEqual(status(got), 200, (method, target, got[:80]))
            seen = self.hub.seen[-1]
            self.assertEqual((seen["method"], seen["path"], seen["body"]), (method, target, body))
        self.assertEqual(len(self.hub.seen), len(ROUTES))
        self.assertIn(f"200 GET /mcp", self.lines)

    def test_other_paths_and_methods_reach_nothing(self):
        for method, target in (("GET", "/ui/state"), ("GET", "/"), ("GET", "/health"), ("POST", "/mcp/manager"),
                               ("GET", "/token"), ("GET", "/register"), ("PUT", "/mcp"), ("HEAD", "/mcp"),
                               ("OPTIONS", "/mcp"), ("PATCH", "/authorize"), ("GET", "/mcp/"), ("GET", "/MCP"),
                               ("GET", "/%6dcp"), ("GET", "/authorize/"), ("GET", "//mcp"), ("GET", "/./mcp"),
                               ("GET", "/.well-known/openid-configuration"), ("POST", "/ui/messages"),
                               ("GET", "/.well-known/oauth-authorization-server/mcp")):
            got = self.send(request(method, target))
            self.assertEqual(status(got), 404, (method, target))
        self.assertEqual(self.hub.seen, [])

    def test_only_the_listed_headers_reach_the_hub(self):
        sent = ["Authorization: Bearer abc", "Content-Type: application/json", "Accept: application/json",
                "Accept: text/event-stream", "Origin: https://example.com", "MCP-Protocol-Version: 2025-11-25",
                "Mcp-Session-Id: s-1", "Cookie: a=b", "X-Forwarded-For: 198.51.100.7, 203.0.113.9",
                "X-Forwarded-Host: example.com", "X-Forwarded-Proto: https", "Forwarded: for=10.0.0.1",
                "Tailscale-User-Login: someone@example.com", "Tailscale-Funnel-Request: ?1",
                "X-Gate-Version: 99", "X-Gate-Source: 10.0.0.1", "Connection: keep-alive, Authorization",
                "Keep-Alive: 5", "Proxy-Authorization: Basic eA==", "Upgrade: websocket", "Expect: 100-continue",
                "User-Agent: example", "X-Real-IP: 10.0.0.1", "Te: trailers"]
        self.assertEqual(status(self.send(request("POST", "/mcp", headers=sent, body=b"{}"))), 200)
        got = self.hub.seen[-1]["headers"]
        self.assertEqual(got, [("Host", N), ("Authorization", "Bearer abc"), ("Content-Type", "application/json"),
                               ("Accept", "application/json, text/event-stream"),
                               ("Origin", "https://example.com"), ("MCP-Protocol-Version", "2025-11-25"),
                               ("Mcp-Session-Id", "s-1"), ("X-Gate-Version", gate.VERSION),
                               ("X-Gate-Source", "203.0.113.9"), ("Content-Length", "2"), ("Connection", "close")])

    def test_the_source_is_the_last_forwarded_address_or_none(self):
        for xff, want in ((["X-Forwarded-For: 198.51.100.7"], "198.51.100.7"),
                          (["X-Forwarded-For: 10.0.0.1", "X-Forwarded-For: 2001:db8::1"], "2001:db8::1"),
                          (["X-Forwarded-For: 2001:db8::1%foo\x07bar"], None),
                          (["X-Forwarded-For: not-an-address"], None), (["X-Forwarded-For: "], None), ([], None)):
            self.send(request(headers=xff))
            got = dict(self.hub.seen[-1]["headers"]).get("X-Gate-Source")
            self.assertEqual(got, want, xff)

    def test_the_host(self):
        for host in (N, N + ":443", N.upper(), "Hub-1.Tail0000.TS.net:443"):
            self.assertEqual(status(self.send(request(host=host))), 200, host)
        for host in ("example.com", N + ":8765", N + ".", "hub-1", "", "x." + N, N + ":443:443", N + " x"):
            self.assertEqual(status(self.send(request(host=host))), 421, host)
        self.assertEqual(status(self.send(request(host=None))), 400)
        two = request(headers=["Host: example.com"])
        self.assertEqual(status(self.send(two)), 400)
        two = request(headers=[f"Host: {N}"])
        self.assertEqual(status(self.send(two)), 400)
        self.assertEqual(len(self.hub.seen), 4)

    def test_a_header_two_times_that_may_come_once(self):
        for name in ("Authorization", "Content-Type", "Origin", "MCP-Protocol-Version", "Mcp-Session-Id"):
            got = self.send(request(headers=[f"{name}: a", f"{name}: b"]))
            self.assertEqual(status(got), 400, name)
        self.assertEqual(self.hub.seen, [])

    def test_a_body_at_and_over_the_limits(self):
        self.assertEqual(status(self.send(request("POST", "/mcp", body=b"x" * 65536))), 200)
        self.assertEqual(len(self.hub.seen[-1]["body"]), 65536)
        self.assertEqual(status(self.send(request("POST", "/token", body=b"x" * 8192))), 200)
        self.assertEqual(status(self.send(request("POST", "/mcp", body=b"x" * 65537))), 413)
        self.assertEqual(status(self.send(request("POST", "/mcp", body=b"x" * (65 * 1024)))), 413)
        for path in ("/token", "/register", "/revoke", "/authorize"):
            self.assertEqual(status(self.send(request("POST", path, body=b"x" * 8193))), 413, path)
        # a length that announces too much is refused before the gate reads the body
        self.assertEqual(status(self.send(request("POST", "/mcp", headers=["Content-Length: 99999999"]))), 413)
        self.assertEqual(len(self.hub.seen), 2)

    def test_a_chunked_body_reaches_the_hub_with_its_length(self):
        chunked = request("POST", "/mcp", headers=["Transfer-Encoding: chunked"]) + \
            b"5;x=y\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: z\r\n\r\n"
        self.assertEqual(status(self.send(chunked)), 200)
        seen = self.hub.seen[-1]
        self.assertEqual(seen["body"], b"hello world")
        self.assertEqual(dict(seen["headers"])["Content-Length"], "11")
        self.assertNotIn("Transfer-Encoding", dict(seen["headers"]))
        big = request("POST", "/token", headers=["Transfer-Encoding: chunked"]) + b"2001\r\n" + b"x" * 8193 + \
            b"\r\n0\r\n\r\n"
        self.assertEqual(status(self.send(big)), 413)
        for bad in (request("POST", "/mcp", headers=["Transfer-Encoding: chunked", "Content-Length: 5"]) + b"hello",
                    request("POST", "/mcp", headers=["Transfer-Encoding: chunked"]) + b"zz\r\nhello\r\n0\r\n\r\n",
                    request("POST", "/mcp", headers=["Transfer-Encoding: chunked"]) + b"5\r\nhelloXX0\r\n\r\n",
                    request("POST", "/mcp", headers=["Content-Length: 5", "Content-Length: 5"]) + b"hello",
                    request("POST", "/mcp", headers=["Content-Length: +5"]) + b"hello",
                    request("POST", "/mcp", headers=["Content-Length: 5 5"]) + b"hello"):
            self.assertEqual(status(self.send(bad)), 400, bad[:120])
        self.assertEqual(status(self.send(request("POST", "/mcp", headers=["Transfer-Encoding: gzip"]))), 501)
        self.assertEqual(len(self.hub.seen), 1)

    def test_malformed_requests(self):
        for raw in (b"GET /mcp\r\nHost: x\r\n\r\n", b"get /mcp HTTP/1.1\r\n\r\n", b"GET mcp HTTP/1.1\r\n\r\n",
                    b"GET http://example.com/mcp HTTP/1.1\r\n\r\n", b"GET /mcp HTTP/2.0\r\n\r\n",
                    b"GET /m cp HTTP/1.1\r\n\r\n", b"GET /mcp HTTP/1.1\nHost: " + N.encode() + b"\n\n",
                    request(headers=[" folded: value"]), request(headers=["Bad Name: x"]),
                    request(headers=["Name : x"]), request(headers=["NoColon"]),
                    request(headers=["Authorization: a\rb"]), request(headers=["X-A: a\x00b"]),
                    request(headers=["Authorization: caf\xe9".encode("latin-1").decode("latin-1")]),
                    b"\r\n\r\n", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40 + b"\r\n\r\n"):
            got = self.send(raw)
            self.assertEqual(status(got), 400, raw[:80])
        self.assertEqual(self.hub.seen, [])

    def test_lines_and_headers_over_their_limits(self):
        self.assertEqual(status(self.send(request(target="/mcp?" + "a" * 4096))), 414)
        self.assertEqual(status(self.send(b"GET /mcp?" + b"a" * 9000)), 414)
        self.assertEqual(status(self.send(request(headers=["X-A: " + "a" * 4096]))), 431)
        self.assertEqual(status(self.send(request(headers=[f"X-{i}: " + "a" * 1000 for i in range(17)]))), 431)
        self.assertEqual(status(self.send(request(target="/mcp?" + "a" * 4000))), 200)
        self.assertEqual(len(self.hub.seen), 1)

    def test_a_hub_that_does_not_answer(self):
        self.hub.shutdown()
        self.hub.server_close()
        os.unlink(self.sock)
        self.assertEqual(status(self.send(request())), 502)


class BadClients(WithGate):
    connections = 3

    def test_a_request_that_stops_in_the_middle(self):
        for raw in (b"GET /mc", request("POST", "/mcp", headers=["Content-Length: 100"]) + b"x" * 10,
                    request("POST", "/mcp", headers=["Transfer-Encoding: chunked"]) + b"5\r\nhe"):
            with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as s:
                s.sendall(raw)
                s.shutdown(socket.SHUT_WR)            # the client stops: the gate reads its end
                s.recv(100)
        self.assertEqual(status(self.send(request())), 200)
        self.assertEqual(len(self.hub.seen), 1)

    def test_a_slow_request_gets_408_and_others_go_on(self):
        slow = socket.create_connection(("127.0.0.1", self.gate.port), timeout=5)
        self.addCleanup(slow.close)
        slow.sendall(b"POST /mcp HTTP/1.1\r\nHost: " + N.encode() + b"\r\nContent-Length: 10\r\n\r\nab")
        t0 = time.monotonic()
        self.assertEqual(status(self.send(request())), 200)            # while the slow one waits
        self.assertLess(time.monotonic() - t0, 0.9)
        got = slow.recv(1000)
        self.assertEqual(status(got), 408)
        self.assertLess(time.monotonic() - t0, 3)
        self.assertEqual(len(self.hub.seen), 1)

    def test_a_drip_feed_does_not_outlast_the_read_time(self):
        s = socket.create_connection(("127.0.0.1", self.gate.port), timeout=5)
        self.addCleanup(s.close)
        t0, got = time.monotonic(), b""
        for c in b"GET /mcp HTTP/1.1\r\nX-Slow: " + b"a" * 200:
            try:
                s.sendall(bytes([c]))
            except OSError:
                break
            if select.select([s], [], [], 0.05)[0]:
                got = s.recv(1000)
                break
        self.assertEqual(status(got), 408)
        self.assertLess(time.monotonic() - t0, 3)

    def test_more_connections_than_the_limit_get_503(self):
        idle = []
        for _ in range(3):
            c = socket.create_connection(("127.0.0.1", self.gate.port), timeout=5)
            self.addCleanup(c.close)
            idle.append(c)
        time.sleep(0.2)
        full = self.send(request())
        self.assertEqual(status(full), 503)
        self.assertIn(b"\r\nRetry-After: 2\r\n", full)        # a client that waits for its time comes back in time
        self.assertEqual(status(self.send(request())), 503)
        self.assertEqual(self.lines.count("all places are full: a connection got 503"), 1, self.lines)   # once a minute
        for c in idle:
            c.close()
        time.sleep(0.3)
        self.assertEqual(status(self.send(request())), 200)

    def test_a_client_that_leaves_before_the_answer(self):
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as s:
            s.sendall(request("POST", "/mcp", body=b"{}"))
        time.sleep(0.3)
        self.assertEqual(status(self.send(request())), 200)

    def test_a_flood_of_garbage_leaves_the_gate_serving(self):
        for raw in (os.urandom(5000), b"\x00" * 300, b"GET " + b"/" * 5000, b"\r\n" * 10):
            self.send(raw, wait=3)
        self.assertEqual(status(self.send(request())), 200)
        self.assertTrue(self.thread.is_alive())


class SlowAndManyClients(WithGate):
    """A client that trickles, and an address that opens many requests, keep their own places only (the supervisor's
    read of 25 November 2026, and Door's): Funnel sends a request's whole head at once, so a body that never comes ends
    after its own short time, a body's time grows only with the bytes that come, and one address (or IPv6 /64) holds
    at most its share of the places."""
    connections = 8
    gate_limits = {"body_time": 1.5, "body_rate": 2000, "per_source": 2}

    def open_request(self, came_from, size=3000):
        """A request whose head is in and whose body waits: it holds its place until its body's time ends."""
        c = socket.create_connection(("127.0.0.1", self.gate.port), timeout=5)
        self.addCleanup(c.close)
        c.sendall(request("POST", "/mcp", headers=[f"X-Forwarded-For: {came_from}", f"Content-Length: {size}"]))
        return c

    def wait_for(self, count):
        end = time.monotonic() + 6
        while sum(self.gate.sources.values()) != count and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(sum(self.gate.sources.values()), count, self.gate.sources)

    def test_a_body_that_never_comes_ends_at_the_body_time(self):
        """A head that names the largest body and sends none of it: a bug here lets it hold its place for the time of
        the whole body (2 + 64 KiB at the rate, the old 10 seconds), so a few addresses keep every place full."""
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=8) as c:
            t0 = time.monotonic()
            c.sendall(request("POST", "/mcp", headers=[f"Content-Length: {gate.MCP_BODY_MAX}"]))
            got = c.recv(1000)
            self.assertEqual(status(got), 408)
            self.assertGreater(time.monotonic() - t0, 1.2, "the body's time is its own, not what is left of the head's")
            self.assertLess(time.monotonic() - t0, 3)

    def test_a_body_at_the_rate_passes_and_a_slower_one_gets_408(self):
        """The bytes that came give a body more time: a bug here cuts a real client's body, or lets a body hold its
        place for the time of its whole size."""
        body = b"x" * 3000
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=8) as c:
            c.sendall(request("POST", "/mcp", headers=["Content-Length: 3000"]))
            time.sleep(1.0)                         # within the body's 1.5 s
            c.sendall(body[:2000])                  # 2000 bytes at 2000 a second: 1 s more, to 2.5 s
            time.sleep(1.0)
            c.sendall(body[2000:])                  # at 2 s: past the 1.5 s that a body has with no bytes
            self.assertEqual(status(c.recv(1000)), 200)
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=8) as c:
            t0 = time.monotonic()
            c.sendall(request("POST", "/mcp", body=body)[:-1000])
            got = c.recv(1000)
            self.assertEqual(status(got), 408)
            self.assertLess(time.monotonic() - t0, 4)
        self.assertEqual(len(self.hub.seen), 1)

    def test_one_address_holds_its_share_and_another_goes_on(self):
        """A bug here lets one address take all of the gate's places, or refuses a second address, or keeps a place
        counted after its request ended."""
        self.open_request("198.51.100.7")
        self.open_request("198.51.100.7")
        self.wait_for(2)
        refused = self.send(request(headers=["X-Forwarded-For: 198.51.100.7"]))
        self.assertEqual(status(refused), 503)
        self.assertIn(b"\r\nRetry-After: 2\r\n", refused)
        # It counts as soon as the head says where it is from: a wrong path from that address is refused as well.
        self.assertEqual(status(self.send(request(target="/nothing", headers=["X-Forwarded-For: 198.51.100.7"]))), 503)
        # Only the last address counts, as Funnel sets it.
        self.assertEqual(status(self.send(request(headers=["X-Forwarded-For: 203.0.113.1, 198.51.100.7"]))), 503)
        self.assertEqual(status(self.send(request(headers=["X-Forwarded-For: 198.51.100.7, 203.0.113.1"]))), 200)
        self.assertEqual(status(self.send(request(headers=["X-Forwarded-For: 203.0.113.9"]))), 200)
        self.wait_for(0)                            # the two bodies' times ended them
        self.assertEqual(self.gate.sources, {})
        self.assertEqual(status(self.send(request(headers=["X-Forwarded-For: 198.51.100.7"]))), 200)
        self.assertIn("503 GET /mcp", self.lines)

    def test_trailers_end_at_the_bodys_cap_and_at_their_own_size(self):
        """Trailers that come a little at a time give the body time, but never past its size's cap: a bug here lets a
        chunked body hold its place for as long as it trickles, so a few addresses keep the gate full at a few requests
        a minute. Trailers are dropped, and they are no larger than headers."""
        head = b"POST /register HTTP/1.1\r\nHost: " + N.encode() + b"\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=10) as c:
            t0, got = time.monotonic(), b""
            c.sendall(head)
            while time.monotonic() - t0 < 9:                   # 100 bytes each 0.05 s: the rate, 2000 a second
                try:
                    c.sendall(b"X-T: " + b"a" * 93 + b"\r\n")
                except OSError:
                    break
                if select.select([c], [], [], 0.05)[0]:
                    got = c.recv(1000)
                    break
            self.assertEqual(status(got), 408, got)            # 1.5 s + 8192 bytes at 2000 a second: 5.6 s
            self.assertLess(time.monotonic() - t0, 7.5)
        many = head + (b"X-T: " + b"a" * 93 + b"\r\n") * 200 + b"\r\n"
        self.assertEqual(status(self.send(many)), 431)

    def test_an_ipv6_host_counts_by_its_64(self):
        """One cloud host holds a whole /64: a bug here gives it a place for each of its addresses."""
        self.open_request("2001:db8::1")
        self.open_request("2001:db8::2")
        self.wait_for(2)
        self.assertEqual(status(self.send(request(headers=["X-Forwarded-For: 2001:db8::ffff"]))), 503)
        self.assertEqual(status(self.send(request(headers=["X-Forwarded-For: 2001:db8:0:1::1"]))), 200)
        self.assertEqual(gate.source_key("::ffff:198.51.100.7"), "198.51.100.7")
        self.assertEqual(gate.source_key(None), "-")


class ReaderCap(unittest.TestCase):
    """A body's deadline never passes its size's cap, with no clock to wait for: a bug here lets bytes that came with
    the head, or bytes that come one at a time, give a body more time than its own size."""

    class Conn:
        def __init__(self, chunks):
            self.chunks = list(chunks)

        def settimeout(self, _seconds):
            pass

        def recv(self, _size):
            return self.chunks.pop(0) if self.chunks else b""

    def test_the_deadline_stays_within_the_cap(self):
        reader = gate.Reader(self.Conn([b"x"] * 50), time.monotonic() + 100)
        reader.data += b"y" * 500                   # bytes that came with the head, above the body's size
        reader.budget(2, 100, 100)                  # 2 s, and 100 bytes at 100 a second: 3 s at most
        self.assertLessEqual(reader.deadline, reader.cap)
        self.assertLessEqual(reader.cap - time.monotonic(), 3)
        for _ in range(50):
            reader.more()
            self.assertLessEqual(reader.deadline, reader.cap)


class TheGateItself(unittest.TestCase):
    def tree(self):
        with open(HERE / "gate.py", encoding="utf-8") as f:
            return ast.parse(f.read())

    def test_standard_library_only(self):
        tree = self.tree()
        names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | \
            {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertEqual(names, {"argparse", "ipaddress", "re", "socket", "sys", "threading", "time"})

    def test_no_tcp_client_connection(self):
        """Section 1 rule 3: only AF_UNIX to the hub's socket. The one AF_INET socket is the listener, which binds and
        listens and never connects; no create_connection, no urllib, no http.client, no file, no process."""
        tree = self.tree()
        functions = {f.name: f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)}

        def inside(node):
            return [name for name, f in functions.items() if any(n is node for n in ast.walk(f))]
        sockets, connects = [], []
        for n in ast.walk(tree):
            if isinstance(n, ast.Name) and n.id in ("open", "exec", "eval", "__import__", "compile"):
                self.fail(f"gate.py uses {n.id}")
            if isinstance(n, ast.Attribute):
                self.assertNotIn(n.attr, ("create_connection", "connect_ex", "sendto", "sendmsg", "socketpair",
                                          "fromfd", "HTTPConnection", "HTTPSConnection", "urlopen", "getaddrinfo",
                                          "create_server", "SOCK_DGRAM", "SOCK_RAW", "AF_INET6", "AF_PACKET",
                                          "system", "popen"), n.attr)
                if n.attr == "connect":
                    connects.append(inside(n))
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "socket":
                family = n.args[0] if n.args else None
                self.assertIsInstance(family, ast.Attribute, "a socket without a named family")
                sockets.append((family.attr, inside(n)))
        self.assertEqual(sorted(sockets), [("AF_INET", ["listening_socket"]), ("AF_UNIX", ["hub_connection"])])
        self.assertEqual(connects, [["hub_connection"]])
        listener = ast.dump(functions["listening_socket"])
        self.assertIn("'bind'", listener)
        self.assertIn("'listen'", listener)
        self.assertIn("'LISTEN'", listener)
        self.assertEqual(gate.LISTEN, "127.0.0.1")

    def test_the_lists(self):
        self.assertEqual(set(gate.KEPT), {"host", "authorization", "content-type", "accept", "origin",
                                          "mcp-protocol-version", "mcp-session-id"})
        self.assertEqual({(m, p) for p, ms in gate.ROUTES.items() for m in ms},
                         {(m, t.split("?")[0]) for m, t in ROUTES})
        self.assertEqual((gate.PORT, gate.LINE_MAX, gate.HEAD_MAX, gate.BODY_MAX, gate.MCP_BODY_MAX, gate.CONNECTIONS,
                          gate.HEAD_TIME, gate.BODY_TIME, gate.BODY_RATE, gate.PER_SOURCE),
                         (8767, 4096, 16384, 8192, 65536, 128, 2, 2, 8192, 8))
        self.assertEqual(gate.SOCKET, hubsetup.CONNECT_STATE + "/hub.sock")
        self.assertEqual(hubsetup.CONNECT_TARGET, f"http://{gate.LISTEN}:{gate.PORT}")

    def test_the_gate_takes_the_lists_limits_by_default(self):
        """The unit starts the gate with no limit of its own: a bug here runs it with other limits than the lists'."""
        made = gate.Gate(N, port=0)
        self.addCleanup(made.close)
        self.assertEqual((made.head_time, made.body_time, made.body_rate, made.per_source, made.hub_time),
                         (gate.HEAD_TIME, gate.BODY_TIME, gate.BODY_RATE, gate.PER_SOURCE, gate.HUB_TIME))
        taken = [made.slots.acquire(blocking=False) for _ in range(gate.CONNECTIONS + 1)]
        self.assertEqual(taken.count(True), gate.CONNECTIONS)

    def test_a_name_that_is_not_full_is_refused(self):
        for bad in ("hub-1", "HUB-1.example.com", "", "a b.example.com", None):
            with self.assertRaises(ValueError):
                gate.Gate(bad, port=0)
        self.assertEqual(gate.main(["--name", "hub-1", "--port", "0"]), 1)


# ---------------------------------------------------------------- hubsetup.py connect on|off, against a stand-in shell

OURS = {"TCP": {"443": {"HTTPS": True}}, "Web": {f"{N}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8767"}}}},
        "AllowFunnel": {f"{N}:443": True}}


class Box:
    """A stand-in for root's shell on the hub's machine: what ran, and the state it changed."""
    # The rights of a machine that may publish, as a real `tailscale status --json` named them (Tailscale 1.104.7).
    RIGHTS = ("funnel", "https", "https://tailscale.com/cap/funnel-ports?ports=443,8443,10000",
              "https://tailscale.com/cap/ssh")

    def __init__(self, conf=None, user="", funnel_works=True, rights=RIGHTS, old_rights=None, funnel_waits=False):
        # rights: the names of Self.CapMap, or None for a status with no CapMap; old_rights: Self.Capabilities
        self.rights, self.old_rights, self.funnel_waits = rights, old_rights, funnel_waits
        self.slept = []                 # the pauses of the step, which no test waits for
        self.late = {}                  # {the number of a status read: the rights from that read on}
        self.ran, self.files, self.conf = [], {}, json.loads(json.dumps(conf or {}))
        self.holds = True               # False: the gate is not active after its start
        self.state = {"user": user, "folder": "", "program": "", "started": "", "active": "inactive",
                      "enabled": "disabled", "restarts": "0"}
        self.funnel_works = funnel_works

    def run(self, script, timeout=120):
        self.ran.append(script)
        if script == "tailscale status --json":
            reads = self.ran.count(script)
            if reads in self.late:
                self.rights = self.late[reads]
            me = {"DNSName": N.upper() + "."}
            if self.rights is not None:
                me["CapMap"] = {r: None for r in self.rights}
            if self.old_rights is not None:
                me["Capabilities"] = list(self.old_rights)
            return 0, json.dumps({"Self": me}), ""
        if script in ("tailscale serve status --json", "tailscale funnel status --json"):
            return 0, json.dumps(self.conf) if self.conf else "", ""
        if script.startswith("echo user="):
            return 0, "\n".join(f"{k}={v}" for k, v in self.state.items()), ""
        if "useradd --system" in script:
            self.state["user"] = hubsetup.CONNECT_USER
        if script.startswith("install -d -o fleet"):
            self.state["folder"] = f"fleet:{hubsetup.CONNECT_USER}:2750"
        if "/gate.py" in script and script.startswith("install -d -o root"):
            self.state["program"] = hashlib.sha256((HERE / "gate.py").read_bytes()).hexdigest()
        if hubsetup.CONNECT_UNIT in script:
            source = shlex.split(next(line for line in script.splitlines() if hubsetup.CONNECT_UNIT in line))[-2]
            self.files[hubsetup.CONNECT_UNIT] = Path(source).read_text(encoding="utf-8")
        if "systemctl restart" in script:
            self.state.update(active="active" if self.holds else "failed", enabled="enabled")
        if f"> {hubsetup.CONNECT_LIB}/started" in script:
            self.state["started"] = shlex.split(script.splitlines()[1])[2]
        if "systemctl disable --now" in script:
            self.state.update(active="inactive", enabled="disabled")
        if script.startswith("tailscale funnel --bg"):
            if self.funnel_waits:           # the real command prints a link and waits for the right
                raise subprocess.TimeoutExpired(script, timeout)
            if not self.funnel_works:
                return 1, "", "Funnel is not enabled on your tailnet."
            self.conf = json.loads(json.dumps(OURS))
        if script == "tailscale funnel --https=443 off":
            self.conf = {}
        return 0, "", ""

    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def public(self, name):
        """A stand-in for the look at the public address (hubsetup.connect_public): no test reaches a network."""
        self.looked = getattr(self, "looked", []) + [name]
        return getattr(self, "answers", (True, 1))

    def changes(self):
        return [s for s in self.ran if not s.startswith(("echo user=", "tailscale status", "tailscale serve status",
                                                         "tailscale funnel status"))]


def account(user):
    return {"uid": 1000, "group": user, "home": f"/home/{user}"}


class ConnectStep(unittest.TestCase):
    def on(self, box):
        return hubsetup.connect_on(hub_user="fleet", kit=str(HERE), run=box.run, read=box.read, account=account,
                                   public=box.public, sleep=box.slept.append)

    def test_the_unit(self):
        unit = hubsetup.connect_unit_text(N)
        for line in ("User=founderizer-connect", "Group=founderizer-connect",
                     f"ExecStart=/usr/bin/python3 -I /usr/local/lib/founderizer-connect/gate.py --name {N}",
                     "IPAddressDeny=any", "IPAddressAllow=127.0.0.1/32", "RestrictAddressFamilies=AF_UNIX AF_INET",
                     "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                     "WantedBy=multi-user.target"):
            self.assertIn(line + "\n", unit, line)
        # the folder of the hub's socket is the hub user's: systemd may not make it the gate's
        for word in ("StateDirectory", "RuntimeDirectory", "ReadWritePaths", "AmbientCapabilities", "User=root"):
            self.assertNotIn(word, unit)
        for bad in ("hub-1", "x.example.com\nExecStartPre=/bin/sh", "HUB.example.com", "a b.example.com"):
            with self.assertRaises(hubsetup.Stop):
                hubsetup.connect_unit_text(bad)

    def test_the_tailscale_commands(self):
        self.assertEqual(hubsetup.tailscale_argv("funnel-on"),
                         ["tailscale", "funnel", "--bg", "--yes", "--https=443", "http://127.0.0.1:8767"])
        self.assertEqual(hubsetup.tailscale_argv("funnel-off"), ["tailscale", "funnel", "--https=443", "off"])
        self.assertEqual(hubsetup.tailscale_argv("funnel-status"), ["tailscale", "funnel", "status", "--json"])
        self.assertEqual(hubsetup.tailscale_argv("serve-status"), ["tailscale", "serve", "status", "--json"])
        self.assertEqual(hubsetup.tailscale_argv("status"), ["tailscale", "status", "--json"])

    def test_what_port_443_and_funnel_may_hold(self):
        self.assertEqual(hubsetup.connect_conflicts({}), [])
        self.assertEqual(hubsetup.connect_conflicts(OURS), [])
        self.assertTrue(hubsetup.connect_in_place(OURS, N))
        self.assertFalse(hubsetup.connect_in_place({}, N))
        self.assertFalse(hubsetup.connect_in_place(dict(OURS, AllowFunnel={}), N))      # served, but not published
        hub_port = json.loads(json.dumps(OURS))
        hub_port["Web"][f"{N}:443"]["Handlers"]["/"]["Proxy"] = "http://127.0.0.1:8765"
        other_path = json.loads(json.dumps(OURS))
        other_path["Web"][f"{N}:443"]["Handlers"]["/ui"] = {"Proxy": "http://127.0.0.1:8765"}
        tcp = {"TCP": {"443": {"TCPForward": "127.0.0.1:8765"}}}
        other_port = dict(json.loads(json.dumps(OURS)), Web=dict(OURS["Web"], **{
            f"{N}:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8766"}}}}),
            AllowFunnel={f"{N}:443": True, f"{N}:8443": True})
        foreground = {"Foreground": {"abc": {"TCP": {"443": {"HTTPS": True}}, "Web": {f"{N}:443": {"Handlers": {
            "/": {"Path": "/srv/www"}}}}}}}
        text = {"Web": {f"{N}:443": {"Handlers": {"/": {"Text": "hello"}}}}, "AllowFunnel": {f"{N}:443": True}}
        unix = {"Web": {f"{N}:443": {"Handlers": {"/": {"Proxy": "unix:/var/lib/founderizer-connect/hub.sock"}}}}}
        for conf in (hub_port, other_path, tcp, other_port, foreground, text, unix):
            self.assertTrue(hubsetup.connect_conflicts(conf), conf)
            self.assertFalse(hubsetup.connect_in_place(conf, N), conf)
        # a target that Serve keeps on the private network only, on another port, stops nothing
        tailnet_only = dict(json.loads(json.dumps(OURS)), Web=dict(OURS["Web"], **{
            f"{N}:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3000"}}}}))
        self.assertEqual(hubsetup.connect_conflicts(tailnet_only), [])

    def test_on_a_new_machine_each_part_in_its_order(self):
        box = Box()
        done = self.on(box)
        self.assertEqual(done, {"name": N, "address": f"https://{N}/mcp", "state": "made", "public": True})
        changes = box.changes()
        self.assertEqual(len(changes), 7, changes)
        self.assertIn("useradd --system --gid founderizer-connect", changes[0])
        self.assertTrue(changes[1].startswith("install -d -o fleet -g founderizer-connect -m 2750 "
                                              "/var/lib/founderizer-connect\n"))
        self.assertIn("install -o root -g root -m 644 " + shlex.quote(str(HERE / "gate.py")) +
                      " /usr/local/lib/founderizer-connect/gate.py", changes[2])
        self.assertTrue(changes[3].startswith("set -e\n"), changes[3])      # a unit that was not written stops it
        self.assertIn("systemctl daemon-reload", changes[3])
        self.assertTrue(changes[4].startswith("systemctl daemon-reload || exit 1\n"), changes[4])
        self.assertIn("systemctl restart founderizer-connect", changes[4])
        # after the start is seen to hold: the mark of the program and the unit that it started
        self.assertIn(f"> {hubsetup.CONNECT_LIB}/started", changes[5])
        self.assertEqual(len(box.state["started"]), 64)
        self.assertEqual(changes[6], "tailscale funnel --bg --yes --https=443 http://127.0.0.1:8767")
        self.assertEqual(box.ran[-1], "tailscale funnel status --json")
        self.assertEqual(box.files[hubsetup.CONNECT_UNIT], hubsetup.connect_unit_text(N))

    def test_a_unit_that_an_earlier_run_wrote_is_read_again_before_the_start(self):
        # an earlier run wrote the unit and stopped before systemd read it: this run writes nothing, and reloads
        box = Box()
        box.files[hubsetup.CONNECT_UNIT] = hubsetup.connect_unit_text(N)
        self.assertEqual(self.on(box)["state"], "made")
        start = [s for s in box.changes() if "systemctl restart founderizer-connect" in s]
        self.assertEqual(len(start), 1, box.changes())
        self.assertTrue(start[0].startswith("systemctl daemon-reload || exit 1\n"), start[0])
        self.assertFalse([s for s in box.changes() if hubsetup.CONNECT_UNIT in s], box.changes())

    def test_a_run_that_stopped_before_the_start_starts_the_gate_at_the_next_run(self):
        # an update: the first run put the new program in place and was cut off (a lost connection). Each part is
        # in place and an older gate still runs, so only the mark says that the start is owed.
        box = Box()
        self.on(box)
        whole = box.state["started"]
        box.state["started"] = "0" * 64                 # the mark of the gate that still runs
        box.ran.clear()
        self.assertEqual(self.on(box)["state"], "made")
        changes = box.changes()
        self.assertEqual(len(changes), 2, changes)
        self.assertIn("systemctl restart founderizer-connect", changes[0])
        self.assertIn(f"> {hubsetup.CONNECT_LIB}/started", changes[1])
        self.assertEqual(box.state["started"], whole)
        # a gate that did not hold after its start gets no mark, so the next run tries again
        box.state["started"], box.holds = "", False
        with self.assertRaises(hubsetup.Stop):
            self.on(box)
        self.assertEqual(box.state["started"], "")

    def test_a_second_run_changes_nothing(self):
        box = Box()
        self.on(box)
        box.ran.clear()
        self.assertEqual(self.on(box)["state"], "there")
        self.assertEqual(box.changes(), [])

    def test_a_new_program_restarts_the_gate_and_nothing_else(self):
        box = Box()
        self.on(box)
        box.state["program"] = "0" * 64
        box.ran.clear()
        self.assertEqual(self.on(box)["state"], "made")
        self.assertEqual(len(box.changes()), 3, box.changes())
        self.assertIn("systemctl restart", box.changes()[1])
        self.assertIn(f"> {hubsetup.CONNECT_LIB}/started", box.changes()[2])

    def test_another_target_on_443_or_in_funnel_changes_nothing(self):
        for conf in ({"TCP": {"443": {"TCPForward": "127.0.0.1:8765"}}},
                     {"Web": {f"{N}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}}}},
                     {"Web": {f"{N}:10000": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}}},
                      "AllowFunnel": {f"{N}:10000": True}}):
            box = Box(conf=conf)
            with self.assertRaises(hubsetup.Stop) as e:
                self.on(box)
            self.assertIn("Nothing was changed", str(e.exception))
            self.assertEqual(box.changes(), [], conf)

    def test_a_user_of_another_group_stops_the_step(self):
        box = Box(user="users")
        with self.assertRaises(hubsetup.Stop):
            self.on(box)
        self.assertEqual(box.changes(), [])

    def test_a_funnel_that_tailscale_refuses(self):
        box = Box(funnel_works=False)
        with self.assertRaises(hubsetup.Stop) as e:
            self.on(box)
        self.assertIn("Funnel is not enabled", str(e.exception))

    def test_a_machine_that_may_not_publish_stops_the_step_before_any_change(self):
        """`tailscale funnel` prints a link and waits for ever on a machine with no funnel attribute, or in a network
        with no HTTPS certificates (a real Funnel test, 13 November 2026). So the step reads the machine's rights
        first, and no part is made."""
        only_ports = ("https", "https://tailscale.com/cap/funnel-ports?ports=443,8443,10000")
        for rights, old_rights, words in ((only_ports, None, hubsetup.CONNECT_NO_FUNNEL),
                                          (("https",), [], hubsetup.CONNECT_NO_FUNNEL),
                                          ((), None, hubsetup.CONNECT_NO_FUNNEL),
                                          (None, ["https://tailscale.com/cap/https"], hubsetup.CONNECT_NO_FUNNEL),
                                          (("funnel",), None, hubsetup.CONNECT_NO_HTTPS),
                                          (None, ["https://tailscale.com/cap/funnel"], hubsetup.CONNECT_NO_HTTPS)):
            with self.subTest(rights=rights, old_rights=old_rights):
                box = Box(rights=rights, old_rights=old_rights)
                with self.assertRaises(hubsetup.Stop) as e:
                    self.on(box)
                self.assertEqual(str(e.exception), words)
                self.assertIn("Nothing was changed.", words)
                self.assertEqual(box.changes(), [])
                # it looked CONNECT_RIGHT_LOOKS times, a pause apart, before it stopped
                self.assertEqual(box.ran.count("tailscale status --json"), hubsetup.CONNECT_RIGHT_LOOKS)
                self.assertEqual(box.slept, [hubsetup.CONNECT_RIGHT_PAUSE] * (hubsetup.CONNECT_RIGHT_LOOKS - 1))
        # the rights by their older names, and the real names with others beside them: the step runs
        for rights, old_rights in ((None, ["https://tailscale.com/cap/funnel", "https://tailscale.com/cap/https"]),
                                   (Box.RIGHTS, None)):
            with self.subTest(rights=rights, old_rights=old_rights):
                self.assertEqual(self.on(Box(rights=rights, old_rights=old_rights))["state"], "made")
        # A right that comes some seconds after the owner's app wrote the tag: the step waits for it and then runs.
        box = Box(rights=("https",))
        box.late = {3: Box.RIGHTS}
        self.assertEqual(self.on(box)["state"], "made")
        self.assertEqual(box.slept, [hubsetup.CONNECT_RIGHT_PAUSE] * 2)
        self.assertEqual((hubsetup.CONNECT_RIGHT_LOOKS, hubsetup.CONNECT_RIGHT_PAUSE), (7, 5))
        self.assertEqual(Box().slept, [])
        ready = Box()
        self.on(ready)
        self.assertEqual(ready.slept, [])           # a machine that has its rights waits for nothing
        # a Funnel that stands is not asked about again: a second run of a working gate changes nothing
        box = Box(conf=OURS, rights=("https",))
        self.on(box)
        self.assertNotIn("tailscale funnel --bg --yes --https=443 http://127.0.0.1:8767", box.changes())

    def test_a_status_that_names_no_rights_goes_on_and_a_funnel_command_that_waits_is_a_stop_with_its_reason(self):
        self.assertEqual(self.on(Box(rights=None))["state"], "made")        # an older Tailscale: nothing is refused
        box = Box(rights=None, funnel_waits=True)
        with self.assertRaises(hubsetup.Stop) as e:
            self.on(box)
        self.assertEqual(str(e.exception), hubsetup.CONNECT_FUNNEL_WAITS)
        self.assertIn("60 seconds", hubsetup.CONNECT_FUNNEL_WAITS)
        self.assertEqual(hubsetup.CONNECT_FUNNEL_TIME, 60)
        # the gate's parts are there by then, so the next run after the policy change only turns Funnel on
        on = "tailscale funnel --bg --yes --https=443 http://127.0.0.1:8767"
        self.assertEqual(box.changes().count(on), 1)
        self.assertEqual(box.state["active"], "active")
        box.funnel_waits = False
        before = len(box.changes())
        self.assertEqual(self.on(box)["state"], "made")
        self.assertEqual(box.changes()[before:], [on])

    def test_the_step_waits_for_the_public_address_and_an_address_that_does_not_answer_is_no_stop(self):
        box = Box()
        done = self.on(box)
        self.assertEqual((done["public"], box.looked), (True, [N]))
        for answers in ((False, 36), (None, 0)):
            box = Box()
            box.answers = answers
            done = self.on(box)                     # no Stop: Funnel is on, and the address can need more time
            self.assertEqual((done["state"], done["public"]), ("made", answers[0]))
        # the look itself: every address of the name must answer in one look, and it ends at its count of looks
        slept, asked = [], []
        state = {"look": 0}

        def addresses(name):
            state["look"] += 1
            return ["192.0.2.1", "192.0.2.2", "192.0.2.3"]

        def answer(name, address, timeout=None):
            asked.append((state["look"], address, timeout))
            return state["look"] >= 3 or address != "192.0.2.1"     # one address serves the name later than the others

        still = lambda: 0.0                         # a clock that stands still: only the count of looks ends the wait
        self.assertEqual(hubsetup.connect_public(N, addresses, answer, tries=5, pause=5, sleep=slept.append,
                                                 clock=still), (True, 3))
        self.assertEqual(slept, [5, 5])
        self.assertEqual(len(asked), 9)             # each address in each look: a slow one hides no other
        self.assertEqual({t for _, _, t in asked}, {hubsetup.CONNECT_PUBLIC_ANSWER})
        slept.clear()
        self.assertEqual(hubsetup.connect_public(N, lambda n: ["192.0.2.1"], lambda n, a, timeout=None: False, tries=4,
                                                 pause=5, sleep=slept.append, clock=still), (False, 4))
        self.assertEqual(slept, [5, 5, 5])          # no pause after the last look
        self.assertEqual(hubsetup.connect_public(N, lambda n: [], lambda n, a, timeout=None: True, tries=2, pause=5,
                                                 sleep=slept.append, clock=still), (None, 0))

        def no_name(name):
            raise OSError("no such name")
        self.assertEqual(hubsetup.connect_public(N, no_name, lambda n, a, timeout=None: True, tries=2, pause=0,
                                                 sleep=slept.append, clock=still), (None, 0))
        # a name that had an address in some look and none in the last one: looked, and no answer
        seen = iter([["192.0.2.1"], ["192.0.2.1"], []])
        self.assertEqual(hubsetup.connect_public(N, lambda n: next(seen), lambda n, a, timeout=None: False, tries=3,
                                                 pause=0, sleep=slept.append, clock=still), (False, 2))
        self.assertEqual((hubsetup.CONNECT_PUBLIC_TRIES, hubsetup.CONNECT_PUBLIC_PAUSE, hubsetup.CONNECT_PUBLIC_TIME,
                          hubsetup.CONNECT_PUBLIC_ANSWER), (36, 5, 180, 8))
        # The whole wait has one limit of time, whatever each address does: three addresses that drop every packet
        # take their whole time for each answer. Each answer gets what is left, and no look starts after the limit.
        now = [0.0]
        given, naps = [], []

        def slow(name, address, timeout=None):
            given.append(timeout)
            now[0] += timeout                       # the address takes all the time that it is given
            return False

        def nap(seconds):
            naps.append(seconds)
            now[0] += seconds
        result = hubsetup.connect_public(N, lambda n: ["192.0.2.1", "192.0.2.2", "192.0.2.3"], slow, sleep=nap,
                                         clock=lambda: now[0])
        self.assertEqual(result[0], False)
        self.assertLessEqual(now[0], hubsetup.CONNECT_PUBLIC_TIME)
        self.assertLess(result[1], 10)              # not 36 looks of 24 seconds each
        self.assertTrue(all(0 < t <= hubsetup.CONNECT_PUBLIC_ANSWER for t in given), given)
        # Only a public address is asked: this machine's own address on the private network answers with the same
        # certificate, and would say nothing of the way from the Internet.
        mixed = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443)) for a in ("100.64.0.2", "8.8.8.8", "10.0.0.1")]
        with patch.object(hubsetup.socket, "getaddrinfo", return_value=mixed):
            self.assertEqual(hubsetup.public_addresses(N), ["8.8.8.8"])
        with patch.object(hubsetup.socket, "getaddrinfo", return_value=mixed[:1]):
            self.assertEqual(hubsetup.public_addresses(N), [])
            self.assertEqual(hubsetup.connect_public(N, sleep=slept.append, tries=1), (None, 0))
        # an address that refuses the connection is no answer, and raises nothing
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
        with patch.object(hubsetup, "CONNECT_HTTPS", port):
            self.assertIs(hubsetup.public_answer(N, "127.0.0.1", timeout=2), False)

    def test_off(self):
        box = Box()
        self.on(box)
        box.ran.clear()
        self.assertEqual(hubsetup.connect_off(run=box.run), {"state": "off"})
        self.assertEqual(box.changes(), ["tailscale funnel --https=443 off", "systemctl disable --now founderizer-connect"])
        box.ran.clear()
        hubsetup.connect_off(run=box.run)
        self.assertEqual(box.changes(), [])

    def test_off_leaves_another_target_on_443(self):
        box = Box()
        self.on(box)
        box.conf = {"Web": {f"{N}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3000"}}}}}
        box.ran.clear()
        hubsetup.connect_off(run=box.run)
        self.assertEqual(box.changes(), ["systemctl disable --now founderizer-connect"])

    def test_the_command_refuses_on_a_mac_and_without_root(self):
        for system, uid, words in (("Darwin", 0, "Mac"), ("Linux", 1000, "as root"), ("FreeBSD", 0, "Linux")):
            with patch.object(hubsetup.platform, "system", return_value=system), \
                    patch.object(hubsetup.os, "geteuid", return_value=uid), \
                    patch.object(hubsetup, "connect_on") as on, patch.object(hubsetup, "connect_off") as off, \
                    patch("builtins.print") as said:
                self.assertEqual(hubsetup.main(["connect", "on"]), 1)
                self.assertEqual(hubsetup.main(["connect", "off"]), 1)
            on.assert_not_called()
            off.assert_not_called()
            last = json.loads([c.args[0] for c in said.call_args_list if c.args and c.args[0].startswith("{")][-1])
            self.assertIs(last["ok"], False)
            self.assertIn(words, last["error"])

    def test_the_command_runs_only_from_roots_clone(self):
        with patch.object(hubsetup.platform, "system", return_value="Linux"), \
                patch.object(hubsetup.os, "geteuid", return_value=0), \
                patch.object(hubsetup, "connect_on") as on, patch("builtins.print"):
            self.assertEqual(hubsetup.main(["connect", "on"]), 1)
        on.assert_not_called()


if __name__ == "__main__":
    unittest.main()
