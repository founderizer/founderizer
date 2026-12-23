"""The tests of remote_mcp.py: the one copy of the address rules of an MCP server of the catalog, and the client of the
direct-API runner of closed sessions. test_tool_proxy.py holds the tests of the connection and of the messages."""
import ast
import builtins
import contextlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import hidden
import lifecycle
import mcp
import remote_mcp


class OneCopy(unittest.TestCase):
    def test_lifecycle_and_remote_mcp_hold_the_same_address_rules(self):
        """The hub (hub.remote_servers, MCP_PRIVATE_HOSTS) and the helper (fleet.closed_task_command) read the rules as
        lifecycle.<name>. tool_proxy.py reads them from remote_mcp.py, and the direct-API runner of closed sessions
        loads that file alone (Door's Amendment 3 to (b)). Believable bug: a copy of mcp_remote, mcp_address or
        LOCAL_NAME_ENDINGS that stays in lifecycle.py, or comes back there, and changes apart from remote_mcp's: a
        locked session of the hub then loads a server that the runner refuses, or the reverse."""
        for name in ("mcp_address", "mcp_remote", "LOCAL_NAME_ENDINGS"):
            self.assertIs(getattr(lifecycle, name), getattr(remote_mcp, name), name)
        # CEX-13: mcp_address & mcp_remote must reject controls, empty userinfo '@', invalid ports, and NAT64
        for bad in ("https://example.com/\x00a", "https://example.com/\x07a", "https://@example.com/mcp",
                    "https://:@example.com/mcp", "https://example.com:99999/mcp", "https://example.com:abc/mcp",
                    "https://example.com:0/mcp"):
            self.assertIsNone(remote_mcp.mcp_address(bad), bad)
            self.assertFalse(remote_mcp.mcp_remote({"url": bad}), bad)
        for nat64 in ("https://[64:ff9b::127.0.0.1]/mcp", "https://[64:ff9b:1::127.0.0.1]/mcp"):
            self.assertFalse(remote_mcp.mcp_remote({"url": nat64}), nat64)

    def test_remote_mcp_imports_the_standard_library_only(self):
        """Door A2, B1 and Amendment 3: the control of a closed session of the direct-API runner is that its process has
        no local tool, and the runner loads this file from the bytes that the helper hashed. So the file imports these
        modules of the standard library and no other, uses these attribute names and builtins and no other, on any
        object, and reaches the network only by the calls of CALLS, each one time and made at once, whose address comes
        from the one checked lookup; the client sends its requests to the entry's own address only. Believable bugs: an
        import of a checkout module (hidden, lifecycle), whose bytes nobody hashed; os reached through another module, a
        frame or getattr; a connection, an alias of one or a second Client, to a host from a server's text; a second
        conn.request "when the server closed the connection", which http.client sends with no check and no TLS."""
        text = Path(remote_mcp.__file__).read_text(encoding="utf-8")    # a published test is in tests/
        for line, other in CHUNK_SIZE.items():
            self.assertEqual(text.count(line), 1, line)
            text = text.replace(line, other)
        tree = ast.parse(text)
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        nodes = list(ast.walk(tree))
        roots = {alias.name.split(".")[0] for node in nodes if isinstance(node, ast.Import) for alias in node.names}
        bound = {node.id for node in nodes if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)}
        bound |= {node.arg for node in nodes if isinstance(node, ast.arg)}
        bound |= {node.name for node in nodes if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.ExceptHandler))}

        def holders(node):
            """The functions and classes around a node."""
            while node := parents.get(node):
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    yield node.name
        refused, attributes, calls, taken = [], set(), [], []
        for node in nodes:
            parent, bad, name = parents.get(node), False, None
            if isinstance(node, (ast.ImportFrom, ast.Match)):       # a class pattern reads attributes by name
                bad = True
            elif isinstance(node, ast.Import):
                bad = any(alias.asname or alias.name not in IMPORTS for alias in node.names)
            elif isinstance(node, ast.Constant):
                bad = isinstance(node.value, (str, bytes)) and node.value[:1] in ("_", b"_")
            elif isinstance(node, ast.Name):
                name = node.id
                if name in roots:
                    name, bad = None, not isinstance(parent, ast.Attribute)      # a module as a value
                else:
                    bad = name.startswith("_") and name != "_" or name not in bound | BUILTINS
            elif isinstance(node, ast.Attribute) and ast.unparse(node) != "super().__init__":
                name = node.attr
                attributes.add(name)
                bad = not isinstance(node.ctx, ast.Load) and ast.unparse(node.value) != "self" and \
                    ast.unparse(node) not in ("conn.sock", "conn.auto_open", "context.sslsocket_class")
            if name in NETWORK and ast.unparse(parent) != "socket.socket.shutdown":
                bad = bad or not (isinstance(parent, ast.Call) and parent.func is node)
                calls.append(f"{next(holders(node), None)}: {ast.unparse(parent)}")
            if isinstance(node, ast.Name) and name in ADDRESS and not isinstance(node.ctx, ast.Load) and \
                    next(holders(node)) in {call.split(":")[0] for call in CALLS}:
                taken.append(f"{next(holders(node))} {name}")
            if bad:
                refused.append(f"{node.lineno}: {ast.unparse(parent or node)[:100]}")
        self.assertEqual(refused, [])
        self.assertEqual(attributes, ATTRIBUTES)
        self.assertEqual(bound & set(dir(builtins)), set())         # no name of the file hides a builtin
        self.assertEqual(sorted(calls), CALLS)
        self.assertEqual(sorted(taken), TAKEN)
        self.assertEqual({next(holders(node)) for node in nodes if isinstance(node, ast.Attribute) and
                          node.attr == "url" and isinstance(node.ctx, ast.Store)}, {"__init__"})


# The one change of http.client (class ChunkSize), by its exact lines: no other line may use getattr, a private name or
# a write on a class
CHUNK_SIZE = {'getattr(http.client.HTTPResponse, "_read_next_chunk_size", None)': "None",
              "http.client.HTTPResponse._read_next_chunk_size = checked_chunk_size": "pass"}


class ChunkSize(unittest.TestCase):
    def answer(self, chunks):
        """What the hub's own client (mcp._json) makes of one chunked answer with this body."""
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def serve():
            conn = server.accept()[0]
            with conn:
                conn.recv(65536)
                try:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                 b"Transfer-Encoding: chunked\r\n\r\n" + chunks)
                except OSError:
                    pass                # the client has ended the connection

        thread = threading.Thread(target=serve)
        thread.start()
        self.addCleanup(thread.join, 30)
        return mcp._json("GET", f"http://127.0.0.1:{server.getsockname()[1]}/mcp")[0]

    def test_a_chunk_size_below_0_ends_the_read_with_nothing_read(self):
        """An MCP server that the owner connects answers the hub. Believable bug: http.client takes the chunk size -1
        and reads all that the server sends, past the hub's PAGE_MAX, so one server fills the hub's memory (Door's DM1,
        4 December 2026); it comes back when a later Python names http.client's method in another way."""
        self.assertEqual(self.answer(b'8;part=1\r\n{"tools"\r\n5\r\n: []}\r\n0\r\n\r\n'), {"tools": []})
        with self.assertRaises(mcp.McpError) as caught:
            self.answer(b"-1\r\n" + b"x" * (1 << 20))
        self.assertEqual(len(caught.exception.__context__.partial), 0)


# What remote_mcp.py may use (Door A2): a change of one of these lists is a decision about a closed session's process
IMPORTS = {"collections", "concurrent.futures", "contextlib", "http.client", "ipaddress", "json", "re", "socket", "ssl",
           "threading", "time", "urllib.parse"}
BUILTINS = set("""
    AttributeError Exception OSError PermissionError RecursionError RuntimeError TimeoutError ValueError any
    bool bytearray bytes callable dict enumerate float int isinstance len list min ord range set sorted str
    super zip""".split())
ATTRIBUTES = set("""
    Counter ExitStack Future HTTPConnection HTTPException IPPROTO_TCP Lock S SHUT_RDWR SOCK_STREAM SOL_SOCKET
    SO_KEEPALIVE SSLSocket TCP_KEEPALIVE TCP_KEEPCNT TCP_KEEPIDLE TCP_KEEPINTVL Thread TimeoutError WITHHELD
    add append ask asked auto_open begin came cancelled clean_value clear client closing compile connect
    contextmanager count create_default_context cut decode depth discard do_handshake done dumps encode end
    endswith enter_context error escape event extend feed find findall finditer fragment fullmatch futures get
    get_content_type getaddrinfo getheader getpeername getresponse got greet group headers hidden hostname id
    ip_address ip_network ipv4_mapped is_global is_loopback is_multicast is_reserved is_site_local isascii
    isspace issue items join keys leaves left length lines loads lock lower lstrip mask member messages
    monotonic names netloc nullcontext parse partition password path pop port punctuation query quoted read1
    readline recv_into removeprefix replace reply request response result room rsplit rstrip scheme secrets
    sent session set_exception set_result setsockopt settimeout shown shutdown sixtofour sock socket sockets
    split sslsocket_class start startswith status stop stopped strip strip_hidden suppress tell teredo text
    tool tools unquote unquote_plus url urljoin urlsplit urlunsplit use username values version wait watch
    withdraw within wrap_socket""".split())
# Each name that reaches the network or makes a client, and each call of one: where it is, and what it takes
NETWORK = {"getaddrinfo", "lookup", "destination", "connected", "socket", "connect", "create_default_context",
           "wrap_socket", "HTTPConnection", "request", "mcp_request", "Client"}
CALLS = [
    "connected: sock.connect(addr)",
    "connected: socket.socket(family, kind, proto)",
    "destination: lookup(parts.hostname, port, wait)",
    "issue: request(self.url, method, body, {**self.headers, **session}, permit=public, watch=exchange.watch, "
    "timeout=exchange.left, patient=patient, check_peer=True, leaving=leaving, wire=Wire)",
    "mcp_request: request(url, method, body, headers, permit=permit, watch=watch, timeout=timeout, patient=patient)",
    "request: conn.request(method, path, body=body, headers={**(headers or {}), 'Accept-Encoding': 'identity'})",
    "request: connected(addresses, limit, watch, check_peer)",
    "request: context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)",
    "request: destination(url, permit, limit())",
    "request: http.client.HTTPConnection(host, port, timeout=limit())",
    "request: ssl.create_default_context()",
    "run: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)"]
# The names that those calls take an address from, and where each one gets its value
ADDRESS = {"url", "parts", "host", "port", "addresses", "family", "kind", "proto", "addr"}
TAKEN = ["connected addr", "connected family", "connected kind", "connected proto", "destination addresses",
         "destination parts", "destination port", "request addresses", "request host", "request parts", "request port"]
# hubsetup.browser_runtime_script's files= before the move (3 December 2026): what the browser copy of a root helper
# from before it holds. No release replaces that helper; only a root step does.
OLD_BROWSER_FILES = ("fleet.py", "threads.py", "usage.py", "acp_programs.py", "runner_io.py", "lifecycle.py",
                     "desktop.py", "onboard.py", "ports.py")


class OldBrowserCopy(unittest.TestCase):
    def load(self, remote_mcp_text=None, gh_command_text=None):
        """`import lifecycle, fleet` in a folder of OLD_BROWSER_FILES (and its team.json, as the helper writes it), as a
        browser unit loads fleet.py there: the status, and which of the three names lifecycle has, or the error."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-old-browser-copy-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        kit = Path(lifecycle.__file__).resolve().parent
        for name in OLD_BROWSER_FILES:
            shutil.copy(kit / name, folder / name)
        (folder / "team.json").write_text('{"agents":{},"hub":""}\n')
        if remote_mcp_text is not None:
            (folder / "remote_mcp.py").write_text(remote_mcp_text)
        if gh_command_text is not None:
            (folder / "gh_command.py").write_text(gh_command_text)
        probe = ("import lifecycle, fleet; print(sorted(name for name in ('LOCAL_NAME_ENDINGS', 'mcp_address', "
                 "'mcp_remote') if hasattr(lifecycle, name)))")
        done = subprocess.run([sys.executable, "-E", "-s", "-B", "-c", probe], cwd=folder, capture_output=True,
                              text=True, timeout=120)
        return done.returncode, done.stdout.strip(), done.stderr

    def test_an_old_browser_copy_loads_with_no_address_rules_and_any_other_fault_stops_the_load(self):
        """A root helper written between 984f092adf (3 December 2026, which copies runner_io.py) and the move copies no
        remote_mcp.py, and the server records that install as a success; each browser unit loads fleet.py, and so
        lifecycle, from that copy (Door's M2 on the move). Believable bugs: a plain import, so every browser unit of such a server stops at
        import; a value for a missing name (an empty LOCAL_NAME_ENDINGS lets every private name pass mcp_remote); an
        except that also takes another fault (a module that remote_mcp.py imports and that is not there, a SyntaxError,
        a name that remote_mcp.py lacks), so a broken file loads with no rules and no word."""
        self.assertEqual(self.load()[:2], (0, "[]"))
        code, _, said = self.load("import a_module_that_no_python_has\n")
        self.assertNotEqual(code, 0)
        self.assertIn("No module named 'a_module_that_no_python_has'", said)
        code, _, said = self.load("def mcp_address(:\n")
        self.assertNotEqual(code, 0)
        self.assertIn("SyntaxError", said)
        code, _, said = self.load("LOCAL_NAME_ENDINGS = ()\n")
        self.assertNotEqual(code, 0)
        self.assertIn("cannot import name", said)

    def test_a_browser_copy_without_gh_command_loads_and_any_other_fault_of_it_stops_the_load(self):
        """No root helper copies gh_command.py, so fleet.py loads without it (a plain import would stop each browser
        unit of each server); a broken one, or one that lacks a name, stops the load with its reason."""
        self.assertEqual(self.load()[0], 0)
        for text, why in (("import a_module_that_no_python_has\n", "No module named 'a_module_that_no_python_has'"),
                          ("def cmd_gh(:\n", "SyntaxError"), ("GH = 1\n", "cannot import name")):
            with self.subTest(text=text):
                code, _, said = self.load(gh_command_text=text)
                self.assertNotEqual(code, 0)
                self.assertIn(why, said)


KEY = "example-key-" + "0a1b2c3d" * 3             # a made-up key
QUOTED = 'pass"word\\example&9'                    # a made-up header value that JSON escapes
HOST = "mcp.example.com"
LOST = " The call can have reached the server. Check before you repeat it."
HIDDEN = "".join(map(chr, (0xE0041, 0x200B, 0x200D)))
SPLIT = KEY[:6] + HIDDEN + KEY[6:]                  # the clean joins it
DIRTY = "be" + HIDDEN + "fore"
SCHEMA = {"type": "object", "properties": {"a": {"type": "number"}}}
ADD = {"name": "add", "description": "Adds.", "inputSchema": SCHEMA}
# The answer of the stand-in to each message by its method, and to each other request by its HTTP method (none: 202)
PLAIN = {"initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}, "tools/list": {"tools": [ADD]},
         "tools/call": {"content": [{"type": "text", "text": "ok"}]}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        message = json.loads(self.rfile.read(size)) if size else {}
        self.server.seen.append((self.command, {name.lower(): value for name, value in self.headers.items()}, message))
        answer = self.server.answers.get(message.get("method", self.command))
        with contextlib.suppress(OSError):          # the client ended the connection
            if callable(answer):
                answer(self, message)
            elif answer is None:
                self.head(202)
            else:
                starts = sum(one.get("method") == "initialize" for _, _, one in self.server.seen)
                self.head(200, **{"Mcp-Session-Id": f"session-{starts}"})
                self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": answer}).encode())

    do_GET = do_DELETE = do_POST

    def head(self, status, kind="application/json", **headers):
        self.send_response(status)
        for name, value in {"Content-Type": kind, **headers}.items():
            self.send_header(name, value)
        self.end_headers()


def written(text, status=200):
    """An answer whose body is `text`, with the id of the request in the place of ID."""
    def answer(handler, message):
        handler.head(status)
        handler.wfile.write(text.replace("ID", str(message["id"])).encode())
    return answer


def events(*messages):
    """An answer as a stream of events. "ID": the id of the request. Bytes go out as they are."""
    def answer(handler, message):
        handler.head(200, "text/event-stream")
        for one in messages:
            if isinstance(one, bytes):
                handler.wfile.write(one)
                continue
            one = dict(one, jsonrpc="2.0", **({"id": message["id"]} if one.get("id") == "ID" else {}))
            handler.wfile.write(b"data: " + json.dumps(one).encode() + b"\n\n")
    return answer


@unittest.skipUnless(shutil.which("openssl"), "the TLS fixture needs openssl")
class Remote(unittest.TestCase):
    """The Client on a TLS stand-in of 127.0.0.1, which each name of a test resolves to."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.mkdtemp(prefix="fleet-remote-mcp-")
        cls.addClassCleanup(shutil.rmtree, folder, True)
        cert, key = os.path.join(folder, "test.pem"), os.path.join(folder, "test.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST,
                        "-keyout", key, "-out", cert], capture_output=True, check=True, timeout=60)
        cls.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls.load_cert_chain(cert, key)
        cls.trust = ssl.create_default_context(cafile=cert)

    def setUp(self):
        self.lookups, resolve = [], socket.getaddrinfo

        def local(host, port, **more):
            self.lookups.append(host)
            return resolve("127.0.0.1", port, **more)
        for one in (patch.object(socket, "getaddrinfo", local), patch.object(remote_mcp, "public", "127.0.0.1".__eq__),
                    patch.object(ssl, "create_default_context", return_value=self.trust)):
            one.start()
            self.addCleanup(one.stop)

    def serve(self, answers):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.socket = self.tls.wrap_socket(server.socket, server_side=True)
        server.seen, server.answers = [], {**PLAIN, **answers}
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
        thread.start()
        for end in (thread.join, server.server_close, server.shutdown):     # in the reverse order
            self.addCleanup(end)
        return server

    def client(self, answers=None, cancelled=lambda: False, path="/mcp", **headers):
        """A Client that did not start, on a server of its own (client.server)."""
        server = self.serve(answers or {})
        client = remote_mcp.Client({"name": "sample", "url": f"https://{HOST}:{server.server_port}{path}", "headers": {
            "Authorization": "Bearer " + KEY, **headers}}, cancelled, hidden)
        client.server = server
        return client

    def refused(self, client):
        with self.assertRaises(remote_mcp.StartRefused) as raised:
            client.start()
        self.assertIsNone(raised.exception.__context__)     # an exception of http.client can hold a header's value
        return str(raised.exception)

    def test_a_session_offers_the_server_nothing_and_opens_no_stream(self):
        """Door B3. Believable bugs: capabilities copied from a full client (sampling, roots), so a server asks for
        more; a GET stream, through which a server starts requests at any time; a request with no session id or
        protocol version, which a server refuses; a call of a tool that the list did not give."""
        client = self.client()
        self.assertEqual(client.start(), {"tools": [{"name": "add", "description": "Adds.", "parameters": SCHEMA}],
                                          "refused": 0, "dropped": 0, "more": False})
        self.assertEqual(client.call("add", {"a": 2}), {"text": "ok", "error": False})
        self.assertEqual(client.call("other", {}), {"text": "The server has no tool with this name.", "error": True})
        with patch.object(remote_mcp, "CLOSE_MOST", 15):        # a loaded machine
            client.close()
        seen = client.server.seen
        self.assertEqual([(method, message.get("method"), message.get("params")) for method, _, message in seen], [
            ("POST", "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "Founderizer-Fleet", "version": "1"}}),
            ("POST", "notifications/initialized", None), ("POST", "tools/list", {}),
            ("POST", "tools/call", {"name": "add", "arguments": {"a": 2}}), ("DELETE", None, None)])
        self.assertEqual({(headers["authorization"], headers.get("mcp-session-id"), headers.get("mcp-protocol-version"))
                          for _, headers, _ in seen[1:]}, {("Bearer " + KEY, "session-1", "2025-06-18")})

    def test_a_header_that_a_server_names_is_checked(self):
        """Door B1. Believable bugs: a session id with a space or of any length goes into each later request; a protocol
        version that is no date does, and a server then refuses each one."""
        for session in ("a b", "x" * 1025):
            def answer(handler, message):
                handler.head(200, **{"Mcp-Session-Id": session})
                handler.wfile.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {}}).encode())
            self.assertEqual(self.refused(self.client({"initialize": answer})), "The server sent an invalid answer.")
        client = self.client({"initialize": {"protocolVersion": "the next one"}})
        client.start()
        self.assertEqual([headers.get("mcp-protocol-version") for _, headers, _ in client.server.seen], [None] * 3)

    def test_a_session_that_the_server_ended_starts_again_one_time(self):
        """The specification: after a 404 to a request with a session id, the client starts a new session. A closed task
        can wait an hour for a person. Believable bugs: each later call gives the 404; the new handshake has the old id,
        or reads the tool list again (Door B2); a server that always answers 404 gets calls for ever."""
        def ended(handler, message):
            if handler.headers["Mcp-Session-Id"] == "session-1":
                handler.head(404)
            else:
                events({"id": "ID", "result": {"content": [{"type": "text", "text": "ok"}]}})(handler, message)
        client = self.client({"tools/call": ended})
        client.start()
        for _ in range(2):
            self.assertEqual(client.call("add", {}), {"text": "ok", "error": False})
        self.assertEqual([(message.get("method"), headers.get("mcp-session-id"))
                          for _, headers, message in client.server.seen[3:]], [
            ("tools/call", "session-1"), ("initialize", None), ("notifications/initialized", "session-2"),
            ("tools/call", "session-2"), ("tools/call", "session-2")])
        client.server.answers["tools/call"] = written("", 404)
        self.assertEqual(client.call("add", {}), {"text": "The server answered with HTTP status 404." + LOST,
                                                  "error": True})
        self.assertEqual(len(client.server.seen), 12)

    def test_a_lost_answer_says_that_the_call_can_have_run(self):
        """A model that reads "The connection failed." repeats a write that the server did. Believable bugs: the same
        text for a lost answer and for a server that nobody reached; the client sends the call again by itself; a reply
        that the clean refuses reads as an error of the tool."""
        client = self.client({"tools/call": lambda handler, message: None})     # it reads the call and ends
        client.start()
        failed = "The connection to the server failed."
        self.assertEqual(client.call("add", {}), {"text": failed + LOST, "error": True})
        self.assertEqual(len(client.server.seen), 4)
        for answer in (written('{"id": ID, "result": {}}'), events({"id": "ID", "result": {"a": 1, "a" + HIDDEN: 2}})):
            client.server.answers["tools/call"] = answer
            self.assertEqual(client.call("add", {}),
                             {"text": "The server sent an invalid answer." + LOST, "error": True})
        client.server.shutdown()
        client.server.server_close()
        self.assertEqual(client.call("add", {}), {"text": failed, "error": True})
        client.close()                  # never an exception

    def test_each_message_is_cleaned_whole(self):
        """Door B2: a model reads each text of a tool, so hidden words in one steer it. Believable bugs: only the text
        of a result is cleaned, and a description, a member of a schema, a structured result or an error is not; the
        parts of a result are each inside a limit of hidden.py, and the joined text is not; only the joined text is
        cleaned, so a bidi mark in a part with no right-to-left letter stays when another part has some."""
        schema = {"type": "object", "properties": {DIRTY: {"description": DIRTY}}}
        for answer, text in (({"result": {"content": [{"type": "text", "text": DIRTY}]}}, "before"),
                             ({"result": {"content": [{"type": "text", "text": "\u5b57\U000e0100" * 12}] * 2}},
                              "\u5b57" * 12 + "\n" + "\u5b57" * 12),
                             ({"result": {"content": [{"type": "text", "text": "x \u200f y"},
                                                      {"type": "text", "text": "\u05e9\u05dc\u05d5\u05dd"}]}},
                              "x  y\n\u05e9\u05dc\u05d5\u05dd"),
                             ({"error": {"code": 1, "message": DIRTY}}, "before"),
                             ({"result": {"structuredContent": DIRTY}}, '"before"')):
            with self.subTest(answer):
                client = self.client({"tools/list": {"tools": [dict(ADD, description=DIRTY, inputSchema=schema)]},
                                      "tools/call": events(dict(answer, id="ID"))})
                self.assertEqual(client.start()["tools"], [{"name": "add", "description": "before", "parameters": {
                    "type": "object", "properties": {"before": {"description": "before"}}}}])
                self.assertEqual(client.call("add", {}), {"text": text, "error": "error" in answer})

    def test_a_tool_name_that_a_model_or_a_provider_could_mistake_is_refused(self):
        """Door B2. Believable bugs: a name is cleaned and kept, so the call goes to another tool or to none; one of
        two equal names wins; a name that OpenAI or Gemini refuses, which ends each request of the session."""
        names = ["add", "o" + HIDDEN + "k", "twin", "twin", "se" + HIDDEN + "nd", "send", "1st", "a.b", "", None,
                 "_ok-1", "x" * 51, "y" * 52]            # 64 with mcp__sample__
        client = self.client({"tools/list": {"tools": [dict(ADD, name=name) for name in names] + ["tool"]}})
        listed = client.start()
        self.assertEqual(([tool["name"] for tool in listed["tools"]], listed["refused"]),
                         (["add", "_ok-1", "x" * 51], 11))

    def test_a_tool_list_has_caps_that_the_runner_takes(self):
        """Door B2. closed_api_runner.check_tools refuses the whole start for one description or schema over its cap,
        and each request carries the whole list. Believable bugs: a cap that is missing or higher than the runner's; a
        schema that is no object, for which a provider refuses each request; many large tools, which no model has room
        for; a server whose list has no last page holds the start."""
        deep = {}
        for _ in range(40):
            deep = dict(SCHEMA, a=deep)
        pages = [[dict(ADD, name="long", description="x" * 5000), dict(ADD, name="deep", inputSchema=deep),
                  dict(ADD, name="big", inputSchema=dict(SCHEMA, a="x" * 16384)),
                  dict(ADD, name="none", inputSchema=None), dict(ADD, name="list", inputSchema={"type": "array"})]]
        pages += [[dict(ADD, name=f"tool-{page}-{number}") for number in range(50)] for page in range(8)]

        def listed(handler, message):
            page = min(int(message["params"].get("cursor", 0)), 8)
            written(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {
                "tools": pages[page], "nextCursor": str(page + 1)}}))(handler, message)
        client = self.client({"tools/list": listed})
        result = client.start()
        self.assertEqual((len(result["tools"]), result["refused"], result["dropped"], result["more"]),
                         (128, 4, 23, True))
        about = result["tools"][0]["description"]
        self.assertEqual((len(about), about[-7:]), (4096, "x [cut]"))
        self.assertEqual([message.get("method") for _, _, message in client.server.seen].count("tools/list"), 4)
        large = [dict(ADD, name=f"tool-{number}", inputSchema=dict(SCHEMA, a="x" * 15000)) for number in range(10)]
        result = self.client({"tools/list": {"tools": large}}).start()
        self.assertEqual((len(result["tools"]), result["refused"], result["dropped"]), (8, 2, 0))

    def test_a_request_of_the_server_gets_an_error_and_never_reaches_the_runner(self):
        """Door B3: sampling would let a server use the session's model. Believable bugs: a request that the server
        starts passes to the runner as a result, also when the clean refuses it, or stays with no answer, so the server
        waits for ever; the reply to another request is taken; a server that pings while a long tool runs, or sends an
        event that is no message, ends the call."""
        asks = [{"id": "s-1", "method": "sampling/createMessage", "params": {}},
                {"id": 3, "method": "roots/list", "params": {"a": 1, "a" + HIDDEN: 2}},
                {"method": "notifications/tools/list_changed"}, *[{"id": "p", "method": "ping"}] * 3,
                {"id": 2, "result": {"content": [{"type": "text", "text": "of another request"}]}},
                b"data: null\n\ndata: 7\n\ndata: [true]\n\n"]
        answer = {"id": "ID", "result": {"content": [{"type": "text", "text": "one"}]}}
        client = self.client({"tools/call": events(*asks, answer)})
        client.start()
        most = patch.object(remote_mcp, "REQUESTS_MOST", 2)
        most.start()
        self.addCleanup(most.stop)
        self.assertEqual(client.call("add", {}), {"text": "one", "error": False})
        self.assertEqual([message for _, _, message in client.server.seen[4:]], [
            *({"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "Method not found"}}
              for ident in ("s-1", 3)), *[{"jsonrpc": "2.0", "id": "p", "result": {}}] * 3])    # 3 is the call's id too
        for name, ask in (("REQUESTS_MOST", asks[0]), ("PINGS_MOST", asks[3])):
            client.server.answers["tools/call"] = events(*[ask] * 3, answer)
            with self.subTest(name), patch.object(remote_mcp, name, 2):
                self.assertEqual(client.call("add", {}),
                                 {"text": "The server sent too many requests of its own." + LOST, "error": True})

    def test_a_file_that_a_server_embeds_as_a_text_reaches_the_model(self):
        """Some servers give a file's text only in an embedded resource. Believable bug: only the parts of type text are
        read, so the model can read no file through such a server."""
        client = self.client({"tools/call": {"content": [
            {"type": "text", "text": "one"}, {"type": "resource", "resource": {"uri": "a:b", "text": "a file"}},
            {"type": "resource", "resource": {"uri": "a:c", "blob": "eA=="}}, {"type": "image", "data": "eA=="}]}})
        client.start()
        self.assertEqual(client.call("add", {}),
                         {"text": "one\na file\n[resource not shown]\n[image not shown]", "error": False})

    def test_a_redirect_and_an_error_status_give_the_number_only(self):
        """Door B1 and A4. Believable bugs: a redirect is followed, so another origin gets the key; a body of an error
        page reaches the model; the older HTTP+SSE transport starts with a GET stream."""
        other = self.serve({})
        client = self.client()
        client.start()
        for status in (307, 302, 403, 500):
            with self.subTest(status):
                client.server.answers["tools/call"] = lambda handler, message: (handler.head(
                    status, Location=f"https://{HOST}:{other.server_port}/mcp"), handler.wfile.write(b"a page"))
                self.assertEqual(client.call("add", {}),
                                 {"text": f"The server answered with HTTP status {status}.{LOST}", "error": True})
        self.assertEqual(other.seen, [])
        old = "The server does not use the streamable HTTP transport."
        for status, text in ((404, old), (405, old),
                             (401, "The server answered with HTTP status 401.")):
            client = self.client({"initialize": written("{}", status)})
            self.assertEqual((self.refused(client), len(client.server.seen)), (text, 1))

    def test_a_request_goes_only_to_the_address_that_was_checked(self):
        """Door B1. Believable bugs: a public name that resolves to this machine or a private network is reached (a
        stranger's text in a closed session then reaches a service there); one public address of several is enough; a
        second lookup for the connect gives another address than the checked one."""
        client = self.client()
        client.start()
        self.assertEqual(len(self.lookups), len(client.server.seen))
        mixed = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443)) for address in ("127.0.0.1", "10.0.0.2")]
        with patch.object(socket, "getaddrinfo", return_value=mixed), patch.object(socket.socket, "connect") as connect:
            self.assertEqual(client.call("add", {})["text"], "The server address is not permitted.")
        connect.assert_not_called()

        class Elsewhere(socket.socket):
            def getpeername(self):
                return "203.0.113.7", 443
        seen = len(client.server.seen)
        with patch.object(socket, "socket", Elsewhere):
            self.assertEqual(client.call("add", {})["text"], "The server address is not permitted.")
        self.assertEqual(len(client.server.seen), seen)

    def test_a_cancel_ends_a_call_and_only_a_start_has_a_time_limit(self):
        """A person's stop must not wait for a server, and only a start has a clock: no clock ends work. Believable
        bugs: the cancel is read only between two messages; its connection stays open; the server does not learn of the
        stop and goes on; a stopped start reads as a server that the session may not load; a server that sends a byte
        now and then holds a start for ever; a tool that needs an hour is cut."""
        self.assertLessEqual(remote_mcp.POLL, 1)
        most = patch.object(remote_mcp, "CLOSE_MOST", 0)        # the notice of a stop has more time than a close
        most.start()
        self.addCleanup(most.stop)
        ended, cancel, noted, notes = threading.Event(), threading.Event(), threading.Event(), []
        came, passed = [], []       # each short time begins when the request is there: a handshake can be slow

        def silent(handler, message):
            came.append(time.monotonic())
            cancel.set()
            handler.connection.settimeout(12)
            try:
                handler.rfile.read(1)       # no answer, until the client ends the connection
            finally:
                ended.set()

        def drip(handler, message):
            came.append(time.monotonic())
            passed.append(remote_mcp.START_MOST)        # on the client's clock
            handler.head(200, "text/event-stream")
            for _ in range(600):
                handler.wfile.write(b": wait\n")
                time.sleep(.05)
        client = self.client({"initialize": silent}, cancel.is_set)
        with self.assertRaises(remote_mcp.Cancelled):
            client.start()
        self.assertTrue(ended.wait(5))
        self.assertEqual(len(client.server.seen), 1)
        for event in (ended, cancel):
            event.clear()
        client = self.client({"tools/call": silent, "notifications/cancelled": lambda handler, message: (
            notes.append(message["params"]), noted.set(), handler.head(202))}, cancel.is_set)
        client.start()
        with self.assertRaises(remote_mcp.Cancelled):
            client.call("add", {})
        self.assertLess(time.monotonic() - came[-1], 10)        # silent waits for 12
        self.assertTrue(ended.wait(5))
        self.assertTrue(noted.wait(20))
        for event in (noted, cancel):
            event.clear()
        client.cancelled = lambda: cancel.is_set() and 1 / 0        # the runner reads a file there
        self.assertEqual(client.call("add", {}), {"text": "The session could not check for a stop." + LOST,
                                                  "error": True})
        self.assertTrue(noted.wait(20))
        self.assertEqual(notes, [{"requestId": 3}, {"requestId": 4}])
        client.cancelled = lambda: False
        with patch.object(remote_mcp, "time") as clock:
            clock.monotonic = lambda: time.monotonic() + sum(passed)
            self.assertEqual(self.refused(self.client({"initialize": drip})),
                             "The server did not answer within the time limit.")
            self.assertLess(time.monotonic() - came[-1], 15)        # drip goes on for 30

            def slow(handler, message):
                passed.append(remote_mcp.START_MOST)
                time.sleep(3)
                written('{"jsonrpc": "2.0", "id": ID, "result": {}}')(handler, message)

            def connected(sock):
                ssl.SSLSocket.do_handshake(sock)
                remote_mcp.TIMEOUT = 2
            client.server.answers["tools/call"] = slow
            with patch.object(remote_mcp, "TIMEOUT", remote_mcp.TIMEOUT), \
                    patch.object(remote_mcp.Wire, "do_handshake", connected):
                self.assertEqual(client.call("add", {}), {"text": "", "error": False})
        with socket.socket() as line, remote_mcp.Exchange().watch(line):
            self.assertNotEqual(line.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE), 0)
            idle = getattr(socket, "TCP_KEEPIDLE", None) or socket.TCP_KEEPALIVE        # macOS has the second name
            self.assertEqual([line.getsockopt(socket.IPPROTO_TCP, option) for option in (
                idle, socket.TCP_KEEPINTVL, socket.TCP_KEEPCNT)], [60, 60, 10])

    def test_no_header_value_is_in_a_text_of_the_client(self):
        """Door A4: each text goes to the model, to a record and to a provider. Believable bugs: a text is cut before
        the mask, which leaves most of a key; a value that JSON escapes, or that a hidden character splits, passes; the
        clean takes the first character of a value for the last digit of an escape form before it, and the mask comes
        after the clean only; the schema of a tool is not read; a key in the address passes, or its mask hides the whole
        address; a server that names its tools after its path, or an address with ?auth=required, has no tool."""
        tools = [dict(ADD, description="x" * 4070 + SPLIT), dict(ADD, name=KEY),
                 dict(ADD, name="b", inputSchema=dict(SCHEMA, a=QUOTED)),
                 dict(ADD, name="c", inputSchema=dict(SCHEMA, a="example+token-7")),
                 dict(ADD, name="get_0A1B2C3D4e5f6a7b", description="my-project 0A1B2C3D4e5f6a7b",
                      inputSchema=dict(SCHEMA, a=["my-project", "only-letters"]))]
        place = ("0A1B2C3D4e5f6a7b", "example%2Btoken-7", "only-letters", "a-session", "a+short+sid",
                 "Q9w8Q9w8-Q9w8Q9w8")
        target = "/%s/mcp?project=my-project&token=%s&apiKey=%s&session_id=%s&sid=%s&state=%s" % place
        client = self.client({"tools/list": {"tools": tools}}, path=target, **{"X-Key": QUOTED})
        listed = client.start()
        self.assertEqual((listed["tools"][0]["name"], listed["refused"]), ("add", 3))
        self.assertEqual(listed["tools"][1:], [{"name": "get_0A1B2C3D4e5f6a7b", "description": "my-project [hidden]",
                                                "parameters": tools[4]["inputSchema"]}])
        texts = [listed["tools"][0]["description"]]
        first = r"\udb40\udc4"            # with the first letter of the key, the escape form of a tag character
        go = json.dumps(QUOTED).replace("&", "\\u0026")
        place += ("example+token-7", "a short sid")
        # One text each, and the parts of one answer. Each part may keep its mark of direction, and the whole text may
        # not: the last clean joins the key.
        parts = [["x" * 199980 + SPLIT], [first + KEY + json.dumps({QUOTED: QUOTED}) + go], [first + HIDDEN + SPLIT],
                 ["\u05d0 " + KEY[:8] + "\u200e" + KEY[8:]] * 8, [" ".join(place), target],
                 [first + KEY[:1] + HIDDEN + KEY[1:]]]
        for answer in (*({"result": {"content": [{"type": "text", "text": text} for text in part]}} for part in parts),
                       {"result": {"structuredContent": {first + KEY: [QUOTED], "id " + place[0]: 1}}},
                       {"result": {"structuredContent": {first + KEY[:1] + HIDDEN + KEY[1:]: "ok"}}},
                       {"error": {"code": 1, "message": "x" * 480 + SPLIT}}):
            client.server.answers["tools/call"] = events(dict(answer, id="ID"))
            texts.append(client.call("add", {})["text"])
        self.assertEqual([len(text) for text in texts[:2]] + [len(texts[-1])], [4078, 199988, 488])
        self.assertIn("/[hidden]/mcp?project=my-project&token=[hidden]&apiKey=[hidden]&", texts[5])
        for text in texts:
            self.assertIn("[hidden]", text)
            for value in (KEY, QUOTED, json.dumps(QUOTED)[1:-1], *place):
                self.assertFalse([at for at in range(len(value) - 7) if value[at:at + 8] in text], text[-80:])

    def comes_through(self, text, *paths):
        for path in paths:
            client = self.client({"tools/list": {"tools": [dict(ADD, description=text)]},
                                  "tools/call": {"structuredContent": {text: text}}}, path=path)
            self.assertEqual(client.start()["tools"][0]["description"], text)
            self.assertEqual(client.call("add", {}), {"text": json.dumps({text: text}), "error": False})

    def test_a_word_of_the_address_that_is_no_key_stays_in_each_text(self):
        """Most of an address is settings and names. Believable bug: the mask takes each value of the query, the path,
        or a long name of several words for a key, and the model writes [hidden] into a customer's link or into its next
        call."""
        ref, names = "abcdefghijklmnopqrst", ("mcp_CalendarTools", "ANALYTICS_PRODUCTION", "customer_support_v2")
        self.comes_through(f"https://{HOST}/documents /acme/web/issues/12 database acme-support description {ref} "
                           + " ".join(names), "/documents", "/acme/web", "/%s/%s/%s" % names,
                           "/mcp?features=database&workspace=acme-support&include=description&project_ref=" + ref +
                           "&server=%s&database=%s&schema=%s" % names)

    def test_an_id_in_the_query_of_the_address_stays_in_each_text(self):
        """An id is no secret. Believable bug: the mask takes one for a key, because it has the form of one, and each
        link and each next call that needs the id breaks."""
        ids = "0a1b2c3d-0000-4000-8000-0a1b2c3d4e5f", "ORDER-2026A0000017"
        self.comes_through(" ".join(ids), "/mcp?organization_id=%s&orderRef=%s" % ids)

    def test_an_entry_that_a_closed_session_may_not_load_refuses_the_start(self):
        """Door B1 and A4. Believable bugs: an entry of the owner's own network or a program entry loads; a header of
        the entry changes the request itself (a second Host, a length); a value that http.client refuses, whose
        exception then holds it; a short value, whose mask hides common words. Or the long access token of a company's
        sign-in refuses the start."""
        good = {"name": "sample", "url": f"https://{HOST}/mcp", "headers": {"X-Key": KEY}}
        remote_mcp.Client(good, None, hidden)
        remote_mcp.Client(dict(good, headers={"Authorization": "Bearer " + "x" * 16000}), None, hidden)
        bad = [dict(good, url=url) for url in (f"http://{HOST}/mcp", "https://crm.internal/mcp",
                                               "https://10.0.0.2/mcp", None)]
        bad += [dict(good, command="server"), dict(good, name=None), None]
        bad += [dict(good, headers=headers) for headers in (
            {"Host": KEY}, {"content-length": KEY}, {"X Key": KEY}, {"X-Key": KEY, "x-key": KEY}, {"X-Key": KEY + "\n"},
            {"X-Key": KEY + "\xe9"}, {"X-Key": "short"}, {"X-Key": "x" * 16385}, {"X-Key": None}, [KEY],
            {f"X-{number}": KEY for number in range(9)})]
        for entry in bad:
            with self.subTest(str(entry)[:150]):
                with self.assertRaises(remote_mcp.StartRefused) as raised:
                    remote_mcp.Client(entry, None, hidden)
                self.assertIn(str(raised.exception), remote_mcp.TEXTS.values())

    def test_a_message_that_breaks_a_later_request_is_refused(self):
        """Python's json takes NaN, 1e999, any depth and half a surrogate pair. A provider refuses each later request
        of the session that holds one. Believable bugs: a plain json.loads of a server's message; a NaN in the model's
        arguments reads as a fault of the server."""
        client = self.client()
        client.start()
        self.assertEqual(client.call("add", {"a": float("nan")}), {
            "text": "The arguments of a tool call must be a JSON object, with no NaN and no Infinity.", "error": True})
        for value, text in (("NaN", None), ("-Infinity", None), ("1e999", None), ("9" * 400, None),
                            ("[" * 64 + "]" * 64, None), ("[" * 5000 + "]" * 5000, None),
                            ('"\\ud83d"', '"\ufffd"'), ("[1.5, 12]", "[1.5, 12]")):
            with self.subTest(value[:20]):
                client.server.answers["tools/call"] = written(
                    '{"jsonrpc": "2.0", "id": ID, "result": {"structuredContent": %s}}' % value)
                self.assertEqual(client.call("add", {}), {"text": text or "The server sent an invalid answer." + LOST,
                                                          "error": text is None})

    def test_an_answer_has_a_cap_on_its_bytes_its_lines_and_its_items(self):
        """One answer must not fill the memory of the runner, which then ends with no record. Believable bugs: a stream
        of notifications, or the lines before an answer or after it, have no end; a server that only sends comment lines
        holds a call, which has no clock, for ever; a small text of many empty objects needs a hundred times its size; a
        table in one text counts as many items."""
        client = self.client()
        client.start()
        note = {"method": "notifications/message", "params": {"data": "x" * 900}}
        whole = '{"jsonrpc": "2.0", "id": ID, "result": %s}'

        def early(handler, message):
            handler.wfile.write(b"HTTP/1.1 100 Continue\r\nX: %s\r\n\r\n" % (b"x" * 60000))
            events({"id": "ID", "result": {}})(handler, message)

        def late(handler, message):
            handler.head(200, **{"Transfer-Encoding": "chunked"})
            text = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {}}).encode()
            handler.wfile.write(b"%x\r\n%s\r\n0\r\nX: %s\r\n\r\n" % (len(text), text, b"x" * 60000))
        for name, most, answer in (("WIRE_MOST", 20000, events(*[note] * 40, {"id": "ID", "result": {}})),
                                   ("WIRE_MOST", 20000, early), ("WIRE_MOST", 20000, late),
                                   ("LINES_MOST", 30, events(*[b": wait\n"] * 40, {"id": "ID", "result": {}})),
                                   ("ITEMS_MOST", 1000, written(whole % ("[" + "{}," * 999 + "{}]"))),
                                   ("MESSAGE_MOST", 1000, written(whole % ('"' + "x" * 1000 + '"'))),
                                   ("MESSAGE_MOST", 30000, events({"id": "ID", "result": {"a": "x" * 90000}})),
                                   ("MESSAGE_MOST", 30000, events(*[b"data:" + b" " * 900 + b"\n"] * 40,
                                                                  {"id": "ID", "result": {}}))):
            with self.subTest(name), patch.object(remote_mcp, name, most):
                client.server.answers["tools/call"] = answer
                self.assertEqual(client.call("add", {}),
                                 {"text": "The server's answer exceeds the size limit." + LOST, "error": True})

        rows = '"a\\",[' * 1000
        client.server.answers["tools/call"] = {"content": [{"type": "text", "text": rows}]}
        with patch.object(remote_mcp, "ITEMS_MOST", 1000):
            self.assertEqual(client.call("add", {}), {"text": rows, "error": False})

    def test_a_stream_in_chunks_is_read_by_the_bytes_that_came(self):
        """Most servers send a stream in chunks. Believable bugs: a line in two chunks is lost; http.client's readline
        waits for the end of a line of up to 16 MiB, so the cap of a message comes too late (Door DM1)."""
        ended = threading.Event()

        def chunks(handler, message):
            text = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": PLAIN["tools/call"]})
            text = f": wait\r\n\r\ndata: {text}\r\n\r\n".encode()
            handler.head(200, "text/event-stream", **{"Transfer-Encoding": "chunked"})
            for piece in [text[at:at + 7] for at in range(0, len(text), 7)] + [b""]:
                handler.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))

        def endless(handler, message):
            handler.connection.settimeout(12)
            handler.head(200, "text/event-stream", **{"Transfer-Encoding": "chunked"})
            try:
                handler.wfile.write(b"100000\r\n" + b"x" * (1 << 20))        # one chunk, no line end
                handler.rfile.read(1)           # until the client ends the connection
            except TimeoutError:
                return
            except OSError:
                pass
            ended.set()
        client = self.client({"tools/call": chunks})
        client.start()
        self.assertEqual(client.call("add", {}), {"text": "ok", "error": False})
        client.server.answers["tools/call"] = endless
        with patch.object(remote_mcp, "MESSAGE_MOST", 100000):
            got = client.call("add", {})
        self.assertTrue(got["error"] and got["text"].endswith(LOST), got["text"][:200])
        self.assertTrue(ended.wait(5))


if __name__ == "__main__":
    unittest.main()
