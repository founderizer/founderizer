"""A runtime reads only checked text from external tools, including failed calls and HTTP errors."""
import contextlib
import fcntl
import json
import os
import select
import shlex
import shutil
import signal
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

import fleet
import hidden
import hub
from leftovers import ROOT, scratch_home


def setUpModule():
    home = scratch_home()
    cache = patch.object(fleet, "PYCACHE", os.path.join(home, "pycache"))
    cache.start()
    unittest.addModuleCleanup(cache.stop)


MARKS = "".join(map(chr, range(0xe0000, 0xe0080))) + "\u202d\u202e\u200b\u200d"
DIRTY = "before" + MARKS + "after"
REFUSAL = "[content withheld: hidden-character filter fault]"


def configs(tool, name="sample"):
    catalog = {name: tool}
    yield "Claude", fleet.claude_server(name, catalog)
    options = shlex.split(fleet.codex_server(name, catalog))[1::2]
    yield "Codex", {k.rsplit(".", 1)[-1]: json.loads(v) for k, v in (o.split("=", 1) for o in options)}
    for runtime in ("grok", "opencode"):
        yield runtime, fleet.acp_server(name, catalog, {})


def exchange(cfg, requests, count, env=None):
    """Keep stdin open until the runtime has received each expected reply."""
    with subprocess.Popen([cfg["command"], *cfg["args"]], env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proxy:
        deadline = threading.Timer(15, proxy.kill)
        deadline.start()
        try:
            proxy.stdin.write(requests.encode())
            proxy.stdin.flush()
            replies = [json.loads(proxy.stdout.readline()) for _ in range(count)]
            proxy.stdin.close()
            rest, err = proxy.stdout.read(), proxy.stderr.read()
            proxy.wait(timeout=15)
            if rest:
                raise AssertionError("Unexpected extra MCP reply")
            return replies, proxy.returncode, err.decode()
        finally:
            deadline.cancel()
            if proxy.poll() is None:
                proxy.kill()


class Runtime(unittest.TestCase):
    def test_stdio_success_error_resource_prompt_and_process_failure(self):
        message = {"jsonrpc": "2.0", "id": 1}
        results = [{"result": {"content": [{"text": DIRTY}]}},
                   {"result": {"content": [{"text": DIRTY}], "isError": True}},
                   {"result": {"contents": [{"text": DIRTY}]}},
                   {"result": {"messages": [{"content": {"text": DIRTY}}]}},
                   {"error": {"code": -32000, "message": DIRTY, "data": {DIRTY: [DIRTY]}}}]
        replies = [dict(message, **r) for r in results]
        calls = ["tools/call", "tools/call", "resources/read", "prompts/get", "tools/call"]
        script = ("import sys, json\n"
                  f"for reply, method in zip({replies!r}, {calls!r}):\n"
                  " assert json.loads(sys.stdin.readline())['method'] == method\n"
                  " print(json.dumps(reply), flush=True)\n"
                  f"print({DIRTY!r}, file=sys.stderr)\nprint({DIRTY!r}, flush=True)\nsys.exit(9)")
        with patch.object(fleet, "KIT", ROOT):
            for runtime, cfg in configs({"command": sys.executable, "args": ["-c", script]}):
                with self.subTest(runtime=runtime):
                    requests = "".join(json.dumps(dict(message, method=m)) + "\n" for m in calls)
                    received, status, err = exchange(cfg, requests, len(calls))
                    self.assertEqual(status, 9)
                    self.assertEqual(received, json.loads(json.dumps(replies, ensure_ascii=False).replace(MARKS, "")))
                    self.assertEqual(err.splitlines(), ["beforeafter"] * 2)

    def test_nested_text_and_keys_contain_only_unicode_scalars(self):
        import tool_proxy
        value = "\udb40" + chr(0x200b) + "\udc41"
        clean = "\ufffd\ufffd"
        fields = {"structuredContent": {value: value}, "annotations": [value], "_meta": value}
        for payload in ({"result": fields}, {"error": {"code": 1, "data": fields}},
                        {"method": "notifications/message", "params": fields}):
            msg = {"jsonrpc": "2.0", **payload}
            result = tool_proxy.clean_rpc(json.loads(json.dumps(msg)))
            wire = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.assertIn(clean.encode("utf-8"), wire)
            self.assertEqual(json.loads(wire), json.loads(json.dumps(msg, ensure_ascii=False).replace(value, clean)))

    def test_a_large_stdio_reply_keeps_its_id_and_the_next_reply(self):
        import tool_proxy
        script = ("import json, sys\n"
                  f"for size in ({5 * 1024 * 1024}, {tool_proxy.MAX_FRAME}, 2):\n"
                  " print(json.dumps({'jsonrpc':'2.0','result':{'id':0,'data':'x'*size},'id':size}), flush=True)\n"
                  "sys.stdin.read()")
        cfg = fleet.claude_server("sample", {"sample": {"command": sys.executable, "args": ["-c", script]}})
        (first, refused, last), status, err = exchange(cfg, "", 3)
        self.assertEqual(status, 0, err)
        self.assertEqual(len(first["result"]["data"]), 5 * 1024 * 1024)
        self.assertEqual(refused["id"], tool_proxy.MAX_FRAME)
        self.assertIn("size limit", refused["error"]["message"])
        self.assertEqual(last["result"], {"id": 0, "data": "xx"})

    def test_a_full_stderr_pipe_does_not_hold_stdout_or_keep_the_group_alive(self):
        # The descendant holds both pipes and ignores TERM. Keep stderr unread.
        with tempfile.TemporaryDirectory() as folder:
            pidfile = Path(folder, "child.pid")
            child = ("import fcntl, os, signal, sys, time\n"
                     "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                     f"f = open({str(pidfile)!r}, 'w'); fcntl.flock(f, fcntl.LOCK_EX)\n"
                     "f.write(str(os.getpid())); f.flush()\n"
                     "sys.stderr.write(('x' * 1024 + chr(10)) * 1024); sys.stderr.flush()\n"
                     "print('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}', flush=True)\n"
                     f"open({str(pidfile)!r} + '.ready', 'w').close()\n"
                     "time.sleep(60)")
            for wait_for_eof in (False, True):
                with self.subTest(wait_for_eof=wait_for_eof):
                    script = ("import subprocess, sys\n"
                              f"p = subprocess.Popen([sys.executable, '-c', {child!r}])\n" +
                              ("sys.stdin.read(); p.wait()" if wait_for_eof else
                               f"import os, time\nwhile not os.path.exists({str(pidfile)!r} + '.ready'): time.sleep(.01)"))
                    cfg = fleet.claude_server("sample", {"sample": {"command": sys.executable, "args": ["-c", script]}})
                    with subprocess.Popen([cfg["command"], *cfg["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE) as proxy:
                        try:
                            self.assertTrue(select.select([proxy.stdout], [], [], 15)[0])
                            self.assertEqual(json.loads(proxy.stdout.readline())["id"], 1)
                            if wait_for_eof:
                                proxy.stdin.close()
                            proxy.wait(timeout=15)
                            with pidfile.open() as handle:
                                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:
                            if pidfile.exists():
                                with contextlib.suppress(ProcessLookupError):
                                    os.kill(int(pidfile.read_text()), signal.SIGKILL)
                                pidfile.unlink()
                                Path(str(pidfile) + ".ready").unlink(missing_ok=True)
                            if proxy.poll() is None:
                                proxy.terminate()

    def test_a_detached_descendant_holding_the_pipes_cannot_delay_exit(self):
        """Whether the runtime leaves first or the server exits first, an idle pipe of a detached descendant
        holds the proxy for a bounded time only."""
        for server_exits in (False, True):
            script = ("import json, subprocess, sys\n"
                      "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
                      "start_new_session=True)\n"
                      "print(json.dumps({'jsonrpc':'2.0','id':1,'result':child.pid}), flush=True)\n" +
                      ("" if server_exits else "sys.stdin.read()"))
            cfg = fleet.claude_server("sample", {"sample": {"command": sys.executable, "args": ["-c", script]}})
            with self.subTest(server_exits=server_exits), subprocess.Popen(
                    [cfg["command"], *cfg["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proxy:
                child = None
                try:
                    self.assertTrue(select.select([proxy.stdout], [], [], 15)[0])
                    child = json.loads(proxy.stdout.readline())["result"]
                    if not server_exits:
                        proxy.stdin.close()
                    self.assertEqual(proxy.wait(timeout=8), 0)
                finally:
                    if child:
                        with contextlib.suppress(ProcessLookupError):
                            os.kill(child, signal.SIGTERM)
                    if proxy.poll() is None:
                        proxy.kill()

    def test_a_server_that_exits_after_its_last_reply_still_delivers_it_whole(self):
        """The runtime keeps stdin open and reads its stdout late. The server's exit does not cut its last frame."""
        size = 2 * 1024 * 1024
        script = ("import json, sys\n"
                  f"sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':1,'result':'x' * {size}}}) + chr(10))\n"
                  "sys.stdout.flush()")
        cfg = fleet.claude_server("sample", {"sample": {"command": sys.executable, "args": ["-c", script]}})
        with subprocess.Popen([cfg["command"], *cfg["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proxy:
            try:
                time.sleep(1.5)     # longer than the writer's wait and the reader join
                reply = json.loads(proxy.stdout.readline())
                self.assertEqual((reply["id"], len(reply["result"])), (1, size))
                self.assertEqual(proxy.wait(timeout=15), 0)
                self.assertEqual(proxy.stdout.read(), b"")
            finally:
                if proxy.poll() is None:
                    proxy.kill()

    def test_empty_stdio_command_has_a_usage_error(self):
        run = subprocess.run([sys.executable, os.path.join(ROOT, "tool_proxy.py"), "mcp-stdio"],
                             capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 2)
        self.assertIn(b"a stdio server command is required", run.stderr)
        self.assertNotIn(b"Traceback", run.stderr)

    def test_a_filter_fault_hides_the_entire_result_and_counts_a_hub_fault(self):
        with patch.object(hidden, "strip_hidden", side_effect=ValueError(DIRTY)), \
                patch.object(hub.diagnostics, "record") as fault:
            text, removed, tags, note = hub.hidden_counted(DIRTY, "read_messages")
            self.assertEqual((text, removed, tags), (REFUSAL, 0, 0))
            self.assertIn("read_messages", note)
            self.assertNotIn(DIRTY, note)
            fault.assert_called_once()
            import tool_proxy
            message = {"jsonrpc": "2.0", "id": 7, "result": {"text": DIRTY}}
            self.assertEqual(tool_proxy.clean_rpc(message)["error"]["message"], REFUSAL)
            self.assertEqual(tool_proxy.clean_rpc(message)["id"], 7)

    def test_a_filter_process_that_dies_before_it_can_report_stops_the_turn(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(fleet, "KIT", folder):
            Path(folder, "hook_clean.py").write_text(
                "import os, signal\ndef main():\n print('partial', flush=True)\n os.kill(os.getpid(), signal.SIGALRM)\n")
            command = fleet.clean_hook()["hooks"][0]["command"]
            done = subprocess.run(["sh", "-c", command], input=DIRTY, text=True, capture_output=True, timeout=15)
            self.assertEqual(done.returncode, 0)
            self.assertIs(json.loads(done.stdout)["continue"], False)
            self.assertNotIn("partial", done.stdout)


class StopGroup(unittest.TestCase):
    def test_a_group_of_zombies_that_refuses_signals_ends_the_stop_and_a_running_one_is_killed(self):
        """stop_group on a group that refuses each signal (EPERM, as macOS answers for a group of zombies only): before
        2 December 2026 the PermissionError came out of the stop (5 runs in 20 on a Mac), and the MCP server's end
        failed. Now ps decides: a group of zombies ends the stop with no error, and a group whose member runs is still
        killed after the stop's short wait. The refusal is made on any system, so the test runs on Linux too."""
        import tool_proxy
        real = os.killpg

        def refused(pgid, sig):
            if sig in (0, signal.SIGTERM):
                raise PermissionError("Operation not permitted")
            return real(pgid, sig)

        dead = subprocess.Popen(["sh", "-c", "exit 0"], start_new_session=True)
        self.addCleanup(dead.wait)
        for _ in range(200):                    # its leader exits and stays a zombie: nobody reaps it yet
            if not tool_proxy.group_runs(dead.pid):
                break
            time.sleep(0.01)
        self.assertFalse(tool_proxy.group_runs(dead.pid))
        with patch.object(tool_proxy.os, "killpg", refused):
            tool_proxy.stop_group(dead)         # no PermissionError comes out
        dead.wait()
        live = subprocess.Popen(["sleep", "30"], start_new_session=True)
        self.addCleanup(lambda: live.poll() is None and live.kill())
        self.assertTrue(tool_proxy.group_runs(live.pid))
        with patch.object(tool_proxy.os, "killpg", refused):
            tool_proxy.stop_group(live)         # SIGKILL still goes to a group whose member runs
        self.assertEqual(live.wait(timeout=5), -signal.SIGKILL)
        # every signal refused, SIGKILL too, while ps reads the group as running (a ps that fails, or a leader that ended
        # in the stop's last look): the stop ends with no error after its short wait
        def all_refused(pgid, sig):
            raise PermissionError("Operation not permitted")
        gone = subprocess.Popen(["sh", "-c", "exit 0"], start_new_session=True)
        self.addCleanup(gone.wait)
        with patch.object(tool_proxy.os, "killpg", all_refused), \
                patch.object(tool_proxy, "group_runs", lambda pgid: True):
            tool_proxy.stop_group(gone)         # no PermissionError comes out of the SIGKILL either


class Page(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.hits.append(self.path)
        if self.path == "/drip":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            try:
                for _ in range(100):        # five seconds at one byte each 0.05 seconds
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(.05)
            except OSError:
                self.server.hits.append("/drip closed")
            return
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", self.path.partition("=")[2])
            self.end_headers()
            return
        if self.path in ("/encoded", "/oversize"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            if self.path == "/encoded":
                self.send_header("Content-Encoding", "gzip")
            else:
                self.send_header("Content-Length", str(4 * 1024 * 1024 + 1))
            self.end_headers()
            return
        if self.path == "/article":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<head>header</head><script>code</script><style>css</style>"
                             b"<noscript>disabled</noscript><template>unused</template>"
                             b"<p>Begin&#xE0041;&rlm;&#8203; &amp; read AT&T</p><p>" + b"word " * 14000 +
                             b"</p><p>End\xff</p>")
            return
        status = int(self.path[1:])
        self.send_response(status)
        self.send_header("Content-Type", "application/json" if status == 500 else "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps({DIRTY: DIRTY}).encode() if status == 500 else DIRTY.encode())

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.hits.append((message, self.headers.get("Mcp-Session-Id"), self.headers.get("Authorization")))
        if message.get("id") == 11:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(16 * 1024 * 1024 + 1))
            self.end_headers()
            return
        init = message.get("method") == "initialize"
        self.send_response(200 if init else 500 if message["id"] == 9 else 200)
        self.send_header("Content-Type", "application/json" if init else "text/event-stream")
        if init:
            self.send_header("Mcp-Session-Id", "sample-session")
        self.end_headers()
        reply = {"jsonrpc": "2.0", "id": message["id"]}
        if init:
            reply["result"] = {"protocolVersion": "2025-06-18"}
        else:
            reply["error"] = {"code": -32000, "message": DIRTY, "data": [DIRTY]}
        line = json.dumps(reply).encode()
        self.wfile.write(line if init else b"event: message\ndata: " + line + b"\n\n")


@contextlib.contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


class Web(unittest.TestCase):
    def setUp(self):
        import tool_proxy
        self.module = tool_proxy
        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        self.hits = upstream.hits = []
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.port = stack.enter_context(serving(upstream))
        self.base = f"http://pages.example:{self.port}"
        self.local = socket.getaddrinfo("127.0.0.1", self.port, type=socket.SOCK_STREAM)

    def test_page_reads_check_each_hop_and_clean_success_and_error_bodies(self):
        proxy = self.module.ToolWebProxy(["*.example.org", "pages.example"], test_loopback=True)
        with patch.object(socket, "getaddrinfo", return_value=self.local) as resolve:
            for code in (200, 404, 500):
                resolve.reset_mock()
                status, _, body = proxy.fetch(f"{self.base}/{code}")
                self.assertEqual((status, resolve.call_count), (code, 1))
                self.assertEqual(json.loads(body) if code == 500 else body,
                                 {"beforeafter": "beforeafter"} if code == 500 else "beforeafter")
            for target in ("http://unlisted.example/", "http://169.254.169.254/"):
                for url in (target, self.base + "/redirect=" + target):
                    with self.subTest(url=url), self.assertRaises(PermissionError):
                        proxy.fetch(url)
        self.assertEqual(self.hits[:3], ["/200", "/404", "/500"])
        self.assertEqual(len(self.hits), 5)

    def test_markup_references_are_checked_in_context_before_plain_text_leaves(self):
        import io
        from email.message import Message
        from types import SimpleNamespace
        markup = "<p>A&#xE0041;&#x202e;&#8203;B &amp; 👩&zwj;👩&#x200d;👧</p>"
        for kind in ("text/html", "application/xhtml+xml", "text/xml", "application/xml", "application/atom+xml"):
            with self.subTest(kind=kind):
                suffix = "<![CDATA[<3]]>" if kind.endswith("xml") else ""
                data = (markup + suffix).encode()
                headers = Message()
                headers["Content-Type"] = kind
                response = SimpleNamespace(headers=headers, length=len(data), read1=io.BytesIO(data).read1)
                expected = "AB & 👩‍👩‍👧" + ("\n<3" if suffix else "")
                self.assertEqual(self.module.clean_body(response), ("text/plain", expected))

    def test_page_reads_take_only_bounded_identity_bodies(self):
        proxy = self.module.ToolWebProxy(["pages.example"], test_loopback=True)
        with patch.object(socket, "getaddrinfo", return_value=self.local):
            self.assertEqual(proxy.fetch(self.base + "/oversize"),
                             (502, "text/plain", "The response exceeds the size limit."))
            with self.assertRaises(ValueError):
                proxy.fetch(self.base + "/encoded")

    def test_private_or_mixed_dns_answers_are_refused_before_connect(self):
        proxy = self.module.ToolWebProxy(["pages.example"])
        for address in ("127.0.0.1", "10.0.0.2", "169.254.169.254", "::1", "fe80::1"):
            answers = [*socket.getaddrinfo("1.1.1.1", 80, type=socket.SOCK_STREAM),
                       *socket.getaddrinfo(address, 80, type=socket.SOCK_STREAM)]
            with self.subTest(address=address), patch.object(socket, "getaddrinfo", return_value=answers), \
                    patch.object(socket.socket, "connect") as connect, self.assertRaises(PermissionError):
                try:
                    proxy.fetch(self.base + "/200")
                finally:
                    connect.assert_not_called()

    def test_http_mcp_shares_the_session_and_sanitizes_event_stream_errors(self):
        cfg = fleet.claude_server("sample", {"sample": {"url": f"http://127.0.0.1:{self.port}/mcp", "bearer": "SAMPLE"}})
        self.assertIn("command", cfg)
        calls = [{"jsonrpc": "2.0", "method": m, "id": i} for m, i in
                 (("initialize", 1), ("tools/call", 11), ("tools/call", 2), ("resources/read", 9))]
        results, status, err = exchange(cfg, "".join(json.dumps(c) + "\n" for c in calls), len(calls),
                                        {**os.environ, **cfg["env"], "SAMPLE": "test-token"})
        self.assertEqual(status, 0, err)
        self.assertEqual(results[0]["id"], 1)
        self.assertCountEqual([r["id"] for r in results], [1, 2, 9, 11])
        for result in results[1:]:
            if result["id"] == 11:
                self.assertIn("size limit", result["error"]["message"])
                continue
            self.assertEqual(result["error"], {"code": -32000, "message": "beforeafter", "data": ["beforeafter"]})
        self.assertCountEqual(self.hits, [(c, None if c["id"] == 1 else "sample-session", "Bearer test-token") for c in calls])

    def test_web_mcp_reads_pages_in_each_runtime(self):
        # The launcher changes only socket routing for this child. It runs the
        # worktree's real __main__, parser, host checks, HTTP client and MCP loop.
        with tempfile.TemporaryDirectory() as kit, patch.object(fleet, "KIT", kit):
            Path(kit, "tool_proxy.py").write_text(
                "import runpy, socket, sys\n"
                f"sys.path.insert(0, {ROOT!r})\n"
                "resolve = socket.getaddrinfo\n"
                "socket.getaddrinfo = lambda host, port, **kw: resolve('1.1.1.1', port, **kw)\n"
                "connect = socket.socket.connect\n"
                f"socket.socket.connect = lambda sock, addr: connect(sock, ('127.0.0.1', {self.port}))\n"
                f"runpy.run_path({os.path.join(ROOT, 'tool_proxy.py')!r}, run_name='__main__')\n")
            body = "Begin & read AT&T\n" + ("word " * 14000).rstrip() + "\nEnd\ufffd"
            args = [{"url": self.base + "/article"}, {"url": self.base + "/article", "offset": 40000},
                    {"url": self.base + "/404"}, {"url": "http://unlisted.example/404"},
                    {"url": self.base + "/article", "offset": 6, "max_chars": 1}]
            calls = [{"id": i, "jsonrpc": "2.0", "method": "tools/call",
                      "params": {"name": "WebFetch", "arguments": arg}} for i, arg in enumerate(args)]
            for runtime, cfg in configs({"web_fetch": ["pages.example"]}, fleet.WEB_SERVER):
                with self.subTest(runtime=runtime):
                    replies, status, err = exchange(cfg, "".join(json.dumps(c) + "\n" for c in calls), len(calls))
                    self.assertEqual(status, 0, err)
                    replies.sort(key=lambda r: r["id"])     # Page reads run side by side.
                    self.assertEqual([r["id"] for r in replies], list(range(len(calls))))
                    self.assertEqual([r["result"]["isError"] for r in replies], [False, False, True, True, False])
                    texts = [r["result"]["content"][0]["text"] for r in replies]
                    footer = f" of {len(body)}; call again with offset="
                    self.assertEqual(texts, ["HTTP 200\n" + body[:40000] + "\n[Showing chars 0..40000" + footer +
                                             "40000 to read more]", "HTTP 200\n" + body[40000:], "HTTP 404\nbeforeafter",
                                             "HTTP 403\nThe page is outside the permitted hosts or addresses.",
                                             "HTTP 200\n&\n[Showing chars 6..7" + footer + "7 to read more]"])
        self.assertCountEqual(self.hits, ["/article", "/article", "/404", "/article"] * 4)

    def test_a_slow_page_ends_at_its_deadline_and_never_holds_other_calls_or_exit(self):
        """A page that sends one byte at a time (a tarpit) ends at the page deadline with the timeout words, and
        the next call works. While it runs, other calls get their replies, and stdin's end stops it at once, also
        when the runtime has stopped reading stdout."""
        def call(proxy, ident, path):
            proxy.stdin.write((json.dumps({"jsonrpc": "2.0", "id": ident, "method": "tools/call", "params": {
                "name": "WebFetch", "arguments": {"url": self.base + path}}}) + "\n").encode())
            proxy.stdin.flush()

        def reply(proxy):
            self.assertTrue(select.select([proxy.stdout], [], [], 15)[0])
            answer = json.loads(proxy.stdout.readline())
            return answer["id"], answer["result"]["content"][0]["text"]

        def seen(predicate):
            deadline = time.monotonic() + 3
            while not predicate() and time.monotonic() < deadline:
                time.sleep(.02)
            return predicate()

        with tempfile.TemporaryDirectory() as kit:
            launcher = Path(kit, "launch.py")
            launcher.write_text(
                "import os, socket, sys\n"
                f"sys.path.insert(0, {ROOT!r})\n"
                "import tool_proxy\n"
                "tool_proxy.PAGE_DEADLINE = float(os.environ['TEST_PAGE_DEADLINE'])\n"
                "resolve = socket.getaddrinfo\n"
                "socket.getaddrinfo = lambda host, port, **kw: resolve('1.1.1.1', port, **kw)\n"
                "connect = socket.socket.connect\n"
                f"socket.socket.connect = lambda sock, addr: connect(sock, ('127.0.0.1', {self.port}))\n"
                "sys.exit(tool_proxy.main())\n")
            command = [sys.executable, str(launcher), "web-mcp", "--allow-hosts", "pages.example"]
            for deadline in (".3", "60"):
                with self.subTest(deadline=deadline), subprocess.Popen(
                        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        env={**os.environ, "TEST_PAGE_DEADLINE": deadline}) as proxy:
                    try:
                        self.hits.clear()
                        call(proxy, 1, "/drip")
                        if deadline == ".3":
                            started = time.monotonic()
                            self.assertEqual(reply(proxy), (1, "HTTP 502\nThe page read exceeded its time limit."))
                            self.assertLess(time.monotonic() - started, 4)
                            self.assertTrue(seen(lambda: "/drip closed" in self.hits))     # its socket, at once
                            call(proxy, 2, "/200")
                            self.assertEqual(reply(proxy), (2, "HTTP 200\nbeforeafter"))
                            proxy.stdin.close()
                        else:
                            call(proxy, 2, "/200")      # The drip lasts five seconds.
                            self.assertEqual(reply(proxy), (2, "HTTP 200\nbeforeafter"))
                            for ident in range(3, 7):   # About 160 KB of replies that nobody reads
                                call(proxy, ident, "/article")
                            self.assertTrue(seen(lambda: self.hits.count("/article") == 4))
                            time.sleep(.3)
                            closed = time.monotonic()
                            proxy.stdin.close()
                            self.assertEqual(proxy.wait(timeout=15), 0)
                            self.assertLess(time.monotonic() - closed, 4)
                            self.assertTrue(seen(lambda: "/drip closed" in self.hits))
                        self.assertEqual(proxy.wait(timeout=15), 0)
                    finally:
                        if proxy.poll() is None:
                            proxy.kill()

    @unittest.skipUnless(shutil.which("openssl"), "the TLS fixture needs openssl")
    def test_https_fetch_checks_the_requested_name_and_cleans_the_error_page(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = [str(Path(folder, name)) for name in ("test.pem", "test.key")]
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-days", "1", "-subj", "/CN=pages.example", "-addext",
                            "subjectAltName=DNS:pages.example", "-keyout", key, "-out", cert],
                           capture_output=True, check=True, timeout=15)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            trust = ssl.create_default_context(cafile=cert)
            page = ThreadingHTTPServer(("127.0.0.1", 0), Page)
            page.socket = tls.wrap_socket(page.socket, server_side=True)
            page.hits = []
            proxy = self.module.ToolWebProxy(["pages.example", "other.example"], test_loopback=True)
            with serving(page) as port:
                local = socket.getaddrinfo("127.0.0.1", port, type=socket.SOCK_STREAM)
                with patch.object(socket, "getaddrinfo", return_value=local), \
                        patch.object(ssl, "create_default_context", return_value=trust):
                    self.assertEqual(proxy.fetch(f"https://pages.example:{port}/404"), (404, "text/plain", "beforeafter"))
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        proxy.fetch(f"https://other.example:{port}/404")
            self.assertEqual(page.hits, ["/404"])

    def test_web_filter_fault_withholds_even_a_valid_200_body(self):
        proxy = self.module.ToolWebProxy(["pages.example"], test_loopback=True)
        with patch.object(socket, "getaddrinfo", return_value=self.local), \
                patch.object(hidden, "strip_hidden", side_effect=ValueError(DIRTY)):
            self.assertEqual(proxy.fetch(self.base + "/200"), (502, "text/plain", REFUSAL))


class Stop(unittest.TestCase):
    def test_a_request_never_leaves_as_clear_text_while_another_thread_stops_its_connection(self):
        """SSLSocket.shutdown drops its TLS state and then ends the connection. Believable bug: the stop uses it, and a
        request that another thread sends between the two steps leaves with its key as clear text."""
        import tool_proxy
        ours, theirs = socket.socketpair()
        self.addCleanup(theirs.close)
        line = ssl.create_default_context().wrap_socket(ours, server_hostname="mcp.test", do_handshake_on_connect=False)
        self.addCleanup(line.close)
        line.settimeout(0)
        end = socket.socket.shutdown

        def stopped(sock, how):
            with contextlib.suppress(OSError):
                line.send(b"Authorization: Bearer key")
            end(sock, how)
        with patch.object(socket.socket, "shutdown", stopped):
            tool_proxy.shutdown(line)
        theirs.settimeout(15)
        sent = theirs.recv(65536)
        self.assertTrue(sent)
        self.assertNotIn(b"Bearer", sent)


class Duplex(unittest.TestCase):
    def test_remote_connect_timeout_has_a_transport_error_for_the_call(self):
        import io
        import tool_proxy
        from types import SimpleNamespace

        args = SimpleNamespace(mode="mcp-http", url_env="TEST_MCP_URL", bearer_env=None, public_only=False)
        request = b'{"jsonrpc":"2.0","id":7,"method":"tools/call"}\n'
        with patch.dict(os.environ, TEST_MCP_URL="http://127.0.0.1:8000/mcp"), \
                patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(request))), \
                patch.object(socket.socket, "connect", side_effect=socket.timeout()), \
                patch.object(tool_proxy, "write_rpc") as reply:
            try:
                self.assertEqual(tool_proxy.serve(args), 0)
            finally:
                tool_proxy.RUNTIME_CLOSING.clear()
        self.assertEqual(reply.call_count, 1)
        error = reply.call_args.args[0]
        self.assertEqual((error["id"], error["error"]["message"]), (7, "The transport connection timed out."))

    def test_slow_post_answers_arrive_once_after_the_connect_timeout(self):
        import remote_mcp
        import tool_proxy

        class Slow(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                data = json.dumps({"jsonrpc": "2.0", "id": call["id"], "result": DIRTY}).encode()
                if self.path == "/json":
                    time.sleep(.4)  # No response headers yet.
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(b"data: ")
                    self.wfile.flush()
                    time.sleep(.4)  # A partial event must remain readable.
                    data += b"\n\n"
                self.wfile.write(data)

        with serving(ThreadingHTTPServer(("127.0.0.1", 0), Slow)) as port:
            for path in ("/json", "/sse"):
                with self.subTest(path=path), patch.object(remote_mcp, "TIMEOUT", .15), \
                        patch.object(tool_proxy, "write_rpc") as reply:
                    session = tool_proxy.RemoteMCP(f"http://127.0.0.1:{port}{path}", None)
                    try:
                        session.call({"jsonrpc": "2.0", "id": 7, "method": "tools/call"})
                    finally:
                        session.close()
                    reply.assert_called_once_with({"jsonrpc": "2.0", "id": 7, "result": "beforeafter"})


    def test_oversized_folded_sse_event_keeps_its_id_and_the_following_event(self):
        import io
        import remote_mcp
        import tool_proxy
        frame = (b'data: {"id":"page / 7",\ndata: "result":{"id":8, "body":"' + b"x" * 500 +
                 b'"}}\n\ndata: {"id":2,"result":"ok"}\n\n')
        with patch.object(remote_mcp, "MAX_FRAME", 128):
            first, second = [json.loads(data) for _, data in tool_proxy.sse_events(io.BytesIO(frame))]
        self.assertEqual(first["id"], "page / 7")
        self.assertIn("size limit", first["error"]["message"])
        self.assertEqual(second, {"id": 2, "result": "ok"})

    def test_an_event_with_empty_data_is_no_message_and_the_reply_after_it_arrives(self):
        """Believable bug: a server with resumable streams begins each stream with an event of an id and empty data (MCP
        2025-11-25), and the proxy reads it as JSON, so each call of that server fails."""
        import io
        import tool_proxy
        stream = io.BytesIO(b'id: 1\ndata:\n\nid: 2\ndata: {"jsonrpc":"2.0","id":7,"result":{}}\n\n')
        self.assertEqual([json.loads(data)["id"] for _, data in tool_proxy.sse_events(stream)], [7])

    def test_quiet_notifications_resume_and_shutdown_interrupts_an_active_post(self):
        import remote_mcp
        import tool_proxy

        class Quiet(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                if self.path == "/legacy":
                    self.wfile.write(b"event: endpoint\ndata: /messages\n\n")
                # Include a partial line across the idle period.
                self.wfile.write(b'data: {"jsonrpc":"2.0",')
                self.wfile.flush()
                self.server.started.set()
                if self.server.resume.wait(15):
                    self.wfile.write(b'"method":"ping","id":9}\n\n')
                    self.wfile.flush()
                    if self.command == "POST":
                        # The runtime reads the ping, then closes stdin while a large
                        # notification is still waiting for room on its stdout pipe.
                        self.wfile.write(b'data: {"jsonrpc":"2.0","method":"note","params":"' +
                                         b"x" * (512 * 1024) + b'"}\n\n')
                    self.rfile.read(1)
                    self.server.ended.set()

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/headers":
                    self.server.started.set()
                    self.rfile.read(1)
                    self.server.ended.set()
                    return
                self.server.resume.set()
                self.do_GET()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        server.started, server.resume, server.ended = (threading.Event() for _ in range(3))
        with serving(server) as port:
            for path in ("/legacy", "/stream"):
                with self.subTest(path=path):
                    received = threading.Event()
                    server.started.clear()
                    server.resume.clear()
                    server.ended.clear()
                    session = tool_proxy.RemoteMCP(f"http://127.0.0.1:{port}{path}", None)
                    with patch.object(remote_mcp, "TIMEOUT", .3), patch.object(tool_proxy, "write_rpc",
                            side_effect=lambda msg: received.set() if msg.get("id") == 9 else None):
                        try:
                            if path == "/legacy":
                                session.start_legacy()
                            else:
                                session.start_reader(session.receive_notifications)
                            self.assertTrue(server.started.wait(15))
                            time.sleep(.6)
                            server.resume.set()
                            self.assertTrue(received.wait(15))
                        finally:
                            server.resume.set()
                            session.close()
                        self.assertTrue(server.ended.wait(15))
            for path in ("/active", "/headers"):
                server.started.clear()
                server.ended.clear()
                cfg = fleet.claude_server("quiet", {"quiet": {"url": f"http://127.0.0.1:{port}{path}"}})
                with self.subTest(path=path), subprocess.Popen([cfg["command"], *cfg["args"]],
                        env={**os.environ, **cfg["env"]}, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proxy:
                    try:
                        proxy.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n')
                        proxy.stdin.flush()
                        self.assertTrue(server.started.wait(15))
                        if path == "/active":
                            self.assertTrue(select.select([proxy.stdout], [], [], 15)[0])
                            self.assertEqual(json.loads(proxy.stdout.readline())["id"], 9)
                        proxy.stdin.close()
                        self.assertEqual(proxy.wait(timeout=8), 0)
                        self.assertTrue(server.ended.wait(15))
                    finally:
                        if proxy.poll() is None:
                            proxy.terminate()

    def test_cancelled_calls_free_their_workers_and_their_late_replies_stay_out(self):
        """A runtime interrupt sends notifications/cancelled. A server built like the TypeScript SDK sends no reply
        for it and keeps the stream open. Seventeen such calls, one more than the workers, must not block call 18."""
        import queue

        class Held(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def event(self, message):
                self.wfile.write(b"data: " + json.dumps(message).encode() + b"\n\n")
                self.wfile.flush()

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"event: endpoint\ndata: /messages\n\n")
                self.wfile.flush()
                with contextlib.suppress(OSError):
                    for message in iter(self.server.events.get, None):
                        self.event(message)

            def do_POST(self):
                msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                answer = {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"text": DIRTY}}
                if self.path == "/legacy":
                    self.send_response(405)
                    self.end_headers()
                    return
                if msg.get("method") == "notifications/cancelled":
                    ident = msg["params"]["requestId"]
                    self.server.cancelled.put(ident)
                    if self.path == "/messages":   # A late reply on the shared stream
                        self.server.events.put(dict(answer, id=ident))
                    self.send_response(202)
                    self.end_headers()
                    return
                if self.path == "/messages":
                    self.send_response(202)
                    self.end_headers()
                    if msg["id"] in (0, 18):
                        self.server.events.put(answer)
                    else:
                        self.server.held.put(msg["id"])
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                if msg["id"] == 18:
                    self.event(answer)
                    return
                self.server.held.put(msg["id"])
                self.rfile.read(1)
                self.server.closed.put(msg["id"])

        server = ThreadingHTTPServer(("127.0.0.1", 0), Held)
        with serving(server) as port:
            for path in ("/stream", "/legacy"):
                server.held, server.closed, server.cancelled, server.events = (queue.Queue() for _ in range(4))
                cmd = [sys.executable, os.path.join(ROOT, "tool_proxy.py"), "mcp-http", "--url-env", "TEST_MCP_URL"]
                with self.subTest(path=path), subprocess.Popen(
                        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        env={**os.environ, "TEST_MCP_URL": f"http://127.0.0.1:{port}{path}"}) as proxy:
                    def send(message):
                        proxy.stdin.write((json.dumps(dict(message, jsonrpc="2.0")) + "\n").encode())
                        proxy.stdin.flush()

                    def answer():
                        self.assertTrue(select.select([proxy.stdout], [], [], 15)[0])
                        return json.loads(proxy.stdout.readline())
                    try:
                        if path == "/legacy":
                            send({"id": 0, "method": "initialize"})
                            self.assertEqual(answer()["id"], 0)
                        for ident in range(1, 18):
                            send({"id": ident, "method": "tools/call"})
                            self.assertEqual(server.held.get(timeout=15), ident)
                            send({"method": "notifications/cancelled", "params": {"requestId": ident}})
                        send({"id": 18, "method": "tools/call"})
                        self.assertEqual(answer(), {"jsonrpc": "2.0", "id": 18, "result": {"text": "beforeafter"}})
                        self.assertEqual(sorted(server.cancelled.get(timeout=15) for _ in range(17)), list(range(1, 18)))
                        if path == "/stream":       # Each cancelled call's own stream ended.
                            self.assertEqual(sorted(server.closed.get(timeout=15) for _ in range(17)),
                                             list(range(1, 18)))
                        proxy.stdin.close()
                        self.assertEqual(proxy.stdout.read(), b"")
                        self.assertEqual(proxy.wait(timeout=15), 0)
                    finally:
                        server.events.put(None)
                        if proxy.poll() is None:
                            proxy.kill()

    def test_a_reply_reaches_only_the_request_with_its_exact_id(self):
        """The filter never changes an id. A server answer whose id would change matches no request, and a
        runtime request with such an id is refused before it leaves."""
        import io
        import queue
        import tool_proxy
        from types import SimpleNamespace

        twin = "page" + chr(0x200b) + "1"     # Without its hidden character, it is the next request's id.
        self.assertEqual(tool_proxy.clean_rpc({"jsonrpc": "2.0", "id": "page 1", "result": DIRTY}),
                         {"jsonrpc": "2.0", "id": "page 1", "result": "beforeafter"})
        self.assertEqual(tool_proxy.clean_rpc({"jsonrpc": "2.0", "id": twin, "result": "wrong"})["id"], None)

        class Twins(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"event: endpoint\ndata: /messages\n\n")
                self.wfile.flush()
                with contextlib.suppress(OSError):
                    for message in iter(self.server.events.get, None):
                        self.wfile.write(b"data: " + json.dumps(message).encode() + b"\n\n")
                        self.wfile.flush()

            def do_POST(self):
                msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                self.server.posts.append(msg)
                answers = [{"jsonrpc": "2.0", "id": twin, "result": "wrong"},
                           {"jsonrpc": "2.0", "id": msg["id"], "result": "right"}]
                self.send_response(202 if self.path == "/messages" else 200)
                if self.path == "/messages":
                    self.end_headers()
                    for message in answers:
                        self.server.events.put(message)
                    return
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for message in answers:
                    self.wfile.write(b"data: " + json.dumps(message).encode() + b"\n\n")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Twins)
        server.events, server.posts = queue.Queue(), []
        request = {"jsonrpc": "2.0", "id": "page1", "method": "tools/call"}
        with serving(server) as port:
            for path in ("/stream", "/legacy"):
                with self.subTest(path=path), patch.object(tool_proxy, "write_rpc") as reply:
                    session = tool_proxy.RemoteMCP(f"http://127.0.0.1:{port}{path}", None)
                    try:
                        if path == "/legacy":
                            session.start_legacy()
                        session.call(request)
                    finally:
                        session.close()
                    reply.assert_called_once_with({"jsonrpc": "2.0", "id": "page1", "result": "right"})
            server.events.put(None)
            posts = len(server.posts)
            args = SimpleNamespace(mode="mcp-http", url_env="TEST_MCP_URL", bearer_env=None, public_only=False)
            line = json.dumps(dict(request, id=twin)).encode() + b"\n"
            with patch.dict(os.environ, TEST_MCP_URL=f"http://127.0.0.1:{port}/stream"), \
                    patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(line))), \
                    patch.object(tool_proxy, "write_rpc") as reply:
                try:
                    self.assertEqual(tool_proxy.serve(args), 0)
                finally:
                    tool_proxy.RUNTIME_CLOSING.clear()
            self.assertEqual(reply.call_args.args[0]["id"], None)
            self.assertIn("id is not supported", reply.call_args.args[0]["error"]["message"])
            self.assertEqual(len(server.posts), posts)

    def test_only_a_locked_session_holds_a_remote_server_to_public_addresses(self):
        """An owner's internal HTTPS server (a CRM on a private address behind its DNS name) keeps working in an
        ordinary session. A locked session's bridge refuses that address before it connects, with words that say so."""
        import tool_proxy
        private = socket.getaddrinfo("10.0.0.2", 443, type=socket.SOCK_STREAM)
        for public_only in (False, True):
            with self.subTest(public_only=public_only), patch.object(socket, "getaddrinfo", return_value=private), \
                    patch.object(socket.socket, "connect", side_effect=ConnectionRefusedError()) as connect:
                session = tool_proxy.RemoteMCP("https://crm.example.com/mcp", None, public_only)
                with self.assertRaises(PermissionError if public_only else ConnectionRefusedError) as raised:
                    session.call({"jsonrpc": "2.0", "id": 1, "method": "tools/call"})
                session.close()
                self.assertEqual(connect.called, not public_only)
        self.assertEqual(tool_proxy.failure_message(raised.exception), "The server address is not permitted.")

    def test_server_request_can_receive_its_answer_while_the_tool_call_is_open(self):
        class Callback(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if msg.get("method") == "tools/call":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    def event(payload):
                        self.wfile.write(b"data: " + json.dumps(dict(jsonrpc="2.0", **payload)).encode() + b"\n\n")
                        self.wfile.flush()
                    event({"id": "server", "method": "ping"})
                    if self.server.answered.wait(15):
                        event({"id": "client", "result": {"text": DIRTY}})
                else:
                    if msg == {"jsonrpc": "2.0", "id": "server", "result": {}}:
                        self.server.answered.set()
                    self.send_response(202)
                    self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Callback)
        server.answered = threading.Event()
        with serving(server) as port:
            cmd = [sys.executable, os.path.join(ROOT, "tool_proxy.py"), "mcp-http", "--url-env", "TEST_MCP_URL"]
            with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  env={**os.environ, "TEST_MCP_URL": f"http://127.0.0.1:{port}/mcp"}) as client:
                try:
                    client.stdin.write(json.dumps({"jsonrpc": "2.0", "id": "client", "method": "tools/call"}) + "\n")
                    client.stdin.flush()
                    self.assertTrue(select.select([client.stdout], [], [], 15)[0])
                    self.assertEqual(json.loads(client.stdout.readline()), {"jsonrpc": "2.0", "id": "server", "method": "ping"})
                    out, err = client.communicate('{"jsonrpc":"2.0","id":"server","result":{}}\n', timeout=15)
                    self.assertEqual((json.loads(out)["result"], err), ({"text": "beforeafter"}, ""))
                finally:
                    if client.poll() is None:
                        client.kill()


class MintedToken(unittest.TestCase):
    """--bearer-file (fleet.mint_catalog): each request takes the file's token of now; without a file that can be read,
    the start's variable. With --renew-socket, an HTTP 401 asks the helper for a new token by its socket
    (the helper's ipc_renew_mint in fleet.py) and sends that one call again once, only when a new token came within
    RENEW_WAIT seconds: with none, its reply is the server's 401, with no second send (T-12358). With no socket, or a
    helper that does not take the ask, the 401 is the reply at once."""

    def test_the_file_s_token_or_the_start_s_and_one_bounded_retry_after_401(self):
        import io
        import tool_proxy
        from types import SimpleNamespace

        class Server(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                given = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
                self.server.seen.append(given)
                ok = given in self.server.valid
                body = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {}} if ok else
                                  {"error": "the token ended"}).encode()
                self.send_response(200 if ok else 401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        folder = tempfile.mkdtemp(prefix="fleet-minted-")
        self.addCleanup(shutil.rmtree, folder, True)
        held = os.path.join(folder, "dev.T-3.f73616d706c65.json")
        helper_sock, asks = os.path.join(folder, "h.sock"), []
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(helper_sock)
        listener.listen(4)
        self.addCleanup(listener.close)

        def helper():                   # a stand-in helper: it takes each ask, and with "renew" writes a new token
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                with conn:
                    asks.append(json.loads(conn.makefile().readline()))
                    if helper.renew:
                        Path(held).write_text(json.dumps({"token": helper.renew}))
                    conn.sendall((json.dumps({"ok": helper.take}) + "\n").encode())
        helper.renew, helper.take = None, True
        threading.Thread(target=helper, daemon=True).start()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        with serving(httpd) as port:
            def run(bearer_file, valid, renew=(helper_sock, ["T-3", "0123456789ab", "1"])):
                httpd.seen, httpd.valid = [], valid
                args = SimpleNamespace(mode="mcp-http", url_env="TEST_MCP_URL", bearer_env="TEST_MCP_TOKEN",
                                       public_only=False, bearer_file=bearer_file, renew_socket=renew[0],
                                       renew_for=renew[1])
                request = b'{"jsonrpc":"2.0","id":7,"method":"tools/call"}\n'
                with patch.dict(os.environ, TEST_MCP_URL=f"http://127.0.0.1:{port}/mcp",
                                TEST_MCP_TOKEN="start-token-1", FLEET_HELPER_TOKEN="ipc-token-1"), \
                        patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(request))), \
                        patch.object(tool_proxy, "RENEW_WAIT", .3), patch.object(tool_proxy, "write_rpc") as reply:
                    try:
                        self.assertEqual(tool_proxy.serve(args), 0)
                    finally:
                        tool_proxy.RUNTIME_CLOSING.clear()
                self.assertEqual(reply.call_count, 1)
                return reply.call_args.args[0], httpd.seen

            answer, seen = run(held, {"start-token-1"})                 # no file yet: the start's token
            self.assertEqual((answer.get("result"), seen, asks), ({}, ["start-token-1"], []))
            Path(held).write_text(json.dumps({"token": "tok_sample_1.abcdefgh"}))
            answer, seen = run(held, {"tok_sample_1.abcdefgh"})         # the file's
            self.assertEqual((answer.get("result"), seen, asks), ({}, ["tok_sample_1.abcdefgh"], []))
            helper.renew = "tok_sample_2.abcdefgh"                      # 401: the ask, the new token, the call again
            answer, seen = run(held, {"tok_sample_2.abcdefgh"})
            self.assertEqual((answer.get("result"), seen), ({}, ["tok_sample_1.abcdefgh", "tok_sample_2.abcdefgh"]))
            self.assertEqual(asks, [{"op": "renew_mint", "task": "T-3", "generation": "0123456789ab", "attempt": "1",
                                     "token": "ipc-token-1", "file": os.path.basename(held)}])
            helper.renew = None
            started = time.monotonic()
            answer, seen = run(held, set())                             # the helper took it, and no token came
            self.assertLess(time.monotonic() - started, 10)
            self.assertEqual(seen, ["tok_sample_2.abcdefgh"])           # T-12358: not sent again with the same
            self.assertEqual(len(asks), 2)                              # token, and the helper was asked
            self.assertIn("HTTP 401", answer["error"]["message"])
            asks.clear()
            helper.take = False                                         # the helper did not take it: no wait
            answer, seen = run(held, set())
            self.assertEqual((seen, len(asks)), (["tok_sample_2.abcdefgh"], 1))
            self.assertIn("HTTP 401", answer["error"]["message"])
            asks.clear()
            for renew in ((None, None), (os.path.join(folder, "none.sock"), ["T-3", "0123456789ab", "1"])):
                answer, seen = run(held, set(), renew)                  # no socket, or none there: the 401 at once
                self.assertEqual((seen, asks), (["tok_sample_2.abcdefgh"], []))
                self.assertIn("HTTP 401", answer["error"]["message"])
            answer, seen = run(None, set())                             # no file named: one request, as before
            self.assertEqual((seen, asks), (["start-token-1"], []))
            self.assertEqual(sorted(os.listdir(folder)), ["dev.T-3.f73616d706c65.json", "h.sock"])   # it writes none


REFUSED = "MCP session belongs to a different authenticated agent."


class BoundSession(BaseHTTPRequestHandler):
    """A stand-in of the CRM's MCP server (T-12616): it binds each session to the token of its initialize, and answers
    HTTP 403 REFUSED to a request of that session with any other token, 404 to a session that it does not know (gone),
    and runs each other tools/call once, into `ran`. Each initialize is kept in `inits` as (token, params)."""

    def log_message(self, *args):
        pass

    def answer(self, status, value=None, session=None):
        body = json.dumps(value).encode() if value is not None else b""
        self.send_response(status)
        if value is not None:
            self.send_header("Content-Type", "application/json")
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        server = self.server
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        session = self.headers.get("Mcp-Session-Id")
        with server.mutex:
            server.posts.append((message.get("method"), message.get("id"), token, session))
        if message.get("method") == "initialize":
            time.sleep(server.init_delay)
            if server.refuse_init:
                return self.answer(403, {"error": {"code": "forbidden", "message": "No new sessions."}})
            with server.mutex:
                server.inits.append((token, message.get("params")))
                made = f"session-{len(server.inits)}"
                server.sessions[made] = token
            return self.answer(200, {"jsonrpc": "2.0", "id": message["id"], "result": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "crm", "version": "1"}}},
                session=made)
        with server.mutex:
            bound = server.sessions.get(session)
        if bound is None:
            return self.answer(404, {"error": {"code": "not_found", "message": "Unknown MCP session."}})
        if bound != token or server.refuse_all and "id" in message:     # refuse_all: each call of a session
            return self.answer(403, {"error": {"code": "forbidden", "message": REFUSED}})
        if server.deny:
            return self.answer(403, {"error": {"code": "forbidden", "message": "Not allowed to read this ticket."}})
        if "id" not in message:
            return self.answer(202)
        with server.mutex:
            server.ran.append((message.get("method"), message["id"], session))
        self.answer(200, {"jsonrpc": "2.0", "id": message["id"],
                          "result": {"content": [{"type": "text", "text": "ok"}]}})

    def do_GET(self):
        self.answer(405)

    def do_DELETE(self):
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        with self.server.mutex:
            self.server.deleted.append((self.headers.get("Mcp-Session-Id"), token))
            self.server.sessions.pop(self.headers.get("Mcp-Session-Id"), None)
        self.answer(200)


class SessionRenewal(unittest.TestCase):
    """T-12616: after #138 the helper writes a new minted token into the bearer file while the session runs, and the
    tool proxy put it on each request, but on the MCP session that the first token opened: the CRM refused each call
    after a renewal (HTTP 403 REFUSED) until the session restarted. Now the proxy opens a new MCP session with the
    client's own initialize and the token of now (a) before a request when the file's token is not the one that opened
    the session, with no retry, because nothing was sent, and (b) once after a 404 or that 403 to a request of the
    session, whose server ran nothing, and sends that call again once. One new session for parallel calls, no loop
    when the new session is refused too, and any other 403 reaches the runtime as it came."""

    INIT = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {"roots": {}},
        "clientInfo": {"name": "runtime", "version": "9"}}}
    READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}

    def setUp(self):
        import tool_proxy
        self.tool_proxy = tool_proxy
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), BoundSession)
        httpd.mutex, httpd.posts, httpd.inits, httpd.sessions = threading.Lock(), [], [], {}
        httpd.ran, httpd.deleted, httpd.init_delay = [], [], 0
        httpd.refuse_init = httpd.refuse_all = httpd.deny = False
        self.httpd = httpd
        port = self.enterContext(serving(httpd))
        folder = tempfile.mkdtemp(prefix="fleet-bound-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.held = os.path.join(folder, "dev.T-3.f73616d706c65.json")
        self.give("tok_crm_1.abcdefgh")
        self.replies = []
        out = patch.object(tool_proxy, "write_rpc", lambda message, wait=True: self.replies.append(message))
        out.start()
        self.addCleanup(out.stop)
        env = patch.dict(os.environ, TEST_MCP_TOKEN="start-token-1")
        env.start()
        self.addCleanup(env.stop)
        self.session = tool_proxy.RemoteMCP(f"http://127.0.0.1:{port}/mcp", "TEST_MCP_TOKEN", bearer_file=self.held)
        self.addCleanup(self.session.close)

    def give(self, token):
        Path(self.held).write_text(json.dumps({"token": token}))

    def open(self):
        self.session.call(dict(self.INIT))
        self.session.call(dict(self.READY))
        self.assertEqual(self.replies[0]["result"]["protocolVersion"], "2025-06-18")
        self.replies.clear()

    def tool(self, ident):
        message = {"jsonrpc": "2.0", "id": ident, "method": "tools/call",
                   "params": {"name": "create_note", "arguments": {"text": "once"}}}
        try:
            self.session.call(message)
        except Exception as error:          # as the proxy's deliver(): a raised call is the runtime's error reply
            self.replies.append(self.tool_proxy.rpc_error(message, self.tool_proxy.failure_message(error)))

    def calls(self):
        return [p for p in self.httpd.posts if p[0] == "tools/call"]

    def test_a_call_after_a_renewal_opens_a_new_session_with_the_new_token_and_runs_once(self):
        self.open()
        self.tool(1)
        self.give("tok_crm_2.abcdefgh")                         # the helper renewed the token
        self.tool(2)
        self.assertEqual([r.get("id") for r in self.replies], [1, 2])   # no reply of the replayed initialize
        self.assertTrue(all("result" in r for r in self.replies), self.replies)
        self.assertEqual(self.httpd.inits, [("tok_crm_1.abcdefgh", self.INIT["params"]),
                                            ("tok_crm_2.abcdefgh", self.INIT["params"])])   # the client's own
        self.assertEqual([c[1:] for c in self.calls()],         # sent once: re-opened before, no 403, no retry
                         [(1, "tok_crm_1.abcdefgh", "session-1"), (2, "tok_crm_2.abcdefgh", "session-2")])
        self.assertEqual([r[:2] for r in self.httpd.ran], [("tools/call", 1), ("tools/call", 2)])
        ready = [p for p in self.httpd.posts if p[0] == "notifications/initialized"]
        self.assertEqual([p[2:] for p in ready], [("tok_crm_1.abcdefgh", "session-1"),
                                                  ("tok_crm_2.abcdefgh", "session-2")])
        self.assertEqual(self.httpd.deleted, [("session-1", "tok_crm_1.abcdefgh")])    # the old one, best-effort
        self.assertEqual(self.session.headers.get("MCP-Protocol-Version"), "2025-06-18")
        self.tool(3)                                            # the same token: no other session
        self.assertEqual(len(self.httpd.inits), 2)

    def test_a_404_or_the_session_refusal_opens_a_new_session_once_and_sends_the_call_once_more(self):
        self.open()
        for what in ("gone", "bound to another"):
            with self.subTest(what=what):
                before, ran = len(self.httpd.inits), len(self.httpd.ran)
                with self.httpd.mutex:
                    current = self.session.headers["Mcp-Session-Id"]
                    if what == "gone":
                        del self.httpd.sessions[current]
                    else:
                        self.httpd.sessions[current] = "tok_of_someone_else.abcdefgh"
                self.replies.clear()
                self.tool(7)
                self.assertIn("result", self.replies[-1], self.replies)
                self.assertEqual(len(self.replies), 1)
                self.assertEqual(len(self.httpd.inits), before + 1)
                self.assertEqual(len(self.httpd.ran), ran + 1)  # the server ran it once: the first send ran nothing

    def test_no_loop_when_the_new_session_is_refused_too(self):
        self.open()
        self.give("tok_crm_2.abcdefgh")
        self.httpd.refuse_init = True                           # (a): the new session is refused: no send at all
        self.tool(1)
        self.assertEqual((len(self.replies), "error" in self.replies[-1]), (1, True), self.replies)
        self.assertEqual(([p[0] for p in self.httpd.posts[2:]], self.httpd.ran), (["initialize"], []))
        self.httpd.refuse_init = False                          # (b): a new session, and its call refused again
        self.give("tok_crm_1.abcdefgh")
        self.httpd.refuse_all, start = True, len(self.httpd.posts)
        self.replies.clear()
        self.tool(2)
        self.assertEqual(len(self.replies), 1)
        self.assertIn(REFUSED, self.replies[0]["error"]["message"])
        self.assertEqual([p[0] for p in self.httpd.posts[start:]],
                         ["tools/call", "initialize", "notifications/initialized", "tools/call"])
        self.assertEqual(self.httpd.ran, [])

    def test_parallel_calls_after_a_renewal_share_one_new_session(self):
        self.open()
        self.give("tok_crm_2.abcdefgh")
        self.httpd.init_delay = .3                              # the new initialize is slow: the calls meet in it
        threads = [threading.Thread(target=self.tool, args=(i,)) for i in range(10, 16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual([i[0] for i in self.httpd.inits], ["tok_crm_1.abcdefgh", "tok_crm_2.abcdefgh"])
        self.assertEqual(sorted(r[1] for r in self.httpd.ran), list(range(10, 16)))
        self.assertEqual(sorted(r["id"] for r in self.replies if "result" in r), list(range(10, 16)))

    def test_another_403_reaches_the_runtime_as_it_came(self):
        self.open()
        self.httpd.deny = True
        self.tool(4)
        body = json.dumps({"error": {"code": "forbidden", "message": "Not allowed to read this ticket."}})
        self.assertEqual(self.replies, [self.tool_proxy.rpc_error({"jsonrpc": "2.0", "id": 4, "method": "tools/call"},
                                                                  f"HTTP 403: {body}")])
        self.assertEqual((len(self.httpd.inits), len(self.calls())), (1, 1))     # no new session, no second send

    def test_a_401_retry_opens_a_new_session_with_the_new_token(self):
        """The helper's renewal on a 401 ask (#138) gives a new token: the call that goes again opens a new session
        first, and runs once."""
        self.open()
        with self.httpd.mutex:                                  # the first token ended
            self.httpd.sessions[self.session.headers["Mcp-Session-Id"]] = "ended"
        self.session.renew = ("unused.sock", ("T-3", "0123456789ab", "1"))
        asked = []

        def ask():
            asked.append(1)
            self.give("tok_crm_2.abcdefgh")
            return True
        real = BoundSession.do_POST

        def expired(handler):                                   # 401 for the ended token, as the CRM answers
            token = (handler.headers.get("Authorization") or "").removeprefix("Bearer ")
            if token == "tok_crm_1.abcdefgh":
                handler.rfile.read(int(handler.headers["Content-Length"]))
                return handler.answer(401, {"error": "the token ended"})
            return real(handler)
        with patch.object(self.session, "asked", ask), patch.object(BoundSession, "do_POST", expired):
            self.tool(5)
        self.assertEqual((asked, len(self.replies)), ([1], 1))
        self.assertIn("result", self.replies[0], self.replies)
        self.assertEqual([r[1] for r in self.httpd.ran], [5])
        self.assertEqual(self.httpd.inits[-1][0], "tok_crm_2.abcdefgh")


class Legacy(unittest.TestCase):
    def test_http_sse_initialize_and_tool_call_share_a_checked_endpoint(self):
        import queue
        import tool_proxy

        class Endpoint(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"event: endpoint\ndata: /messages\n\n")
                for _ in range(3):
                    reply = self.server.replies.get(timeout=15)
                    if reply["id"] == 2:
                        continue  # The stream ends while this call is waiting.
                    if reply["id"] == 1:
                        time.sleep(.4)  # Its POST was accepted. The answer comes later.
                    self.wfile.write(b"data: " + json.dumps(reply).encode() + b"\n\n")
                    self.wfile.flush()

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/sse":
                    self.send_response(405)
                else:
                    self.server.posts.append(self.path)
                    self.server.replies.put(dict(jsonrpc="2.0", id=data["id"], result={"content": [{"text": DIRTY}]}))
                    if data["id"] in (0, 2):
                        # The initialize reply or stream loss must end the POST even with no HTTP acknowledgement.
                        self.rfile.read(1)
                        return
                    self.send_response(202)
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Endpoint)
        server.posts, server.replies = [], queue.Queue()
        with serving(server) as port:
            cfg = {"command": sys.executable, "args": [
                "-c", "import remote_mcp, tool_proxy as p; remote_mcp.TIMEOUT=.15; exit(p.main())",
                "mcp-http", "--url-env", "TEST_MCP_URL"]}
            calls = [json.dumps({"jsonrpc": "2.0", "method": method, "id": i}) for i, method in
                     enumerate(("initialize", "tools/call", "tools/call"))]
            answers, status, err = exchange(cfg, "\n".join(calls) + "\n", 3,
                                            {**os.environ, "PYTHONPATH": ROOT, "TEST_MCP_URL": f"http://127.0.0.1:{port}/sse"})
        self.assertEqual(status, 0, err)
        self.assertEqual(server.posts, ["/messages"] * 3)
        self.assertCountEqual([a["id"] for a in answers], [0, 1, 2])
        by_id = {a["id"]: a for a in answers}
        self.assertEqual([by_id[i]["result"]["content"][0]["text"] for i in (0, 1)], ["beforeafter"] * 2)
        self.assertIn("transport", by_id[2]["error"]["message"])
        with self.assertRaises(PermissionError):
            tool_proxy.same_origin("https://mcp.example/sse", "https://other.example/messages")
