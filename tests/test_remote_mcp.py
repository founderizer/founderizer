"""The tests of remote_mcp.py: the one copy of the address rules of an MCP server of the catalog."""
import ast
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

import lifecycle
import mcp
import remote_mcp


class OneCopy(unittest.TestCase):
    def test_lifecycle_and_remote_mcp_hold_the_same_address_rules(self):
        """The hub (hub.remote_servers, MCP_PRIVATE_HOSTS), the helper (fleet.closed_task_command) and tool_proxy.py
        read the rules as lifecycle.<name>, and the direct-API runner of closed sessions loads remote_mcp.py alone
        (Door's Amendment 3 to (b)). Believable bug: a copy of mcp_remote, mcp_address or LOCAL_NAME_ENDINGS that
        stays in lifecycle.py, or comes back there, and changes apart from remote_mcp's: a locked session of the hub
        then loads a server that the runner refuses, or the reverse."""
        for name in ("mcp_address", "mcp_remote", "LOCAL_NAME_ENDINGS"):
            self.assertIs(getattr(lifecycle, name), getattr(remote_mcp, name), name)

    def test_remote_mcp_imports_the_standard_library_only(self):
        """The runner starts under `python3 -I`, loads remote_mcp.py from the bytes that the helper hashed, and loads
        no other file of the checkout: an import of a module of the checkout (lifecycle, hidden, hook_hosts) would fail
        there, or run bytes that nobody hashed. Believable bug: an import of a checkout module at the module's top or
        inside a function (the move from lifecycle.py or tool_proxy.py brings one along), or a load by name (__import__,
        importlib, pkgutil.resolve_name, runpy, sys.modules, exec, eval)."""
        tree = ast.parse(Path(remote_mcp.__file__).read_text(encoding="utf-8"))     # a published test is in tests/
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                found.add("." if node.level else node.module.split(".")[0])
            elif isinstance(node, (ast.Name, ast.Attribute)) and (getattr(node, "id", None) or node.attr) in LOADS:
                found.add(getattr(node, "id", None) or node.attr)
        self.assertTrue(found)
        self.assertEqual(sorted(name for name in found if name not in sys.stdlib_module_names or name in LOADS), [])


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


# The names of a load by name: a module of the checkout that no import statement names.
LOADS = {"__import__", "exec", "eval", "compile", "modules", "resolve_name", "import_module", "run_module", "run_path",
         "importlib", "pkgutil", "runpy", "imp", "builtins"}
# hubsetup.browser_runtime_script's files= before the move (3 December 2026): what the browser copy of a root helper
# from before it holds. No release replaces that helper; only a root step does.
OLD_BROWSER_FILES = ("fleet.py", "threads.py", "usage.py", "acp_programs.py", "runner_io.py", "lifecycle.py",
                     "desktop.py", "onboard.py", "ports.py")


class OldBrowserCopy(unittest.TestCase):
    def load(self, remote_mcp_text=None):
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


if __name__ == "__main__":
    unittest.main()
