"""selftest.py starts hubs of its own, and a folder for their records. However its run ends, nothing of it outlives it
(AGENTS.md: a test stops the servers and removes the folders that it made). On 11 November 2026 ten hubs of ended
runs still served on the owner's Mac, the oldest for eight days: one run had ended with "the hub did not start", and a
caller that gives up on a run kills it with SIGKILL at its time-out, which no cleanup inside the run survives.

    python3 -m unittest -v test_selftest_cleanup

Each test starts selftest.py, waits until its first hub has its records, ends the run one way, and then finds no
process that names the run's folder (its hubs, its guard) and no folder. A run takes a few seconds this way: the
checks of selftest.py itself do not run.
"""
import ast
import hashlib
import importlib.util
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from leftovers import ROOT, hub_code_files, hub_source

KIT = ROOT
WAIT = 120          # seconds for a run to start its first hub, on a Mac where every thread runs its tests
GONE_WAIT = 60      # seconds for what an ended run leaves to go


def naming(text):
    """The processes whose command line names `text`."""
    listed = subprocess.run(["ps", "-A", "-ww", "-o", "pid=,command="], capture_output=True, text=True).stdout
    return [line.strip() for line in listed.splitlines() if text in line]


class AnEndedRun(unittest.TestCase):

    def setUp(self):
        # TMPDIR of the run: its folder is made in this test's own, so that a run of another thread on this Mac is
        # neither found nor touched.
        self.tmp = tempfile.mkdtemp(prefix="selftest-cleanup-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def ended(self, number, hold_the_guard=False):
        """A run that had its first hub, ended with signal `number`: (its hubs and whether its folder is there, at the
        moment the run has ended), and (the processes that name its folder, and the folders, once that is over).

        With hold_the_guard, the run's guard is stopped (SIGSTOP) until the run has ended, so that what is gone at
        that moment is the run's own doing: its hubs stop themselves and the guard removes the folder a few
        milliseconds after the run ends, which no check could tell apart from the run's own cleanup."""
        run = subprocess.Popen([sys.executable, os.path.join(KIT, "selftest.py")], cwd=KIT,
                               env=dict(os.environ, TMPDIR=self.tmp), stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def stop():
            if run.poll() is None:
                run.kill()
                run.wait()
        self.addCleanup(stop)
        deadline, records = time.time() + WAIT, None
        while time.time() < deadline and run.poll() is None and not records:
            records = [os.path.join(self.tmp, one, "main.db") for one in os.listdir(self.tmp)
                       if os.path.exists(os.path.join(self.tmp, one, "main.db"))]
            time.sleep(0.1)
        self.assertTrue(records, f"the run started no hub in {WAIT} seconds (it ended with {run.poll()})")
        folder = os.path.dirname(records[0])
        self.assertTrue(naming(records[0]), "the hub of the run is not running, so there is nothing to leave")
        self.assertTrue([line for line in naming(folder) if " -m hub " in line],
                        f"no hub of the run is found by the words that the check at its end reads: {naming(folder)}")
        held = []
        if hold_the_guard:
            held = [int(line.split()[0]) for line in naming(folder) if " --guard " in line]
            self.assertEqual(len(held), 1, f"not one guard: {naming(folder)}")
            os.kill(held[0], signal.SIGSTOP)

            def go_on():
                try:
                    os.kill(held.pop(), signal.SIGCONT)
                except (IndexError, ProcessLookupError):
                    pass
            self.addCleanup(go_on)
        os.kill(run.pid, number)
        run.wait(timeout=GONE_WAIT)
        at_its_end = ([line for line in naming(folder) if " -m hub " in line], os.path.exists(folder))
        if held:
            go_on()
        deadline = time.time() + GONE_WAIT
        while time.time() < deadline and (naming(self.tmp) or os.listdir(self.tmp)):
            time.sleep(0.2)
        return at_its_end, (naming(self.tmp), os.listdir(self.tmp))

    def test_a_run_that_its_caller_kills_at_a_time_out_leaves_nothing(self):
        """subprocess.run(timeout=...) in autopublish.py, releases.py, verify.py and test_publish.py. Nothing of the
        run is left to act, so its hubs stop themselves, and its guard removes the folder after them."""
        self.assertEqual(self.ended(signal.SIGKILL)[1], ([], []))

    def test_a_run_that_is_stopped_has_stopped_its_hubs_when_it_ends(self):
        """The same way out as "the hub did not start" and every other early end: SystemExit, then finish()."""
        self.assertEqual(self.ended(signal.SIGTERM, hold_the_guard=True), (([], False), ([], [])))

    def test_a_run_that_a_ctrl_c_ends_has_stopped_its_hubs_when_it_ends(self):
        """KeyboardInterrupt: the way out of an exception, as when a print finds that its reader has gone."""
        self.assertEqual(self.ended(signal.SIGINT, hold_the_guard=True), (([], False), ([], [])))


# What a run's first hub does at its start, before a line of hub.py runs: Python reads sitecustomize.py at each start,
# and the run gives its hubs its own environment. The mark makes it the first hub only. The run starts each hub as
# `python3 -m hub`, and at that moment Python's own arguments still hold those two words.
FIRST_HUB = """import os, sys, time
mark = os.environ.get("SELFTEST_FIRST_HUB")
if mark and sys.orig_argv[1:3] == ["-m", "hub"] and not os.path.exists(mark):
    open(mark, "w").close()
    %s
"""
LATE = 12           # seconds before that hub goes on: more than the 80 readings, about 8 seconds, of before


# Top-level statements that have a line at the margin inside them, or that go on at the margin: each is a place where
# a cut of the text would give a piece that is no whole statement.
MARGINS = '''"""A module's text,
with a line at the margin."""
import os
TEXT = """a text
at the margin
else: no statement
"""
if os.name:
    A = 1
elif os.sep:
    A = 2
else:
    A = 3
try:
    import json
except ImportError:
    json = None
else:
    B = 1
finally:
    C = 1
@staticmethod
def f():
    return (1,
2)
class Kept:
# a comment at the margin
    def m(self):
        first = 1
\f        after_a_form_feed = 2

        return """a text
in a method"""
LIST = [1,
2,
]
SUM = 1 + \\
2
for one in ():
    pass
else:
    D = 1
while False:
    pass
else:
    E = 1
with open(os.devnull) as g:
    pass
'''


class ThePiecesOfAModule(unittest.TestCase):
    """selftest.py reads the hub's files in pieces, because a tree of the whole hub holds about 280 MB while it lives,
    and a release runs selftest.py on the fleet's own hub (15 November 2026: a hub with 1 GB had no room for it). The
    pieces are the file's whole tree: `selftest.py --pieces` prints each top-level statement as the pieces give it,
    and a parse of the whole file gives the same ones, at the same lines."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="selftest-pieces-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def pieces(self, path, least=None):
        """(the statements as the pieces give them, how many pieces), or the run's error."""
        done = subprocess.run([sys.executable, os.path.join(KIT, "selftest.py"), "--pieces", path,
                               *([str(least)] if least else [])], capture_output=True, text=True, timeout=WAIT,
                              stdin=subprocess.DEVNULL, env=dict(os.environ, TMPDIR=self.tmp))
        if done.returncode != 0:
            return done.stderr, None
        lines = done.stdout.splitlines()
        return lines[:-1], int(lines[-1].split()[1])

    def whole(self, path):
        with open(path) as f:
            return [f"{one.lineno} {one.end_lineno} "
                    f"{hashlib.sha256(ast.dump(one, include_attributes=True).encode()).hexdigest()}"
                    for one in ast.parse(f.read()).body]

    def test_the_pieces_are_whole_statements_where_a_statement_has_lines_at_the_margin(self):
        path = os.path.join(self.tmp, "margins.py")
        with open(path, "w") as f:
            f.write(MARGINS)
        whole = self.whole(path)
        self.assertEqual(len(whole), 12)
        counts = {}
        for least in (1, 2, 3, 5, 8, 13, 400):
            given, counts[least] = self.pieces(path, least)
            self.assertEqual(given, whole, least)
        self.assertGreaterEqual(counts[1], 10, counts)      # a piece for almost every statement: each place is tried
        self.assertEqual(counts[400], 1, counts)            # and one long piece is the whole file
        self.assertEqual(os.listdir(self.tmp), ["margins.py"])          # and the reading starts nothing

    def test_the_pieces_of_the_hub_s_own_files_are_their_whole_trees(self):
        count = 0
        for path in hub_code_files(KIT):        # the files of the hub's package (or its one hub.py), each in pieces
            given, pieces = self.pieces(path)
            self.assertEqual(given, self.whole(path), path)
            count += pieces
        self.assertGreaterEqual(count, 50, "the hub's files")    # a reader that never cut gives one piece a file
        for name, least in (("wakeups.py", 2), ("selftest.py", 2)):
            path = os.path.join(KIT, name)
            given, count = self.pieces(path)
            self.assertEqual(given, self.whole(path), name)
            self.assertGreaterEqual(count, least, name)

    def test_a_file_that_does_not_parse_is_an_error_of_the_reading(self):
        path = os.path.join(self.tmp, "broken.py")
        with open(path, "w") as f:
            f.write("A = 1\n" * 5 + "B = (1,\n" + "C = 2\n" * 5)
        said, count = self.pieces(path, 2)
        self.assertIsNone(count)
        self.assertIn("SyntaxError", said)


def selftest_functions(kit):
    """The functions of selftest.py that read the hub's source, in a namespace of their own whose KIT is `kit`. An
    import of selftest.py starts its hubs, so they come from its tree, with the constants that they read."""
    with open(os.path.join(KIT, "selftest.py")) as f:
        tree = ast.parse(f.read())
    wanted = {"PIECE_LINES", "PIECE_GOES_ON", "SQL_VERB", "SQL_CALLS", "MODULES", "source_pieces", "bound_twice",
              "prose_of", "memory_given_back", "module_read", "hub_paths", "assigned", "constants"}
    body = [node for node in tree.body if getattr(node, "name", None) in wanted
            or isinstance(node, ast.Assign) and {getattr(t, "id", None) for t in node.targets} & wanted]
    namespace = {"ast": ast, "os": os, "re": re, "KIT": kit}
    exec(compile(ast.Module(body, []), "selftest.py", "exec"), namespace)  # noqa: S102 -- this checkout's own code
    return namespace


class TheHubsCodeInEitherShape(unittest.TestCase):
    """The readers of the hub's source read the hub package hub/ (R16), in the order of its PARTS, and the one hub.py
    of a checkout from before the package (R16a: they hold on both sides of the package's change). A reader of one
    shape reads no hub on the other side: a file that is not there, or the small hub.py beside the package that only
    starts it, and then a check passes over a hub that it never read (no name bound twice, no route, no feature)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="selftest-hub-shapes-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.package, self.one_file = os.path.join(self.tmp, "package"), os.path.join(self.tmp, "one-file")
        self.texts = {"package/hub/__init__.py": 'PARTS = ("zeta", "alpha")\n',       # not the order of the names
                      "package/hub/zeta.py": "def twin():\n    return 1\n",
                      "package/hub/alpha.py": 'UI_FEATURES = ["shapes"]\n\n\ndef twin():\n    return 2\n',
                      "package/hub.py": "import runpy\n",       # the small start by the path, not the hub
                      "one-file/hub.py": 'UI_FEATURES = ["one_file"]\n\n\ndef twin():\n    return 1\n\n\n'
                                         "def twin():\n    return 2\n"}
        for name, text in self.texts.items():
            os.makedirs(os.path.dirname(os.path.join(self.tmp, name)), exist_ok=True)
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write(text)

    def test_leftovers_reads_the_package_in_the_order_of_its_parts_or_the_one_hub_py(self):
        self.assertEqual(hub_code_files(self.package),
                         [os.path.join(self.package, "hub", name) for name in ("__init__.py", "zeta.py", "alpha.py")])
        self.assertEqual(hub_source(self.package), "".join(self.texts[f"package/hub/{name}.py"]
                                                           for name in ("__init__", "zeta", "alpha")))
        self.assertEqual(hub_code_files(self.one_file), [os.path.join(self.one_file, "hub.py")])
        self.assertEqual(hub_source(self.one_file), self.texts["one-file/hub.py"])

    @unittest.skipUnless(os.path.isfile(os.path.join(KIT, "app", "windows", "parity.py")),
                         "the published repository carries no copy of the apps")
    def test_parity_reads_the_package_beside_a_hub_py_or_the_one_hub_py(self):
        spec = importlib.util.spec_from_file_location("parity", os.path.join(KIT, "app", "windows", "parity.py"))
        parity = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(parity)
        for name in ("hub", "hub.py"):          # its default --hub, and a hub.py that a caller names
            self.assertEqual(parity.hub_features(os.path.join(self.package, name)), ["shapes"], name)
            self.assertEqual(parity.hub_features(os.path.join(self.one_file, name)), ["one_file"], name)

    def test_selftest_finds_a_name_that_two_parts_bind_with_their_files_or_in_the_one_hub_py(self):
        package = selftest_functions(self.package)
        paths = package["hub_paths"]()
        self.assertEqual(package["module_read"](paths)["twice"], ["twin (lines hub/zeta.py:1 and hub/alpha.py:4)"])
        self.assertEqual(package["constants"](paths, "UI_FEATURES"), ("shapes",))
        one_file = selftest_functions(self.one_file)
        paths = one_file["hub_paths"]()
        self.assertEqual(paths, (os.path.join(self.one_file, "hub.py"),))
        self.assertEqual(one_file["module_read"](paths)["twice"], ["twin (lines 4 and 8)"])    # as before R16
        self.assertEqual(one_file["constants"](paths, "UI_FEATURES"), ("one_file",))


class AHubThatStartsLate(unittest.TestCase):
    """A hub's start makes its database, and on a slow disk that took 8 to 9 seconds (a test server of 13 November
    2026). Until 14 November 2026 the run gave a hub 80 readings, a tenth of a second apart, and then said "the hub
    did not start" over a server that was in order. The wait now ends at the hub's answer or at the end of the hub's
    process."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="selftest-late-hub-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_with(self, first_hub):
        """A run whose first hub does `first_hub` at its start: what the run printed until its first check or its end,
        and its status, or None when it still ran then. The run is ended here, and it leaves nothing."""
        site, out = os.path.join(self.tmp, "site"), os.path.join(self.tmp, "out")
        os.mkdir(site)
        with open(os.path.join(site, "sitecustomize.py"), "w") as f:
            f.write(FIRST_HUB % first_hub)
        with open(out, "w") as printed:
            run = subprocess.Popen([sys.executable, os.path.join(KIT, "selftest.py"), "-v"], cwd=KIT,
                                   env=dict(os.environ, TMPDIR=self.tmp, PYTHONPATH=site, PYTHONUNBUFFERED="1",
                                            SELFTEST_FIRST_HUB=os.path.join(self.tmp, "first-hub")),
                                   stdin=subprocess.DEVNULL, stdout=printed, stderr=subprocess.DEVNULL)

        def stop():
            if run.poll() is None:
                run.kill()
                run.wait()
        self.addCleanup(stop)
        deadline = time.time() + WAIT + LATE
        while time.time() < deadline and run.poll() is None and not os.path.getsize(out):
            time.sleep(0.1)
        for _ in range(100):            # a run that printed why it stops ends a moment after its line
            if run.poll() is not None:
                break
            time.sleep(0.1)
        status = run.poll()
        if status is None:
            run.send_signal(signal.SIGTERM)
            run.wait(timeout=GONE_WAIT)
        deadline = time.time() + GONE_WAIT
        while time.time() < deadline and naming(self.tmp):
            time.sleep(0.1)
        with open(out) as printed:
            return printed.read(), status

    def test_a_hub_that_listens_after_twelve_seconds_is_waited_for(self):
        said, status = self.run_with(f"time.sleep({LATE})")
        self.assertNotIn("the hub did not start", said)
        self.assertEqual(status, None, said)                    # the run went on to its checks
        self.assertTrue(said.startswith(("PASS ", "FAIL ")), said)
        self.assertEqual(naming(self.tmp), [])

    def test_a_hub_whose_process_ended_stops_the_run_at_once_with_its_status(self):
        said, status = self.run_with("os._exit(3)")
        self.assertEqual((said, status), ("the hub did not start: its process ended with status 3\n", 1))
        self.assertEqual(naming(self.tmp), [])


if __name__ == "__main__":
    unittest.main()
