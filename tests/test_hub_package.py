"""The hub package (R16 of the architecture plan of 1 December 2026): the hub is one module, `hub`, whose code stands
in the parts of the folder hub/, which hub/__init__.py runs in the order of its PARTS, each in the module's one
namespace. What is held here: the files and PARTS are in step, each part keeps the namespace one (a patch of hub.<name>
reaches each part, and no part is a module of its own), no part replaces the hub's docstring, no part grows to the size
whose compile was the largest use of memory of a release, a cut compiled file of a part stops no start, no method of
Handler stands in two of its classes, the hub starts both as `python3 -m hub` and by the path of the small hub.py, the
Teams seam (TeamsHost) gives a part only the names that it declares, and no test reads the hub's source through
hub.__file__, inspect.getsource(hub) or inspect.getsource of a class of hub, which read hub/__init__.py alone."""
import ast
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hub
from leftovers import APP_NAMES_LATER, ROOT, TEST_DIR, hub_code_files

PACKAGE = Path(ROOT) / "hub"
# Lines of one part at most. A compile's peak memory grows with the largest file that it compiles: the one hub.py of
# 120,000 lines took about 270 MB for a moment on a server with 1 GB (20 November 2026). The plan's bound is 6,500.
PART_LINES_MOST = 6500


class Parts(unittest.TestCase):

    def test_each_file_of_the_package_is_a_part_of_parts_once_and_each_part_has_its_file(self):
        """Bug: a new file of hub/ that PARTS does not name never runs, so its names are missing at a call; a name of
        PARTS with no file stops the import of the hub on every fleet; a name twice runs its file twice."""
        files = sorted(one.stem for one in PACKAGE.glob("*.py") if one.name not in ("__init__.py", "__main__.py"))
        self.assertEqual(len(hub.PARTS), len(set(hub.PARTS)))
        self.assertEqual(sorted(hub.PARTS), files)
        self.assertEqual([os.path.basename(path)[:-3] for path in hub_code_files()], ["__init__", *hub.PARTS])

    def test_no_part_begins_with_a_string_or_grows_past_the_bound(self):
        """A part runs in the hub's own namespace, so a string at its start would be the hub's docstring
        (hub.__doc__), and a part as large as the one hub.py was makes its compile the largest use of memory of a
        release again. Bug: a part whose first statement is a string, or that grows past PART_LINES_MOST lines."""
        for path in hub_code_files()[1:]:
            with self.subTest(part=os.path.basename(path)):
                text = Path(path).read_text(encoding="utf-8")
                first = ast.parse(text).body[0]
                self.assertFalse(isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant), path)
                self.assertLessEqual(text.count("\n"), PART_LINES_MOST, path)
        self.assertTrue(hub.__doc__.startswith("Founderizer hub."))

    def test_the_parts_are_one_namespace_and_no_part_is_a_module_of_its_own(self):
        """A test patches hub.<name> and the hub's code in every part calls the patch; `from hub.<part> import x` gives
        hub.x; `import hub.<part>` never runs the file as a module of its own, and a write to it fails in place of
        changing nothing. Bug: a part that runs in a namespace of its own, which a patch of hub misses in silence."""
        first, last = hub.PARTS[0], hub.PARTS[-1]
        self.assertIs(hub.now.__globals__, vars(hub))
        self.assertIs(hub.main.__globals__, vars(hub))
        self.assertEqual(hub.now.__module__, "hub")
        self.assertEqual(os.path.basename(hub.main.__code__.co_filename), "http_server.py")
        with patch.object(hub, "now", lambda: 12345.0):
            self.assertEqual(hub.main.__globals__["now"](), 12345.0)
        view = importlib.import_module(f"hub.{last}")
        self.assertIs(view, sys.modules[f"hub.{last}"])
        self.assertEqual(Path(view.__file__).resolve(), (PACKAGE / f"{last}.py").resolve())
        self.assertIs(view.now, hub.now)
        names = {}
        exec(f"from hub import {first}", names)      # noqa: S102 -- the form of a reader's import
        self.assertIs(names[first], sys.modules[f"hub.{first}"])
        with self.assertRaises(AttributeError):
            view.now = None
        self.assertIs(hub.now, view.now)
        self.assertNotIn(first, vars(hub))          # a part's name is no name of hub (hub.scrub is the function)
        self.assertTrue(callable(hub.scrub))

    def test_no_method_of_handler_stands_in_two_of_its_classes(self):
        """Handler's routes stand in its bases UiRoutes, UiTeamRoutes and HelperRoutes, and the selftest's bound_twice
        reads each class alone. Bug: a method that Handler or another of its bases defines again, of which Python's
        method order then runs one copy and hides the other in silence."""
        classes = [hub.Handler, *(base for base in hub.Handler.__bases__ if base.__module__ == "hub")]
        self.assertEqual([cls.__name__ for cls in classes], ["Handler", "UiRoutes", "UiTeamRoutes", "HelperRoutes"])
        holders = {}
        for cls in classes:
            for name in vars(cls):
                if not (name.startswith("__") and name.endswith("__")):
                    holders.setdefault(name, []).append(cls.__name__)
        self.assertGreater(len(holders), 300)
        self.assertEqual({name: held for name, held in holders.items() if len(held) > 1}, {})


class Starts(unittest.TestCase):

    def test_the_hub_starts_as_a_module_and_by_the_path_of_hub_py(self):
        """The hub's service runs `python3 -m hub`. A unit that an earlier release wrote, or one that the hub does not
        move (a drop-in, a link, a text of the owner's), runs `python3 <code>/hub.py`, and so does a hub from before
        the package that restarts in place onto this release (exec_again repeats its own command line). Bugs: that
        start finds no file, or the small hub.py in place of the package, and systemd starts it again for ever; and
        `import hub` that loads the small hub.py, which stands beside the package."""
        package = os.path.realpath(PACKAGE / "__init__.py")
        self.assertEqual(os.path.realpath(hub.__file__), package)
        self.assertLessEqual(Path(ROOT, "hub.py").read_text(encoding="utf-8").count("\n"), 35)
        home = tempfile.mkdtemp(prefix="fleet-start-")
        self.addCleanup(shutil.rmtree, home, True)
        env = dict(os.environ, HOME=home, PYTHONDONTWRITEBYTECODE="1")
        for argv, cwd in (([sys.executable, "-B", "-m", "hub", hub.START_CHECK], ROOT),
                          ([sys.executable, "-B", os.path.join(ROOT, "hub.py"), hub.START_CHECK], home)):
            with self.subTest(start=" ".join(argv[2:-1])):
                done = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=300,
                                      stdin=subprocess.DEVNULL)
                self.assertEqual((done.returncode, done.stdout.strip().split("\n")[-1]), (0, package),
                                 done.stderr[-2000:])


class CutCompiledFile(unittest.TestCase):

    def test_a_part_whose_compiled_file_is_cut_is_compiled_again_from_its_source(self):
        """A compiled file that a full disk cut makes Python's import fail at every start (EOFError of marshal), and
        main's compiled_checked removes only the files that its own start wrote. Bug: a hub that never starts again
        because the compiled file of one part is cut."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-parts-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        (folder / "one.py").write_text("# a part\nVALUE = [n for n in range(100)] * 4\n")
        cached = Path(importlib.util.cache_from_source(str(folder / "one.py")))
        cached.parent.mkdir(parents=True, exist_ok=True)
        import py_compile
        py_compile.compile(str(folder / "one.py"), cfile=str(cached), doraise=True)
        cached.write_bytes(cached.read_bytes()[:20])                # the disk was full when Python wrote it
        namespace = {"__name__": "hub", "__builtins__": __builtins__}
        self.addCleanup(sys.modules.pop, "hub.one", None)
        with patch.object(hub, "PARTS", ("one",)):
            hub.run_parts(namespace, str(folder))
        self.assertEqual(len(namespace["VALUE"]), 400)
        self.assertNotEqual(cached.exists() and len(cached.read_bytes()), 20)
        self.assertEqual(sys.modules["hub.one"].__file__, str(folder / "one.py"))


class TeamsHostNames(unittest.TestCase):

    def test_a_teams_part_reads_the_hubs_declared_names_as_they_are_now_and_no_other(self):
        """H, a TeamsHost, is a Teams function's one way to the hub. Bug: a part that reads a name that Core did not
        declare for it (gate 9 of publish.py refuses such a part before a release), a part that reads a copy of a
        name from before a patch or a write, and a part that changes a name of the hub."""
        H = hub.TEAMS_H
        self.assertIsInstance(H, hub.TeamsHost)
        self.assertEqual(hub.TEAMS_HOST_NAMES, frozenset(hub.TeamsHost.__annotations__))
        self.assertTrue({"DB", "LOCK", "read_row", "transaction", "Refusal"} <= hub.TEAMS_HOST_NAMES)
        self.assertIs(H.read_row, hub.read_row)
        with patch.object(hub, "read_row", lambda *a: "patched"):
            self.assertEqual(H.read_row(), "patched")
        self.assertIn("q", vars(hub))
        with self.assertRaisesRegex(AttributeError, "gives a Teams part no name q"):
            H.q
        with patch.object(hub, "TEAMS_HOST_NAMES", hub.TEAMS_HOST_NAMES | {"no_such_name"}):
            with self.assertRaisesRegex(AttributeError, "the hub has no name no_such_name"):
                H.no_such_name
        with self.assertRaises(AttributeError):
            H.read_row = None
        with self.assertRaises(AttributeError):
            del H.read_row
        self.assertIs(hub.read_row, H.read_row)


def whole_reads(tree):
    """The lines of each call in a test's code that reads the hub's source through its module since R16, which names
    hub/__init__.py alone: inspect.getsource(hub) or getsourcelines(hub), the same of a class of hub
    (inspect.getsource(hub.Handler): Python looks for the class in hub/__init__.py, and raises OSError or gives other
    lines), and a read of hub.__file__ (open, read_text, read_bytes). A function's source is its part's (its code
    names its file). A text of a test's own data (a string) is no call."""
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
        read = ast.unparse(node.args[0]) if node.args else ""
        if name in ("getsource", "getsourcelines") and (read == "hub" or read.startswith("hub.") and isinstance(
                getattr(hub, read[len("hub."):], None), type)):
            found.append(node.lineno)
        elif name in ("open", "read_text", "read_bytes") and "hub.__file__" in ast.unparse(node):
            found.append(node.lineno)
    return sorted(found)


class SourceReaders(unittest.TestCase):

    def test_no_test_reads_the_hubs_source_through_its_init_file(self):
        """Bug: a rule test that reads hub.__file__ or inspect.getsource(hub) reads hub/__init__.py alone, finds
        nothing, and passes in silence, and one that reads a class of hub fails or reads other lines
        (leftovers.hub_source reads every part)."""
        self.assertEqual(whole_reads(ast.parse("import inspect, hub\ninspect.getsource(hub)\n"
                                               "open(hub.__file__).read()\nS = 'open(hub.__file__)'\n"
                                               "inspect.getsource(hub.Handler)\ninspect.getsource(hub.now)\n")),
                         [2, 3, 5])
        found = [f"{path.name}:{line}" for path in sorted(Path(TEST_DIR).glob("test_*.py"))
                 for line in whole_reads(ast.parse(path.read_text(encoding="utf-8")))]
        self.assertEqual(found, [], "read the hub's source with leftovers.hub_source")

    def test_the_apps_list_of_the_hubs_files_names_each_part(self):
        """The Mac app shows a frame of a fault in a file that its list does not name as `lib`
        (app/Sources/FleetCore/Diagnostics.swift, files). Bug: a new part whose faults the app shows as `lib`. Only the
        names that wait for the next Mac version (leftovers.APP_NAMES_LATER) are not in it."""
        swift = Path(ROOT) / "app" / "Sources" / "FleetCore" / "Diagnostics.swift"
        if not swift.exists():          # the published repository has no copy of the apps
            self.skipTest("the apps are not in this tree")
        named = set(re.findall(r'"(hub/[a-z_]+\.py)"', swift.read_text(encoding="utf-8")))
        files = {f"hub/{os.path.basename(path)}" for path in hub_code_files()} | {"hub/__main__.py"}
        self.assertEqual(named, files - APP_NAMES_LATER)


if __name__ == "__main__":
    unittest.main()
