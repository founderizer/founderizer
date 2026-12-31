"""Agent artifacts stage 1, piece 1 steps A2-A4 (dormant hub groundwork):
- APP_DRAWS['pages'] and pages_open() (closed on a keyless hub, H6, and while any owner app has not advertised pages)
- artifact store tables, ~/.fleet/pages/ isolation from ~/.fleet/attachments/ (H1), version budget + file sweep
- agent rename, agent removal keeper transfer (H9), and person removal clearing shares/rows (Teams D24, D69)
- hub restore (read_bundle) accepts streamed pages/PG-<id>/<file> members (H4 release 1), by
  the one name rule of app/vectors/page-box.json, which the Mac's check of a copy reads too (C5)."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import door_targets
import hub
import page_names
from leftovers import ROOT, scratch_home
from test_need_pictures import DrawsCase, KEY, MAC, PHONE


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: the harness comes from test_mobile, whose own tests stay in their own file."""
    suite = unittest.TestSuite()
    for cls in (PageGuard, PageStore):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def wall_bindings(name):
    """{form: a pattern of it} of the forms that bind `name` in Python's text other than an assignment and a def:
    each one, after the wall's one line, would open it past test_the_wall_opens_only_with_doors_pass_on_record."""
    n = re.escape(name)
    return {
        "an annotation": rf"(?m)(?:^|;)[ \t]*{n}[ \t]*:(?!=)",
        "a target in a tuple": rf"\b{n}\s*,",
        "a target in brackets": rf"[(\[]\s*{n}\s*[)\]][\s)\],]*=(?!=)",
        "an import": rf"(?m)^[ \t]*(?:from[ \t]+\S+[ \t]+)?import\b(?:[^\n(]*|[ \t]*\([^)]*)\b{n}\b",
        "an as": rf"\bas[\s(\[]+{n}\b",
        "a class": rf"\bclass\s+{n}\b",
        "a target of for": rf"\bfor\s+(?:(?!\bin\b)[^\n:])*\b{n}\b",
        "a case pattern": rf"(?m)^[ \t]*case\s+(?:(?!\bif\b)[^\n])*\b{n}\b",
        "global or nonlocal": rf"\b(?:global|nonlocal)\s[^\n]*\b{n}\b",
        "the name in quotes": rf"""["']{n}["']""",
    }


def checkout_files(root=ROOT):
    """The path, from `root`, of each Python file of the checkout that is no test: every .py file of the root (the
    launcher hub.py, and the modules that the hub imports from there), of hub/ and of each other folder, at any depth,
    the apps' tools (app/) and the folders with a dot (.github/) too. Found by a list of the files and never by a name:
    a new module counts from its first day, and a published tree, which holds fewer of them, passes too. Not
    leftovers.hub_source(), which is hub/__init__.py and its PARTS: the service's hub/__main__.py (`python3 -m hub`)
    runs at each start and is no part. Left out: tests (test_*.py, and a published tree's tests/, which open the wall
    for a hub of their own) and .git/.

    In a git checkout these are the files that git tracks, and the new ones that it does not track yet, but not those
    in a folder with a dot (an environment, other checkouts under .claude/). A tree with no .git, as a published one,
    has nothing of that kind: there it is each file on the disk."""
    found, tracked = set(), None
    if Path(root, ".git").exists():
        got = subprocess.run(["git", "ls-files", "-z", "--", "*.py"], cwd=root, capture_output=True)
        tracked = [one for one in got.stdout.decode("utf-8").split("\0") if one] if got.returncode == 0 else None
    for folder, below, names in os.walk(root):
        here = Path(folder).relative_to(root)
        below[:] = [one for one in below if one not in (".git", "__pycache__") and
                    not (tracked is not None and one.startswith("."))]
        found.update((here / name).as_posix() for name in names if name.endswith(".py"))
    found.update(one for one in tracked or () if Path(root, one).is_file())     # not one that is removed here
    return sorted(one for one in found
                  if not Path(one).name.startswith("test_") and Path(one).parts[0] != "tests")


def wall_faults(root=ROOT):
    """[(path or None, what is wrong)]: each way in which a Python file of the checkout (checkout_files) opens the wall
    past its one line, `PAGES_SHIPPED = False` or `= True` at the first column of a file of the hub, and [] while there
    is none (test_the_wall_opens_only_with_doors_pass_on_record says which forms). A file that names neither the
    constant nor pages_open can hold none of the forms, and is not searched."""
    faults, writes, opens = [], [], []
    assign = r"\s*(?::=|//=|\*\*=|<<=|>>=|[-+*/|&^%@]?=(?!=))"
    for path in checkout_files(root):
        source = Path(root, path).read_text(encoding="utf-8")
        if "PAGES_SHIPPED" not in source and "pages_open" not in source:
            continue
        source += "\n"
        writes += [(path, line) for line in re.findall(rf"(?m)^.*\bPAGES_SHIPPED\b{assign}.*$", source)]
        opened = rf"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+pages_open\b|\bpages_open\b{assign}"
        opens += [path] * len(re.findall(opened, source))
        for name in ("PAGES_SHIPPED", "pages_open"):
            faults += [(path, f"binds {name} in another form: {form}") for form, pattern in wall_bindings(name).items()
                       if re.search(pattern, source)]
        if re.search(r"\bdef\s+PAGES_SHIPPED\b", source):
            faults.append((path, "binds PAGES_SHIPPED in another form: a def"))
        if re.search(r"(?m)^[ \t]*@[^\n]*\n(?:[ \t]*(?:#[^\n]*)?\n)*[ \t]*(?:async[ \t]+)?def[ \t]+pages_open\b",
                     source):
            faults.append((path, "a decorator wraps pages_open()"))
        first = r'(?m)^def pages_open\(\):\n    """(?:[^"]|"(?!""))*"""\n    if not PAGES_SHIPPED:\n' \
                r"        return False\n"
        if path in opens and not re.search(first, source):
            faults.append((path, "pages_open() must read the wall alone, first"))
    if not (len(writes) == 1 and writes[0][0].startswith("hub") and
            writes[0][1] in ("PAGES_SHIPPED = False", "PAGES_SHIPPED = True")):
        faults += [(path, f"the hub must write PAGES_SHIPPED once, at its first column, as the literal True or False: "
                          f"{line.strip()}") for path, line in writes or [(None, "no line writes it")]]
    if len(opens) != 1:
        faults += [(path, "the hub's files must bind pages_open once, with its def") for path in opens or [None]]
    return faults


class PageGuard(DrawsCase):
    """Mac-first pages_open(): closed by the wall in the code (PAGES_SHIPPED) whatever the apps say; behind the wall,
    closed on a keyless hub, with a broken key, or while the owner's computer omits 'pages', and open as soon as the
    computer advertises 'pages' with a valid owner key, even if an enrolled phone does not."""

    def test_the_wall_keeps_pages_closed_whatever_the_key_and_the_word_say(self):
        """Door's ruling of 3 December 2026: no claim, key, word or setting opens agent artifacts while PAGES_SHIPPED is
        False, and only a commit that sets it, with Door's PASS in the lane file, opens them. The bugs: a local program
        that reads the owner computer's key file sends the word "pages" and opens the artifact routes, tools and feature;
        a later change gates one path by its own check and not by pages_open(); the constant is set on main with no
        PASS of Door's on record. It holds the wall whatever the constant is on main: the opening commit changes only
        the constant (and adds the PASS line that test_the_wall_opens_only_with_doors_pass_on_record reads)."""
        patch_wall = patch.object(hub, "PAGES_SHIPPED", False)
        patch_wall.start()
        self.addCleanup(patch_wall.stop)
        self.keyed(KEY)
        head = self.read(source=MAC, token=KEY, draws="need_pictures,pages", present=True)
        self.assertTrue(hub.computer_draws("pages"))            # every condition behind the wall holds
        self.assertFalse(hub.pages_open())
        self.assertFalse(hub.pages_for(hub.DRAWS_COMPUTER))
        self.assertNotIn("pages", head["ui_features"])
        for agent in hub.agents():                              # no session of any agent gets a page tool
            given = {t["name"] for t in hub.tools_for(agent)}
            self.assertFalse(given & set(hub.PAGE_TOOLS), agent)
        with patch.object(hub, "PAGES_SHIPPED", True):
            self.assertTrue(hub.pages_open())                   # the wall alone kept it closed
            head = self.read(source=MAC, token=KEY, draws="need_pictures,pages", present=True)
            self.assertIn("pages", head["ui_features"])
            given = set().union(*({t["name"] for t in hub.tools_for(agent)} for agent in hub.agents()))
            self.assertTrue(given & set(hub.PAGE_TOOLS))        # so the loop above can see a page tool

    def test_the_wall_opens_only_with_doors_pass_on_record(self):
        """The constant is True only with the gate's pass line on record: a line of lanes/agent-artifacts.md that is
        exactly "GATE-PASS pages-constant" and 40 hex digits (that file's form for the gate's pass lines, which only the
        gate's session writes). The bugs: a commit opens artifacts on every fleet with no read of the security area's;
        or the constant, or pages_open(), takes its value from a setting, an environment variable or a later write,
        which the ruling forbids. A known limit: ship.py runs no test for a change of lane files alone, so this catches
        a flip of the constant, not a lane edit after it. While the wall is closed the test checks only the text: a
        skip there would send this module to the Mac's line in each ship run (a skip that ship.py's SANDBOX_SKIPS does
        not hold). And the bug of Door's ruling of 7 December 2026: a write of the constant in a file that a start runs
        but that is no part of the hub (hub/__main__.py, the launcher hub.py) passes a check of the parts alone.

        And the bug of the first reads of the opening's list: a module of the root that the hub imports (hubsetup.py),
        or that runs beside it, opens the wall, and a check of the hub's own folder passes. So it reads every Python
        file of the checkout that is no test (checkout_files), as text (ast.parse of the hub takes seconds), for these
        forms, and no other: an assignment of PAGES_SHIPPED other than its one line at its first column, the literal
        True or False, and of pages_open other than its one def (=, := or an augmented one); for either name, an
        annotation, a target in a tuple, in brackets or after `for`, an import, an `as`, a class, a case pattern, global
        or nonlocal, or the name in quotes (globals()[...], setattr); a def of PAGES_SHIPPED; a decorator line over def pages_open;
        and pages_open() with anything but the wall as its first statement after its docstring (a condition beside it,
        such as `if not (PAGES_SHIPPED or os.environ.get(...))`, opens what the constant keeps shut). A module of the
        root that needs the answer calls hub.pages_open()."""
        self.assertEqual(wall_faults(), [])
        if not hub.PAGES_SHIPPED:
            return
        lane = Path(hub.CODE_DIR).resolve() / "lanes" / "agent-artifacts.md"
        if not lane.parent.is_dir():
            self.skipTest("a published tree carries no lanes/: the private checkout holds the gate")
        lines = lane.read_text(encoding="utf-8").splitlines() if lane.exists() else []
        self.assertTrue(any(re.fullmatch(r"GATE-PASS pages-constant [0-9a-f]{40}", line) for line in lines),
                        "PAGES_SHIPPED is True with no 'GATE-PASS pages-constant <40 hex>' line in "
                        "lanes/agent-artifacts.md")

    def test_a_line_that_opens_the_wall_is_found_in_each_file_of_the_checkout(self):
        """Break-first proof of wall_faults, in a small tree with a file for each Python file of this checkout: a line
        that opens the wall is found in each file of the root, in one of each other folder that has any (the apps'
        tools, .github/), and in a new file at any depth of a new folder; and a tree with no such line passes, also one
        with fewer files, as a published one, and with tests that open the wall for themselves. In a git checkout a
        file that git tracks counts in each folder, and another checkout under .claude/ is not this one. The bugs: the
        list of the files names the modules, and a new one is not in it; it reads hub/ alone, so hubsetup.py, which the
        hub imports at its start, opens artifacts with no pass; it leaves out app/ and each folder with a dot, so
        app/ios/make_sample.py opens them, and the test says that no file of the checkout does."""
        files = checkout_files()
        root_modules = sorted(one.name for one in Path(ROOT).glob("*.py") if not one.name.startswith("test_"))
        self.assertEqual([path for path in files if "/" not in path], root_modules)
        self.assertLessEqual({"hub/__init__.py", "hub/__main__.py", "hub/auth.py"}, set(files))
        for own in ("app/ios/make_sample.py", ".github/ci_py_shard.py"):
            self.assertEqual(own in files, Path(ROOT, own).exists())
        lines = ("PAGES_SHIPPED = True", "hub.PAGES_SHIPPED = True", "    hub.PAGES_SHIPPED = 1",
                 "x = hub.PAGES_SHIPPED = True",
                 "vars(hub).update(PAGES_SHIPPED=True)", "setattr(hub, 'PAGES_SHIPPED', True)",
                 "hub.pages_open = lambda: True", "def pages_open():\n    return True",
                 "from hub import PAGES_SHIPPED", "hub.PAGES_SHIPPED |= True")
        with tempfile.TemporaryDirectory() as tree:
            def put(path, text=""):
                one = Path(tree, path)
                one.parent.mkdir(parents=True, exist_ok=True)
                one.write_text(text, encoding="utf-8")
                return one
            put("hub/auth.py", 'PAGES_SHIPPED = False\n\n\ndef pages_open():\n    """The wall."""\n'
                               "    if not PAGES_SHIPPED:\n        return False\n    return True\n")
            for path in ("test_wall.py", "tests/wall.py", "app/test_tool.py", ".git/hook.py"):
                put(path, "PAGES_SHIPPED = True\n")
            self.assertEqual(wall_faults(tree), [])         # a published tree: fewer files, and its tests
            for path in files:
                if path != "hub/auth.py":
                    put(path, "import hub\n")
            self.assertEqual(wall_faults(tree), [])
            named = {"hubsetup.py", "errorreports.py", "verify.py"} & set(root_modules)
            new = ["a_module_of_tomorrow.py", "hub/parts/deep/new.py", "newpackage/inner/one.py", "hub/__main__.py",
                   "app/ios/make_sample.py", ".github/new.py"]
            folders = {path.rsplit("/", 1)[0]: path for path in files if "/" in path and path != "hub/auth.py"}
            for n, path in enumerate(dict.fromkeys((*root_modules, *new, *folders.values()))):
                kept = Path(tree, path).read_text(encoding="utf-8") if Path(tree, path).exists() else ""
                for line in lines if path in named or path in new else [lines[n % len(lines)]]:
                    one = put(path, f"{kept}{line}\n")
                    self.assertIn(path, {fault[0] for fault in wall_faults(tree)}, line)
                one.write_text(kept, encoding="utf-8")
            self.assertEqual(wall_faults(tree), [])
            put("hub/auth.py", "")
            self.assertEqual([fault[0] for fault in wall_faults(tree)], [None, None])      # and there is a wall

        with tempfile.TemporaryDirectory() as tree:
            for path in ("hub/auth.py", "app/ios/make_sample.py", ".github/tool.py", ".claude/x/hub/auth.py", "new.py",
                         "app/new.py", "gone.py"):
                put(path)
            subprocess.run(["git", "init", "-q"], cwd=tree, check=True)
            self.assertEqual(checkout_files(tree), ["app/ios/make_sample.py", "app/new.py", "gone.py", "hub/auth.py",
                                                    "new.py"])
            subprocess.run(["git", "add", "--", "hub", "app/ios", ".github", "gone.py"], cwd=tree, check=True)
            Path(tree, "gone.py").unlink()
            self.assertEqual(checkout_files(tree), [".github/tool.py", "app/ios/make_sample.py", "app/new.py",
                                                    "hub/auth.py", "new.py"])
            put(".github/tool.py", "import hub\nhub.PAGES_SHIPPED = True\n")
            self.assertIn(".github/tool.py", {fault[0] for fault in wall_faults(tree)})

    @patch.object(hub, "PAGES_SHIPPED", True)
    def test_pages_open_requires_valid_owner_key_and_computer_draws_mac_first(self):
        self.assertIn("pages", hub.APP_DRAWS)
        self.assertFalse(hub.pages_open())
        # H6: on a keyless hub, computer_draws('pages') is True after computer sends header, yet pages_open() stays False
        self.read(source=MAC, draws="need_pictures,pages", present=True)
        self.assertTrue(hub.computer_draws("pages"))
        self.assertFalse(hub.pages_open())

        # Enrolling a phone (which does NOT advertise 'pages') + registering the computer key
        phone_key = self.enrolled()
        self.keyed(KEY)
        self.assertFalse(hub.pages_open())      # old keyless draw row no longer matches the new key
        self.read(source=PHONE, token=phone_key, draws="need_pictures", path="/ui/mobile")
        self.assertFalse(hub.pages_open())      # computer has not advertised 'pages' with its key yet

        # Mac-first: once the computer sends 'pages' with its key, pages_open() opens even though phone omits 'pages'
        self.read(source=MAC, token=KEY, draws="need_pictures,pages", present=True)
        self.assertFalse(hub.apps_draw("pages"))    # phone still omits 'pages'
        self.assertTrue(hub.pages_open())

        # A broken owner key file closes the guard immediately
        with patch.object(hub, "owner_key", return_value=dict(hub.OWNER_KEY_BROKEN)):
            self.assertFalse(hub.pages_open())

        # Computer dropping 'pages' closes the guard again
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        self.assertFalse(hub.pages_open())


class PageStore(DrawsCase):
    """Artifact file store, sweep isolation, rename/remove/person_remove hooks, and backup restore acceptance."""

    def setUp(self):
        super().setUp()
        self.pages_dir = Path(self.tmp.name) / "pages"
        self.attach_dir = Path(self.tmp.name) / "attachments"
        hub.CFG["page_dir"] = str(self.pages_dir)
        hub.CFG["attachment_dir"] = str(self.attach_dir)
        self.addCleanup(lambda: (hub.CFG.pop("page_dir", None), hub.CFG.pop("attachment_dir", None)))

    def test_store_dedupe_and_sweep_isolation_from_attachments(self):
        """The hourly sweep keeps each current version and lets old versions, unnamed files and record entries past
        the fleet's keep of the chat files go, an ended artifact's too, and never touches the attachments' folder. A
        stored file's folder is synced after its rename (A N2: else a power cut can lose the name of a file whose row
        is committed).
        Bug (C6): the record's keep ran only inside a row write, which an ended artifact never takes, so its record
        (the owner's presses) stayed for ever; or it read ATTACH_KEEP and not the fleet's setting. Bug (C5): a second
        write of the same bytes leaves the file's old time, and the sweep of that hour removes the file that a new
        version names before its row is written; or the read takes bytes of another size."""
        html = b"<h1>Live</h1>"
        synced = []                 # A N2: the folder is synced after the rename, outside STORE_LOCK, as the blob store
        with patch.object(hub, "google_folder_sync", lambda folder: synced.append((folder, hub.STORE_LOCK.locked()))):
            sha = hub.page_write(html)
            with zipfile.ZipFile(self.pages_dir.parent / "one.zip", "w") as z:
                z.writestr("f", b"streamed bytes")
            with zipfile.ZipFile(self.pages_dir.parent / "one.zip") as z, z.open("f") as entry:
                hub.page_write_stream(entry.read, 14, hashlib.sha256(b"streamed bytes").hexdigest())
        self.assertEqual(synced, [(str(self.pages_dir), False)] * 2)
        os.utime(self.pages_dir / sha, (100.0, 100.0))
        self.assertEqual(hub.page_write(html), sha)
        self.assertFalse(hub.store_drop_old(str(self.pages_dir / sha), hub.now()))     # touched: the sweep leaves it
        self.assertEqual(hub.page_bytes(sha, len(html)), html)
        self.assertIsNone(hub.page_bytes(sha, len(html) + 1))

        # Put an attachment in attach_dir and verify neither sweep touches the other folder
        att_sha = hub.attachment_write(b"hello", "text/plain")
        old_sha = hub.page_write(b"stale-version")
        orphan_sha = hub.page_write(b"orphan-bytes")
        with hub.transaction():
            pid = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,current_version) VALUES('wes','board','Board',1,2,2)"
            ).lastrowid
            v1 = hub.DB.execute(
                "INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,created,kit_sha256) "
                "VALUES(?,1,100,100,1,1,'')",
                (pid,),
            ).lastrowid
            v2 = hub.DB.execute(
                "INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,created,kit_sha256) "
                "VALUES(?,2,100,100,1,2,'')",
                (pid,),
            ).lastrowid
            hub.DB.execute("INSERT INTO page_files(version_id,path,sha256,size) VALUES(?,'index.html',?,?)",
                           (v1, old_sha, len(b"stale-version")))
            hub.DB.execute("INSERT INTO page_files(version_id,path,sha256,size) VALUES(?,'index.html',?,?)",
                           (v2, sha, len(html)))
        sweep_at = 100.0 + hub.ATTACH_WAIT + 60
        with hub.transaction():         # ended 5 days ago: the store holds it until the fleet's keep, 10 days
            ended = hub.DB.execute("INSERT INTO pages(keeper,name,title,created,updated,ended,current_version) "
                                   "VALUES('wes','old-board','Old',1,2,?,0)", (sweep_at - 5 * 24 * 3600,)).lastrowid
        hub.CFG["attachment_keep"] = 10 * 24 * 3600         # the fleet's own keep, shorter than ATTACH_KEEP
        self.addCleanup(hub.CFG.pop, "attachment_keep", None)
        for page, key, age in ((ended, "aged", 11), (ended, "young", 9), (pid, "aged-live", 11)):
            hub.q("INSERT INTO page_record(page,list,key,op,value,by,hand,made_by,at,revision) "
                  "VALUES(?,'notes',?,'put','true','owner','app',NULL,?,1)", (page, key, sweep_at - age * 24 * 3600))

        # Make all files look older than 1 hour so sweeps consider them
        t_old = 100.0
        for p in (*self.pages_dir.iterdir(), *self.attach_dir.iterdir()):
            os.utime(p, (t_old, t_old))

        with patch.object(hub, "PAGE_VERSION_KEEP_BYTES", 150):
            hub.page_sweep(sweep_at)
        self.assertEqual([r["key"] for r in hub.q("SELECT key FROM page_record ORDER BY id")], ["young"])

        # Current version survives; old version over budget and orphan go; attachment file untouched
        self.assertEqual(hub.page_bytes(sha, len(html)), html)
        self.assertIsNone(hub.page_bytes(old_sha, len(b"stale-version")))
        self.assertIsNone(hub.page_bytes(orphan_sha, len(b"orphan-bytes")))
        self.assertTrue((self.attach_dir / hub.attachment_disk_name(att_sha, "text/plain")).exists())

        # attachment_sweep does not touch page_dir
        hub.attachment_sweep(t_old + hub.ATTACH_WAIT + 120)
        self.assertEqual(hub.page_bytes(sha, len(html)), html)

    def test_agent_rename_remove_and_person_remove(self):
        """A person's removal takes their rows and shares; an agent's removal moves its artifacts to the agent above
        it (a free name on a clash), ends its shares and the links of its reports, and keeps another agent's links. A
        keeper's own rows say "keeper", never its name, so neither the move nor a rename of the new keeper leaves an old
        name in page_rows or page_record, and the rows stay the keeper's. Bug (Hub core's 4): rows store
        "agent:<name>", which no rename moves, so the old name stays and the new keeper's own rows read as another
        writer's ("agent:wes's open copy")."""
        with hub.transaction():
            p1 = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,current_version) VALUES('wes','board','W',1,1,1)"
            ).lastrowid
            p2 = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,current_version) VALUES('lena','board','L',1,1,1)"
            ).lastrowid
            hub.DB.execute("INSERT INTO page_shares(page,agent,level,created) VALUES(?,'wes','open',1)", (p2,))
            pid = hub.DB.execute("INSERT INTO people(name,role,added) VALUES('Pat','customer',1)").lastrowid
            hub.DB.execute("INSERT INTO page_shares(page,person,level,created) VALUES(?,?,'write',1)", (p1, pid))
            hub.DB.execute("INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,made_by,created,"
                           "kit_sha256) VALUES(?,1,10,10,1,?,1,'')", (p1, pid))
            hub.DB.execute("INSERT INTO page_rows(page,list,key,value,by,hand,made_by,updated,revision) "
                           "VALUES(?,'notes','k1','secret','P-'||?,'app',?,1,1)", (p1, pid, pid))
            hub.DB.execute("INSERT INTO page_record(page,list,key,op,value,by,hand,made_by,at,revision) "
                           "VALUES(?,'notes','k1','set','secret','P-'||?,'app',?,1,1)", (p1, pid, pid))
            # the keeper's write in a session that Pat's words drove: what Pat said, which the removal clears
            hub.DB.execute("INSERT INTO page_rows(page,list,key,value,by,hand,made_by,updated,revision) "
                           "VALUES(?,'notes','k2','\"order 7 sent\"','keeper',NULL,?,1,2)", (p1, pid))
            hub.DB.execute("INSERT INTO page_record(page,list,key,op,value,by,hand,made_by,at,revision) "
                           "VALUES(?,'notes','k2','put','\"order 7 sent\"','keeper',NULL,?,1,2)", (p1, pid))
            hub.DB.execute("INSERT INTO page_lists(page,name,kind,value_type,spec,revision) "
                           "VALUES(?,'notes','open','text','{}',2)", (p1,))
            hub.DB.execute("INSERT INTO page_lists(page,name,kind,value_type,spec,revision) "
                           "VALUES(?,'items','log','text','{}',0)", (p1,))
        # the keeper's own session changes Pat's rows and takes one away: the rows and each entry hold a key, which can
        # be Pat's name; and it adds a row of its own
        page = hub.q1("SELECT * FROM pages WHERE id=?", (p1,))
        for name, op, key, value in (("notes", "put", "k1", "sent"), ("notes", "put", "k2", "sent"),
                                     ("notes", "remove", "k2", None), ("items", "add", "i1", "first")):
            with hub.LOCK:
                hub.page_write_row(page, hub.q1("SELECT * FROM page_lists WHERE page=? AND name=?", (p1, name)), op,
                                   key, value, hub.PAGE_KEEPER, None, None)
        read = hub.page_rev_current(p1)

        # Removing Pat clears the shares, and takes the rows and the record that Pat wrote and those that a session of
        # the keeper wrote while Pat's words drove it, their keys too: the bug that this catches is a removed customer's
        # words left in a page row after the removal cleared every other record of that person's sessions (the readers
        # of the page rule, 3 December 2026). The keeper's own row stays. The version keeps Pat's id, which keeps other
        # people's sessions out of it and which names nobody any more.
        hub.person_remove(pid, 10.0)
        self.assertEqual(hub.q("SELECT * FROM page_shares WHERE person=?", (pid,)), [])
        for table in ("page_rows", "page_record"):
            self.assertEqual([r["key"] for r in hub.q(f"SELECT key FROM {table} WHERE page=?", (p1,))], ["i1"], table)
        # an app that shows the artifact is told (the bug: it showed the removed person's rows until the next write)
        self.assertNotEqual(hub.page_rev_current(p1), read)
        self.assertEqual(hub.q1("SELECT revision FROM page_lists WHERE name='notes'")["revision"], 6)
        ver = hub.q1("SELECT made_by FROM page_versions WHERE page=?", (p1,))
        self.assertEqual((ver["made_by"], hub.page_made_by_words(pid)), (pid, "a removed person"))

        # Removing agent 'wes' (reports_to 'lena') moves p1 to 'lena' and deletes wes's share. Lena keeps p1's name and
        # its -<id> form already, so the move finds a free name and the UNIQUE index of a keeper's names does not fail
        # the whole removal (security read 1, S5); lena's own share of p1 goes, as lena keeps it now.
        self.team(wes="lena", lena=None)
        self.page("lena", f"board-{p1}")
        with hub.transaction():
            hub.DB.execute("INSERT INTO page_shares(page,agent,level,created) VALUES(?,'lena','open',1)", (p1,))
            report = hub.DB.execute("INSERT INTO owner_reports(text,about,created,agent) VALUES('Done','',1,'wes')"
                                    ).lastrowid
            hub.DB.execute("INSERT INTO page_links(page,report,created) VALUES(?,?,1)", (p1, report))
            other = hub.DB.execute("INSERT INTO owner_reports(text,about,created,agent) VALUES('Mine','',1,'lena')"
                                   ).lastrowid
            hub.DB.execute("INSERT INTO page_links(page,report,created) VALUES(?,?,1)", (p2, other))
            hub.remove_rows("wes", 20.0, above="lena")
        moved = hub.q1("SELECT keeper, name FROM pages WHERE id=?", (p1,))
        self.assertEqual((moved["keeper"], moved["name"]), ("lena", f"board-{p1}-2"))
        self.assertEqual(hub.q("SELECT * FROM page_shares WHERE agent='wes'"), [])
        self.assertEqual(hub.q("SELECT * FROM page_shares WHERE page=? AND agent IS NOT NULL", (p1,)), [])
        # its reports go, and their ids are free for the next report: the artifact's link to one goes with it
        # (the Vault area's read), or the artifact would stand under the next report that takes the id
        self.assertEqual(hub.q("SELECT * FROM page_links WHERE report=?", (report,)), [])
        self.assertEqual([r["page"] for r in hub.q("SELECT page FROM page_links WHERE report=?", (other,))], [p2])

        # Renaming the new keeper lena to nova: no row or record entry names wes, lena or nova, and the row that wes
        # wrote as keeper reads as the keeper's
        with hub.transaction():
            hub.rename_rows("lena", "nova", 30.0)
        kept = hub.q1("SELECT * FROM pages WHERE id=?", (p1,))
        self.assertEqual(kept["keeper"], "nova")
        for table in ("page_rows", "page_record"):
            self.assertEqual([r["by"] for r in hub.q(f"SELECT by FROM {table} WHERE page=? AND list='items'", (p1,))],
                             ["keeper"], table)
            self.assertEqual(hub.q(f"SELECT by FROM {table} WHERE by LIKE '%wes%' OR by LIKE '%lena%' OR "
                                   f"by LIKE '%nova%'"), [], table)
        shown = hub.page_format_rows("nova", kept,
                                     hub.q1("SELECT * FROM page_lists WHERE page=? AND name='items'", (p1,)),
                                     hub.q("SELECT * FROM page_rows WHERE page=? AND list='items'", (p1,)), True)
        self.assertIn('  "i1" (rev 1, from keeper): "first"', shown)

    def team(self, **lines):
        """Agents of the test's team, each with the agent that it reports to (None: the manager's line)."""
        for name, up in lines.items():
            hub.TEAM["agents"][name] = dict({"role": "worker", "runtime": "claude"},
                                            **({"reports_to": up} if up else {}))
            self.addCleanup(hub.TEAM["agents"].pop, name, None)

    def page(self, keeper, name):
        with hub.transaction():
            return hub.DB.execute("INSERT INTO pages(keeper,name,title,created,updated,current_version) "
                                  "VALUES(?,?,'T',1,1,1)", (keeper, name)).lastrowid

    def test_a_removed_agents_artifacts_never_stay_under_a_name_that_is_gone(self):
        """Security read 1, S5: a reporting line that names an agent that is gone gives the artifacts to the manager,
        and with no agent to receive them they end under a name that no agent can have. Else a new agent that takes
        the freed name (free_name) would keep them: read the owner's rows, and name, share and end them."""
        self.team(wes="gone")
        first = self.page("wes", "board")
        with hub.transaction():
            hub.remove_rows("wes", 20.0, above="gone")
        self.assertEqual(hub.q1("SELECT keeper FROM pages WHERE id=?", (first,))["keeper"], hub.manager_name())
        second = self.page("wes", "plan")
        with patch.object(hub, "manager_name", return_value="nobody"), hub.transaction():
            hub.remove_rows("wes", 30.0, above="gone")
        row = hub.q1("SELECT keeper, ended FROM pages WHERE id=?", (second,))
        self.assertEqual((row["keeper"], row["ended"]), (hub.spent_name("wes", 30.0), 30.0))
        self.assertIsNone(hub.AGENT_NAME.fullmatch(row["keeper"]))

    def test_restore_accepts_streamed_page_members_and_refuses_bad_ones(self):
        # Make a real backup first: a fleet with no artifact has no pages/ member
        bundle_dir = Path(self.tmp.name) / "bundle"
        bundle_dir.mkdir()
        zip_path, manifest = hub.backup_bundle(str(bundle_dir))
        self.assertFalse(any(k.startswith("pages/") for k in manifest["files"]))
        self.assertNotIn("pages", manifest)

        # A valid pages/PG-1/index.html member that no record of the copy names: the copy comes back, and the store
        # takes nothing of it, because no artifact would ever show it, and nothing would say where it came from
        body = b"<!doctype html><p>ok</p>"
        sha = hashlib.sha256(body).hexdigest()
        with_page = Path(self.tmp.name) / "with-page.zip"
        manifest["files"]["pages/PG-1/index.html"] = {"bytes": len(body), "sha256": sha}
        with zipfile.ZipFile(zip_path, "r") as src, zipfile.ZipFile(with_page, "w", zipfile.ZIP_DEFLATED) as dst:
            for item in src.infolist():
                if item.filename == hub.BACKUP_MANIFEST:
                    dst.writestr(item, hub.manifest_bytes(manifest))
                else:
                    dst.writestr(item, src.read(item.filename))
            dst.writestr("pages/PG-1/index.html", body)

        records_out = str(Path(self.tmp.name) / "unpacked.sqlite3")
        hub.read_bundle(str(with_page), records_out)
        self.assertIsNone(hub.page_bytes(sha, len(body)))
        self.assertEqual([one for one in Path(hub.page_dir()).iterdir()], [])

        # Bad path (disallowed extension .py) must be refused
        bad_zip = Path(self.tmp.name) / "bad-page.zip"
        bad_manifest = json.loads(json.dumps(manifest))
        bad_manifest["files"]["pages/PG-1/evil.py"] = {"bytes": len(body), "sha256": sha}
        with zipfile.ZipFile(with_page, "r") as src, zipfile.ZipFile(bad_zip, "w", zipfile.ZIP_DEFLATED) as dst:
            for item in src.infolist():
                if item.filename == hub.BACKUP_MANIFEST:
                    dst.writestr(item, hub.manifest_bytes(bad_manifest))
                else:
                    dst.writestr(item, src.read(item.filename))
            dst.writestr("pages/PG-1/evil.py", body)

        with self.assertRaises(hub.Refusal):
            hub.read_bundle(str(bad_zip), str(Path(self.tmp.name) / "unpacked-bad.sqlite3"))

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "app")),
                         "the apps' folder app/ is not in this tree (the published repository has none)")
    def test_a_copys_artifact_files_are_named_by_the_rule_that_the_apps_read(self):
        """C5 and Door's ruling on the names in pages/ (3 December 2026): an artifact's files are named by one rule,
        page_names.py, which the hub (a version's files, a backup copy's members) and the helper (fleet.collect_page)
        read, and app/vectors/page-box.json holds for the apps (FleetRestore.Manifest.isPageMember, RestoreTests). The
        bugs: the module and the file drift apart (a refused group or ending dropped, a wider part, another
        extension), so the Mac app takes and sends a copy that the hub's restore refuses, or a helper, hub or app takes
        a package.json, a node_modules folder, a vite.config.js or a CLAUDE.md that a later session runs or reads as
        its rules; or the hub keeps a copy of its own of the rule (test_page_files holds the helper's cases)."""
        with open(os.path.join(ROOT, "app", "vectors", "page-box.json"), encoding="ascii") as f:
            names = json.load(f)["names"]
        rule = page_names
        self.assertEqual((names["longest"], names["depth"], names["part"], names["extensions"]),
                         (rule.PATH_MAX, rule.DEPTH, rule.PART.pattern, sorted(rule.EXTENSIONS)))
        self.assertEqual((names["refused"], names["refused_endings"]), (
            {group: sorted(one) for group, one in rule.REFUSED_NAMES.items()}, list(rule.REFUSED_ENDINGS)))
        self.assertEqual((names["devices"], names["deploy_tops"], names["deploy_extension"]),
                         (sorted(rule.DEVICES), sorted(rule.DEPLOY_TOPS), rule.DEPLOY_EXTENSION))
        widest = names["part_longest"]
        self.assertEqual((bool(rule.PART.fullmatch("c" * widest)), bool(rule.PART.fullmatch("c" * (widest + 1)))),
                         (True, False))
        self.assertIs(hub.page_names, rule)         # the hub reads the rule there, with no copy of its own
        members = names["members"]
        self.assertEqual({m["member"] for m in members}, {True, False})
        refused_paths = [m["name"].split("/") for m in members if not m["member"]]
        for group, refused in names["refused"].items():
            for name in refused:            # a case of each as a file, as a folder, in capitals and with a last dot
                self.assertEqual((any(p[-1] == name for p in refused_paths), any(name in p[:-1] for p in refused_paths),
                                  any(x.lower() == name != x for p in refused_paths for x in p),
                                  any(name + "." in p[:-1] for p in refused_paths)),
                                 (True, True, True, True), (group, name))
        for m in members:
            self.assertIs(hub.page_backup_member(m["name"]), m["member"], m)

    def test_each_runtime_file_that_the_door_never_writes_is_a_refused_page_name(self):
        """Door's ruling of 3 December 2026 on more page names, (a): the instruction group holds the first part of each
        path that the door never lets an agent write (door_targets.NEVER_PATHS: an AI runtime's instructions and
        settings), but the door's own two. page_names imports nothing of the door, so it keeps a copy. The bug: Door
        adds a runtime's file there and the page rule lacks it, so a page can carry .vscode/tasks.json or a runtime's
        folder of commands once the dot rule or the extension list changes."""
        own = {"policy.hujson", "scripts/security/check-tailnet-policy.mjs"}
        firsts = {path.split("/", 1)[0].lower() for path in door_targets.NEVER_PATHS if path not in own}
        self.assertEqual(firsts - set(page_names.REFUSED_NAMES["instructions"]), set())
        self.assertFalse([name for name in firsts if page_names.part_ok(name)])


if __name__ == "__main__":
    unittest.main()
