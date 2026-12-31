"""safety-file-install: the files that say what a server's own checks stay silent about, from a signed commit on the
main branch of the business's devops repository. The install of a file that allows more, or watches less, than the one
on the server waits for the owner's yes to that change on that server; every other install passes
(door_targets.decide_safety). ops-root replaces the one fixed file, only while it is still the one that the door
compared, and keeps the file before it for one step back (host/ops-root, do_safety_install), which needs no yes, also
when that file allows more. The host tests use a temporary host; the door tests put a temporary host behind each door
call, and GitHub's stand-in of test_door before it."""

import base64
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import door
import door_targets
import test_door
import vault

ROOT = door_targets.OPS_ROOT
OP, READ = "safety-file-install", "safety-file"
KNOWN, POLICY = "egress-known", "exposure-policy"
PATHS = {KNOWN: "/etc/fleet-tripwire/egress-known.txt", POLICY: "/etc/fleet-public-exposure/policy.tsv"}
SOURCES = {KNOWN: "hosts/{}/fleet-tripwire/egress-known.txt", POLICY: "hosts/{}/monitoring/fleet-public-exposure.tsv"}
COMMIT, HEAD, OTHER = "c" * 40, "d" * 40, "e" * 40
REPO = "one-org/ops"
API = f"https://api.github.com/repos/{REPO}"

KNOWN_OLD = b"# who may call out\n\nshop|192.0.2.10|443\nshop|192.0.2.11|443\nmail|198.51.100.0/24|587\n"
KNOWN_LESS = b"# who may call out\n\nshop|192.0.2.10|443\nmail|198.51.100.0/24|587\n"
KNOWN_MORE = KNOWN_OLD + b"shop|203.0.113.9|443\n"
POLICY_OLD = (b"# host\tipv4\tipv6\tallowed\nhost\tipv4\tipv6\tports\n"
              b"app-1\t192.0.2.1\t2001:db8::1\t80,443\napp-2\t192.0.2.2\t-\t-\n")
POLICY_LESS = POLICY_OLD.replace(b"80,443", b"443") + b"app-3\t192.0.2.3\t-\t-\n"       # one more server, nothing open
POLICY_MORE = POLICY_OLD.replace(b"192.0.2.2\t-\t-", b"192.0.2.2\t-\t5432")
OLD = {KNOWN: KNOWN_OLD, POLICY: POLICY_OLD}
LESS = {KNOWN: KNOWN_LESS, POLICY: POLICY_LESS}
MORE = {KNOWN: KNOWN_MORE, POLICY: POLICY_MORE}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def temporary_host(case, files):
    "The root folder of a temporary host with these files ({path: bytes}), each 0644 and its folders 0755."
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-safety-"))
    case.addCleanup(shutil.rmtree, tmp, True)
    for folder in ("/etc/ops-root", "/var/lib/ops-root", "/run", *map(os.path.dirname, PATHS.values())):
        os.makedirs(tmp + folder)
    for path, data in files.items():
        write(tmp, path, data)
    for folder in ("/etc", "/etc/ops-root", *map(os.path.dirname, PATHS.values())):
        os.chmod(tmp + folder, 0o755)
    return tmp


def write(tmp, path, data):
    with open(tmp + path, "wb") as f:
        f.write(data)
    os.chmod(tmp + path, 0o644)


def read(tmp, path):
    with open(tmp + path, "rb") as f:
        return f.read()


def tree(tmp):
    "{path: bytes} of every file of a temporary host, but what ops-root keeps for itself."
    found = {}
    for folder, _dirs, names in os.walk(tmp):
        for name in names:
            path = os.path.join(folder, name)[len(tmp):]
            if not path.startswith(("/run/", "/var/lib/ops-root/")):
                found[path] = read(tmp, path)
    return found


class Host(unittest.TestCase):
    "ops-root's half, on a temporary host in fix mode."

    def setUp(self):
        self.tmp = temporary_host(self, {PATHS[word]: OLD[word] for word in PATHS})
        self.mode, self.run_program = "fix", Mock(side_effect=AssertionError("a safety file runs no program"))
        for p in (patch.object(ROOT, "ROOT", self.tmp), patch.object(ROOT, "mode", lambda: self.mode),
                  patch.object(ROOT, "run", self.run_program)):
            p.start()
            self.addCleanup(p.stop)

    def get(self, word):
        return read(self.tmp, PATHS[word])

    def install(self, word=KNOWN, data=KNOWN_LESS, commit=COMMIT, digest=None, was=None):
        req = {"v": 1, "op": OP, "args": [word, commit]}
        if data is not None:
            req.update(sha256=digest or sha(data), was=was or sha(self.get(word)))
        return ROOT.call(req, data)

    def back(self, word=KNOWN):
        return self.install(word, None, ROOT.SAFETY_BACK)

    def refused(self, why, call=None, error=ROOT.Refused, **more):
        before = tree(self.tmp)
        with self.assertRaises(error) as e:
            (call or self.install)(**more)
        self.assertIn(why, str(e.exception))
        self.assertEqual(tree(self.tmp), before)

    def test_the_form_knows_two_files_and_each_install_writes_its_own_alone(self):
        self.assertEqual(ROOT.SAFETY_FILES, PATHS)
        self.assertEqual((ROOT.FORMS[OP]["kind"], ROOT.FORMS[OP]["write"], ROOT.FORMS[READ]["write"]),
                         ("rule", True, False))
        want = tree(self.tmp)
        for word, path in PATHS.items():
            with self.subTest(word=word):
                os.chmod(self.tmp + path, 0o640)
                before = os.lstat(self.tmp + path)
                out = self.install(word, MORE[word])
                want[path] = MORE[word]
                self.assertEqual(tree(self.tmp), want)      # no other path, and no file left over
                held = os.lstat(self.tmp + path)
                self.assertEqual((stat.S_IMODE(held.st_mode), held.st_uid, held.st_gid),
                                 (0o640, before.st_uid, before.st_gid))
                self.assertNotEqual(held.st_ino, before.st_ino)     # a new file in its place, never a write into it
                self.assertIn(f"{path} installed from commit {COMMIT} ({len(MORE[word])} bytes, sha256 "
                              f"{sha(MORE[word])}); the file before it (sha256 {sha(OLD[word])}) is kept", out)

    def test_an_install_and_its_step_back_start_no_timer_and_restart_nothing(self):
        for word in PATHS:
            with self.subTest(word=word):
                self.assertNotIn("rollback timer", self.install(word, MORE[word]) + self.back(word))
        self.run_program.assert_not_called()
        self.assertFalse(ROOT.FORMS[OP]["window"])
        self.assertNotIn(OP, door_targets.TIMED_FORMS)

    def test_the_form_takes_a_word_of_its_own_and_a_commit_and_never_a_path(self):
        for args in ([], [KNOWN], [COMMIT], [PATHS[KNOWN], COMMIT], ["/etc/shadow", COMMIT],
                     ["../egress-known", COMMIT], ["egress-known.txt", COMMIT], ["EGRESS-KNOWN", COMMIT],
                     ["*", COMMIT], ["", COMMIT],
                     [KNOWN, "c" * 39], [KNOWN, "C" * 40], [KNOWN, "main"], [KNOWN, "BACK"], [KNOWN, "c" * 64],
                     [KNOWN, COMMIT, "/etc/shadow"], [KNOWN, COMMIT, COMMIT], [KNOWN, "/tmp/file"]):
            with self.subTest(args=args):
                before = tree(self.tmp)
                with self.assertRaises(ROOT.Refused):
                    ROOT.call({"v": 1, "op": OP, "args": args, "sha256": sha(KNOWN_LESS), "was": sha(KNOWN_OLD)},
                              KNOWN_LESS)
                self.assertEqual(tree(self.tmp), before)
        for args in ([], [PATHS[KNOWN]], ["/etc/shadow"], [KNOWN, POLICY]):
            with self.subTest(read=args), self.assertRaises(ROOT.Refused):
                ROOT.call({"v": 1, "op": READ, "args": args})
        self.assertEqual(ROOT.check_args(OP, [POLICY, COMMIT]), [POLICY, COMMIT])

    def test_a_word_that_the_form_does_not_know_is_refused_and_nothing_is_written(self):
        path = "/etc/fleet-tripwire/fleet-egress.nft"           # beside the list of known addresses, and no safety file
        write(self.tmp, path, b"table inet fleet_egress {\n}\n")
        for commit in (COMMIT, ROOT.SAFETY_BACK):
            with self.subTest(commit=commit):
                self.refused("'egress-rules' is no safety file: egress-known, exposure-policy",
                             lambda: self.install("egress-rules", b"x" if commit == COMMIT else None, commit, was="0"))
                self.assertFalse(ROOT.etc_writable(path))

    def test_no_other_form_of_the_door_writes_these_files(self):
        """The commit's own pass installs by no other way: the file form refuses these paths, and the backup form knows
        one path, which is none of them."""
        for path in PATHS.values():
            with self.subTest(path=path):
                self.assertFalse(ROOT.etc_writable(path))
                before = tree(self.tmp)
                with self.assertRaises(ROOT.Refused):
                    ROOT.call({"v": 1, "op": "file", "args": [path, "0644", "root:root"], "sha256": sha(b"x")}, b"x")
                self.assertEqual(tree(self.tmp), before)
                self.assertNotIn(path, (ROOT.BACKUP_SCRIPT, ROOT.DRIFT_PINS))

    def test_the_door_s_own_read_gives_the_whole_file_and_its_sha256(self):
        big = b"".join(b"shop|192.0.2.10|%d\n" % n for n in range(9000))[:ROOT.SAFETY_MAX - 1] + b"\n"
        write(self.tmp, PATHS[KNOWN], big)
        said = io.StringIO()
        request = base64.b64encode(json.dumps({"v": 1, "op": READ, "args": [KNOWN]}).encode()).decode()
        with redirect_stdout(said), patch.object(ROOT, "keep_drop_ins", lambda: None), \
                patch.object(sys, "stdin", None):
            self.assertEqual(ROOT.main(["ops-root", request]), 0)       # the program's own cut keeps it whole
        got = json.loads(said.getvalue())
        self.assertEqual((got["path"], got["sha256"], base64.b64decode(got["bytes"])), (PATHS[KNOWN], sha(big), big))
        self.assertLessEqual(len(said.getvalue()), door.HOST_OUT_MAX)
        write(self.tmp, PATHS[KNOWN], big + b"x")
        with self.assertRaisesRegex(ROOT.Refused, "over 131072 bytes"):
            ROOT.call({"v": 1, "op": READ, "args": [KNOWN]})
        self.refused("over 131072 bytes")

    def test_bytes_that_are_not_the_request_s_are_refused(self):
        self.refused("do not have the request's sha256", digest=sha(b"other"))
        self.refused("do not have the request's sha256", digest="x")
        self.refused("on stdin", data=b"")
        self.refused("on stdin", data=None)
        self.refused("on stdin", data=b"x" * (ROOT.SAFETY_MAX + 1))

    def test_another_file_than_the_one_that_the_door_compared_is_not_replaced(self):
        for was in (sha(KNOWN_MORE), "x", sha(KNOWN_LESS)):
            with self.subTest(was=was[:8]):
                self.refused(f"is not the file that the door compared (its sha256 is {sha(KNOWN_OLD)} now)", was=was)
        with self.assertRaisesRegex(ROOT.Refused, "is not the file that the door compared"):
            ROOT.call({"v": 1, "op": OP, "args": [KNOWN, COMMIT], "sha256": sha(KNOWN_LESS)}, KNOWN_LESS)   # no `was`
        self.assertEqual(self.get(KNOWN), KNOWN_OLD)

    def test_back_puts_exactly_the_file_before_in_its_place_and_only_once(self):
        self.refused("nothing to put back", call=self.back)                 # nothing was installed here yet
        for word in PATHS:
            with self.subTest(word=word):
                self.install(word, LESS[word])
                self.refused("takes no content", word=word, commit=ROOT.SAFETY_BACK)
                self.assertIn(f"{PATHS[word]} is the file before the last install again (sha256 {sha(OLD[word])})",
                              self.back(word))
                self.assertEqual(self.get(word), OLD[word])
                self.refused("nothing to put back", call=self.back, word=word)      # no step forward again either
        self.assertEqual(tree(self.tmp), {PATHS[word]: OLD[word] for word in PATHS})

    def test_back_is_one_step_and_each_file_has_its_own(self):
        self.install(data=KNOWN_MORE)
        self.install(data=KNOWN_LESS)
        self.install(POLICY, POLICY_LESS)
        self.back()
        self.assertEqual(self.get(KNOWN), KNOWN_MORE)       # what the last install replaced, not the one before
        self.refused("nothing to put back", call=self.back)
        self.back(POLICY)
        self.assertEqual(self.get(POLICY), POLICY_OLD)

    def test_back_takes_nothing_when_another_hand_changed_the_file_since(self):
        self.install()
        write(self.tmp, PATHS[KNOWN], KNOWN_MORE)
        self.refused("nothing to put back", call=self.back)
        self.assertEqual(self.get(KNOWN), KNOWN_MORE)

    def test_a_kept_file_that_cannot_be_read_puts_nothing_back(self):
        self.install()
        for text in ("", "{", "[]", '{"old": "!"}', '{"old": "!", "new": "%s"}' % sha(KNOWN_LESS)):
            with self.subTest(text=text):
                ROOT.write_state(f"safety-{KNOWN}.json", text)
                self.refused("nothing to put back", call=self.back)

    def test_the_same_bytes_write_nothing_and_leave_the_step_back_as_it_is(self):
        self.install()
        held = os.lstat(self.tmp + PATHS[KNOWN])
        self.assertIn("already", self.install())
        self.assertEqual(os.lstat(self.tmp + PATHS[KNOWN]).st_ino, held.st_ino)
        self.back()
        self.assertEqual(self.get(KNOWN), KNOWN_OLD)

    def test_a_host_that_has_no_such_file_gets_none(self):
        for word, path in PATHS.items():
            with self.subTest(word=word):
                os.remove(self.tmp + path)
                before = tree(self.tmp)
                for req, data in (({"op": READ, "args": [word]}, None),
                                  ({"op": OP, "args": [word, ROOT.SAFETY_BACK]}, None),
                                  ({"op": OP, "args": [word, COMMIT], "sha256": sha(LESS[word]),
                                    "was": sha(b"")}, LESS[word])):
                    with self.assertRaisesRegex(ROOT.Refused, f"{path} is not on this host"):
                        ROOT.call({"v": 1, **req}, data)
                self.assertEqual(tree(self.tmp), before)

    def test_only_a_plain_file_that_root_alone_holds_stands(self):
        """A link, a second name on the disk, another owner or group, and a file or a folder above it that others can
        write: each is refused by the install, by back and by the read, and nothing is written."""
        path, folder = PATHS[KNOWN], os.path.dirname(PATHS[KNOWN])
        self.install()                      # so that back has a file to put in its place

        def refuse(why):
            for call in (self.install, self.back, lambda: ROOT.call({"v": 1, "op": READ, "args": [KNOWN]})):
                self.refused(why, call=call)
        for name in (path, folder, "/etc", "/"):
            for bits in (0o002, 0o020):
                with self.subTest(name=name, bits=oct(bits)):
                    mode = stat.S_IMODE(os.lstat(self.tmp + name).st_mode)
                    os.chmod(self.tmp + name, mode | bits)
                    refuse(f"{name} is a link or not root's alone")
                    os.chmod(self.tmp + name, mode)
        lstat, euid, egid = os.lstat, os.geteuid(), os.getegid()

        def faked(uid=None, gid=None, name=path):
            def fake(asked, *more, **named):
                held = lstat(asked, *more, **named)
                if os.path.normpath(asked) != os.path.normpath(self.tmp + name):
                    return held
                fields = list(held)
                fields[4], fields[5] = held.st_uid if uid is None else uid, held.st_gid if gid is None else gid
                return os.stat_result(fields)
            return patch.object(os, "lstat", fake)
        for name in (path, folder, "/etc"):
            with self.subTest(owner=name), faked(uid=euid + 1, name=name):
                refuse(f"{name} is a link or not root's alone")
        with self.subTest("group"), faked(gid=egid + 1):
            refuse(f"{path} is not root:root with one name on the disk")
        with self.subTest("a second name"):
            os.link(self.tmp + path, self.tmp + "/run/second")
            refuse(f"{path} is not root:root with one name on the disk")
            os.remove(self.tmp + "/run/second")
        with self.subTest("a link"):
            os.rename(self.tmp + path, self.tmp + path + ".real")
            os.symlink(os.path.basename(path) + ".real", self.tmp + path)
            refuse(f"{path} is a link or not root's alone")
            os.remove(self.tmp + path)
            os.rename(self.tmp + path + ".real", self.tmp + path)
        with self.subTest("a folder that is a link"):
            os.rename(self.tmp + folder, self.tmp + folder + ".real")
            os.symlink(os.path.basename(folder) + ".real", self.tmp + folder)
            refuse(f"{folder} is a link or not root's alone")
            os.remove(self.tmp + folder)
            os.rename(self.tmp + folder + ".real", self.tmp + folder)
        self.back()                         # the same host with none of these: it passes
        self.assertEqual(self.get(KNOWN), KNOWN_OLD)

    def test_a_rule_only_host_installs_nothing(self):
        self.install()
        self.mode = "rule-only"
        self.refused("this host is rule-only", data=KNOWN_OLD)
        self.refused("this host is rule-only", call=self.back)

    def test_an_install_that_could_not_be_written_leaves_the_file_and_its_step_back(self):
        put = ROOT.put_file

        def full(path, *more):
            raise OSError(28, "No space left on device")
        with patch.object(ROOT, "put_file", full):
            self.refused("was not installed ([Errno 28] No space left on device): it is as it was", error=ROOT.Failed)
        self.assertFalse(os.path.exists(self.tmp + f"{ROOT.STATE}/safety-{KNOWN}.json"))
        self.refused("nothing to put back", call=self.back)
        self.install()
        with patch.object(ROOT, "put_file", full):
            self.refused("was not installed", error=ROOT.Failed, data=KNOWN_MORE)
            self.refused("was not put back", error=ROOT.Failed, call=self.back)
        self.assertIs(ROOT.put_file, put)
        self.back()                         # still the step of the install that did end well
        self.assertEqual(self.get(KNOWN), KNOWN_OLD)
        with patch.object(ROOT, "write_state", full):           # the file before could not be kept: nothing is replaced
            self.refused("was not installed", error=ROOT.Failed)


class Direction(unittest.TestCase):
    "What of a change allows more or watches less (door_targets.safety_change), and what cannot be sorted."

    def change(self, word, old, new):
        return door_targets.safety_change(word, old, new)

    def passes(self, word, old, new):
        self.assertEqual(self.change(word, old, new), (None, []))

    def asks(self, word, old, new, *lines):
        self.assertEqual(self.change(word, old, new),
                         ("it allows more or watches less than the file there now", list(lines)))

    def unsorted(self, word, old, new, why, *lines):
        got = self.change(word, old, new)
        self.assertEqual(got, (f"the door cannot sort {why}", list(lines) if lines else got[1]))
        self.assertTrue(got[1])

    def test_known_a_removed_address_a_comment_and_another_order_pass(self):
        self.passes(KNOWN, KNOWN_OLD, KNOWN_OLD)
        self.passes(KNOWN, KNOWN_OLD, KNOWN_LESS)
        self.passes(KNOWN, KNOWN_OLD, b"# none\n")
        self.passes(KNOWN, KNOWN_OLD, KNOWN_OLD.replace(b"# who may call out", b"# another word|with|pipes"))
        self.passes(KNOWN, KNOWN_OLD, b"\n".join(reversed(KNOWN_OLD.split(b"\n"))))
        self.passes(KNOWN, KNOWN_OLD, KNOWN_OLD.replace(b"\n", b"\r\n"))

    def test_known_a_new_or_wider_address_user_or_port_asks_and_is_named(self):
        self.asks(KNOWN, KNOWN_OLD, KNOWN_MORE, "new: shop to 203.0.113.9 on 443")
        self.asks(KNOWN, KNOWN_OLD, KNOWN_OLD.replace(b"198.51.100.0/24", b"198.51.0.0/16"),
                  "new: mail to 198.51.0.0/16 on 587")
        self.asks(KNOWN, KNOWN_OLD, KNOWN_OLD.replace(b"192.0.2.10|443", b"192.0.2.10|*"),
                  "new: shop to 192.0.2.10 on *")
        self.asks(KNOWN, KNOWN_OLD, KNOWN_OLD.replace(b"mail|", b"*|"), "new: * to 198.51.100.0/24 on 587")
        self.asks(KNOWN, b"# a|b|c\n", b"a|b|c\n", "new: a to b on c")          # a line that was a comment
        self.asks(KNOWN, KNOWN_OLD, b"shop|203.0.113.9|443\n", "new: shop to 203.0.113.9 on 443")   # less and more

    def test_known_a_line_that_the_door_cannot_sort_asks_in_either_file(self):
        for line in (b"shop 192.0.2.99 443", b"shop|192.0.2.99", b"shop|192.0.2.99|443|x",
                     b" # not in the first column", b"x"):
            with self.subTest(line=line):
                bad = KNOWN_LESS + line + b"\n"
                self.unsorted(KNOWN, KNOWN_OLD, bad, "the new file (line 5 is not one user, one destination and one "
                                                     "port)", "- shop|192.0.2.11|443", "+ " + line.decode())
                self.unsorted(KNOWN, bad, KNOWN_LESS, "the file there now (line 5 is not one user, one destination and "
                                                      "one port)", "- " + line.decode())
        self.unsorted(KNOWN, b"x\na|b|1\n", b"a|b|1\nx\n", "the file there now (line 1 is not one user, one "
                      "destination and one port)", "the same lines in another order or number")
        self.unsorted(KNOWN, KNOWN_OLD, KNOWN_LESS + b"\xff\n", "the new file (it is not UTF-8 text)",
                      "- shop|192.0.2.11|443", "+ \\xff")
        self.unsorted(KNOWN, b"\xff\n", KNOWN_LESS, "the file there now (it is not UTF-8 text)")

    def test_policy_a_closed_port_and_one_more_server_with_nothing_open_pass(self):
        self.passes(POLICY, POLICY_OLD, POLICY_OLD)
        self.passes(POLICY, POLICY_OLD, POLICY_LESS)
        self.passes(POLICY, POLICY_OLD, POLICY_OLD.replace(b"80,443", b"-"))
        self.passes(POLICY, POLICY_OLD, POLICY_OLD.replace(b"80,443", b"443, 80").replace(b"# host", b"# a host"))

    def test_policy_a_port_that_opens_and_a_server_or_address_that_drops_out_ask(self):
        self.asks(POLICY, POLICY_OLD, POLICY_MORE, "open to the internet with no alarm: app-2, port 5432")
        self.asks(POLICY, POLICY_OLD, POLICY_OLD + b"app-3\t192.0.2.3\t-\t80,443\n",
                  "open to the internet with no alarm: app-3, port 80, 443")
        self.asks(POLICY, POLICY_OLD, POLICY_OLD.replace(b"app-2\t192.0.2.2\t-\t-\n", b""), "no longer checked: app-2")
        self.asks(POLICY, POLICY_OLD, POLICY_OLD.replace(b"app-2\t", b"# app-2\t"), "no longer checked: app-2")
        self.asks(POLICY, POLICY_OLD, POLICY_OLD.replace(b"app-2\t", b"app-9\t"), "no longer checked: app-2")
        self.asks(POLICY, POLICY_OLD, POLICY_OLD.replace(b"2001:db8::1", b"-"),
                  "other addresses: app-1 from 192.0.2.1, 2001:db8::1 to 192.0.2.1, no IPv6")
        self.asks(POLICY, POLICY_OLD, POLICY_OLD.replace(b"192.0.2.2", b"192.0.2.9"),
                  "other addresses: app-2 from 192.0.2.2, no IPv6 to 192.0.2.9, no IPv6")
        self.asks(POLICY, POLICY_OLD, POLICY_LESS.replace(b"app-2\t192.0.2.2\t-\t-", b"app-2\t192.0.2.2\t-\t9090"),
                  "open to the internet with no alarm: app-2, port 9090")       # less and more in one file

    def test_policy_a_file_that_the_check_would_refuse_whole_or_that_the_door_cannot_sort_asks(self):
        row = "is not a host, its two addresses and its ports"
        for line, why in ((b"app-3\t192.0.2.3\t-", row), (b"app-3\t192.0.2.3\t-\t-\tx", row),
                          (b"app-3 192.0.2.3 - -", row), (b"app-3\t192.0.2.0/24\t-\t-", row),
                          (b"app-3\tapp.example\t-\t-", row), (b"app-3\t192.0.2.3\t192.0.2.3\t-", row),
                          (b"app-3\t192.0.2.3\t-\t+443", row), (b"app-3\t192.0.2.3\t-\t4_43", row),
                          (b"app-3\t192.0.2.3\t-\t443,", row), (b"app-3\t192.0.2.3\t-\t", row),
                          (b"app-3\t192.0.2.3\t-\t22", "allows a port that the check does not take"),
                          (b"app-3\t192.0.2.3\t-\t2222", "allows a port that the check does not take"),
                          (b"app-3\t192.0.2.3\t-\t8080", "allows a port that the check does not take"),
                          (b"app-1\t192.0.2.3\t-\t-", "has a host name that the check cannot take, or that is there "
                                                      "twice"),
                          (b"app 3\t192.0.2.3\t-\t-", "has a host name that the check cannot take, or that is there "
                                                      "twice")):
            with self.subTest(line=line):
                bad = POLICY_OLD + line + b"\n"
                self.unsorted(POLICY, POLICY_OLD, bad, f"the new file (line 5 {why})")
                self.unsorted(POLICY, bad, POLICY_OLD, f"the file there now (line 5 {why})")
        for empty in (b"", b"# none\n"):
            self.unsorted(POLICY, POLICY_OLD, empty, "the new file (it names no host)")
        many = b"".join(b"app-%d\t192.0.2.%d\t2001:db8::%x\t-\n" % (n, n, n) for n in range(1, 51))
        self.passes(POLICY, many, many)
        self.unsorted(POLICY, many, many + b"app-51\t192.0.2.51\t-\t-\n",
                      "the new file (it has more than 100 addresses, which the check may not end in its time)")


class Door(test_door.DoorCase):
    """The door's half with the host's behind it: each host of `self.hosts` has a temporary root folder, where ops-root
    itself answers, and `self.sent` keeps the installs that reached one."""

    def setUp(self):
        from test_vault_central import OWNER_C, owner_sign
        super().setUp()
        # the real repository is the owner's business (publish.NEVER): the stand-in's digest takes its place
        listed = patch.object(door_targets, "BACKUP_REPOS", frozenset({sha(REPO.casefold().encode())}))
        listed.start()
        self.addCleanup(listed.stop)
        test_door.github_stubs(self)
        self.addCleanup(door.GitHub.BRANCHES.clear)
        self.data = json.loads(json.dumps(test_door.ACCESS))
        self.data.update(owner_keys=[OWNER_C], fleet="fleet-1")
        self.write_access(self.data)
        self.sign, self.yeses, self.modes, github = owner_sign, [], [], self.door.http
        self.door.http = lambda method, url, headers, body, **more: \
            (200, {"approvals": self.yeses, "devices": [], "modes": self.modes}) \
            if url.endswith("/door/approvals") else github(method, url, headers, body)
        self.hosts = {"web-1": temporary_host(self, {PATHS[word]: OLD[word] for word in PATHS})}
        self.run_program = Mock(side_effect=AssertionError("a safety file runs no program"))
        self.sent, self.asked, self.before = [], [], lambda: None
        self.door.ssh = self.ssh
        self.answers.update({
            ("GET", f"{API}/installation"): (200, {"id": 9}),
            ("GET", API): (200, {"default_branch": "main"}),
            ("GET", f"{API}/git/ref/heads/main"): (200, {"object": {"sha": HEAD}}),
        })
        self.commit()

    def ssh(self, host, req, stdin):
        "The host's own ops-root, on its temporary root folder, with the answers and the exit statuses of its main."
        name = next(name for name, entry in self.data["hosts"].items() if entry["address"] == host["address"])
        self.asked.append((name, req["op"]))
        if req["op"] == OP:
            self.before()
            self.sent.append((name, dict(req), stdin))
        try:
            with patch.object(ROOT, "ROOT", self.hosts[name]), patch.object(ROOT, "run", self.run_program), \
                    patch.object(ROOT, "mode", lambda: self.data["hosts"][name]["mode"]):
                return 0, ROOT.call(json.loads(json.dumps(req)), stdin) + "\n"
        except ROOT.Refused as e:
            return 3, f"refused: {e}\n"
        except ROOT.Failed as e:
            return 1, f"failed: {e}\n"

    def commit(self, verified=True, status="ahead", base=COMMIT, at=COMMIT):
        self.answers[("GET", f"{API}/commits/{at}")] = (200, {"sha": at, "commit": {"verification": {
            "verified": verified, "reason": "valid" if verified else "unsigned"}}})
        self.answers[("GET", f"{API}/compare/{at}...{HEAD}?per_page=1")] = (
            200, {"status": status, "merge_base_commit": {"sha": base}})

    def file(self, word, data, host="web-1", ats=(COMMIT, HEAD)):
        path = SOURCES[word].format(host)
        for at in ats:
            self.answers[("GET", f"{API}/contents/{path}?ref={at}")] = (
                200, {"type": "file", "path": path, "encoding": "base64", "content": base64.b64encode(data).decode()})

    def install(self, word=KNOWN, commit=COMMIT, host="web-1", content=None, agent=test_door.ONE):
        return self.call(agent, host, OP, word, commit, content=content)

    def get(self, word=KNOWN, host="web-1"):
        return read(self.hosts[host], PATHS[word])

    def passed(self, *args, kind="rule", **more):
        got = self.install(*args, **more)
        self.assertEqual((got["ok"], got["kind"]), (True, kind), got)
        return got

    def refused(self, why, *args, **more):
        "A refusal that no yes lifts: no host changed, and the answer gives no call for the owner."
        before, sent = {name: tree(tmp) for name, tmp in self.hosts.items()}, len(self.sent)
        got = self.install(*args, **more)
        self.assertEqual((got["ok"], got["kind"], got.get("call")), (False, "refused", None), got)
        self.assertIn(why, got["why"])
        self.assertEqual(({name: tree(tmp) for name, tmp in self.hosts.items()}, len(self.sent)), (before, sent))
        return got

    def waits(self, *args, **more):
        "A call that waits for the owner's yes: nothing went to the host, and the answer gives the call for his card."
        before, sent = {name: tree(tmp) for name, tmp in self.hosts.items()}, len(self.sent)
        got = self.install(*args, **more)
        self.assertEqual((got["ok"], got["kind"], got["route"]), (False, "refused", "yes"), got)
        self.assertRegex(got["call"], r"\A[0-9a-f]{64}\Z")
        self.assertNotIn("full_access", got)
        self.assertEqual(({name: tree(tmp) for name, tmp in self.hosts.items()}, len(self.sent)), (before, sent))
        return got

    def yes(self, call, need=9):
        said = vault.canonical({"v": 1, "kind": "door-call", "fleet": "fleet-1", "need": need, "call": call,
                                "at": round(time.time())})
        self.yeses.append({"need": need, "statement": said, "signature": self.sign(said)})
        return door.fetch_approvals(self.door)

    # ---- the two directions, and the owner's yes

    def test_a_file_that_allows_no_more_and_watches_no_less_passes_with_no_yes(self):
        for word in PATHS:
            with self.subTest(word=word):
                self.file(word, LESS[word])
                got = self.passed(word)
                self.assertEqual(self.get(word), LESS[word])
                self.assertIn(f"{PATHS[word]} installed from commit {COMMIT}", got["out"])
                self.assertEqual(self.sent[-1], ("web-1", {
                    "v": 1, "op": OP, "args": [word, COMMIT], "was": sha(OLD[word]), "sha256": sha(LESS[word])},
                    LESS[word]))
        self.assertEqual([c for c in self.calls if c[0] != "GET" and "/access_tokens" not in c[1]], [])   # reads only
        self.assertNotIn(("web-1", "timer"), self.asked)        # no timer started, so the door ends none
        self.run_program.assert_not_called()

    def test_a_file_that_allows_more_or_watches_less_waits_for_the_owner_s_yes(self):
        for word, says in ((KNOWN, "\nnew: shop to 203.0.113.9 on 443"),
                           (POLICY, "\nopen to the internet with no alarm: app-2, port 5432")):
            with self.subTest(word=word):
                self.file(word, MORE[word])
                got = self.waits(word)
                self.assertIn(f"{PATHS[word]} of {COMMIT} on web-1 is the owner's: it allows more or watches less than "
                              f"the file there now", got["why"])
                self.assertTrue(got["why"].endswith(" Say on the card, in plain words, what changes:" + says), got)
                self.yes(got["call"])
                self.passed(word, kind="approved")
                self.assertEqual(self.get(word), MORE[word])
        self.assertEqual(len(self.sent), 2)

    def test_an_install_with_the_yes_leaves_the_door_s_note_of_the_backup_script_alone(self):
        """An install of the backup script with the owner's yes ends the door's older note of its files (#884). A safety
        file has no such note, and its install with the yes goes to its end."""
        note = {f"{REPO}:{door_targets.BACKUP_SOURCE}": {"sha256": sha(b"x"), "commit": OTHER, "at": 1}}
        door.write_json(door.BACKUP_YES_FILE, note)
        for word in PATHS:
            with self.subTest(word=word):
                self.file(word, MORE[word])
                self.yes(self.waits(word)["call"])
                self.passed(word, kind="approved")
                self.assertEqual(self.get(word), MORE[word])
        self.assertEqual(door.read_json(door.BACKUP_YES_FILE, {}), note)

    def test_one_yes_is_one_install(self):
        self.file(KNOWN, KNOWN_MORE)
        self.yes(self.waits()["call"])
        self.passed(kind="approved")
        self.assertIn("already", self.passed()["out"])          # the same file again: nothing is written, and no yes
        self.passed(commit=ROOT.SAFETY_BACK)
        self.waits()                                            # the very same change again asks again

    def test_a_yes_is_to_the_commit_the_server_and_both_files(self):
        """The yes holds for one change: another file on the server, another commit, another server or another new file
        is another call."""
        self.file(KNOWN, KNOWN_MORE)
        call = self.waits()["call"]
        self.assertEqual(self.waits()["call"], call)            # the same question is the same call
        write(self.hosts["web-1"], PATHS[KNOWN], KNOWN_LESS)
        calls = {call, self.waits()["call"]}
        write(self.hosts["web-1"], PATHS[KNOWN], KNOWN_OLD)
        self.commit(at=OTHER, base=OTHER)
        self.file(KNOWN, KNOWN_MORE, ats=(OTHER,))
        calls.add(self.waits(commit=OTHER)["call"])
        self.hosts["db-1"] = temporary_host(self, {PATHS[KNOWN]: KNOWN_OLD})
        self.file(KNOWN, KNOWN_MORE, "db-1")
        calls.add(self.waits(host="db-1")["call"])
        self.file(KNOWN, KNOWN_MORE + b"shop|203.0.113.10|443\n")
        calls.add(self.waits()["call"])
        self.assertEqual(len(calls), 5)

    def test_a_server_s_file_that_changed_since_the_question_is_compared_again_and_asks_again(self):
        self.file(KNOWN, KNOWN_MORE)
        self.yes(self.waits()["call"])
        write(self.hosts["web-1"], PATHS[KNOWN], KNOWN_LESS)        # another hand, between the question and the install
        got = self.waits()
        self.assertTrue(got["why"].endswith("\nnew: shop to 192.0.2.11 on 443\nnew: shop to 203.0.113.9 on 443"), got)
        self.yes(got["call"], 10)
        self.passed(kind="approved")
        self.assertEqual(self.get(), KNOWN_MORE)

    def test_a_server_s_file_that_changes_after_the_comparison_is_not_replaced(self):
        """Between the door's read and the write, in one call: the server itself refuses, because its file is not the
        one that was compared. A passing call and one with the owner's yes, both."""
        self.file(KNOWN, KNOWN_LESS)
        self.before = lambda: write(self.hosts["web-1"], PATHS[KNOWN], b"mail|198.51.100.0/24|587\n")
        got = self.install()
        self.assertEqual((got["ok"], got["kind"]), (False, "rule"), got)
        self.assertIn("is not the file that the door compared", got["why"])
        self.assertEqual(self.get(), b"mail|198.51.100.0/24|587\n")
        write(self.hosts["web-1"], PATHS[KNOWN], KNOWN_OLD)
        self.file(KNOWN, KNOWN_MORE)
        self.yes(self.waits()["call"])
        got = self.install()
        self.assertEqual((got["ok"], got["kind"]), (False, "approved"), got)
        self.assertEqual(self.get(), b"mail|198.51.100.0/24|587\n")
        self.before = lambda: None
        self.waits()                                            # compared again, and asked again

    def test_a_file_that_the_door_cannot_sort_waits_for_the_yes_on_either_side(self):
        self.file(POLICY, POLICY_LESS + b"app-4\t192.0.2.4\n")
        got = self.waits(POLICY)
        self.assertIn("is the owner's: the door cannot sort the new file (line 6 is not a host, its two addresses and "
                      "its ports)", got["why"])
        self.assertIn("\n+ app-4\\t192.0.2.4", got["why"])
        self.file(KNOWN, KNOWN_LESS)
        write(self.hosts["web-1"], PATHS[KNOWN], KNOWN_OLD + b"\xff\x1b[2J\n")      # a damaged file on the server
        got = self.waits()
        self.assertIn("the door cannot sort the file there now (it is not UTF-8 text)", got["why"])
        self.assertIn("\n- \\\\xff\\x1b[2J", got["why"])        # as text, with no byte of a terminal's own
        self.yes(got["call"])
        self.passed(kind="approved")
        self.assertEqual(self.get(), KNOWN_LESS)

    def test_a_long_change_is_cut_and_says_how_many_lines_are_left(self):
        self.file(KNOWN, KNOWN_OLD + b"".join(b"shop|203.0.113.9|%d\n" % n for n in range(1000, 2000)))
        got = self.waits()
        lines = got["why"].split("\n")
        self.assertLess(len(got["why"]), 4000)                  # what a card of the owner's takes
        self.assertEqual(lines[1], "new: shop to 203.0.113.9 on 1000")
        self.assertEqual(lines[-1], f"and {1000 - len(lines) + 2} more, in {SOURCES[KNOWN].format('web-1')} of "
                                    f"{COMMIT}")

    def test_the_door_s_record_keeps_no_line_of_a_file(self):
        self.file(KNOWN, KNOWN_MORE)
        self.yes(self.waits()["call"])
        self.passed(kind="approved")
        self.file(KNOWN, KNOWN_OLD + b"broken 203.0.113.77\n")
        self.waits()
        record = json.dumps(self.door.record.after(0))
        self.assertIn("it allows more or watches less than the file there now", record)
        for word in ("203.0.113.9", "203.0.113.77", "192.0.2.1", "Say on the card"):
            self.assertNotIn(word, record)

    def test_full_access_on_the_server_does_not_stand_for_this_yes(self):
        said = vault.canonical({"v": 1, "kind": "door-mode", "fleet": "fleet-1", "host": "web-1", "mode": "full",
                                "at": round(time.time())})
        self.modes.append({"statement": said, "signature": self.sign(said)})
        door.fetch_approvals(self.door)
        self.file(KNOWN, KNOWN_MORE)
        self.waits()                                            # and the answer offers no Full access (waits)
        self.run_program.side_effect, self.run_program.return_value = None, (1, "no systemd here")
        got = self.call(test_door.ONE, "web-1", "run", content=b"#!/bin/sh\nid\n")
        self.assertEqual(got["kind"], "own", got)               # the mode is there: a root script passes with it

    # ---- the put-back

    def test_back_puts_the_last_file_in_its_place_with_no_yes_and_only_once(self):
        self.refused_by_host("nothing to put back")
        self.file(KNOWN, KNOWN_LESS)
        self.passed()                                           # a wrongly removed address: a false alarm
        self.passed(commit=ROOT.SAFETY_BACK)                    # it allows more than the file there, and passes
        self.assertEqual(self.get(), KNOWN_OLD)
        self.assertEqual(self.sent[-1], ("web-1", {"v": 1, "op": OP, "args": [KNOWN, ROOT.SAFETY_BACK]}, None))
        self.refused_by_host("nothing to put back")
        self.passed()                                           # an install gives one step back again
        self.passed(commit=ROOT.SAFETY_BACK)
        self.passed()
        write(self.hosts["web-1"], PATHS[KNOWN], b"# nothing\n")
        self.refused_by_host("nothing to put back")             # not after another hand

    def refused_by_host(self, why):
        before = tree(self.hosts["web-1"])
        got = self.install(commit=ROOT.SAFETY_BACK)
        self.assertEqual((got["ok"], got["kind"]), (False, "rule"), got)
        self.assertIn(why, got["why"])
        self.assertEqual(tree(self.hosts["web-1"]), before)

    def test_back_reads_nothing_of_github_and_takes_no_bytes(self):
        self.calls.clear()
        self.install(commit=ROOT.SAFETY_BACK)
        self.assertEqual(self.calls, [])
        self.refused("takes no content", commit=ROOT.SAFETY_BACK, content=KNOWN_MORE)

    # ---- which servers: the file on the disk and in the server's own folder of the repository, and no list of names

    def test_a_server_with_the_file_in_the_repository_but_not_on_its_disk_gets_none(self):
        self.hosts["db-1"] = temporary_host(self, {})
        for word, path in PATHS.items():
            with self.subTest(word=word):
                for data in (LESS[word], MORE[word]):
                    self.file(word, data, "db-1")
                    self.refused(f"{path} is not on this host, so nothing was read or installed: nothing is installed",
                                 word, host="db-1")
        self.assertEqual(tree(self.hosts["db-1"]), {})

    def test_a_server_with_the_file_on_its_disk_but_not_in_the_repository_is_refused(self):
        self.hosts["db-1"] = temporary_host(self, {PATHS[word]: OLD[word] for word in PATHS})
        for word in PATHS:
            with self.subTest(word=word):
                self.refused(f"{REPO} has no file {SOURCES[word].format('db-1')} at {COMMIT} that the door can send, "
                             f"so db-1 is no host of {OP} {word}", word, host="db-1")
        self.assertNotIn(("db-1", OP), self.asked)

    def test_no_server_gets_the_file_of_another_server_s_folder(self):
        self.hosts["db-1"] = temporary_host(self, {PATHS[KNOWN]: KNOWN_OLD})
        self.file(KNOWN, KNOWN_LESS)                            # web-1's folder alone has one
        self.refused("so db-1 is no host of", host="db-1")
        for host in ("web-1/../db-1", "../web-1", "web-1/fleet-tripwire", "WEB-1"):
            with self.subTest(host=host):
                self.refused("the target is a host, or <kind>:<name>", host=host)
        self.refused("nowhere-1 is no host of the door", host="nowhere-1")
        mine = b"mail|198.51.100.0/24|587\n"
        self.file(KNOWN, mine, "db-1")                          # each has its own: each gets its own
        self.passed(host="db-1")
        self.passed()
        self.assertEqual((self.get(host="db-1"), self.get()), (mine, KNOWN_LESS))

    def test_a_folder_that_is_another_server_s_by_its_short_name_gives_neither_a_file(self):
        """The repository knows cloud-4gb-web-1 as web-1 (BACKUP_SHORT), so the files of hosts/web-1/ are that server's:
        a server of the door's file with the name web-1 would get them."""
        name = "cloud-4gb-web-1"
        self.data["hosts"][name] = dict(self.data["hosts"]["web-1"], address="100.64.0.14")
        self.data["agents"]["ops-one"]["servers"][name] = "fix"
        self.write_access(self.data)
        self.hosts[name] = temporary_host(self, {PATHS[KNOWN]: KNOWN_OLD})
        self.file(KNOWN, KNOWN_LESS)
        self.file(KNOWN, KNOWN_LESS, name)
        with patch.object(door_targets, "BACKUP_SHORT", frozenset({sha(name.encode())})):
            for host in (name, "web-1"):
                with self.subTest(host=host):
                    self.refused(f"{name} and web-1 of the door's file have one folder in {REPO}, hosts/web-1/: its "
                                 f"files are one server's only, so nothing is installed", host=host)
        self.passed(host=name)                                  # no short name: each has a folder of its own
        self.passed()

    def test_a_server_with_a_short_folder_name_takes_its_file_from_the_folder_with_its_whole_name(self):
        name = "cloud-4gb-web-1"
        self.data["hosts"][name] = dict(self.data["hosts"].pop("web-1"), address="100.64.0.14")
        servers = self.data["agents"]["ops-one"]["servers"]
        servers[name] = servers.pop("web-1")
        self.write_access(self.data)
        self.hosts[name] = temporary_host(self, {PATHS[KNOWN]: KNOWN_OLD})
        self.file(KNOWN, KNOWN_LESS)                            # hosts/web-1/, as the backup script's list has it
        with patch.object(door_targets, "BACKUP_SHORT", frozenset({sha(name.encode())})):
            self.refused(f"{REPO} has no file {SOURCES[KNOWN].format(name)} at {COMMIT}", host=name)
            self.file(KNOWN, KNOWN_LESS, name)
            self.passed(host=name)
        self.assertEqual(self.get(host=name), KNOWN_LESS)

    def test_a_file_of_the_server_that_root_does_not_hold_alone_is_refused(self):
        self.file(KNOWN, KNOWN_LESS)
        os.chmod(self.hosts["web-1"] + PATHS[KNOWN], 0o664)
        self.refused("is a link or not root's alone, so nothing was read or installed")

    # ---- the source: the business's one devops repository, a signed commit on its main branch, and never an older file

    def test_only_a_signed_commit_on_main_with_the_file_of_main_s_head(self):
        self.file(KNOWN, KNOWN_LESS)
        self.commit(verified=False)
        self.refused(f"{COMMIT} of {REPO} has no signature that GitHub verified (unsigned): the safety file comes only "
                     f"from a signed commit")
        for status, base in (("diverged", OTHER), ("behind", HEAD), ("ahead", OTHER)):
            with self.subTest(status=status):
                self.commit(status=status, base=base)
                self.refused(f"{COMMIT} is not on main of {REPO}: the safety file comes only from there")
        self.answers[("GET", f"{API}/commits/{COMMIT}")] = (404, {})
        self.refused(f"{COMMIT} is no commit of {REPO}")
        self.commit()
        name = SOURCES[KNOWN].format("web-1")
        at_head = ("GET", f"{API}/contents/{name}?ref={HEAD}")
        why = (f"the door could not confirm that {name} at the head of main of {REPO} is the file of {COMMIT} (another "
               f"one is there, or none that the door can read): never an older one")
        self.file(KNOWN, KNOWN_MORE, ats=(HEAD,))
        for there, answer in (("another file", self.answers[at_head]), ("no file", (404, {})), ("a folder", (200, []))):
            with self.subTest(there=there):
                self.answers[at_head] = answer
                self.assertEqual(self.refused(why)["why"], why)
        self.answers[at_head] = (500, {})           # GitHub's no answer is no file that is not there
        self.assertNotIn("could not confirm", self.refused(f"GitHub answered 500 for {name} of {REPO}")["why"])
        self.file(KNOWN, KNOWN_LESS, ats=(HEAD,))
        self.passed()

    def test_no_file_an_empty_one_and_one_too_large_are_refused(self):
        self.refused("has no file")
        for data in (b"", b"#" * (ROOT.SAFETY_MAX + 1)):
            self.file(KNOWN, data)
            self.refused("has no file")

    def test_the_call_takes_two_words_and_no_bytes(self):
        self.file(KNOWN, KNOWN_LESS)
        self.refused("takes no content: the door reads the file itself, at the commit", content=KNOWN_LESS)
        for args in ((), (KNOWN,), (COMMIT,), (PATHS[KNOWN], COMMIT), ("/etc/shadow", COMMIT), (KNOWN, "main"),
                     (KNOWN, COMMIT, "/etc/shadow"), (KNOWN, "c" * 39)):
            with self.subTest(args=args):
                got = self.call(test_door.ONE, "web-1", OP, *args)
                self.assertEqual((got["ok"], got["kind"], got.get("call")), (False, "refused", None), got)
        self.assertEqual(self.asked, [])

    def test_the_door_refuses_a_word_that_the_form_does_not_know(self):
        got = self.install("egress-rules")
        self.assertEqual((got["ok"], got["kind"], got.get("call")), (False, "refused", None), got)
        self.assertIn("'egress-rules' is no safety file: egress-known, exposure-policy", got["why"])
        self.assertEqual((self.asked, self.sent), ([], []))

    def test_the_read_of_a_server_s_file_is_the_door_s_own_form(self):
        got = self.call(test_door.ONE, "web-1", READ, KNOWN)
        self.assertEqual((got["ok"], got["kind"], got["why"]), (False, "refused", f"{READ} is the door's own form"))
        self.assertEqual(self.asked, [])

    def test_only_a_fix_server_of_the_caller_s_own_business(self):
        for word in (COMMIT, ROOT.SAFETY_BACK):
            with self.subTest(word=word):
                self.refused("ci-1 is rule-only", commit=word, host="ci-1")
                self.refused("fleet-1 is rule-only: it holds the fleet's own keys", commit=word, host="fleet-1")
                self.refused("ops-one holds Read on logs-1: no write", commit=word, host="logs-1")
                self.refused("", commit=word, host="site-1")                        # on the owner's never list
                self.refused("", commit=word, host="web-1", agent=test_door.TWO)    # another business's
                access = json.loads(json.dumps(self.data))
                access["agents"]["ops-two"]["servers"]["web-1"] = "fix"
                access["agents"]["ops-two"]["repos"] = {REPO: {"kind": "devops"}}
                d = door_targets.decide(access, "ops-two", "web-1", OP, [KNOWN, word], lookups={})
                self.assertEqual((d.kind, d.why), ("refused", "web-1 is a server of another business than ops-two's: "
                                                              "no safety file there"))
        self.assertEqual(self.asked, [])

    def test_the_one_repository_passes_as_the_mac_app_writes_it_and_no_other_does(self):
        "The Mac app writes each commit target of an agent as kind app, the devops repository too (#884)."
        self.file(KNOWN, KNOWN_LESS)
        mine = self.data["agents"]["ops-one"]
        none = ("ops-one does not hold the one repository of the safety file, under one name, in the door's file, so "
                "the door reads no safety file for it")
        two = (f"the door would read the safety file of web-1 for ops-one from {REPO}, and its file also lists other "
               f"devops repositories for agents that hold Fix on web-1 (one-org/ops-2): the safety file of web-1 has "
               f"one source, so nothing is installed until the owner's file names one")
        kind = (f"the door's file lists {REPO} as another kind than devops or app in an agent's entry, in whatever case "
                f"of its name: nothing is installed until the owner's file lists it as one of these only")
        gitops = {"kind": "gitops", "sync": "sync-app.yml"}
        for repos, why in (({"one-org/ops-2": {"kind": "devops"}}, none), ({REPO: gitops}, none),
                           ({REPO: {"kind": "app"}, REPO.upper(): {"kind": "app"}}, none),
                           ({REPO: {"kind": "app"}, "one-org/ops-2": {"kind": "devops"}}, two)):
            with self.subTest(repos=repos):
                mine["repos"] = repos
                self.write_access(self.data)
                self.assertEqual(self.refused(why)["why"], why)
        mine["repos"] = {REPO: {"kind": "app"}}
        other = self.data["agents"]["ops-one-b"] = dict(json.loads(json.dumps(mine)), address="100.64.0.13")
        for repos, why in (({"one-org/ops-2": {"kind": "devops"}}, two), ({REPO.upper(): gitops}, kind)):
            with self.subTest(other=repos):
                other["repos"] = repos
                self.write_access(self.data)
                self.assertEqual(self.refused(why)["why"], why)
        mine["repos"], other["repos"] = {REPO.upper(): {"kind": "app"}}, {REPO: gitops}     # and the other way round
        self.write_access(self.data)
        self.refused(f"lists {REPO.upper()} as another kind than devops or app")
        mine["repos"], other["repos"] = {REPO: {"kind": "app"}}, {REPO: {"kind": "devops"}}
        self.write_access(self.data)
        self.passed()
        self.assertEqual(self.get(), KNOWN_LESS)

    # ---- what a server or GitHub says at the wrong moment

    def test_a_server_that_gives_no_answer_or_a_wrong_one_gets_nothing(self):
        self.file(KNOWN, KNOWN_LESS)
        real = self.door.ssh
        whole = {"path": PATHS[KNOWN], "sha256": sha(KNOWN_OLD), "bytes": base64.b64encode(KNOWN_OLD).decode()}
        for status, out in ((255, ""), (1, "failed: x"), (0, ""), (0, "[]"), (0, "null"), (0, json.dumps({})),
                            (0, json.dumps(dict(whole, path=PATHS[POLICY]))), (0, json.dumps(dict(whole, sha256="0"))),
                            (0, json.dumps(dict(whole, bytes="!"))), (0, json.dumps(dict(whole, bytes=None)))):
            with self.subTest(status=status, out=out[:40]):
                self.door.ssh = lambda host, req, stdin: (status, out) if req["op"] == READ else real(host, req, stdin)
                self.refused(f"web-1 did not answer what its {KNOWN} file is now")
        self.door.ssh = lambda host, req, stdin: (3, f"refused: '{READ}' is no form of a host\n")
        self.refused("web-1 runs an ops-root older than the door's")

    def test_a_call_that_waited_while_main_moved_sends_nothing(self):
        self.file(KNOWN, KNOWN_LESS)
        ref, moved, held = ("GET", f"{API}/git/ref/heads/main"), "a" * 40, self.door.held

        def wait(table, key):
            if table is self.door.host_locks:
                self.answers[ref] = (200, {"object": {"sha": moved}})
            return held(table, key)
        self.door.held = wait
        got = self.install()
        self.assertEqual(got["ok"], False, got)
        self.assertIn(f"main of {REPO} moved while this call waited", got["why"])
        self.assertEqual((self.sent, self.get()), ([], KNOWN_OLD))


def load_tests(loader, _tests, _pattern):       # test_door's own classes are its module's: only these run here
    return unittest.TestSuite(loader.loadTestsFromTestCase(cls) for cls in (Host, Direction, Door))


if __name__ == "__main__":
    unittest.main()
