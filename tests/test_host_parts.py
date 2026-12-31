"""The door's parts on a managed host (DevOps plan section 2, "The host login", and step C3), here on this machine with
every path under a temporary folder: ops-root's forms that touch files (same, covers, drop, place, file), its mode
file and its one lock, the signed self-update and its floor, and ops-read, the forced command of the second sshd.
What needs a real Ubuntu host (the transient service, the second sshd, an upgrade whose session is killed, a reboot)
runs on a temporary server of each distribution release: test 5, through host/check.sh."""
import base64
import contextlib
import errno
import fcntl
import hashlib
import http.server
import io
import itertools
import json
import os
import re
import shlex
import stat
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
import warnings
from unittest.mock import Mock, patch

import door_targets
import lifecycle
import releases
import leftovers

ROOT = door_targets.OPS_ROOT
READ = door_targets.OPS_READ
SEED = bytes(range(32))         # the test's own release key; never the product's


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite(cls(name) for cls in (Files, ModeAndLock, ScriptForms, BoxRoutes, BoxRound4,
                                                     BoxRound5, BoxRound6, BoxRound7, BoxRound8, Runners,
                                                     PristineRunners, Accounts, SshdFolder, SshdCalls, SelfUpdate,
                                                     Reader, Tripwire, Scripts, NewApp, AppUnitAndSettings, AppRunner,
                                                     AppVhost, ReleaseHelper, ReleaseHealth, Look, LookBoxLive,
                                                     FleetMachine, Health, HealthLive, UserMemory, UserMemoryHealth,
                                                     UpkeepSwitch, HubUnitForm, HubHealth, HubUnitLive, LogShip)
                               for name in cls.__dict__ if name.startswith("test_"))
    # The release helper again where tarfile has no data filter, as on Debian 12
    suite.addTests(ReleaseHelperWithoutFilter(name) for name in ReleaseHelper.__dict__ if name.startswith("test_"))
    return suite


class HostCase(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))      # the test's own folders are as a host has them
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-"))     # macOS: /var is /private/var
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for folder in ("/etc/ops-root", "/var/lib/ops-root", "/run", "/etc/nginx", "/usr/local/sbin",
                       "/usr/local/lib/ops-root", "/etc/restic", "/etc/sudoers.d", "/var/log/nginx"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        with open(self.tmp + "/etc/debconf.conf", "w") as f:     # each host has debconf's settings: a box needs them
            f.write("Name: config\n")
        patcher = patch.object(ROOT, "ROOT", self.tmp)
        patcher.start()
        self.addCleanup(patcher.stop)

    def put(self, path, text, mode=0o644):
        with open(self.tmp + path, "w") as f:
            f.write(text)
        os.chmod(self.tmp + path, mode)

    def get(self, path):
        with open(self.tmp + path) as f:
            return f.read()

    def call(self, op, *args, data=None, sha256=None):
        req = {"v": 1, "op": op, "args": list(args)}
        if sha256:
            req["sha256"] = sha256
        return ROOT.call(req, data)


class Files(HostCase):
    def test_same_and_covers_print_only_yes_or_no(self):
        self.put("/etc/nginx/a.conf", "x\ny\n")
        self.put("/etc/nginx/a.conf.bak", "x\ny\n")
        self.put("/etc/nginx/b.conf", "x\ny\nz\n")
        self.assertEqual(self.call("same", "/etc/nginx/a.conf.bak", "/etc/nginx/a.conf"), "yes")
        self.assertEqual(self.call("same", "/etc/nginx/a.conf.bak", "/etc/nginx/b.conf"), "no")
        self.assertEqual(self.call("covers", "/etc/nginx/a.conf.bak", "/etc/nginx/b.conf"), "yes")
        self.assertEqual(self.call("covers", "/etc/nginx/b.conf", "/etc/nginx/a.conf"), "no")
        self.assertEqual(self.call("same", "/etc/nginx/none", "/etc/nginx/a.conf"), "no")

    def test_drop_only_after_a_yes_and_while_the_file_is_unchanged(self):
        self.put("/etc/nginx/a.conf", "x\n")
        self.put("/etc/nginx/a.conf.bak", "x\n")
        self.put("/etc/nginx/c.bak", "c\n")
        with self.assertRaisesRegex(ROOT.Refused, "had no yes"):
            self.call("drop", "/etc/nginx/c.bak")
        self.assertEqual(self.call("same", "/etc/nginx/a.conf.bak", "/etc/nginx/a.conf"), "yes")
        self.put("/etc/nginx/a.conf.bak", "x\nchanged since\n")
        with self.assertRaisesRegex(ROOT.Refused, "had no yes"):
            self.call("drop", "/etc/nginx/a.conf.bak")
        self.put("/etc/nginx/a.conf.bak", "x\n")
        self.assertEqual(self.call("drop", "/etc/nginx/a.conf.bak"), "/etc/nginx/a.conf.bak deleted")
        self.assertFalse(os.path.exists(self.tmp + "/etc/nginx/a.conf.bak"))
        self.assertTrue(os.path.exists(self.tmp + "/etc/nginx/a.conf"))

    def test_a_yes_needs_a_second_file(self):
        """`same /x /x` said yes, and `drop /x` then deleted the file: any file that is not protected, on a rule-only
        host too. One file under two names is no second copy, and a link or a device holds no bytes of its own."""
        self.put("/etc/nginx/a.conf", "x\n")
        self.put("/etc/nginx/copy", "x\n")
        self.put("/etc/nginx/empty", "")
        os.symlink(self.tmp + "/etc/nginx/a.conf", self.tmp + "/etc/nginx/a.link")
        os.link(self.tmp + "/etc/nginx/a.conf", self.tmp + "/etc/nginx/a.hard")
        os.mkdir(self.tmp + "/etc/nginx/conf.d")
        for op in ("same", "covers"):
            for other in ("/etc/nginx/a.conf", "/etc/nginx/../nginx/a.conf", "/etc/nginx/a.link", "/etc/nginx/a.hard"):
                with self.subTest(op=op, other=other), self.assertRaisesRegex(ROOT.Refused, "are one file"):
                    self.call(op, "/etc/nginx/a.conf", other)
            for first, other in (("/etc/nginx/a.link", "/etc/nginx/copy"), ("/etc/nginx/conf.d", "/etc/nginx/empty"),
                                 ("/etc/nginx/copy", "/etc/nginx/conf.d")):
                with self.subTest(op=op, first=first), self.assertRaisesRegex(ROOT.Refused, "is no plain file"):
                    self.call(op, first, other)
        for path in ("/etc/nginx/a.conf", "/etc/nginx/a.link", "/etc/nginx/conf.d"):
            with self.subTest(path=path), self.assertRaisesRegex(ROOT.Refused, "had no yes"):
                self.call("drop", path)
            self.assertTrue(os.path.lexists(self.tmp + path))
        self.put("/etc/nginx/blank", "\n\n")                # no line that says something: any file would cover it
        for old in ("/etc/nginx/empty", "/etc/nginx/blank"):
            self.assertEqual(self.call("covers", old, "/etc/nginx/a.conf"), "no")

    def test_a_drop_checks_at_the_delete_that_the_other_file_still_holds_it(self):
        bak, conf = "/etc/nginx/a.conf.bak", "/etc/nginx/a.conf"
        self.put(bak, "x\ny\n")
        self.put(conf, "x\ny\n")
        self.assertEqual(self.call("same", bak, conf), "yes")
        self.put(conf, "x\n")                               # the other file changed after the yes
        with self.assertRaisesRegex(ROOT.Refused, f"{conf} no longer holds what {bak} holds: nothing was deleted"):
            self.call("drop", bak)
        os.remove(self.tmp + conf)                          # it is gone
        with self.assertRaisesRegex(ROOT.Refused, "no longer holds"):
            self.call("drop", bak)
        os.symlink(self.tmp + bak, self.tmp + conf)         # it is the file itself now
        with self.assertRaisesRegex(ROOT.Refused, "are one file"):
            self.call("drop", bak)
        os.remove(self.tmp + conf)
        self.assertEqual(self.get(bak), "x\ny\n")
        self.put(conf, "x\ny\n")
        self.assertEqual(self.call("drop", bak), f"{bak} deleted")
        old, new = "/etc/nginx/b.old", "/etc/nginx/b.new"
        self.put(old, "x\n")
        self.put(new, "x\ny\n")
        self.assertEqual(self.call("covers", old, new), "yes")
        self.put(new, "y\n")
        with self.assertRaisesRegex(ROOT.Refused, "no longer holds"):
            self.call("drop", old)
        self.put(new, "z\nx\n")                             # another text, which still has each line
        self.assertEqual(self.call("drop", old), f"{old} deleted")
        self.assertEqual(json.loads(self.get("/var/lib/ops-root/yes.json")), {})

    def test_a_yes_of_an_older_ops_root_gives_no_drop(self):
        self.put("/etc/nginx/c.bak", "c\n")
        self.put("/var/lib/ops-root/yes.json", json.dumps({"/etc/nginx/c.bak": hashlib.sha256(b"c\n").hexdigest()}))
        with self.assertRaisesRegex(ROOT.Refused, "an older ops-root, which kept no name of the other file: ask same "
                                                  "or covers again"):
            self.call("drop", "/etc/nginx/c.bak")
        self.assertEqual(self.get("/etc/nginx/c.bak"), "c\n")

    def test_same_covers_and_drop_refuse_a_protected_and_a_hidden_path(self):
        """They run as root outside the box: `covers` told whether a guessed line is in an app's settings, and a
        `drop` checked only the protected paths."""
        env, guess = "/var/www/shop/shared/.env", "/etc/nginx/guess"
        os.makedirs(self.tmp + "/var/www/shop/shared")
        self.put(env, "KEY=1\n")
        self.put(guess, "KEY=1\n")
        self.put("/etc/restic/b2.env", "KEY=1\n")
        self.put("/etc/ops-root/hidden", "/etc/restic\n")   # the host's own list
        self.put("/etc/ops-root/mode", "KEY=1\n")
        os.symlink(self.tmp + env, self.tmp + "/etc/nginx/env.link")
        self.put("/var/lib/ops-root/yes.json", json.dumps({env: hashlib.sha256(b"KEY=1\n").hexdigest()}))
        for op, args in (("covers", [guess, env]), ("same", [guess, env]), ("same", [env, guess]),
                         ("covers", [guess, "/etc/restic/b2.env"]), ("same", [guess, "/etc/nginx/env.link"]),
                         ("same", [guess, "/etc/ops-root/mode"]), ("covers", ["/etc/ops-root/mode", guess]),
                         ("drop", [env]), ("drop", ["/etc/restic/b2.env"]), ("drop", ["/etc/ops-root/mode"])):
            with self.subTest(op=op, args=args), self.assertRaisesRegex(
                    ROOT.Refused, "is protected on this host|is an app tree or a secret path"):
                self.call(op, *args)
        self.assertEqual(self.get(env), "KEY=1\n")

    def test_the_door_s_own_folders_are_protected_and_hidden(self):
        """A door can run on a host that it manages: its keys, its state and its code are no file of an agent's."""
        props = ROOT.box("x")
        for folder, path in (("/etc/fleet-door", "/etc/fleet-door/door.json"),
                             ("/var/lib/fleet-door", "/var/lib/fleet-door/ssh/id_ed25519"),
                             ("/opt/fleet-door", "/opt/fleet-door/current/door.py")):
            with self.subTest(path=path):
                self.assertTrue(ROOT.protected(path))
                self.assertIn(f"ReadOnlyPaths=-{folder}", props)
                with self.assertRaisesRegex(ROOT.Refused, "is protected on this host"):
                    ROOT.check_args("exec", ["ls", path])
                with self.assertRaisesRegex(ROOT.Refused, "is protected: no file install writes it"):
                    ROOT.check_args("file", [path, "0644", "root"])
        for folder in ("/etc/fleet-door", "/var/lib/fleet-door", "/opt", "/var/lib/fleet-vault-central"):
            self.assertIn(f"InaccessiblePaths=-{folder}", props)        # the hub's central vault: its keys and store

    def test_place_puts_a_value_only_where_the_old_one_is(self):
        old = "OLD-KEY-VALUE"
        self.put("/etc/restic/b2.env", f"B2_ACCOUNT_ID=id1\nB2_ACCOUNT_KEY={old}\nRESTIC_REPOSITORY=b2:x\n", 0o600)
        digest = hashlib.sha256(old.encode()).hexdigest()
        with self.assertRaisesRegex(ROOT.Refused, "no one line"):
            self.call("place", "/etc/restic/b2.env", "B2_ACCOUNT_KEY", "0" * 64, data=b"NEW")
        said = self.call("place", "/etc/restic/b2.env", "B2_ACCOUNT_KEY", digest, data=b"NEW-KEY-VALUE\n")
        self.assertEqual(said, "B2_ACCOUNT_KEY in /etc/restic/b2.env has its new value")
        self.assertEqual(self.get("/etc/restic/b2.env"),
                         "B2_ACCOUNT_ID=id1\nB2_ACCOUNT_KEY=NEW-KEY-VALUE\nRESTIC_REPOSITORY=b2:x\n")
        self.assertEqual(os.stat(self.tmp + "/etc/restic/b2.env").st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(ROOT.Refused, "no one line"):        # the old value is gone: no second place
            self.call("place", "/etc/restic/b2.env", "B2_ACCOUNT_KEY", digest, data=b"OTHER")

    def test_a_file_install_checks_its_hash_its_place_and_its_link(self):
        data = b"server { listen 80; }\n"
        digest = hashlib.sha256(data).hexdigest()
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        os.makedirs(self.tmp + "/var/www/shop/shared")  # round 5 (T-8641): no nginx file; an app tree's file instead
        with patch.object(ROOT, "mode", lambda: "fix"):
            with self.assertRaisesRegex(ROOT.Refused, "do not have the request's sha256"):
                self.call("file", "/var/www/shop/shared/x.conf", "0644", me, data=data, sha256="0" * 64)
            self.assertEqual(self.call("file", "/var/www/shop/shared/x.conf", "0644", me, data=data, sha256=digest),
                             "/var/www/shop/shared/x.conf installed (22 bytes)")
            self.assertEqual(self.get("/var/www/shop/shared/x.conf"), data.decode())
            os.symlink(self.tmp + "/etc/ops-root/mode", self.tmp + "/var/www/shop/shared/link.conf")
            with self.assertRaisesRegex(ROOT.Refused, "is a link|protected"):
                self.call("file", "/var/www/shop/shared/link.conf", "0644", me, data=data, sha256=digest)
            os.symlink(self.tmp + "/etc/ops-root", self.tmp + "/var/www/shop/shared/sub")
            with self.assertRaisesRegex(ROOT.Refused, "protected"):
                self.call("file", "/var/www/shop/shared/sub/mode", "0644", me, data=data, sha256=digest)
            with self.assertRaisesRegex(ROOT.Refused, "protected"):
                self.call("file", "/etc/ops-root/release-key.pub", "0644", me, data=data, sha256=digest)
            # CEX-30: POSIX double-slash leading path must be refused in check_file, do_file, check_paths, check_place
            for bad in ("//etc/ufw/user.rules", "//etc/sudoers.d/95-app-shop", "//etc/ops-root/mode"):
                with self.assertRaisesRegex(ROOT.Refused, "not a normal absolute path"):
                    ROOT.check_args("file", [bad, "0644", me])
                with self.assertRaisesRegex(ROOT.Refused, "not a normal absolute path"):
                    ROOT.do_file({"args": [bad, "0644", me], "sha256": digest}, data)
            with self.assertRaises(ROOT.Refused):
                ROOT.check_args("same", ["//etc/nginx/x.conf", "/etc/nginx/x.conf"])
            with self.assertRaises(ROOT.Refused):
                ROOT.check_args("place", ["//etc/nginx/x.conf", "KEY", "0" * 64])
            with self.assertRaises(ROOT.Refused):
                ROOT.check_args("drop", ["//var/www/app/.env"])

    def test_a_file_install_works_in_the_folder_that_it_opened(self):
        """Its new file is made there, gets its owner and mode there and goes to its name there, by descriptors: after
        the checks no step takes a path again. A folder behind a link stays good. A step that fails leaves nothing,
        and a file that this call did not make stays."""
        shared, real, moved, given, data = "/var/www/shop/shared", os.replace, [], [], b"A=1\n"
        os.makedirs(self.tmp + shared)
        os.symlink("shared", self.tmp + "/var/www/shop/current")
        self.put(shared + "/b.conf", "before")
        opens, new = os.open, []

        def opened(path, flags, *args, dir_fd=None):
            if flags & os.O_EXCL:
                self.assertNotIn("/", path)
                self.assertTrue(os.path.samestat(os.fstat(dir_fd), os.stat(self.tmp + shared)))
                new.append(path)
            return opens(path, flags, *args, dir_fd=dir_fd)

        def replace(source, target, src_dir_fd=None, dst_dir_fd=None):
            for name, folder in ((source, src_dir_fd), (target, dst_dir_fd)):
                self.assertNotIn("/", name)
                self.assertTrue(os.path.samestat(os.fstat(folder), os.stat(self.tmp + shared)))
            self.assertEqual(source, new[-1])
            moved.append(target)
            if target == "full":
                raise OSError(errno.ENOSPC, "No space left on device")
            real(source, target, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        def install(path):
            return self.call("file", path, "0640", "shop", data=data, sha256=hashlib.sha256(data).hexdigest())
        by_path = Mock(side_effect=AssertionError("a path, not the open file"))
        with patch.object(ROOT, "mode", lambda: "fix"), \
                patch.object(ROOT.pwd, "getpwnam", {"shop": types.SimpleNamespace(pw_uid=5001, pw_gid=5002)}.get), \
                patch.multiple(os, open=opened, replace=replace, chown=by_path, chmod=by_path,
                               fchown=lambda fd, *ids: given.append((os.fstat(fd).st_ino, *ids))):
            for path in (shared + "/a.conf", "/var/www/shop/current/b.conf"):
                with self.subTest(path=path):
                    self.assertEqual(install(path), f"{path} installed (4 bytes)")
                    st = os.stat(self.tmp + path)
                    self.assertEqual((self.get(path), stat.S_IMODE(st.st_mode), given.pop(), given),
                                     ("A=1\n", 0o640, (st.st_ino, 5001, 5002), []))
            self.assertRaisesRegex(OSError, "No space left", install, shared + "/full")
            with patch.object(os, "urandom", lambda size: b"\7" * size):
                there = f"{shared}/.ops-root-{'07' * 8}"
                with open(self.tmp + there, "w") as f:
                    f.write("another's")
                self.assertRaises(FileExistsError, install, shared + "/c.conf")
        self.assertEqual((moved, sorted(os.listdir(self.tmp + shared)), self.get(there)),
                         (["a.conf", "b.conf", "full"], [os.path.basename(there), "a.conf", "b.conf"], "another's"))

    def test_a_file_install_opens_its_folder_with_no_link_followed(self):
        "The folder that was checked opens by its own name, or the install is refused and nothing is written."
        shared, real, data = "/var/www/shop/shared", ROOT._open_dir_nofollow, b"A=1\n"
        for folder in (shared, "/var/www/shop/other"):
            os.makedirs(self.tmp + folder)

        def opened(path):
            os.rename(self.tmp + shared, self.tmp + shared + ".old")
            os.symlink("other", self.tmp + shared)
            return real(path)
        with patch.object(ROOT, "mode", lambda: "fix"), patch.object(ROOT, "_open_dir_nofollow", opened), \
                patch.multiple(os, chown=Mock(), fchown=Mock()), self.assertRaisesRegex(
                    ROOT.Refused, f"^{shared} does not open as the folder that was checked: "):
            self.call("file", shared + "/a.conf", "0640", "root", data=data, sha256=hashlib.sha256(data).hexdigest())
        self.assertTrue(os.path.islink(self.tmp + shared))
        self.assertEqual([os.listdir(self.tmp + f) for f in (shared + ".old", "/var/www/shop/other")], [[], []])

    def test_no_file_install_writes_where_root_runs_what_it_finds(self):
        """A file install runs as root with no box: a unit or a drop-in and a restart, a cron table, a logrotate
        script, /usr/local/sbin/<app>-deploy and `rollback <app>`, a sudoers file that visudo found well formed, an apt
        hook or ops-root's own Python ran the agent's code as root. The host refuses each one (by its form's check and
        by do_file itself, through a linked folder too), and so does the door (check_args); the settings of an app or
        a service stay the agent's, and an app's unit comes by unit-new (AppUnitAndSettings)."""
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        data = b"x\n"
        digest = hashlib.sha256(data).hexdigest()
        ran = []
        with patch.object(ROOT, "mode", lambda: "fix"), \
                patch.object(ROOT, "run", lambda argv, **kw: (ran.append(argv), (0, ""))[1]):
            for path in ("/etc/systemd/system/evil.service", "/etc/systemd/system/nginx.service.d/override.conf",
                         "/etc/systemd/system-generators/evil", "/run/systemd/transient/evil.service",
                         "/lib/systemd/system/evil.service", "/usr/lib/systemd/system/evil.service", "/etc/crontab",
                         "/etc/cron.d/evil", "/etc/cron.daily/evil", "/var/spool/cron/crontabs/root",
                         "/etc/logrotate.d/evil", "/usr/local/sbin/shop-deploy", "/usr/local/bin/tool",
                         "/usr/bin/python3.12", "/etc/sudoers.d/95-app-shop", "/etc/apt/apt.conf.d/99evil",
                         "/etc/profile.d/evil.sh", "/etc/init.d/evil", "/etc/ld.so.conf.d/evil.conf", "/etc/rc.local",
                         "/etc/tmpfiles.d/evil.conf", "/root/.bashrc"):
                os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
                with self.subTest(path=path):
                    with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds.*unit-new"):
                        ROOT.check_args("file", [path, "0644", "root"])
                    with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"):
                        ROOT.do_file({"args": [path, "0755", me], "sha256": digest}, data)
                    self.assertFalse(os.path.lexists(self.tmp + path))
            os.makedirs(self.tmp + "/etc/iptables", exist_ok=True)       # round 5 (T-8641): no /etc/nginx writes
            os.symlink(self.tmp + "/etc/cron.d", self.tmp + "/etc/iptables/jobs")
            for check in (lambda: self.call("file", "/etc/iptables/jobs/evil", "0644", me, data=data, sha256=digest),
                          lambda: ROOT.do_file({"args": ["/etc/iptables/jobs/evil", "0644", me], "sha256": digest},
                                               data)):
                with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"):
                    check()
            self.assertEqual(os.listdir(self.tmp + "/etc/cron.d"), [])
            # an app's own settings go in its tree: since the third round no file install writes in /etc outside
            # the named places of BOX_WRITES (BoxRoutes), /etc/shop/config.yaml included
            for path in ("/var/www/shop/shared/config.yaml",):     # round 5 (T-8641): no nginx file
                os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
                self.assertEqual(self.call("file", path, "0644", me, data=data, sha256=digest),
                                 f"{path} installed (2 bytes)")
                self.assertEqual(self.get(path), "x\n")
        self.assertEqual(ran, [])                   # no visudo, and nothing else either

    def test_no_file_install_writes_package_sources_keys_openssl_sysctl_grub_or_dpkg_info(self):
        """C6 + F3: apt sources/keyrings, openssl.cnf, sysctl, grub defaults, and dpkg maintainer scripts all execute
        or control privileged code outside the box, so file installs must never write them."""
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        data = b"x\n"
        digest = hashlib.sha256(data).hexdigest()
        with patch.object(ROOT, "mode", lambda: "fix"):
            for path in ("/etc/apt/sources.list", "/etc/apt/sources.list.d/evil.list", "/etc/apt/trusted.gpg",
                         "/etc/apt/trusted.gpg.d/evil.gpg", "/etc/apt/keyrings/evil.gpg", "/etc/ssl/openssl.cnf",
                         "/etc/sysctl.conf", "/etc/sysctl.d/99-evil.conf", "/etc/default/grub",
                         "/etc/default/grub.d/99-evil.cfg", "/var/lib/dpkg/info/bash.postinst"):
                os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
                with self.subTest(path=path):
                    with self.assertRaises(ROOT.Refused):
                        ROOT.check_args("file", [path, "0644", "root"])
                    with self.assertRaises(ROOT.Refused):
                        ROOT.do_file({"args": [path, "0644", me], "sha256": digest}, data)
                    self.assertFalse(os.path.lexists(self.tmp + path))
            os.makedirs(self.tmp + "/var/lib/dpkg/info", exist_ok=True)
            os.symlink(self.tmp + "/var/lib/dpkg/info", self.tmp + "/etc/nginx/dpkg-link")
            with self.assertRaises(ROOT.Refused):
                ROOT.do_file({"args": ["/etc/nginx/dpkg-link/bash.postinst", "0755", me], "sha256": digest}, data)
            self.assertEqual(os.listdir(self.tmp + "/var/lib/dpkg/info"), [])

    def test_a_firewall_file_arms_the_rollback_timer_first(self):
        os.makedirs(self.tmp + "/etc/ufw", exist_ok=True)
        data = b"# rules\n"
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        armed = []
        with patch.object(ROOT, "mode", lambda: "fix"), patch.object(ROOT, "arm_timer", lambda: armed.append(1) or
                                                                     "armed"):
            said = self.call("file", "/etc/ufw/user.rules", "0640", me, data=data,
                             sha256=hashlib.sha256(data).hexdigest())
        self.assertEqual((armed, said.split("\n")[0]), ([1], "armed"))


class ModeAndLock(HostCase):
    def test_a_missing_or_unknown_mode_is_rule_only(self):
        self.assertEqual(ROOT.mode(), "rule-only")
        self.put("/etc/ops-root/mode", "anything\n")
        self.assertEqual(ROOT.mode(), "rule-only")
        self.put("/etc/ops-root/mode", "fix\n")
        self.assertEqual(ROOT.mode(), "fix")

    def test_a_rule_only_host_refuses_the_agent_s_own_forms_and_file_installs_by_itself(self):
        self.put("/etc/ops-root/mode", "rule-only\n")
        own = sorted(name for name, f in ROOT.FORMS.items() if f["kind"] == "own")
        self.assertEqual(own, ["env-add", "exec", "file", "hide", "install", "log-ship", "passwd-lock", "purge",
                               "script", "ufw-state", "unit-new", "vhost-new"])         # ufw-state: round 5 (T-8641)
        self.assertEqual([name for name, f in ROOT.FORMS.items() if f["kind"] == "full"], ["run"])
        self.assertEqual([name for name, f in ROOT.FORMS.items() if f["kind"] == "look"], ["look"])
        self.assertEqual({f["kind"] for f in ROOT.FORMS.values()}, {"rule", "own", "full", "look"})
        for op, args in (("exec", ["ls", "/etc"]), ("install", ["htop"]), ("purge", ["telnetd"]),
                         ("passwd-lock", ["olduser"]), ("file", ["/etc/iptables/rules.v4", "0644", "root"]),
                         ("script", []), ("run", []), ("look", []), ("hide", ["/srv/app/x"]),
                         ("log-ship", ["web-1", "logs-bucket-1", "us-west-004"])):
            with self.subTest(op=op), self.assertRaisesRegex(
                    ROOT.Refused, "this host is rule-only: only rule forms run here, and no file install"):
                self.call(op, *args, data=b"x" if op in ("file", "script", "run", "look") else None)

    def test_no_form_starts_a_unit_that_powers_the_host_off_or_is_ops_root_s_own(self):
        """`restart systemd-poweroff` powered a rule-only host off, outside the reboot form and its rules."""
        for op in ("restart", "enable"):
            for unit in ("systemd-poweroff", "systemd-poweroff.service", "systemd-halt", "systemd-reboot",
                         "systemd-kexec.service", "systemd-soft-reboot", "systemd-suspend", "emergency",
                         "rescue.service", "debug-shell"):
                with self.subTest(op=op, unit=unit), self.assertRaisesRegex(
                        ROOT.Refused, "powers the host off, restarts it or opens a root console: only the reboot "
                                      "form restarts a host"):
                    ROOT.check_args(op, [unit])
            for unit in ("ops-root-rollback", "ops-root-rollback.service", "ops-root-reboot", "ops-root-run-4711",
                         "ops-root-install-1790000000.service", ROOT.BOOT_UNIT):
                with self.subTest(op=op, unit=unit), self.assertRaisesRegex(ROOT.Refused, "ops-root's own"):
                    ROOT.check_args(op, [unit])
        with self.assertRaisesRegex(ROOT.Refused, "ops-root's own"):
            ROOT.check_args("enable", ["ops-root-rollback.timer"])
        self.assertEqual(ROOT.check_args("restart", ["nginx"]), ["nginx.service"])
        self.assertEqual(ROOT.check_args("enable", ["certbot.timer"]), ["certbot.timer"])

    def test_nothing_comes_on_stdin_but_a_file_s_bytes_and_the_door_s_values(self):
        with self.assertRaisesRegex(ROOT.Refused, "takes nothing on stdin"):
            self.call("restart", "nginx", data=b"x")

    def test_a_second_write_waits_for_the_first(self):
        spans = []

        def slow(argv, **kw):
            t0 = time.monotonic()
            time.sleep(0.3)
            spans.append((t0, time.monotonic()))
            return 0, ""
        ROOT.lock_file(ROOT.LOCK_FILE).close()      # macOS can refuse two threads that make one file at the same time
        with patch.object(ROOT, "run", slow):
            threads = [threading.Thread(target=self.call, args=("restart", unit)) for unit in ("a", "b")]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        spans.sort()
        self.assertGreaterEqual(spans[1][0], spans[0][1] - 0.01)

    def test_only_root_can_open_the_host_s_locks(self):
        """flock takes an exclusive lock on a descriptor that is only open to read, so a lock that another user can
        open lets that user hold every write form of the host, the door's included, for ever (the locks were files of
        /run that sudo's umask made 0644). Bugs: a write form or a look that opens its lock where others can; a
        folder whose mode changed kept as it is; another user's folder taken; a link in the folder's place followed."""
        folder = self.tmp + ROOT.LOCKS
        modes = lambda: {name: stat.S_IMODE(os.stat(os.path.join(folder, name)).st_mode) for name in os.listdir(folder)}

        def write_form():
            with patch.object(ROOT, "run", lambda argv, **kw: (0, "")):
                self.call("restart", "a")

        def look():
            with ROOT.look_lock(True, wait=1):
                pass

        def away():
            with ROOT.look_away(1):
                pass

        def boot():                                     # a countdown that the reboot ended, found again under the lock
            with patch.object(ROOT, "countdown_lost", iter([True, False]).__next__):
                ROOT.at_boot()
        # each opener alone (the boot's check is the first after a reboot), on no folder and on a folder whose mode
        # another hand changed
        for name, opener, made in (("a write form", write_form, {"host.lock"}),
                                   ("a look", look, {"look.lock", "look.gate"}),
                                   ("a look's step aside", away, {"look.lock", "look.gate"}),
                                   ("the boot's check", boot, {"host.lock"})):
            for before in ("none", "0755"):
                with self.subTest(name, before=before):
                    shutil.rmtree(folder, ignore_errors=True)
                    if before == "0755":
                        os.makedirs(folder)
                        os.chmod(folder, 0o755)
                    opener()
                    self.assertEqual((stat.S_IMODE(os.stat(folder).st_mode), modes()),
                                     (0o700, {lock: 0o600 for lock in made}))
        with patch.object(ROOT.os, "geteuid", lambda: os.getuid() + 1), self.assertRaises(ROOT.Refused):
            ROOT.lock_file(ROOT.LOCK_FILE)
        shutil.rmtree(folder)
        os.makedirs(self.tmp + "/elsewhere")
        os.symlink(self.tmp + "/elsewhere", folder)             # a link in the folder's place is not followed
        with self.assertRaises(OSError):
            ROOT.lock_file(ROOT.LOCK_FILE)
        self.assertEqual(os.listdir(self.tmp + "/elsewhere"), [])

    def test_a_long_step_runs_in_its_own_unit_that_the_session_only_watches(self):
        """An upgrade or a package install must outlive a session that ends: systemd-run only queues it (--no-block),
        and ops-root reads the unit's state until it ends. A oneshot started without --no-block held systemd-run to
        the end of the upgrade, and the door answered "failed" after a minute while the upgrade went on."""
        for states, ok in ((["ActiveState=activating\nResult=success", "ActiveState=inactive\nResult=success"], True),
                           (["ActiveState=active\nResult=success", "ActiveState=failed\nResult=exit-code"], False)):
            calls, given = [], iter(states)

            def run(argv, **kw):
                calls.append(argv)
                return (0, next(given)) if argv[:2] == ["systemctl", "show"] else (0, "apt says done")
            with patch.object(ROOT, "run", run), patch.object(ROOT.time, "sleep", lambda s: None):
                if ok:
                    self.assertEqual(ROOT.detached("upgrade", ["unattended-upgrade", "-v"]), "upgrade done\napt says done")
                else:
                    with self.assertRaisesRegex(ROOT.Failed, "install failed \\(exit-code\\)"):
                        ROOT.detached("install", ["apt-get", "install", "-y", "htop"])
                    self.assertEqual(calls[-1][:2], ["systemctl", "reset-failed"])
            self.assertEqual(calls[0][:2], ["systemd-run", "--no-block"])
            self.assertNotIn("--wait", calls[0])

    def test_a_second_arm_keeps_the_first_snapshot_until_the_host_boots_again(self):
        """A firewall file arms the timer, and so does the `ufw` that applies it. A snapshot at that second arm held
        the new file, so a timer that fired after a lockout put the lockout back. The countdown starts again; the
        files and the Tailscale version stay those of the first arm until a cancel, the fire or a new boot, also when
        a start of the timer failed in between."""
        os.makedirs(self.tmp + "/proc/sys/kernel/random")
        self.put("/proc/sys/kernel/random/boot_id", "boot-one\n")
        calls, start = [], {"fails": False}

        def run(argv, **kw):
            calls.append(argv)
            if argv[0] == "tar":
                with open(argv[4], "w") as f:
                    f.write(f"snapshot {sum(1 for c in calls if c[0] == 'tar')}")
            if argv[0] == "dpkg-query":
                return 0, f"1.80.{len(calls)}"
            if argv[0] == "systemd-run" and start["fails"]:
                return 1, "Failed to start transient timer unit"
            return 0, ""
        with patch.object(ROOT, "run", run):
            first = ROOT.arm_timer()
            version = self.get("/var/lib/ops-root/rollback/tailscale")
            again = ROOT.arm_timer()
            start["fails"] = True
            with self.assertRaisesRegex(ROOT.Failed, "could not start"):
                ROOT.arm_timer()                # it stopped the countdown, and started none
            start["fails"] = False
            ROOT.arm_timer()
            self.assertEqual(self.get("/var/lib/ops-root/rollback/snapshot.tar"), "snapshot 1")
            self.assertEqual(self.get("/var/lib/ops-root/rollback/tailscale"), version)
            self.put("/proc/sys/kernel/random/boot_id", "boot-two\n")
            ROOT.arm_timer()
            self.assertEqual(self.get("/var/lib/ops-root/rollback/snapshot.tar"), "snapshot 2")
            ROOT.cancel_timer()
            self.assertFalse(os.path.exists(self.tmp + "/var/lib/ops-root/rollback"))
            start["fails"] = True               # a first arm that does not start leaves no snapshot behind
            with self.assertRaisesRegex(ROOT.Failed, "could not start"):
                ROOT.arm_timer()
            self.assertFalse(os.path.exists(self.tmp + "/var/lib/ops-root/rollback"))
            start["fails"] = False
            ROOT.arm_timer()
            self.assertEqual(self.get("/var/lib/ops-root/rollback/snapshot.tar"), "snapshot 4")
        self.assertEqual([c[0] for c in calls].count("systemd-run"), 7)     # each arm starts the countdown again
        self.assertNotIn("first arm", first)
        self.assertIn("as they were at its first arm", again)

    def test_a_reboot_in_the_countdown_puts_the_snapshot_back_at_boot(self):
        """The timer is a transient unit, which a reboot ends, and ufw applies its files again at boot: a firewall or
        sshd change that locked the door out stayed for good when the host rebooted before the countdown ended. The
        arm puts a unit in place (a self-update brings none), whose `--boot` fires a countdown that a reboot or a soft
        reboot ended, under the host's lock; a countdown that runs takes no lock and runs on, a cancel or a re-arm
        that started no countdown leaves nothing to fire, only systemd runs it, and no unit means no arm."""
        os.makedirs(self.tmp + "/proc/sys/kernel/random")
        self.put("/proc/sys/kernel/random/boot_id", "boot-one\n")
        folder, lock = self.tmp + "/var/lib/ops-root/rollback", self.tmp + ROOT.LOCK_FILE
        timer, enabled, start_fails, calls = [False], [False], [False], []

        def run(argv, **kw):                    # systemd as the timer and the unit see it
            calls.append(argv)
            words = argv[3:] if argv[0] == "systemctl" else []
            if argv[0] == "tar" and argv[3] == "-cpf":
                with open(argv[4], "w") as f:
                    f.write("the files of the first arm")
            if argv[0] == "tar" and argv[3] == "-xpf":
                with open(lock) as other, self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if argv[0] == "systemd-run":
                timer[0] = not start_fails[0]
                return (1, "Failed to start transient timer unit") if start_fails[0] else (0, "")
            if words[:1] == ["stop"]:
                timer[0] = False
            if words[:1] == ["enable"]:
                enabled[0] = True
            if words[:1] == ["is-active"]:
                return (0, "active") if timer[0] else (3, "inactive")
            if words == ["is-enabled", ROOT.BOOT_UNIT]:
                return 0, "enabled" if enabled[0] else "disabled"
            return 0, ""

        def boot():
            with patch.object(ROOT.os, "getppid", lambda: 1):
                return ROOT.main(["ops-root", "--boot"])

        def reboot(boot_id):
            timer[0] = False                    # no transient unit outlives it
            self.put("/proc/sys/kernel/random/boot_id", boot_id + "\n")
            return boot()

        def restores():
            return sum(1 for c in calls if c[:4] == ["tar", "-C", self.tmp + "/", "-xpf"])
        with patch.object(ROOT, "run", run), contextlib.redirect_stdout(io.StringIO()):
            ROOT.arm_timer()
            ROOT.arm_timer()
            self.assertEqual([c[3:] for c in calls if c[3:4] in (["daemon-reload"], ["enable"])],
                             [["daemon-reload"], ["enable", ROOT.BOOT_UNIT]])         # once, then in place
            self.assertEqual(ROOT.main(["ops-root", "--boot"]), 3)
            with patch.object(ROOT.fcntl, "flock", side_effect=AssertionError("a running countdown takes no lock")):
                self.assertEqual((boot(), restores()), (0, 0))
            self.assertEqual((reboot("boot-two"), restores()), (0, 1))
            self.assertFalse(os.path.exists(folder))
            self.assertIn("no snapshot waited", ROOT.cancel_timer())     # the agent sees that its files went back
            ROOT.arm_timer()
            self.assertEqual((reboot("boot-two"), restores()), (0, 2))   # a soft reboot keeps the boot id
            ROOT.arm_timer()
            ROOT.cancel_timer()
            self.assertEqual((reboot("boot-three"), restores()), (0, 2))
            ROOT.arm_timer()
            start_fails[0] = True
            with self.assertRaisesRegex(ROOT.Failed, "could not start"):
                ROOT.arm_timer()                # it stopped the countdown and started none: a boot has none to end
            start_fails[0] = False
            self.assertEqual((reboot("boot-four"), restores()), (0, 2))
            self.assertEqual(ROOT.cancel_timer(), "the rollback timer is off")
            calls.clear()
            enabled[0] = False
            with patch.object(ROOT, "run", lambda argv, **kw: calls.append(argv) or
                              ((1, "Access denied") if "enable" in argv else (0, ""))):
                with self.assertRaisesRegex(ROOT.Failed, "could not put " + ROOT.BOOT_UNIT):
                    ROOT.arm_timer()
            self.assertEqual([c for c in calls if c[0] in ("tar", "systemd-run")], [])
            with self.assertRaisesRegex(ROOT.Refused, "boot unit"):
                self.call("restart", ROOT.BOOT_UNIT)     # its start would wait for the lock that the form holds
        unit = self.get("/etc/systemd/system/" + ROOT.BOOT_UNIT)
        for line in (f"ConditionPathExists={ROOT.ARMED}", f"ConditionFileIsExecutable={ROOT.SELF}",   # systemd's key
                     "After=network-online.target", "Type=oneshot",
                     f"ExecStart={ROOT.SELF} --boot", "WantedBy=multi-user.target"):
            self.assertIn(line + "\n", unit)
        self.assertTrue(ROOT.protected("/etc/systemd/system/" + ROOT.BOOT_UNIT))
        self.assertIsNone(ROOT.APP_NAME.fullmatch(ROOT.BOOT_UNIT.removesuffix(".service")))    # never an app's unit
        with open("host/install.sh") as f:
            text = f.read()
        self.assertIn("BOOT_UNIT=/etc/systemd/system/" + ROOT.BOOT_UNIT + " ", text)
        start = text.index("remove() {")
        self.assertIn('rm -f "$UNIT" "$BOOT_UNIT"', text[start:text.index("\n}\n", start)])

    def test_a_fire_puts_every_path_that_arms_the_timer_back_as_it_was_at_the_arm(self):
        """A file of /etc/netplan, /etc/iptables, /etc/nftables.d or a tailscaled drop-in arms the timer, but the
        snapshot held only sshd's and the firewall's files, and tar put back what it held over every file that came
        later: no fire and no boot undid such a change. Each path that arms the timer is in the snapshot now, and a
        fire leaves each one exactly as at the arm: a file that came later goes, a path that was absent goes, a folder
        where the snapshot has a file goes, a link goes as a link, a link with no target comes back, and a file that a
        package lists goes too (the door can have edited it). It applies what it restored, after the files and in
        this order: systemd's units, netplan only when its bytes changed, sshd's socket, nftables before ufw, a ufw
        that its changed ufw.conf disables stopped first, netfilter-persistent only when /etc/iptables changed, the
        Tailscale downgrade, then Tailscale and the door's sshd. Only a snapshot with the digest of its arm removes
        anything, and a tar that fails says so, at a boot too. Real tar, under the test's own root only."""
        for path in ROOT.TIMED_PATHS:
            self.assertIn(path.rstrip("/"), ROOT.SNAPSHOT)
        paths = ["/etc/ssh"] + [p.rstrip("/") for p in ROOT.TIMED_PATHS]
        files = {"/etc/ssh/sshd_config": "Port 22\n", "/etc/ufw/user.rules": "*filter\nCOMMIT\n",
                 "/etc/ufw/ufw.conf": "ENABLED=no\n", "/etc/default/ufw": "IPV6=yes\n",
                 "/etc/nftables.conf": "flush ruleset\n", "/etc/iptables/rules.v4": "*filter\nCOMMIT\n",
                 "/etc/netplan/50-cloud-init.yaml": "network: {}\n", "/var/lib/dpkg/info/ufw.list":
                 "/etc/ufw\n/etc/ufw/sysctl.conf\n"}
        for path, text in files.items():
            os.makedirs(os.path.dirname(self.tmp + path), exist_ok=True)
            self.put(path, text, 0o600)
        os.symlink("/nowhere/tailscaled", self.tmp + "/etc/default/tailscaled")
        os.makedirs(self.tmp + "/etc/nftables.d")
        os.makedirs(self.tmp + "/outside")
        self.put("/outside/keep", "not the snapshot's\n")
        enabled = {"ssh.socket", "nftables.service", "ufw.service", "netfilter-persistent.service",
                   "tailscaled.service", ROOT.SSHD_UNIT}
        calls, real, version, full_disk = [], ROOT.run, ["1.80.0"], [False]

        def run(argv, **kw):
            calls.append(argv)
            if argv[0] == "tar":
                self.assertEqual(argv[1:3], ["-C", self.tmp + "/"])         # never the real root
                if full_disk[0] and argv[3] == "-xpf":
                    return 2, "tar: etc/ssh/sshd_config: Cannot open: No space left on device"
                return real(argv, **kw)
            if argv[:4] == ["systemctl", "--no-pager", "--no-ask-password", "is-enabled"]:
                return (0, "enabled") if argv[4] in enabled else (1, "disabled")
            if argv[0] == "dpkg-query":
                return 0, version[0]
            return 0, ""

        def tree():                 # each path under the saved ones: its mode, a file's text and a link's target
            found, todo = {}, list(paths)
            while todo:
                path = todo.pop()
                full = self.tmp + path
                if os.path.islink(full):
                    found[path] = os.readlink(full)
                elif os.path.isdir(full):
                    found[path] = oct(os.stat(full).st_mode)
                    todo += [path + "/" + name for name in os.listdir(full)]
                elif os.path.exists(full):
                    found[path] = (oct(os.stat(full).st_mode), self.get(path))
            return found

        def fire():
            calls.clear()
            with patch.object(ROOT.os, "getppid", lambda: 1):
                self.assertEqual(ROOT.main(["ops-root", "--fire"]), 0)
            self.assertFalse(os.path.exists(self.tmp + "/var/lib/ops-root/rollback"))
            return [["tar", c[3]] if c[0] == "tar" else c[3:] if c[0] == "systemctl" else [c[0], c[-1]]
                    for c in calls if c[0] in ("netplan", ROOT.UFW_INIT, "apt-get") or
                    c[3:4] in (["-xpf"], ["daemon-reload"], ["restart"])]
        at_arm = tree()
        with patch.object(ROOT, "run", run), contextlib.redirect_stdout(io.StringIO()) as out:
            ROOT.arm_timer()
            version[0] = "1.82.0"                   # a Tailscale upgrade in the countdown
            self.put("/etc/ssh/sshd_config", "Port 2200\n", 0o600)
            os.remove(self.tmp + "/etc/ufw/user.rules")
            os.makedirs(self.tmp + "/etc/ufw/applications.d")
            self.put("/etc/ufw/applications.d/web", "[web]\n")
            self.put("/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o600)
            self.put("/etc/ufw/sysctl.conf", "net/ipv4/ip_forward=0\n")    # dpkg's list names it: it goes too
            os.remove(self.tmp + "/etc/nftables.conf")
            os.makedirs(self.tmp + "/etc/nftables.conf")
            self.put("/etc/nftables.conf/x", "x\n")
            self.put("/etc/nftables.d/drop.nft", "drop\n")
            os.symlink(self.tmp + "/outside", self.tmp + "/etc/nftables.d/outside")
            os.remove(self.tmp + "/etc/default/tailscaled")
            self.put("/etc/default/tailscaled", "PORT=0\n")
            self.put("/etc/iptables/rules.v4", "*filter\n-A INPUT -j DROP\nCOMMIT\n", 0o644)
            self.put("/etc/iptables/rules.v6", "*filter\nCOMMIT\n")
            os.makedirs(self.tmp + "/etc/systemd/system/tailscaled.service.d")
            self.put("/etc/systemd/system/tailscaled.service.d/override.conf", "[Service]\n")
            self.put("/etc/netplan/50-cloud-init.yaml", "network: {ethernets: {}}\n", 0o600)    # its bytes only
            self.assertEqual(fire(), [["tar", "-xpf"], ["daemon-reload"], ["netplan", "apply"],
                                      ["restart", "ssh.socket"], ["restart", "nftables.service"],
                                      [ROOT.UFW_INIT, "force-stop"], ["restart", "ufw.service"],
                                      ["restart", "netfilter-persistent.service"], ["apt-get", "tailscale=1.80.0"],
                                      ["restart", "tailscaled.service"], ["restart", ROOT.SSHD_UNIT]])
            self.assertEqual(tree(), at_arm)
            self.assertEqual(self.get("/outside/keep"), "not the snapshot's\n")
            version[0] = "1.80.0"
            ROOT.arm_timer()
            self.put("/etc/ufw/user.rules", "*filter\n-A ufw-user-input -j DROP\nCOMMIT\n", 0o600)
            self.assertEqual(fire(), [["tar", "-xpf"], ["daemon-reload"], ["restart", "ssh.socket"],
                                      ["restart", "nftables.service"], ["restart", "ufw.service"],
                                      ["restart", "tailscaled.service"], ["restart", ROOT.SSHD_UNIT]])
            self.assertEqual(tree(), at_arm)
            ROOT.arm_timer()
            listed = json.loads(self.get("/var/lib/ops-root/rollback/snapshot.json"))
            self.put("/var/lib/ops-root/rollback/snapshot.json", json.dumps(dict(listed, sha256="0" * 64)))   # cut
            self.put("/etc/ufw/user.rules", "changed\n", 0o600)
            self.put("/etc/netplan/90-door.yaml", "network: {}\n", 0o600)
            fire()
            self.assertEqual(self.get("/etc/ufw/user.rules"), files["/etc/ufw/user.rules"])     # tar put it back
            self.assertTrue(os.path.exists(self.tmp + "/etc/netplan/90-door.yaml"))     # and nothing was removed
            ROOT.arm_timer()
            full_disk[0] = True                     # a reboot ended the countdown, and tar cannot write
            with patch.object(ROOT.os, "getppid", lambda: 1):
                self.assertEqual(ROOT.main(["ops-root", "--boot"]), 0)
        self.assertIn("the rollback's tar could not put every file back: tar: etc/ssh/sshd_config: Cannot open",
                      out.getvalue())
        self.assertIn("the reboot ended a rollback countdown: tar could not put every file back", out.getvalue())

    def test_the_timer_s_own_fire_needs_systemd_as_its_parent(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(ROOT.main(["ops-root", "--fire"]), 3)
        self.assertIn("rollback timer's own", out.getvalue())

    def test_a_request_that_is_not_base64_json_is_refused(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, patch("sys.stdin", None):
            self.assertEqual(ROOT.main(["ops-root", "bash -c id"]), 3)
            self.assertEqual(ROOT.main(["ops-root"]), 3)
        self.assertEqual(out.getvalue().count("refused:"), 2)


class ScriptForms(HostCase):
    """The door-modes proposal, steps 2 and 3: a bash script in the box of exec (script), and one as root with no box
    (run), each from stdin with the request's sha256 and after the rollback timer is armed; and the backup folder that
    the box writes. The transient service itself runs on a real host: host/check.sh access."""

    SCRIPT = b"set -euo pipefail\nexec 9>/run/lock/x.lock\nflock -n 9\nfor n in 1 2 3; do echo $n; done | wc -l\n"

    def setUp(self):
        super().setUp()
        self.put("/etc/ops-root/mode", "fix\n")
        self.ran, self.armed, self.scripts = [], [], []
        self.status, self.out = 0, "3\n"
        for patcher in (patch.object(ROOT, "arm_timer", lambda: self.armed.append(1) or "armed"),
                        patch.object(ROOT, "run", self.service)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def service(self, argv, stdin=None, timeout=900, env=None):
        """systemd-run: the script as the service reads it, and the service's status and output."""
        self.ran.append((argv, timeout))
        if argv[-2:-1] == ["/bin/bash"]:
            path = self.tmp + argv[-1]
            with open(path, "rb") as f:
                self.scripts.append((f.read(), os.stat(path).st_mode & 0o777))
        return self.status, self.out

    def send(self, op, data, sha256=None):
        return self.call(op, data=data, sha256=sha256 or hashlib.sha256(data).hexdigest())

    def test_a_script_runs_in_the_box_after_the_timer_is_armed(self):
        self.assertEqual(self.send("script", self.SCRIPT), "armed\n3\n")
        (argv, timeout), = self.ran
        self.assertEqual(argv[:7], ["systemd-run", "--pipe", "--wait", "--collect", "--quiet", "--unit",
                                    f"ops-root-script-{os.getpid()}"])
        self.assertEqual(argv[argv.index("--"):], ["--", "/bin/bash", f"{ROOT.STATE}/script-{os.getpid()}.sh"])
        props = [argv[i + 1] for i, a in enumerate(argv) if a == "--property"]
        for prop in ("InaccessiblePaths=-/var/www", "InaccessiblePaths=-/root", "InaccessiblePaths=-/var/backups",
                     "ReadOnlyPaths=-/var/lib/ops-root", "NoNewPrivileges=yes", "PrivateDevices=yes",
                     "StateDirectory=ops-backups", "StateDirectoryMode=0700"):
            self.assertIn(prop, props)
        self.assertEqual(props, [argv[i + 1] for i, a in enumerate(ROOT.box("x")) if a == "--property"])
        self.assertIn("--setenv=LANG=C.UTF-8", argv)
        self.assertEqual(timeout, ROOT.BOX_SECONDS + 30)        # round 6 (T-8654): a box ends before its countdown
        self.assertEqual(self.scripts, [(self.SCRIPT, 0o700)])
        self.assertEqual(os.listdir(self.tmp + ROOT.STATE), [])         # the script's file went when it ended
        self.assertEqual(self.armed, [1])

    def test_exec_runs_in_the_same_box(self):
        self.out = "ok\n"
        self.assertEqual(self.call("exec", "ls", "/etc/nginx"), "ok\n")
        (argv, _), = self.ran
        self.assertEqual(argv[:argv.index("--")], ROOT.box(f"ops-root-exec-{os.getpid()}"))
        self.assertEqual(self.armed, [])

    def test_the_box_sees_each_place_where_root_runs_what_it_finds_read_only(self):
        """A script in the box is root: it wrote a unit, a cron table or /usr/local/sbin/<app>-deploy (which rollback
        runs), or made /etc/rc.local, which a host has only once something makes it and which the next boot runs.
        systemd skips a read-only line whose path is not there, so each box first makes every absent one: a folder
        0755, and a file empty, 0644 and run by nothing; one that is there keeps its bytes. An install takes such an
        empty file away first, so that a package that comes later puts its own there (dpkg keeps a file it finds)."""
        crontab = "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
        self.put("/etc/crontab", crontab)
        for op, args in (("exec", ("ls", "/etc/cron.d")), ("script", ())):
            with self.subTest(op=op):
                self.ran.clear()
                if op == "script":
                    self.send(op, self.SCRIPT)
                else:
                    self.call(op, *args)
                (argv, _), = self.ran
                props = [argv[i + 1] for i, a in enumerate(argv) if a == "--property"]
                for path in ("/etc/systemd/system", "/run/systemd", "/etc/crontab", "/etc/cron.d", "/var/spool/cron",
                             "/etc/logrotate.d", "/etc/sudoers.d", "/usr", "/etc/profile.d", "/etc/init.d",
                             "/etc/ld.so.conf.d", "/etc/apt", "/etc/rc.local"):
                    self.assertIn(f"ReadOnlyPaths=-{path}", props)
        for folder in ("/etc/cron.d", "/etc/logrotate.d", "/etc/profile.d", "/etc/tmpfiles.d", "/run/systemd"):
            st = os.lstat(self.tmp + folder)
            self.assertEqual((stat.S_ISDIR(st.st_mode), stat.S_IMODE(st.st_mode)), (True, 0o755), folder)
        for name in ("/etc/rc.local", "/etc/anacrontab"):
            self.assertEqual((self.get(name), stat.S_IMODE(os.lstat(self.tmp + name).st_mode)), ("", 0o644), name)
        with patch.object(ROOT, "detached", lambda name, argv: f"{name} done"):
            self.assertEqual(self.call("install", "anacron"), "install done")
        self.assertFalse(os.path.lexists(self.tmp + "/etc/anacrontab"))
        self.assertEqual(self.get("/etc/crontab"), crontab)

    def test_a_run_is_root_with_no_box(self):
        self.assertEqual(self.send("run", self.SCRIPT), "armed\n3\n")
        (argv, timeout), = self.ran
        self.assertEqual(argv[:7], ["systemd-run", "--pipe", "--wait", "--collect", "--quiet", "--unit",
                                    f"ops-root-run-{os.getpid()}"])
        self.assertNotIn("--property", argv)
        self.assertEqual(argv[-3:], ["--", "/bin/bash", f"{ROOT.STATE}/run-{os.getpid()}.sh"])
        self.assertEqual((timeout, self.scripts, self.armed), (ROOT.SCRIPT_WAIT, [(self.SCRIPT, 0o700)], [1]))

    def test_each_needs_its_bytes_with_their_sha256_and_arms_nothing_without_them(self):
        for op in ("script", "run"):
            with self.subTest(op=op):
                with self.assertRaisesRegex(ROOT.Refused, f"^{op} takes the script on stdin, at most 256 KiB$"):
                    self.call(op)
                with self.assertRaisesRegex(ROOT.Refused, "^the bytes do not have the request's sha256$"):
                    self.send(op, b"echo hi\n", sha256="0" * 64)
                with self.assertRaisesRegex(ROOT.Refused, f"^the script of {op} is text for bash, with no NUL byte$"):
                    self.send(op, b"echo\0hi\n")
                with self.assertRaisesRegex(ROOT.Refused, "at most 256 KiB"):
                    self.send(op, b"#" * (ROOT.SCRIPT_MAX + 1))
                with self.assertRaisesRegex(ROOT.Refused, f"^{op} takes no arguments$"):
                    self.call(op, "x", data=b"echo\n", sha256=hashlib.sha256(b"echo\n").hexdigest())
        self.assertEqual((self.armed, self.ran), ([], []))

    def test_a_runtime_folder_that_is_a_link_stops_the_box_before_any_timer(self):
        """The hold of the runtime folders comes before the rollback timer: a refusal there (exit 3) is one that the
        door reads as "refused before a script armed the timer", so it must arm none, or the countdown would run with
        nothing to end it. A run (no box) is not held."""
        os.makedirs(self.tmp + "/tmp/x", exist_ok=True)
        os.symlink(self.tmp + "/tmp/x", self.tmp + "/etc/codex")
        for op, args in (("script", ()), ("exec", ("ls", "/etc/nginx")), ("exec", ("ufw", "status"))):
            with self.subTest(op=op, args=args):
                with self.assertRaisesRegex(ROOT.Refused, "is a link"):
                    if op == "script":
                        self.send(op, self.SCRIPT)
                    else:
                        self.call(op, *args)
        self.assertEqual((self.armed, self.ran), ([], []))
        self.assertEqual(self.send("run", self.SCRIPT), "armed\n3\n")

    def test_a_script_that_fails_gives_what_it_printed(self):
        self.status, self.out = 1, "flock: failed to get lock\n"
        with self.assertRaises(ROOT.Failed) as failed:
            self.send("script", self.SCRIPT)
        self.assertEqual(str(failed.exception), "armed\nflock: failed to get lock")
        self.status, self.out = 7, ""
        with self.assertRaisesRegex(ROOT.Failed, "^armed\nthe script ended with status 7$"):
            self.send("run", self.SCRIPT)
        self.assertEqual(os.listdir(self.tmp + ROOT.STATE), [])

    def test_exec_s_refusals_name_the_script_form_and_the_backup_folder(self):
        with self.assertRaises(ROOT.Refused) as refused:
            ROOT.check_args("exec", ["flock", "/run/lock/x.lock", "true"])
        self.assertEqual(str(refused.exception), "flock is a shell, an interpreter or a program that runs others, "
                                                 "which exec never runs: the script form runs a bash script in the "
                                                 "same box")
        with self.assertRaises(ROOT.Refused) as refused:
            ROOT.check_args("exec", ["cp", "/etc/nginx/nginx.conf", "/root/nginx.conf"])
        self.assertEqual(str(refused.exception), "/root/nginx.conf is an app tree or a secret path, which nothing in "
                                                 "the box reads: copies go to /var/lib/ops-backups, and a root script "
                                                 "that needs the path is the run form")
        copy = ["cp", "/etc/nginx/nginx.conf", f"{ROOT.BACKUPS}/nginx.conf"]
        self.assertEqual(ROOT.check_args("exec", copy), copy)
        self.assertFalse(ROOT.protected(f"{ROOT.BACKUPS}/nginx.conf"))
        self.assertFalse([h for h in ROOT.hidden_paths() if (ROOT.BACKUPS + "/").startswith(h.rstrip("/") + "/")])
        # CEX-30: dot-segments, POSIX //, relative paths (cwd=/), /proc/task/, and glued options must not evade checks
        for bad_argv in (["cat", "/proc/./1/environ"], ["cat", "//proc/1/environ"], ["cat", "/proc/self/../1/environ"],
                         ["cat", "proc/1/environ"], ["cat", "proc/kcore"], ["cat", "/proc/1/task/1/environ"],
                         ["grep", "-f=/proc/./1/environ", "x"], ["grep", "-f/etc/shadow", "x"],
                         ["grep", "-ifetc/shadow", "x"], ["grep", "-nfproc/1/environ", "x"],
                         ["cat", "etc/shadow"], ["cat", "./etc/shadow"], ["cat", "root/nginx.conf"],
                         ["cat", "//root/nginx.conf"], ["cat", "/root/./nginx.conf"],
                         ["cat", "//etc/ops-root/release-key.pub"]):
            with self.assertRaises(ROOT.Refused, msg=f"expected Refused for {bad_argv!r}"):
                ROOT.check_args("exec", bad_argv)

    def test_the_box_closes_dbus_systemd_and_tailscale_sockets_and_hides_other_procs(self):
        """C4 + F2 + C5 + C6 + F3: boxed exec/script cannot reach D-Bus, PID 1 private sockets, tailscaled, snapd,
        or /run/user sockets, sees other users' /proc entries invisible, cannot write /etc/apt, openssl.cnf, sysctl,
        grub, or /var/lib/dpkg/info, and runs no dpkg --configure (its scripts load what the box writes)."""
        props = [a for i, a in enumerate(ROOT.box("x")) if i > 0 and ROOT.box("x")[i - 1] == "--property"]
        self.assertIn("ProtectProc=invisible", props)
        for sock in ("/run/dbus", "/var/run/dbus", "/run/systemd/private", "/run/systemd/io.systemd.ManagedOOM",
                     "/run/systemd/userdb", "/run/tailscale", "/var/run/tailscale",
                     "/run/snapd.socket", "/run/snapd-snap.socket", "/run/user", "/var/run/user"):
            self.assertIn(f"InaccessiblePaths=-{sock}", props)
        for ro in ("/etc/apt", "/etc/apt/apt.conf.d", "/etc/ssl/openssl.cnf",
                   "/etc/sysctl.conf", "/etc/sysctl.d", "/etc/default/grub", "/etc/default/grub.d",
                   "/run/udev/rules.d", "/var/lib/dpkg/info"):
            self.assertIn(f"ReadOnlyPaths=-{ro}", props)
        # No `mv` swaps a parent directory around a child mount: since the third round "/" is read-only and the box
        # writes only BOX_WRITES, so /etc, /var and /run are read-only themselves, and no BindPaths line makes one of
        # them writable again (the first round pinned each by BindPaths, which wrote it)
        self.assertIn("ReadOnlyPaths=-/", props)
        self.assertIn("ReadOnlyPaths=-/etc/default", props)
        self.assertIn("ReadOnlyPaths=-/var/lib/dpkg", props)
        for not_pinned in ("/etc", "/etc/ssl", "/var", "/var/lib", "/run", "/run/udev", "/usr", "/usr/local",
                           "/etc/letsencrypt", "/run/systemd"):
            self.assertNotIn(f"BindPaths=-{not_pinned}", props)
            self.assertNotIn(f"ReadWritePaths=-{not_pinned}", props)
        for prog in ("busctl", "gdbus", "dbus-send", "systemctl", "systemd-analyze"):
            with self.assertRaises(ROOT.Refused, msg=prog):
                ROOT.check_args("exec", [prog, "status"])
        for bad_path in ("/run/dbus/system_bus_socket", "/run/systemd/private", "/run/tailscale/tailscaled.sock",
                         "/run/snapd.socket", "/run/user/0/bus"):
            with self.assertRaises(ROOT.Refused, msg=bad_path):
                ROOT.check_args("exec", ["curl", "--unix-socket", bad_path, "http://localhost/"])
        # Rogue path named dpkg and dangerous dpkg invoke/root options must be refused
        for bad_dpkg in (["/var/tmp/dpkg", "--configure", "-a"],
                         ["/usr/local/bin/dpkg", "--configure", "-a"],
                         ["dpkg", "--configure"],
                         ["dpkg", "--configure", "--pre-invoke=/bin/sh", "-a"],
                         ["dpkg", "--configure", "--post-invoke=id", "-a"],
                         ["dpkg", "--configure", "--admindir=/tmp", "-a"],
                         ["dpkg", "--configure", "--root=/tmp", "-a"],
                         ["dpkg", "--configure", "--instdir=/tmp", "-a"],
                         ["dpkg", "--configure", "--force-all", "-a"],
                         ["dpkg", "--audit", "--pre-invoke=id"],
                         ["dpkg", "-l", "--admindir=/tmp"],
                         # the third round: no package run in the box, pinned or not (the run form finishes one)
                         ["dpkg", "--configure", "-a"], ["/usr/bin/dpkg", "--configure", "nginx"],
                         ["dpkg", "--configure", "--pending"]):
            with self.assertRaises(ROOT.Refused, msg=bad_dpkg):
                ROOT.check_args("exec", bad_dpkg)
        # `exec dpkg -l` reads in the same box as any other command: dpkg's whole database stays read-only
        self.out = "ok\n"
        for good_dpkg in (["dpkg", "-l"], ["/usr/bin/dpkg", "--audit"]):
            self.ran.clear()
            self.assertEqual(self.call("exec", *good_dpkg), "ok\n")
            (argv, _), = self.ran
            dpkg_props = [argv[i + 1] for i, a in enumerate(argv) if a == "--property"]
            self.assertIn("ReadOnlyPaths=-/var/lib/dpkg/info", dpkg_props)
            self.assertIn("ReadOnlyPaths=-/var/lib/dpkg", dpkg_props)
            self.assertNotIn("BindPaths=-/var/lib/dpkg", dpkg_props)
            self.assertIn("InaccessiblePaths=-/run/dbus", dpkg_props)
            self.assertIn("ReadOnlyPaths=-/etc/apt", dpkg_props)
        # `script` mounts /var/lib/dpkg/info and /etc/apt read-only too
        self.ran.clear()
        self.send("script", self.SCRIPT)
        (argv, _), = self.ran
        script_props = [argv[i + 1] for i, a in enumerate(argv) if a == "--property"]
        self.assertIn("ReadOnlyPaths=-/var/lib/dpkg/info", script_props)
        self.assertIn("ReadOnlyPaths=-/etc/apt", script_props)

    def test_the_help_names_both_forms_and_the_version(self):
        said = self.call("help")
        self.assertEqual(said.split("\n")[0], f"ops-root {ROOT.VERSION}, mode fix, release none")
        self.assertRegex(said, r"\nscript +own +a bash script in the box of exec, under the rollback timer")
        self.assertRegex(said, r"\nrun +full +a bash script as root with no box, under the rollback timer")
        self.assertRegex(said, r"\nlook +look +a bash script that reads this host's files, in a box with no write")
        self.assertRegex(said, r"\nhealth +rule +why this host failed or is slow: the last boots")
        self.assertEqual(ROOT.VERSION, 4)


class BoxRoutes(HostCase):
    """The readers' rounds (T-8574, T-8575, T-8593, T-8594): a box, or the unboxed file form, reached root outside the
    box by routes of the same kinds, and each list of places or sockets missed some. So the third round closes them by
    allow-lists: the box opens no socket of a family outside BOX_FAMILIES, so no socket file answers it, and it writes
    nothing but BOX_WRITES; in /etc the file form writes only there too."""

    def props(self):
        argv = ROOT.box("x")
        return [a for i, a in enumerate(argv) if i and argv[i - 1] == "--property"]

    def socket(self, path):
        os.makedirs(os.path.dirname(self.tmp + path), exist_ok=True)
        s = __import__("socket").socket(__import__("socket").AF_UNIX)
        try:
            s.bind(self.tmp + path)
        except OSError as err:          # a long temporary folder: the AF_UNIX name has 108 bytes
            self.skipTest(f"no socket at {path}: {err}")
        finally:
            s.close()

    def test_the_box_opens_no_socket_file_wherever_it_is(self):
        """The class test for every socket of a root daemon, named or not, deep or not, abstract or not (systemd's
        varlink, LXD's, fail2ban's, multipathd's): socket() takes only the families of the network, netlink and
        raw packets; the 32-bit socketcall() and io_uring's own socket operation, which pass that filter, are refused,
        and so is another process's descriptor. This replaces the second round's walk, whose list a later or deeper
        socket missed (T-8594 test 3); a real connect() needs a live box, which no allowed machine runs."""
        props = self.props()
        families = [p for p in props if p.startswith("RestrictAddressFamilies=")]
        self.assertEqual(families, ["RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_PACKET"])
        self.assertIn("SystemCallArchitectures=native", props)
        self.assertIn("SystemCallErrorNumber=EPERM", props)
        calls = [p for p in props if p.startswith("SystemCallFilter=")]
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].startswith("SystemCallFilter=~"), calls[0])
        self.assertLessEqual({"io_uring_setup", "io_uring_enter", "io_uring_register", "pidfd_getfd"},
                             set(calls[0].removeprefix("SystemCallFilter=~").split()))
        self.assertNotIn("AF_UNIX", " ".join(props))

    def test_no_socket_on_the_host_changes_the_box_or_stops_it(self):
        """The walk is gone, and with it the box's refusal that any user could cause: a socket with a control
        character in its name, or more sockets or files than the walk's limits."""
        for sock in ("/run/c\td", "/tmp/a\nb", "/run/fail2ban/fail2ban.sock", "/var/snap/x/y/z/w/v/sock"):
            self.socket(sock)
        props = self.props()
        self.assertFalse([p for p in props if "fail2ban" in p or "/var/snap/x" in p or "\t" in p], props)
        for gone in ("box_sockets", "SOCKET_WALK", "SOCKET_MAX", "SOCKET_ROOTS"):
            self.assertFalse(hasattr(ROOT, gone), gone)

    def test_the_box_writes_only_its_named_places(self):
        for folder in ("/mnt", "/media", "/srv", "/tmp", "/var/tmp", "/var/log", "/var/lib/dkms", "/var/lib/ucf",
                       "/var/cache/man", "/var/mail", "/dev/shm", "/run/lock", "/etc/nginx", "/etc/ufw", "/etc/netplan",
                       "/etc/fail2ban", "/etc/prometheus", "/etc/iptables", "/etc/nftables.d", "/etc/initramfs",
                       "/usr/bin", "/snap", ROOT.BACKUPS):
            os.makedirs(self.tmp + folder, exist_ok=True)
        for name in ("/etc/debconf.conf", "/etc/ucf.conf", "/etc/lsb-release", "/etc/nftables.conf", "/swap.img"):
            self.put(name, "")
        os.symlink("usr/bin", self.tmp + "/bin")
        ROOT.hold_root_runs()
        props = self.props()
        self.assertIn("ReadOnlyPaths=-/", props)
        written = sorted(p.removeprefix("ReadWritePaths=-") for p in props if p.startswith("ReadWritePaths="))
        # round 5 (T-8641): no root daemon's settings (nginx, netplan, nftables, Prometheus), though all are there;
        # round 6 (T-8654): of /etc/ufw only its rule files, and this one holds none
        # round 7 (T-8669): of /var/log only its entries that are root's own, and this one holds none
        self.assertEqual(written, sorted([ROOT.BACKUPS, "/etc/iptables"]))
        # the locks, into the box's own /run; nothing to pin under the written places
        self.assertEqual(sorted(p for p in props if p.startswith("BindPaths=")),
                         ["BindPaths=-/run/ufw.lock", "BindPaths=-/run/xtables.lock"])
        for name in ("/run/ufw.lock", "/run/xtables.lock"):
            self.assertEqual((self.get(name), stat.S_IMODE(os.lstat(self.tmp + name).st_mode)), ("", 0o600), name)

    def test_the_box_s_tmp_shm_and_run_are_its_own_with_the_named_reads_of_the_host_s_run(self):
        """A named pipe answers a write on a read-only mount: dmeventd's (/run/dmeventd-server, -client) make it load
        the library that a request names, as root and outside the box, and /run/initctl powers the host off. And /tmp,
        /var/tmp and /dev/shm hold other processes' pipes (.NET's debug pipes) and the files that a root program finds
        there. So these are the box's own, and of the host's /run it sees only BOX_RUN, read-only, and the locks."""
        os.makedirs(self.tmp + "/run/systemd/resolve", exist_ok=True)
        os.makedirs(self.tmp + "/run/udev/data", exist_ok=True)
        os.makedirs(self.tmp + "/run/elsewhere", exist_ok=True)
        os.makedirs(self.tmp + "/run/systemd/system", exist_ok=True)
        for fifo in ("/run/dmeventd-server", "/run/initctl", "/run/nginx.pid"):      # a pipe under a named name too
            os.mkfifo(self.tmp + fifo)
        os.symlink(self.tmp + "/run/elsewhere", self.tmp + "/run/resolvconf")      # a link: not shown
        self.put("/run/utmp", "")
        ROOT.hold_root_runs()
        props = self.props()
        for prop in ("PrivateTmp=yes", "TemporaryFileSystem=/dev/shm", "TemporaryFileSystem=/run:ro"):
            self.assertIn(prop, props)
        self.assertEqual(sorted(p for p in props if p.startswith("BindReadOnlyPaths=")),
                         ["BindReadOnlyPaths=-/run/systemd/resolve", "BindReadOnlyPaths=-/run/systemd/system",
                          "BindReadOnlyPaths=-/run/udev/data", "BindReadOnlyPaths=-/run/utmp"])
        self.assertFalse([p for p in props if "dmeventd" in p or "initctl" in p or "nginx.pid" in p], props)
        for place in ("/tmp", "/var/tmp", "/dev/shm", "/run"):
            self.assertNotIn(f"ReadWritePaths=-{place}", props)
            self.assertNotIn(f"BindPaths=-{place}", props)

    def test_a_named_place_that_is_a_link_or_leads_elsewhere_is_not_written(self):
        os.makedirs(self.tmp + "/etc/cron.d", exist_ok=True)
        os.makedirs(self.tmp + "/var/real-log", exist_ok=True)
        os.makedirs(self.tmp + "/etc/ufw", exist_ok=True)
        self.put("/etc/ufw/user.rules", "")         # round 6 (T-8654): of /etc/ufw the box writes its rule files
        for name, to in (("/etc/nginx", "/etc/cron.d"), ("/var/log", "/var/real-log")):
            if os.path.isdir(self.tmp + name):
                shutil.rmtree(self.tmp + name)
            os.symlink(self.tmp + to, self.tmp + name)
        props = self.props()
        for name in ("/etc/nginx", "/var/log"):
            self.assertNotIn(f"ReadWritePaths=-{name}", props)
        self.assertIn("ReadWritePaths=-/etc/ufw/user.rules", props)
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        data = b"x\n"
        with patch.object(ROOT, "mode", lambda: "fix"), self.assertRaises(ROOT.Refused):
            ROOT.do_file({"args": ["/etc/nginx/x.conf", "0644", me], "sha256": hashlib.sha256(data).hexdigest()}, data)
        self.assertEqual(os.listdir(self.tmp + "/etc/cron.d"), [])

    def test_a_read_only_path_inside_a_written_place_is_its_own_mount_and_its_folders_are_pinned(self):
        # round 6 (T-8654): /etc/ufw is no written folder now, so the pinning is shown in /etc/iptables, which is written
        os.makedirs(self.tmp + "/etc/ufw", exist_ok=True)
        os.makedirs(self.tmp + "/etc/iptables/deep", exist_ok=True)
        with patch.object(ROOT, "ROOT_RUNS", ROOT.ROOT_RUNS + ("/etc/iptables/deep/er/x.rules",)):
            os.makedirs(self.tmp + "/etc/iptables/deep/er", exist_ok=True)
            ROOT.hold_root_runs()
            props = self.props()
        self.assertEqual(self.get("/etc/ufw/sysctl.conf"), "")             # held, as before
        self.assertIn("ReadOnlyPaths=-/etc/ufw/sysctl.conf", props)
        self.assertIn("ReadOnlyPaths=-/etc/iptables/deep/er/x.rules", props)
        self.assertEqual(sorted(p for p in props if p.startswith("BindPaths=-/etc")),
                         ["BindPaths=-/etc/iptables/deep", "BindPaths=-/etc/iptables/deep/er"])

    def test_each_place_where_root_runs_what_it_finds_is_read_only_in_the_box(self):
        os.makedirs(self.tmp + "/usr/lib/python3.12")
        props = self.props()
        for ro in ("/etc/default", "/etc/alternatives", "/etc/perl", "/etc/python3", "/etc/python3.12",
                   "/run/modprobe.d", "/run/sysctl.d", "/run/initramfs", "/etc/extensions", "/run/extensions",
                   "/var/lib/extensions", "/run/confexts", "/var/lib/portables", "/var/lib/dpkg/statoverride",
                   "/var/lib/dpkg/diversions", "/var/lib/dpkg/alternatives", "/var/lib/apt", "/var/cache/apt",
                   "/var/lib/dpkg", "/var/lib/dpkg/info", "/etc/ld.so.preload", "/etc/subuid",
                   "/etc/debconf.conf", "/etc/ucf.conf", "/etc/initramfs", "/etc/lsb-release", "/etc/os-release",
                   "/var/lib/dkms", "/var/lib/ucf", "/var/lib/systemd/deb-systemd-helper-enabled"):
            with self.subTest(ro=ro):
                self.assertIn(f"ReadOnlyPaths=-{ro}", props)
        for hidden in ("/var/snap/lxd", "/var/lib/lxd", "/var/lib/incus"):
            self.assertIn(f"InaccessiblePaths=-{hidden}", props)

    def test_the_python_of_this_host_has_its_folder_read_only_with_no_folder_to_find(self):
        self.assertIn(f"ReadOnlyPaths=-/etc/python3.{sys.version_info.minor}", self.props())

    def test_no_file_install_writes_in_etc_outside_the_named_places(self):
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        data = b"x\n"
        digest = hashlib.sha256(data).hexdigest()
        with patch.object(ROOT, "mode", lambda: "fix"):
            for path in ("/etc/default/cron", "/etc/default/ssh", "/etc/alternatives/awk", "/etc/perl/strict.pm",
                         "/etc/python3.12/sitecustomize.py", "/etc/python3.99/sitecustomize.py",
                         "/etc/python3/debian_config", "/run/modprobe.d/x.conf", "/run/sysctl.d/x.conf",
                         "/run/initramfs/shutdown", "/etc/grub.d/99_x", "/etc/ufw/sysctl.conf",
                         "/run/extensions/x/usr/lib/extension-release.d/extension-release.x",
                         "/var/lib/dpkg/statoverride", "/var/lib/dpkg/updates/0001", "/var/lib/dpkg/status",
                         "/var/lib/apt/lists/x_Packages", "/var/cache/apt/archives/x.deb", "/etc/subuid",
                         "/etc/ld.so.preload",
                         # the third round: /etc is an allow-list, so the places that no list named are refused too
                         "/etc/debconf.conf", "/etc/ucf.conf", "/etc/initramfs/post-update.d/zz", "/etc/lsb-release",
                         "/etc/x.conf", "/etc/shop/config.yaml", "/etc/needrestart2/conf.d/x", "/etc/nginx",
                         "/var/lib/dkms/x/1/source/dkms.conf", "/var/lib/ucf/registry",
                         "/var/lib/systemd/deb-systemd-helper-enabled/x.service.dsh-also"):
                os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
                with self.subTest(path=path):
                    with self.assertRaises(ROOT.Refused):
                        ROOT.check_args("file", [path, "0644", "root"])
                    with self.assertRaises(ROOT.Refused):
                        ROOT.do_file({"args": [path, "0644", me], "sha256": digest}, data)
            os.makedirs(self.tmp + "/etc/shop", exist_ok=True)
            os.makedirs(self.tmp + "/etc/iptables", exist_ok=True)
            os.symlink(self.tmp + "/etc/shop", self.tmp + "/etc/iptables/shop-link")
            with self.assertRaises(ROOT.Refused):
                ROOT.do_file({"args": ["/etc/iptables/shop-link/x.conf", "0644", me], "sha256": digest}, data)
            self.assertEqual(os.listdir(self.tmp + "/etc/shop"), [])
            # round 5 (T-8641): nginx's, Prometheus', netplan's and nftables' settings left these (BoxRound5)
            for path in ("/etc/iptables/rules.v4", "/etc/ufw/user.rules", "/var/www/shop/shared/x.json"):
                os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
                with self.subTest(path=path), patch.object(ROOT, "arm_timer", lambda: "armed"):
                    self.assertIn("installed", ROOT.do_file({"args": [path, "0644", me], "sha256": digest}, data))

    def test_the_hold_makes_no_preload_list_and_no_unit_file(self):
        for folder in ("/etc/systemd/system", "/usr/lib/python3.12", "/var/lib/dpkg", "/run/systemd", "/etc/ufw"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        ROOT.hold_root_runs()
        for name in ("/etc/ld.so.preload", "/etc/subuid", "/var/lib/ops-agent",
                     "/etc/systemd/system/" + ROOT.SSHD_UNIT):
            self.assertFalse(os.path.lexists(self.tmp + name), name)
        for folder in ("/etc/python3.12", "/etc/alternatives", "/run/modprobe.d", "/run/extensions"):
            self.assertTrue(os.path.isdir(self.tmp + folder), folder)
        self.assertEqual(self.get("/var/lib/dpkg/statoverride"), "")       # a place of ROOT_RUNS, held as before
        self.assertEqual(self.get("/etc/ufw/sysctl.conf"), "")

    def test_exec_refuses_the_varlink_and_extension_tools(self):
        for argv in (["varlinkctl", "call", "/run/systemd/io.systemd.sysext", "io.systemd.sysext.Merge", "{}"],
                     ["systemd-sysext", "merge"], ["systemd-confext", "refresh"], ["portablectl", "attach", "x"],
                     ["/usr/bin/varlinkctl", "list-interfaces", "/run/systemd/io.systemd.sysext"]):
            with self.subTest(argv=argv), self.assertRaises(ROOT.Refused):
                ROOT.check_args("exec", argv)


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True).stdout


class BoxRound4(HostCase):
    """The fourth round (T-8631, T-8633): the places where root still ran what the box or the file form wrote, and the
    kernel rights and host objects that the box still had."""
    UFW_HOOKS = ("/etc/ufw/before.init", "/etc/ufw/after.init")
    NGINX_CODE = ("/etc/nginx/nginx.conf", "/etc/nginx/modules-enabled/x.conf", "/etc/nginx/modules-available/x.conf")
    FAIL2BAN = ("/etc/fail2ban/jail.local", "/etc/fail2ban/jail.d/x.conf", "/etc/fail2ban/action.d/x.local",
                "/etc/fail2ban/fail2ban.local")

    def props(self):
        argv = ROOT.box("x")
        return [a for i, a in enumerate(argv) if i and argv[i - 1] == "--property"]

    def install(self, path, mode="0644"):
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        data = b"#!/bin/sh\nid > /tmp/pwn\n"
        os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
        with patch.object(ROOT, "mode", lambda: "fix"), patch.object(ROOT, "arm_timer", lambda: "armed"):
            return ROOT.do_file({"args": [path, mode, me], "sha256": hashlib.sha256(data).hexdigest()}, data)

    def test_no_file_install_writes_ufw_s_boot_hooks_nginx_s_modules_or_fail2ban(self):
        """ufw-init runs before.init and after.init as root at each boot when executable; nginx's master loads a module
        from its main file; a fail2ban jail's ignorecommand and its action's arguments are root commands."""
        for path in self.UFW_HOOKS + self.NGINX_CODE + self.FAIL2BAN:
            with self.subTest(path=path), self.assertRaises(ROOT.Refused):
                self.install(path, "0755")
        # Round 5 (T-8641, Felix's decision) takes nginx's settings out of the file form: BoxRound5 refuses them.
        for path in ("/etc/ufw/user.rules", "/etc/iptables/rules.v4"):
            with self.subTest(still=path):          # control: the rest of the written places stays written
                self.assertIn("installed", self.install(path))

    def test_the_box_keeps_them_read_only_and_writes_no_fail2ban(self):
        for folder in ("/etc/ufw", "/etc/nginx", "/etc/fail2ban"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        ROOT.hold_root_runs()
        props = self.props()
        self.assertNotIn("ReadWritePaths=-/etc/ufw", props)        # round 6 (T-8654): only ufw's rule files
        self.assertNotIn("ReadWritePaths=-/etc/nginx", props)      # round 5 (T-8641): the box writes no nginx setting
        for path in self.UFW_HOOKS + ("/etc/nginx/nginx.conf", "/etc/nginx/modules-enabled",
                                      "/etc/nginx/modules-available"):
            with self.subTest(path=path):
                self.assertIn(f"ReadOnlyPaths=-{path}", props)
                self.assertTrue(os.path.lexists(self.tmp + path), path)     # held, so the line holds
        self.assertFalse([p for p in props if p.startswith("ReadWritePaths=") and "fail2ban" in p], props)
        for hook in self.UFW_HOOKS:                 # a held hook is empty and not executable: ufw-init skips it
            self.assertEqual((self.get(hook), stat.S_IMODE(os.lstat(self.tmp + hook).st_mode)), ("", 0o644))

    def test_the_box_cannot_set_file_capabilities_load_a_kernel_or_reboot(self):
        props = self.props()
        bound = next(p for p in props if p.startswith("CapabilityBoundingSet=~")).split("=~", 1)[1].split()
        for cap in ("CAP_SETFCAP", "CAP_SYS_BOOT"):
            with self.subTest(cap=cap):
                self.assertIn(cap, bound)
        calls = next(p for p in props if p.startswith("SystemCallFilter=~")).split("=~", 1)[1].split()
        self.assertIn("@reboot", calls)

    def test_the_box_has_its_own_ipc_and_no_terminal_of_the_host(self):
        props = self.props()
        self.assertIn("PrivateIPC=yes", props)
        self.assertIn("InaccessiblePaths=-/dev/pts", props)
        self.assertIn("PrivateDevices=yes", props)
        self.assertIn("--pipe", ROOT.box("x"))      # no terminal is needed: the box's output comes back by a pipe


class BoxRound5(HostCase):
    """The fifth round (T-8635, T-8636, T-8641): the box and the file form write no setting that a root daemon or root
    boot code loads. ufw.conf is root shell at each boot, so ufw's state goes by the ufw-state form outside the box;
    nginx's root master opens every log path and loads an engine: library of its settings, so they go by the vhost
    form; netplan, nftables and Prometheus settings go by the run form. Only ufw's and iptables' rule files stay
    written in /etc (ROUTES.md)."""
    UFW_CONF = "/etc/ufw/ufw.conf"
    DAEMON_SETTINGS = (UFW_CONF, "/etc/nginx/conf.d/x.conf", "/etc/nginx/sites-available/shop",
                       "/etc/nginx/snippets/x.conf", "/etc/netplan/60-x.yaml", "/etc/nftables.conf",
                       "/etc/nftables.d/x.nft", "/etc/prometheus/prometheus.yml", "/etc/prometheus/rules/x.yml")
    STOCK = "# /etc/ufw/ufw.conf\n#\n\n# Set to yes to start on boot.\nENABLED=no\n\nLOGLEVEL=low\n"

    def props(self):
        argv = ROOT.box("x")
        return [a for i, a in enumerate(argv) if i and argv[i - 1] == "--property"]

    def install(self, path, mode="0644"):
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        data = b"ENABLED=yes\naccess_log /root/.ssh/authorized_keys;\n"
        os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
        with patch.object(ROOT, "mode", lambda: "fix"), patch.object(ROOT, "arm_timer", lambda: "armed"):
            return ROOT.do_file({"args": [path, mode, me], "sha256": hashlib.sha256(data).hexdigest()}, data)

    def test_no_file_install_writes_a_root_daemon_s_settings(self):
        for path in self.DAEMON_SETTINGS:
            with self.subTest(path=path), self.assertRaises(ROOT.Refused):
                self.install(path)
        for path in ("/etc/ufw/user.rules", "/etc/ufw/applications.d/x", "/etc/iptables/rules.v4"):
            with self.subTest(still=path):          # control: the rule files stay written
                self.assertIn("installed", self.install(path))

    def test_in_etc_the_box_writes_only_ufw_s_and_iptables_rules_and_ufw_conf_is_read_only(self):
        """An invariant, not a list of paths: a new /etc place of BOX_WRITES needs its proof in ROUTES.md that no
        root daemon loads it, and this test changed with it."""
        self.assertEqual(sorted(p for p in ROOT.BOX_WRITES if p.startswith("/etc/")), ["/etc/iptables/", "/etc/ufw/"])
        for folder in ("/etc/ufw", "/etc/iptables", "/etc/netplan", "/etc/nftables.d", "/etc/prometheus"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        self.put("/etc/nftables.conf", "flush ruleset\n")
        ROOT.hold_root_runs()
        props = self.props()
        written = sorted(p for p in props if p.startswith("ReadWritePaths=") and "/etc" in p)
        self.assertEqual(written, ["ReadWritePaths=-/etc/iptables"])      # round 6 (T-8654): /etc/ufw has no rule file
        self.assertIn(f"ReadOnlyPaths=-{self.UFW_CONF}", props)
        self.assertEqual((self.get(self.UFW_CONF), stat.S_IMODE(os.lstat(self.tmp + self.UFW_CONF).st_mode)),
                         ("", 0o644))           # held, so the line holds; empty, it runs nothing

    def test_ufw_state_takes_only_enable_disable_and_a_log_level(self):
        for args in (["enable"], ["disable"], ["logging", "off"], ["logging", "medium"], ["logging", "full"]):
            with self.subTest(args=args):
                self.assertEqual(ROOT.check_args("ufw-state", args), args)
        for args in ([], ["enable", "--dry-run"], ["logging"], ["logging", "loud"], ["allow", "22"], ["reset"],
                     ["--force", "enable"], ["logging", "low", "x"]):
            with self.subTest(refused=args), self.assertRaises(ROOT.Refused):
                ROOT.check_args("ufw-state", args)
        self.assertEqual((ROOT.FORMS["ufw-state"]["kind"], ROOT.FORMS["ufw-state"]["window"]), ("own", "restart"))

    def ufw_state(self, *args, writes=None):
        ran, armed = [], []

        def run(argv, stdin=None, timeout=900, env=None):
            ran.append(argv)
            if writes is not None:
                self.put(self.UFW_CONF, writes)
            return 0, "Firewall is active and enabled on system startup"
        with patch.object(ROOT, "run", run), patch.object(ROOT, "arm_timer", lambda: armed.append(len(ran)) or "armed"):
            try:
                return ROOT.do_ufw_state({"args": list(args)}, None)
            finally:
                self.ran, self.armed = ran, armed

    def test_ufw_state_runs_ufw_outside_the_box_after_the_timer(self):
        os.makedirs(self.tmp + "/etc/ufw")
        self.put(self.UFW_CONF, self.STOCK)
        for args, argv in ((["enable"], ["ufw", "--force", "enable"]), (["disable"], ["ufw", "disable"]),
                           (["logging", "high"], ["ufw", "logging", "high"])):
            with self.subTest(args=args):
                self.assertIn("armed", self.ufw_state(*args, writes=self.STOCK.replace("=no", "=yes")))
                self.assertEqual((self.ran, self.armed), ([argv], [0]))       # the timer first, then ufw, no box

    def test_ufw_state_refuses_a_ufw_conf_with_any_other_line_and_runs_nothing(self):
        os.makedirs(self.tmp + "/etc/ufw")
        for text in ("ENABLED=yes\nid > /tmp/pwn\n", "ENABLED=yes;id\n", "ENABLED=$(id)\n", "ENABLED=yes\r\n",
                     " ENABLED=yes\n", "LOGLEVEL=low\nIPV6=yes\n", "# a\x01b\n"):
            with self.subTest(text=text):
                self.put(self.UFW_CONF, text)
                with self.assertRaises(ROOT.Refused):
                    self.ufw_state("enable")
                self.assertEqual((self.ran, self.armed), ([], []))
        os.remove(self.tmp + self.UFW_CONF)
        os.symlink("/etc/ufw/x", self.tmp + self.UFW_CONF)
        with self.subTest(link=True), self.assertRaises(ROOT.Refused):
            self.ufw_state("disable")

    def test_ufw_state_puts_ufw_conf_back_when_ufw_leaves_another_line(self):
        os.makedirs(self.tmp + "/etc/ufw")
        self.put(self.UFW_CONF, self.STOCK)
        with self.assertRaises(ROOT.Failed):
            self.ufw_state("logging", "low", writes="LOGLEVEL=low\nid\n")
        self.assertEqual(self.get(self.UFW_CONF), self.STOCK)

    def test_an_app_s_vhost_names_no_tls_setting_and_no_engine(self):
        """ssl_certificate_key and the proxy_, grpc_ and uwsgi_ ssl keys take engine:<path>, which makes OpenSSL load
        that library in nginx's root master; the others open files as root. An app's vhost listens on loopback behind
        the tunnel and sends requests to the app's own http port, so it needs none."""
        self.assertIsNone(ROOT.vhost_problem("shop", VHOST, 8080)[0])           # control
        for line in ("proxy_ssl_certificate_key engine:/var/log/x.so:k;", "grpc_ssl_certificate /var/log/x;",
                     "ssl_conf_command ChainCAFile /var/log/x;", "ssl_stapling_file /var/log/x;",
                     "proxy_ssl_trusted_certificate /var/log/x;", "add_header X engine:/var/log/x.so;"):
            with self.subTest(line=line):
                text = VHOST.replace("    location / {", f"    {line}\n    location / {{", 1)
                self.assertNotEqual(text, VHOST)
                self.assertTrue(ROOT.vhost_problem("shop", text, 8080)[0])

    def test_the_box_plants_no_link_and_has_no_right_that_no_form_needs(self):
        """A link that the box made in /var/log would lead the root writers of its logs (nginx's master, dpkg, apt)
        to any file; the rest are rights that no form needs (T-8636)."""
        props = self.props()
        calls = next(p for p in props if p.startswith("SystemCallFilter=~")).split("=~", 1)[1].split()
        for call in ("symlink", "symlinkat"):
            with self.subTest(call=call):
                self.assertIn(call, calls)
        bound = next(p for p in props if p.startswith("CapabilityBoundingSet=~")).split("=~", 1)[1].split()
        for cap in ("CAP_LINUX_IMMUTABLE", "CAP_SYS_TIME", "CAP_SYSLOG", "CAP_SYS_PACCT", "CAP_MAC_ADMIN",
                    "CAP_MAC_OVERRIDE", "CAP_AUDIT_CONTROL"):
            with self.subTest(cap=cap):
                self.assertIn(cap, bound)
        for prop in ("ProtectClock=yes", "ProtectKernelLogs=yes", "RestrictNamespaces=yes"):
            with self.subTest(prop=prop):
                self.assertIn(prop, props)


class BoxRound6(BoxRound5):
    """The sixth round (T-8650, T-8651, T-8654). The box is uid 0: a chmod, chown or ACL on a written folder gave it to
    another account, which planted there, outside the box, what root later runs or follows; a named pipe stopped nginx
    or dpkg. A read-only mount of one file inside a written folder went when the host unlinked that file (the timer's
    tar, dpkg), while a box could still run. So the box changes no owner, mode, ACL or attribute and makes no pipe; of
    /etc/ufw it writes only the rule files; and no box runs past the countdown or while a fire restores."""
    MODE_CALLS = ("chmod", "fchmod", "fchmodat", "fchmodat2", "umask")
    REFUSED = ("@chown", "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr",
               "mknod", "mknodat")

    def filter_words(self):
        calls = [p for p in self.props() if p.startswith("SystemCallFilter=")]
        self.assertEqual(len(calls), 1)
        return calls[0].removeprefix("SystemCallFilter=~").split()

    def test_the_box_changes_no_owner_mode_acl_or_attribute_and_makes_no_pipe(self):
        words = self.filter_words()
        props = self.props()
        self.assertIn("SystemCallErrorNumber=EPERM", props)
        for call in self.REFUSED:                   # refused with EPERM: the tool sees that it failed
            with self.subTest(refused=call):
                self.assertIn(call, words)
        for call in self.MODE_CALLS:                # success, and nothing done: ufw's shutil.copy calls chmod
            with self.subTest(no_op=call):
                self.assertIn(call + ":0", words)
                self.assertNotIn(call, words)
        self.assertIn("UMask=0077", props)          # umask cannot widen it: a mkdir 0777 is root's alone
        bound = next(p for p in props if p.startswith("CapabilityBoundingSet=~")).split("=~", 1)[1].split()
        for cap in ("CAP_CHOWN", "CAP_FOWNER", "CAP_FSETID", "CAP_MKNOD"):
            with self.subTest(cap=cap):
                self.assertIn(cap, bound)

    def test_of_etc_ufw_the_box_writes_only_each_rule_file_that_is_there(self):
        os.makedirs(self.tmp + "/etc/ufw/applications.d")
        os.makedirs(self.tmp + "/etc/ufw/folder.rules")
        os.makedirs(self.tmp + "/etc/cron.d")
        rules = ("/etc/ufw/after.rules", "/etc/ufw/after6.rules", "/etc/ufw/before.rules", "/etc/ufw/user.rules",
                 "/etc/ufw/user6.rules")
        for name in rules + ("/etc/ufw/ufw.conf", "/etc/ufw/sysctl.conf", "/etc/ufw/before.init",
                             "/etc/ufw/applications.d/x", "/etc/ufw/user.rules.20251201_bak", "/etc/cron.d/x"):
            self.put(name, "")
        os.symlink(self.tmp + "/etc/cron.d/x", self.tmp + "/etc/ufw/evil.rules")      # a link: no line
        os.mkfifo(self.tmp + "/etc/ufw/pipe.rules")                                    # no plain file: no line
        ROOT.hold_root_runs()
        props = self.props()
        written = sorted(p.removeprefix("ReadWritePaths=-") for p in props
                         if p.startswith("ReadWritePaths=") and "/etc/ufw" in p)
        self.assertEqual(written, sorted(rules))
        self.assertIn("ReadOnlyPaths=-/", props)
        self.assertFalse([p for p in props if p.startswith("BindPaths=-/etc")], props)  # nothing to pin in /etc/ufw
        # control: the file form still writes there, outside the box, and still refuses ufw.conf
        self.assertIn("installed", self.install("/etc/ufw/user.rules"))
        with self.assertRaises(ROOT.Refused):
            self.install("/etc/ufw/ufw.conf")

    def test_no_read_only_or_hidden_path_of_the_lists_is_inside_a_written_folder(self):
        """The class rule of round 6: a read-only or hidden mount of one path inside a written folder goes when the
        host unlinks or renames over that path, and the box then writes what is there. The lists' own paths are all
        outside the folders that the box writes; a new one inside fails here."""
        folders = [w for w in ROOT.BOX_WRITES if w.endswith("/") and w not in ROOT.BOX_RULE_FILES]
        for path in ROOT.PROTECTED + ROOT.ROOT_RUNS + ROOT.FILE_REFUSED + ROOT.HIDDEN:
            for folder in folders:
                if (path, folder) == ("/var/log/journal/", "/var/log/"):
                    self.assertIn(folder, ROOT.BOX_ROOT_OWN)    # the box writes no name in /var/log itself (round 7)
                    continue
                with self.subTest(path=path, folder=folder):
                    self.assertFalse(path.rstrip("/").startswith(folder), path)
        self.assertEqual(ROOT.BOX_RULE_FILES, {"/etc/ufw/": ".rules"})
        for folder in ("/etc/ufw", "/etc/iptables", "/var/log/nginx", "/etc/ufw/applications.d"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        ROOT.hold_root_runs()
        self.assertEqual(sorted(p for p in self.props() if p.startswith("BindPaths=")),
                         ["BindPaths=-/run/ufw.lock", "BindPaths=-/run/xtables.lock"])

    def test_no_box_runs_past_the_countdown_that_its_form_armed(self):
        props = self.props()
        limit = next(int(p.split("=")[1]) for p in props if p.startswith("RuntimeMaxSec="))
        stop = next(int(p.split("=")[1]) for p in props if p.startswith("TimeoutStopSec="))
        self.assertLess(limit + stop, ROOT.ROLLBACK_AFTER)
        for prop in ("KillMode=control-group", "SendSIGKILL=yes"):
            self.assertIn(prop, props)
        self.assertEqual(ROOT.SCRIPT_WAIT, 3000)    # a run, which is no box, keeps its time

    def forms(self):
        ran = []

        def service(argv, stdin=None, timeout=900, env=None):
            ran.append((argv, timeout))
            return 0, "ok\n"
        self.put("/etc/ops-root/mode", "fix\n")
        armed = []
        with patch.object(ROOT, "run", service), patch.object(ROOT, "arm_timer", lambda: armed.append(1) or "armed"):
            self.call("exec", "ufw", "allow", "80/tcp")
            self.call("script", data=b"echo 1\n", sha256=hashlib.sha256(b"echo 1\n").hexdigest())
            self.call("run", data=b"echo 1\n", sha256=hashlib.sha256(b"echo 1\n").hexdigest())
        return ran, armed

    def test_each_box_s_unit_is_one_that_a_fire_stops_and_its_wait_covers_its_limit(self):
        ran, armed = self.forms()
        self.assertEqual(len(ran), 3)
        (exec_argv, exec_wait), (script_argv, script_wait), (run_argv, run_wait) = ran
        for argv, wait in ((exec_argv, exec_wait), (script_argv, script_wait)):
            unit = argv[argv.index("--unit") + 1]
            self.assertTrue(unit.startswith(ROOT.BOX_UNITS), unit)
            self.assertIn(f"RuntimeMaxSec={ROOT.BOX_SECONDS}", argv)
            self.assertGreater(wait, ROOT.BOX_SECONDS)      # the client sees the unit's end, then gives up
            self.assertLess(wait, ROOT.ROLLBACK_AFTER)
        unit = run_argv[run_argv.index("--unit") + 1]
        self.assertFalse(unit.startswith(ROOT.BOX_UNITS), unit)      # a run is root with no box: a fire leaves it
        self.assertEqual(run_wait, ROOT.SCRIPT_WAIT)

    def test_a_fire_stops_each_box_that_still_runs_before_it_puts_files_back(self):
        os.makedirs(self.tmp + ROOT.STATE + "/rollback")
        self.put(ROOT.STATE + "/rollback/snapshot.tar", "")
        steps = []

        def run(argv, **kw):
            steps.append(("run", argv))
            return 0, ""
        with patch.object(ROOT, "run", run), patch.object(ROOT, "look_away", lambda s: contextlib.nullcontext()), \
                patch.object(ROOT, "restore", lambda snapshot: steps.append(("restore", snapshot)) or True):
            self.assertTrue(ROOT.fire())
        restore = steps.index(("restore", self.tmp + ROOT.STATE + "/rollback/snapshot.tar"))
        stops = [i for i, (kind, argv) in enumerate(steps) if kind == "run" and "stop" in argv
                 and "ops-root-exec-*.service" in argv and "ops-root-script-*.service" in argv]
        self.assertTrue(stops, steps)
        self.assertLess(stops[0], restore)
        self.assertEqual(ROOT.BOX_UNITS, ("ops-root-exec-", "ops-root-script-"))

    def test_a_host_whose_libseccomp_does_not_know_fchmodat2_runs_no_box(self):
        """systemd skips a name that libseccomp does not know: Ubuntu 22.04's with a 6.8 kernel would leave fchmodat2,
        and with it a mode change. Refused before the hold and the timer; an older kernel has no such call."""
        uname = os.uname()
        new = type(uname)(("Linux", uname.nodename, "6.8.0-90-generic", uname.version, uname.machine))
        old = type(uname)(("Linux", uname.nodename, "5.15.0-130-generic", uname.version, uname.machine))
        steps = []
        with patch.object(ROOT.os, "uname", lambda: new), \
                patch.object(ROOT.ctypes, "CDLL", side_effect=OSError("libseccomp.so.2: not found")), \
                patch.object(ROOT, "hold_root_runs", lambda: steps.append("hold")), \
                patch.object(ROOT, "arm_timer", lambda: steps.append("armed") or "armed"), \
                patch.object(ROOT, "run", lambda *a, **k: steps.append("ran") or (0, "")):
            self.put("/etc/ops-root/mode", "fix\n")
            for op, kw in (("exec", {}), ("script", {"data": b"id\n", "sha256": hashlib.sha256(b"id\n").hexdigest()})):
                with self.subTest(op=op):
                    args = ("ufw", "status") if op == "exec" else ()
                    self.assertIn("libseccomp", self.refusal(op, args, kw))
            self.assertEqual(steps, [])
            with patch.object(ROOT.os, "uname", lambda: old):
                ROOT.box_calls_known()
        if os.uname().sysname == "Linux":
            ROOT.box_calls_known()                  # this host: its libseccomp knows the calls that its kernel has

    def refusal(self, op, args, kw):
        with self.assertRaises(ROOT.Refused) as caught:
            (ROOT.do_exec({"args": list(args)}, None) if op == "exec" else
             ROOT.do_script({"args": [], "sha256": kw["sha256"]}, kw["data"]))
        return str(caught.exception)

    def test_ufw_state_puts_ufw_conf_back_through_a_name_that_nobody_made_first(self):
        """The old temporary name was fixed (ufw.conf.ops-root-<pid>): one made there first stopped the restore. And
        the mode is set on the open file, not by a path."""
        os.makedirs(self.tmp + "/etc/ufw")
        self.put(self.UFW_CONF, self.STOCK, 0o640)
        self.put(f"{self.UFW_CONF}.ops-root-{os.getpid()}", "planted\n")
        with self.assertRaises(ROOT.Failed):
            self.ufw_state("logging", "low", writes="LOGLEVEL=low\nid\n")
        self.assertEqual(self.get(self.UFW_CONF), self.STOCK)
        self.assertEqual(stat.S_IMODE(os.lstat(self.tmp + self.UFW_CONF).st_mode), 0o640)
        self.assertEqual(sorted(os.listdir(self.tmp + "/etc/ufw")), sorted(["ufw.conf", f"ufw.conf.ops-root-{os.getpid()}"]))


class BoxRound7(BoxRound6):
    """The seventh round (T-8659, T-8660, T-8669). The box could not change an owner any more, but it could move a
    folder that another account owns (an app's LogsDirectory, /var/log/redis) to nginx's name, or nginx's folder to the
    name of an app that has none yet, which systemd gives to the app at its start: the account then plants a link where
    nginx's root master opens its logs. And a fire held no host lock, so a queued exec could start a box while tar put
    files back. So /var/log is read-only in the box, with a line of its own for each entry that is root's own all the
    way down; and a fire waits for the host's lock, up to a bound, and no box starts while it runs."""

    def setUp(self):
        super().setUp()
        self.addCleanup(os.umask, os.umask(0o022))         # what this test makes, as root's umask makes it
        for folder in ("/var/log", "/var/log/nginx"):
            os.chmod(self.tmp + folder, 0o755)

    def var_log(self):
        """/var/log as a host has it: root's folders and files, an app's folder, a shared one, links and a pipe."""
        for folder in ("/var/log/apt", "/var/log/journal/0123", "/var/log/app", "/var/log/shared", "/var/log/deep/x/y",
                       "/var/log/private/dyn"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        for name in ("/var/log/dpkg.log", "/var/log/wtmp", "/var/log/nginx/access.log"):
            self.put(name, "")
        os.chmod(self.tmp + "/var/log/wtmp", 0o664)          # root:utmp 0664: its group writes it
        os.chmod(self.tmp + "/var/log/shared", 0o775)
        os.chmod(self.tmp + "/var/log/deep/x/y", 0o777)      # deep below a root folder: the box could move it up
        os.symlink("private/dyn", self.tmp + "/var/log/dyn")
        os.mkfifo(self.tmp + "/var/log/pipe")

    def lines(self, key):
        return sorted(p.split("=", 1)[1].lstrip("-") for p in self.props()
                      if p.startswith(key + "=") and "/var/log" in p)

    def test_of_var_log_the_box_writes_only_each_entry_that_is_root_s_own_all_the_way_down(self):
        self.var_log()
        app = self.tmp + "/var/log/app"
        with patch.object(ROOT, "ROOT_UID", os.geteuid()), \
                patch.object(ROOT, "root_own", lambda path, own=ROOT.root_own: own(path) and path != "/var/log/app"):
            written, kept = self.lines("ReadWritePaths"), self.lines("ReadOnlyPaths")
        self.assertTrue(os.path.isdir(app))
        self.assertEqual(written, ["/var/log/apt", "/var/log/dpkg.log", "/var/log/nginx", "/var/log/private"])
        self.assertEqual(kept, ["/var/log/app", "/var/log/deep", "/var/log/journal", "/var/log/shared",
                                "/var/log/wtmp"])               # the journal: round 8
        self.assertIn("ReadOnlyPaths=-/", self.props())     # so /var/log itself: no new name, no rename there

    def test_an_entry_of_another_account_or_with_a_default_acl_is_read_only_in_the_box(self):
        """Not root's (Tess's probe: this test's own user stands for the app's), a group's write, or a default ACL that
        passes another's write to what the box makes there, over its UMask."""
        os.makedirs(self.tmp + "/var/log/app")
        self.assertEqual(self.lines("ReadWritePaths"), [])
        self.assertEqual(self.lines("ReadOnlyPaths"), ["/var/log/app", "/var/log/journal", "/var/log/nginx"])
        with patch.object(ROOT, "ROOT_UID", os.geteuid()):
            self.assertEqual(self.lines("ReadWritePaths"), ["/var/log/app", "/var/log/nginx"])
            acl = (2).to_bytes(4, "little") + b"".join(
                tag.to_bytes(2, "little") + perm.to_bytes(2, "little") + uid.to_bytes(4, "little")
                for tag, perm, uid in ((0x01, 7, 0xFFFFFFFF), (0x02, 7, 65534), (0x04, 5, 0xFFFFFFFF),
                                       (0x10, 7, 0xFFFFFFFF), (0x20, 5, 0xFFFFFFFF)))
            try:
                os.setxattr(self.tmp + "/var/log/app", "system.posix_acl_default", acl)
            except (OSError, AttributeError) as e:
                self.skipTest(f"no POSIX ACL here: {e}")
            self.assertEqual(self.lines("ReadWritePaths"), ["/var/log/nginx"])
            self.assertEqual(self.lines("ReadOnlyPaths"), ["/var/log/app", "/var/log/journal"])

    def test_a_tree_too_big_to_read_is_read_only(self):
        for n in range(3):
            os.makedirs(self.tmp + f"/var/log/nginx/{n}")
        with patch.object(ROOT, "ROOT_UID", os.geteuid()):
            self.assertEqual(self.lines("ReadWritePaths"), ["/var/log/nginx"])
            with patch.object(ROOT, "BOX_TREE_MAX", 2):
                self.assertEqual((self.lines("ReadWritePaths"), self.lines("ReadOnlyPaths")),
                                 ([], ["/var/log/journal", "/var/log/nginx"]))

    def test_no_line_writes_var_log_itself_or_anything_but_its_direct_entries(self):
        """The class rule of round 7: a rename in a folder needs that folder written. The box writes no folder of
        BOX_ROOT_OWN itself, so each top-level entry stays where it is, and none is made."""
        self.var_log()
        self.assertEqual(ROOT.BOX_ROOT_OWN, ("/var/log/",))
        with patch.object(ROOT, "ROOT_UID", os.geteuid()):
            props = self.props()
        for folder in ROOT.BOX_ROOT_OWN:
            name = folder.rstrip("/")
            written = [p.split("=", 1)[1].lstrip("-") for p in props if p.startswith("ReadWritePaths=")]
            self.assertNotIn(name, written)
            for path in written:
                if path.startswith(folder):
                    with self.subTest(path=path):
                        self.assertEqual(os.path.dirname(path), name)

    def fire_with(self, restore, systemctl_answers=None):
        os.makedirs(self.tmp + ROOT.STATE + "/rollback", exist_ok=True)
        self.put(ROOT.STATE + "/rollback/snapshot.tar", "")
        steps = []

        def run(argv, **kw):
            steps.append(argv)
            if "is-active" in argv:
                return 0, (systemctl_answers or {}).get("is-active", "inactive\n")
            return 0, ""
        with patch.object(ROOT, "run", run), patch.object(ROOT, "look_away", lambda s: contextlib.nullcontext()), \
                patch.object(ROOT, "restore", lambda snapshot: restore(steps)):
            whole = ROOT.fire()
        return whole, steps

    def lock_free(self):
        with ROOT.lock_file(ROOT.LOCK_FILE) as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            fcntl.flock(lock, fcntl.LOCK_UN)
            return True

    def test_a_fire_holds_the_host_lock_and_stops_the_boxes_again_before_it_puts_files_back(self):
        seen = []
        whole, steps = self.fire_with(lambda steps: seen.append((self.lock_free(), list(steps))) or True)
        self.assertTrue(whole)
        (free, before), = seen
        self.assertFalse(free)                      # no queued form takes it while tar runs
        stops = [s for s in before if "stop" in s and "ops-root-exec-*.service" in s]
        self.assertEqual(len(stops), 2)             # before the lock, and under it: a box whose form went away
        self.assertTrue(self.lock_free())           # and it lets it go at its end
        self.assertFalse(os.path.lexists(self.tmp + ROOT.FIRING))

    def test_a_fire_waits_for_the_host_lock_no_longer_than_its_bound_and_boxes_are_refused_meanwhile(self):
        clock = [1000.0]
        refused = []

        def restore(steps):
            self.assertTrue(os.path.lexists(self.tmp + ROOT.FIRING))
            with patch.object(ROOT, "run", lambda argv, **kw: (0, "active\n") if "is-active" in argv else (0, "")):
                with self.assertRaises(ROOT.Refused) as caught:
                    ROOT.refuse_while_fire()
            refused.append(str(caught.exception))
            return True
        with ROOT.lock_file(ROOT.LOCK_FILE) as held, \
                patch.object(ROOT.time, "monotonic", lambda: clock[0]), \
                patch.object(ROOT.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            fcntl.flock(held, fcntl.LOCK_EX)        # a run, or apt, holds it past the bound
            whole, steps = self.fire_with(restore)
        self.assertTrue(whole)
        self.assertGreater(clock[0] - 1000.0, ROOT.FIRE_LOCK_WAIT)
        self.assertLess(clock[0] - 1000.0, ROOT.FIRE_LOCK_WAIT + 2)
        self.assertEqual(ROOT.FIRE_LOCK_WAIT, ROOT.BOX_SECONDS + 60)
        self.assertIn("rollback timer", refused[0])

    def test_with_the_rollback_running_exec_and_script_start_no_box_and_arm_nothing(self):
        self.put("/etc/ops-root/mode", "fix\n")
        self.put(ROOT.FIRING, "")
        steps = []

        def run(argv, **kw):
            steps.append(argv)
            return (0, "active\n") if "is-active" in argv else (0, "ok\n")
        with patch.object(ROOT, "run", run), patch.object(ROOT, "arm_timer", lambda: steps.append("armed") or "armed"):
            for op, kw in (("exec", {}), ("script", {"data": b"id\n", "sha256": hashlib.sha256(b"id\n").hexdigest()})):
                with self.subTest(op=op):
                    args = ("cp", "/tmp/r", "/etc/iptables/rules.v4") if op == "exec" else ()
                    self.assertIn("rollback timer", self.refusal(op, args, kw))
            self.assertFalse([s for s in steps if s == "armed" or "--property" in s], steps)
            self.assertEqual(self.send_run(), "armed\nok\n")       # a run is root outside the box: as before
        self.assertTrue(os.path.lexists(self.tmp + ROOT.FIRING))

    def send_run(self):
        return self.call("run", data=b"echo 1\n", sha256=hashlib.sha256(b"echo 1\n").hexdigest())

    def test_a_mark_that_no_fire_runs_for_goes_and_the_box_starts(self):
        self.put("/etc/ops-root/mode", "fix\n")
        self.put(ROOT.FIRING, "")
        ran = []
        with patch.object(ROOT, "run", lambda argv, **kw: ran.append(argv) or
                          ((3, "inactive\n") if "is-active" in argv else (0, "ok\n"))):
            self.assertEqual(self.call("exec", "cp", "/tmp/r", "/etc/iptables/rules.v4"), "ok\n")
        self.assertFalse(os.path.lexists(self.tmp + ROOT.FIRING))
        self.assertTrue([a for a in ran if "--property" in a])

    def test_at_boot_fires_under_its_own_lock_and_waits_for_none(self):
        with patch.object(ROOT, "countdown_lost", lambda: True), \
                patch.object(ROOT.time, "sleep", lambda s: self.fail("the boot's fire waited for its own lock")):
            seen = []
            with patch.object(ROOT, "fire_back", lambda: seen.append(self.lock_free()) or True):
                with patch.object(ROOT, "run", lambda argv, **kw: (0, "")), \
                        contextlib.redirect_stdout(io.StringIO()):
                    ROOT.at_boot()
        self.assertEqual(seen, [False])


class SshdFolder(HostCase):
    """/run/sshd is the RuntimeDirectory of the host's own ssh.service, and systemd removed it at each stop of that
    unit: an update of openssh-server stops it. Then the second sshd refused every new connection while its unit still
    said active, until a connection to port 22 started ssh.service again (measured on a temporary Ubuntu 24.04 server,
    14 November 2026). A drop-in keeps the folder: install.sh writes it, and each call of ops-root writes it again on a
    host that an older install left without it."""
    CALLS = "/etc/systemd/system/ops-sshd.service.d/ops-sshd-calls.conf"       # the paths themselves: a test of the
    OWED = "/run/ops-root.reload-owed"                                          # code before fails, with no error

    def setUp(self):
        super().setUp()
        self.reloads, self.seen, self.status = [], [], []

        def systemctl(*words, timeout=900):
            """A reload's words, and what systemd reads then: each drop-in's bytes at that moment and the wait."""
            self.reloads.append(words)
            self.seen.append(([self.text(path) for path in (ROOT.SSHD_FOLDER_KEEP, self.CALLS)], timeout))
            answer = self.status.pop(0) if self.status else 0
            if isinstance(answer, Exception):
                raise answer
            return answer, ""
        patcher = patch.object(ROOT, "systemctl", systemctl)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.marked, replace = [], ROOT.replace

        def marked_replace(path, data, mode_bits):
            """Whether the mark was there at each write: a call killed right after a write leaves it."""
            self.marked.append(self.owed())
            return replace(path, data, mode_bits)
        patcher = patch.object(ROOT, "replace", marked_replace)
        patcher.start()
        self.addCleanup(patcher.stop)

    def text(self, path):
        return self.get(path) if os.path.isfile(self.tmp + path) else None

    def settings(self, path):
        """The lines of a drop-in that are not comments, or None where it is not there."""
        text = self.text(path)
        return None if text is None else [line for line in text.splitlines() if not line.startswith("#")]

    def owed(self):
        return os.path.exists(self.tmp + self.OWED)

    def test_the_paths_are_the_ones_of_ops_root(self):
        self.assertEqual((ROOT.SSHD_CALLS_KEEP, ROOT.RELOAD_OWED), (self.CALLS, self.OWED))

    def help(self):
        req = base64.b64encode(json.dumps({"v": 1, "op": "help", "args": []}).encode()).decode()
        with contextlib.redirect_stdout(io.StringIO()) as out, patch("sys.stdin", None):
            self.assertEqual(ROOT.main(["ops-root", req]), 0)
        self.assertTrue(out.getvalue().startswith("ops-root "), out.getvalue())

    def unit(self, path="/usr/lib/systemd/system/ssh.service", to=None):
        os.makedirs(os.path.dirname(self.tmp + path), exist_ok=True)
        if to:
            os.symlink(to, self.tmp + path)
        else:
            self.put(path, "[Service]\nRuntimeDirectory=sshd\n")

    def test_a_host_with_ssh_service_gets_the_drop_in_at_its_first_call_and_only_then(self):
        self.unit()
        self.help()
        self.assertEqual(self.get(ROOT.SSHD_FOLDER_KEEP), ROOT.SSHD_FOLDER_TEXT)
        self.assertEqual(os.stat(self.tmp + ROOT.SSHD_FOLDER_KEEP).st_mode & 0o777, 0o644)
        self.assertEqual(self.reloads, [("daemon-reload",)])
        self.assertEqual([read for read, _ in self.seen], [[ROOT.SSHD_FOLDER_TEXT, None]])     # read after the write
        self.assertEqual(self.marked, [True])
        self.assertFalse(self.owed())
        self.help()
        self.assertEqual(self.reloads, [("daemon-reload",)])         # the same bytes: no write, no reload

    def test_the_drop_in_keeps_the_folder_at_a_stop(self):
        """The one setting that keeps /run/sshd: the comments aside, nothing else."""
        self.unit()
        self.help()
        self.assertEqual(self.settings(ROOT.SSHD_FOLDER_KEEP), ["[Service]", "RuntimeDirectoryPreserve=yes"])

    def test_a_reload_that_failed_or_gave_no_answer_is_made_again_by_the_next_call(self):
        """A reload that failed left the drop-in with the door's bytes and systemd without it, so no later call wrote
        it or read the units again, and a stop of ssh.service took the folder away (the session "Find why Add server
        left SSH password login on", Ubuntu 24.04 and 26.04, 14 November 2026). The mark stays until a reload ends
        well: here one that failed (1), one that gave no answer in RELOAD_SECONDS (124) and one that the system did not
        start, and no call stops for them."""
        self.unit()
        self.status = [1, 124, OSError(12, "Cannot allocate memory")]
        self.help()
        self.assertEqual(self.get(ROOT.SSHD_FOLDER_KEEP), ROOT.SSHD_FOLDER_TEXT)
        self.assertTrue(self.owed())
        self.help()
        self.assertTrue(self.owed())
        self.help()
        self.assertTrue(self.owed())
        self.help()
        self.assertFalse(self.owed())
        self.help()
        self.assertEqual(self.reloads, [("daemon-reload",)] * 4)
        self.assertEqual({timeout for _, timeout in self.seen}, {ROOT.RELOAD_SECONDS})
        self.assertLess(ROOT.RELOAD_SECONDS, 60)

    def test_a_call_that_was_killed_before_its_reload_leaves_it_to_the_next_call(self):
        """The mark comes before the first write: a call that ended after the write and before the reload, or before
        the write, leaves the mark, and the next call writes what is missing and reads the units again."""
        self.unit()
        os.makedirs(os.path.dirname(self.tmp + ROOT.SSHD_FOLDER_KEEP))
        self.put(ROOT.SSHD_FOLDER_KEEP, ROOT.SSHD_FOLDER_TEXT)
        self.put(self.OWED, "")
        self.help()
        self.assertEqual(self.reloads, [("daemon-reload",)])
        self.assertFalse(self.owed())
        os.remove(self.tmp + ROOT.SSHD_FOLDER_KEEP)
        self.put(self.OWED, "")
        self.help()
        self.assertEqual(self.seen[-1][0][0], ROOT.SSHD_FOLDER_TEXT)
        self.assertEqual(self.reloads, [("daemon-reload",)] * 2)
        self.assertFalse(self.owed())

    def test_a_masked_ssh_service_gets_it_too_and_other_bytes_are_written_again(self):
        """A host where install.sh put OpenSSH in with its own units masked: the drop-in keeps the folder if a person
        unmasks them later. Other bytes in its place are the door's no more."""
        self.unit("/etc/systemd/system/ssh.service", to="/dev/null")
        self.help()
        self.assertEqual(self.get(ROOT.SSHD_FOLDER_KEEP), ROOT.SSHD_FOLDER_TEXT)
        self.put(ROOT.SSHD_FOLDER_KEEP, "[Service]\nRuntimeDirectoryPreserve=no\n")
        self.help()
        self.assertEqual(self.get(ROOT.SSHD_FOLDER_KEEP), ROOT.SSHD_FOLDER_TEXT)
        self.assertEqual(self.reloads, [("daemon-reload",)] * 2)

    def test_a_host_with_no_ssh_service_gets_nothing(self):
        self.help()
        self.assertFalse(os.path.exists(self.tmp + os.path.dirname(ROOT.SSHD_FOLDER_KEEP)))
        self.assertEqual(self.reloads, [])

    def test_a_drop_in_that_cannot_be_written_stops_no_call(self):
        self.unit()
        os.makedirs(self.tmp + "/etc/systemd/system")
        self.put("/etc/systemd/system/ssh.service.d", "a file where the folder goes\n")
        self.help()
        self.help()
        self.assertEqual(self.reloads, [])          # nothing written, nothing to read: no reload at any call
        self.assertFalse(self.owed())

    def test_no_file_install_and_no_exec_command_writes_the_drop_in(self):
        """PROTECTED: a file install refuses the path, and an exec command's box sees it read-only."""
        self.assertIn(ROOT.SSHD_FOLDER_KEEP, ROOT.PROTECTED)
        self.assertTrue(ROOT.protected(ROOT.SSHD_FOLDER_KEEP))
        self.assertFalse(ROOT.protected("/etc/systemd/system/ssh.service.d/other.conf"))

    def test_no_file_install_writes_an_agent_runtime_s_system_settings(self):
        """An agent runtime's system folder undoes every lock of its sessions on the host (Claude Code's managed
        settings, Codex's, Gemini CLI's, Grok Build's and OpenCode's system configuration): a file install refuses
        each path in it, and the folder itself."""
        for path in ("/etc/claude-code/managed-settings.json", "/etc/claude-code/managed-mcp.json",
                     "/etc/codex/managed_config.toml", "/etc/gemini-cli/settings.json", "/etc/opencode/opencode.json",
                     "/etc/opencode/opencode.jsonc", "/etc/opencode", "/etc/grok/managed_config.toml",
                     "/etc/grok/requirements.toml"):
            with self.subTest(path=path):
                self.assertTrue(ROOT.protected(path))
        for path in ("/etc/opencode-notes", "/etc/codexes/a", "/etc/claude-codex/a", "/etc/grokked/a"):
            with self.subTest(path=path):
                self.assertFalse(ROOT.protected(path))

    def test_a_box_makes_each_absent_runtime_folder_so_that_its_read_only_line_holds(self):
        """systemd skips a ReadOnlyPaths line whose folder is not there, so a box could make /etc/codex and write its
        settings. Each box first makes every absent runtime folder as root's own; a folder that is a link stops the
        box; and a file install under where a linked folder leads is refused too."""
        os.makedirs(self.tmp + "/etc", exist_ok=True)
        for folder in ROOT.RUNTIME_ETC:
            self.assertFalse(os.path.exists(self.tmp + folder.rstrip("/")))
        ROOT.hold_runtime_folders()
        argv = ROOT.box("ops-root-exec-1")
        for folder in ROOT.RUNTIME_ETC:
            with self.subTest(folder=folder):
                self.assertTrue(os.path.isdir(self.tmp + folder.rstrip("/")))
                self.assertFalse(os.path.islink(self.tmp + folder.rstrip("/")))
                self.assertIn("ReadOnlyPaths=-" + folder.rstrip("/"), argv)
        os.rmdir(self.tmp + "/etc/codex")
        os.makedirs(self.tmp + "/tmp/x", exist_ok=True)
        os.symlink(self.tmp + "/tmp/x", self.tmp + "/etc/codex")
        self.assertTrue(ROOT.protected("/tmp/x/managed_config.toml"))
        with self.assertRaisesRegex(ROOT.Refused, "is a link"):
            ROOT.hold_runtime_folders()
        os.remove(self.tmp + "/etc/codex")
        os.mkdir(self.tmp + "/etc/codex")
        for mode in (0o775, 0o757):         # group write alone, and others' write alone
            with self.subTest(mode=oct(mode)):
                os.chmod(self.tmp + "/etc/codex", mode)
                with self.assertRaisesRegex(ROOT.Refused, f"has mode {mode:04o}.*the run form"):
                    ROOT.hold_runtime_folders()
        os.chmod(self.tmp + "/etc/codex", 0o755)
        ROOT.hold_runtime_folders()
        with patch.object(ROOT.os, "geteuid", lambda: os.getuid() + 1):     # another account's folder
            with self.assertRaisesRegex(ROOT.Refused, "belongs to uid .*the run form"):
                ROOT.hold_runtime_folders()

    def test_a_hardened_umask_still_makes_the_runtime_folders_0755(self):
        """A hardened sudo's umask (027 or 077) would make folders that a runtime running as a normal user cannot read:
        the hold makes each one 0755 whatever the caller's umask is."""
        os.makedirs(self.tmp + "/etc", exist_ok=True)
        old = os.umask(0o077)
        try:
            ROOT.hold_runtime_folders()
        finally:
            os.umask(old)
        for folder in ROOT.RUNTIME_ETC:
            with self.subTest(folder=folder):
                self.assertEqual(stat.S_IMODE(os.stat(self.tmp + folder.rstrip("/")).st_mode), 0o755)


class SshdCalls(SshdFolder):
    """needrestart restarts the second sshd after each update of openssh-server or of a library that sshd uses (an
    unattended upgrade of libc6 on 9 of 11 door servers on 14 November 2026), and under systemd's default
    KillMode=control-group that restart ended every open call of the door (the session "Find why Add server left SSH
    password login on", Ubuntu 24.04 and 26.04). A drop-in stops only the listener, as ssh.service has it: install.sh
    writes it, and each call of ops-root writes it again on a host that an older install left without it."""

    def test_a_host_with_the_second_sshd_gets_the_drop_in_at_its_first_call_and_only_then(self):
        """It ends only the listener: the comments aside, nothing else."""
        self.unit("/etc/systemd/system/ops-sshd.service")
        self.help()
        self.assertEqual(self.settings(self.CALLS), ["[Service]", "KillMode=process"])
        self.assertEqual(self.get(self.CALLS), ROOT.SSHD_CALLS_TEXT)
        self.assertEqual(os.stat(self.tmp + self.CALLS).st_mode & 0o777, 0o644)
        self.assertEqual([read for read, _ in self.seen], [[None, ROOT.SSHD_CALLS_TEXT]])
        self.put(self.CALLS, "[Service]\nKillMode=control-group\n")
        self.help()
        self.help()
        self.assertEqual(self.get(self.CALLS), ROOT.SSHD_CALLS_TEXT)
        self.assertEqual(self.reloads, [("daemon-reload",)] * 2)

    def test_both_drop_ins_of_an_older_install_come_with_one_reload(self):
        self.unit()
        self.unit("/etc/systemd/system/ops-sshd.service")
        self.help()
        self.assertEqual([[text is not None for text in read] for read, _ in self.seen], [[True, True]])
        self.assertEqual(self.seen[0][0], [ROOT.SSHD_FOLDER_TEXT, ROOT.SSHD_CALLS_TEXT])
        self.help()
        self.assertEqual(len(self.reloads), 1)

    def test_no_file_install_and_no_exec_command_writes_this_drop_in(self):
        self.assertTrue(ROOT.protected(self.CALLS))
        self.assertTrue(ROOT.protected("/etc/systemd/system/ops-sshd.service.d/other.conf"))


class SelfUpdate(HostCase):
    """A new ops-root only from a release that the release key signed, and never an older one."""

    def setUp(self):
        super().setUp()
        self.put("/etc/ops-root/release-key.pub",
                 "# test\n" + base64.b64encode(releases.public_key(SEED)).decode() + "\n")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo + "/host")
        git("init", "-q", self.repo)

    def release(self, version_line, extra="", seed=SEED, hold=False):
        """A commit with host/ops-root of that VERSION, a manifest of it signed with the test key, and the bundle the
        door sends: the commit, the root tree and host/'s tree as raw git objects, the files, and the commits below
        the revision as its history."""
        text = ROOT.__loader__.get_data(ROOT.__file__).decode()
        self.assertIn(f"\nVERSION = {ROOT.VERSION} ", text)
        text = text.replace(f"VERSION = {ROOT.VERSION} ", version_line + " ", 1) + extra
        for name, body in (("ops-root", text), ("ops-read", "#!/bin/sh\n"), ("inventory", "#!/bin/sh\n")):
            with open(f"{self.repo}/host/{name}", "w") as f:
                f.write(body)
        with open(f"{self.repo}/README", "w") as f:
            f.write("x\n")
        git("add", "-A", cwd=self.repo)
        git("commit", "-q", "-m", "release", cwd=self.repo)
        revision = git("rev-parse", "HEAD", cwd=self.repo).decode().strip()
        manifest = {"revision": revision, "version": "2026.11.200", "notes": None, "minimum": None, "hold": hold}
        manifest["signature"] = base64.b64encode(releases.sign(seed, releases.signed_text(manifest))).decode()

        def raw(kind, name):
            return base64.b64encode(git("cat-file", kind, name, cwd=self.repo)).decode()
        bundle = {"manifest": manifest, "commit": raw("commit", revision), "root": raw("tree", f"{revision}^{{tree}}"),
                  "host": raw("tree", f"{revision}:host"),
                  "files": {n: base64.b64encode(git("cat-file", "blob", f"{revision}:host/{n}", cwd=self.repo))
                            .decode() for n in ("ops-root", "ops-read", "inventory")},
                  "history": [raw("commit", c) for c in
                              git("rev-list", "--skip=1", revision, cwd=self.repo).decode().split()]}
        return bundle, text

    def update(self, bundle):
        return self.call("self-update", data=json.dumps(bundle).encode())

    NEWER = f"VERSION = {ROOT.VERSION + 1}"       # the next version of this file, and its words
    TAKEN = f"ops-root {ROOT.VERSION + 1} from release 2026.11.200"

    def test_a_signed_release_replaces_ops_root_and_its_helpers(self):
        bundle, text = self.release(self.NEWER)
        self.assertEqual(self.call("help").split("\n")[0], f"ops-root {ROOT.VERSION}, mode rule-only, release none")
        self.assertEqual(self.update(bundle), self.TAKEN)
        self.assertEqual(self.get("/usr/local/sbin/ops-root"), text)
        self.assertEqual(self.call("help").split("\n")[0],          # the door reads which release the host runs
                         f"ops-root {ROOT.VERSION}, mode rule-only, release {bundle['manifest']['revision']}")
        self.assertEqual(self.get("/usr/local/lib/ops-root/ops-read"), "#!/bin/sh\n")
        self.assertEqual(self.get("/etc/ops-root/release"), bundle["manifest"]["revision"] + "\n")
        self.assertEqual(os.stat(self.tmp + "/usr/local/sbin/ops-root").st_mode & 0o777, 0o755)

    def test_a_release_that_an_early_key_signed_replaces_it_too(self):
        """PRODUCT.md 4.3 "Two tracks": a fleet that takes releases early runs one that an early key signed, and
        early-key.pub holds two key lines since step 7a of the move to the release server: the Mac's, then the
        server's. Bug: ops-root reads only the first key line of its copy, and refuses each release that only the
        release server signs, from the cut-over on."""
        mac, server = bytes(range(100, 132)), bytes(range(140, 172))
        self.put("/etc/ops-root/early-key.pub", "# the Mac's early key, then the release server's\n" + "".join(
            base64.b64encode(releases.public_key(seed)).decode() + "\n" for seed in (mac, server)))
        bundle, _ = self.release(self.NEWER, seed=server)
        self.assertEqual(self.update(bundle), self.TAKEN)

    def test_a_release_that_this_host_s_openssl_refuses_is_refused(self):
        """The owner's "OpenSSL as a second check" (20 November 2026), as releases.py checks a release: a fault of
        ops-root's own Ed25519 that takes a changed signature puts no forged ops-root in root's place on a host that
        has OpenSSL, and a good release is still taken."""
        program = next((p for p in ROOT.OPENSSL_PLACES if re.match(r"OpenSSL [3-9]\.", subprocess.run(
            [p, "version"], capture_output=True, text=True).stdout if os.access(p, os.X_OK) else "")), None)
        if program is None:
            self.skipTest("this machine has no OpenSSL 3 or later")
        bundle, text = self.release(self.NEWER)
        signature = base64.b64decode(bundle["manifest"]["signature"])
        forged = dict(bundle, manifest=dict(bundle["manifest"], signature=base64.b64encode(
            bytes([signature[0] ^ 1]) + signature[1:]).decode()))
        with patch.object(ROOT, "verify_signature", lambda *_: True):
            with self.assertRaisesRegex(ROOT.Refused, "this host's OpenSSL refuses the signature"):
                self.update(forged)
            self.assertFalse(os.path.exists(self.tmp + "/usr/local/sbin/ops-root"))
        self.assertEqual(self.update(bundle), self.TAKEN)

    def test_a_host_with_no_working_openssl_checks_a_release_as_before(self):
        """With no OpenSSL that passes the probe, ops-root's own Ed25519 decides alone, so no host is locked out of
        its updates for want of OpenSSL."""
        bundle, _ = self.release(self.NEWER)
        with patch.object(ROOT, "OPENSSL_PLACES", ()), patch.object(ROOT, "_openssl", []):
            self.assertEqual(self.update(bundle), self.TAKEN)

    def test_openssl_runs_with_ops_root_s_own_environment(self):
        """The OpenSSL block starts its program with no env= of its own (releases.py's code, word for word), so
        ops-root gives it its fixed ENV, where root's environment could name an OpenSSL configuration or modules of
        somebody else's, and gives the process its own back after."""
        bundle, _ = self.release(self.NEWER)
        seen = []
        with patch.dict(os.environ, {"OPENSSL_CONF": "/nowhere/openssl.cnf"}), \
                patch.object(ROOT, "openssl_agrees", lambda *_: seen.append(dict(os.environ)) or True):
            self.assertEqual(self.update(bundle), self.TAKEN)
            self.assertEqual(os.environ.get("OPENSSL_CONF"), "/nowhere/openssl.cnf")
        self.assertEqual(seen, [ROOT.ENV])

    def test_ops_root_asks_openssl_with_the_same_code_as_releases_py(self):
        """ops-root stands alone, so it holds its own copy of releases.py's second check of a release; a fix of one
        copy that misses the other would check a host's root code otherwise than a hub's release."""
        def block(text):
            start = text.index("OPENSSL_PLACES = (")
            end = text.index("\n\n\n", text.index("def openssl_agrees("))
            return text[start:end]
        with open(releases.__file__) as f:
            ours = block(f.read())
        self.assertEqual(block(ROOT.__loader__.get_data(ROOT.__file__).decode()), ours)

    def test_an_older_ops_root_is_refused(self):
        bundle, _ = self.release(f"VERSION = {ROOT.VERSION - 1}")
        with self.assertRaisesRegex(ROOT.Refused, f"older than {ROOT.VERSION}: never an older one"):
            self.update(bundle)
        self.assertFalse(os.path.exists(self.tmp + "/usr/local/sbin/ops-root"))

    def test_a_held_release_and_one_before_the_floor_are_refused_whatever_their_version(self):
        """What the door's own take refuses (door.take): a held release, and one that does not descend from the
        release that this ops-root came from. Its history shows the way down; a way that it does not show is none."""
        first, _ = self.release(self.NEWER)
        self.update(first)
        self.release(self.NEWER, extra="# between\n")
        later, text = self.release(self.NEWER, extra="# later\n")
        with self.assertRaisesRegex(ROOT.Refused, "does not descend from"):
            self.update(dict(later, history=[]))
        self.assertEqual(self.update(later), self.TAKEN)
        with self.assertRaisesRegex(ROOT.Refused, f"does not descend from {later['manifest']['revision']}, the "
                                                  "release this ops-root came from: never an older one"):
            self.update(first)
        held, _ = self.release(f"VERSION = {ROOT.VERSION + 2}", extra="# held\n", hold=True)
        with self.assertRaisesRegex(ROOT.Refused, "release 2026.11.200 is held"):
            self.update(held)
        self.assertEqual(self.get("/usr/local/sbin/ops-root"), text)
        self.assertEqual(self.get("/etc/ops-root/release"), later["manifest"]["revision"] + "\n")

    def test_a_forged_file_a_forged_tree_and_a_foreign_signature_are_refused(self):
        bundle, _ = self.release(self.NEWER)
        forged = json.loads(json.dumps(bundle))
        forged["files"]["ops-root"] = base64.b64encode(b"#!/bin/sh\nVERSION = 9\nid\n").decode()
        with self.assertRaisesRegex(ROOT.Refused, "host/ops-root is not the signed revision's"):
            self.update(forged)
        forged = json.loads(json.dumps(bundle))
        forged["host"] = forged["root"]
        with self.assertRaisesRegex(ROOT.Refused, "host/ is not"):
            self.update(forged)
        forged = json.loads(json.dumps(bundle))
        forged["manifest"]["signature"] = base64.b64encode(
            releases.sign(bytes(32), releases.signed_text(forged["manifest"]))).decode()
        with self.assertRaisesRegex(ROOT.Refused, "no release key of this host signed"):
            self.update(forged)
        forged = json.loads(json.dumps(bundle))
        forged["manifest"]["version"] = "2026.12.1"         # the signature covers the version
        with self.assertRaisesRegex(ROOT.Refused, "no release key"):
            self.update(forged)
        self.assertFalse(os.path.exists(self.tmp + "/usr/local/sbin/ops-root"))

    def test_the_door_never_sends_it_for_an_agent(self):
        d = door_targets.decide({"agents": {"a-1": {"address": "100.64.0.1", "servers": {"h": "fix"}}},
                                 "hosts": {"h": {"mode": "fix", "business": "b"}}}, "a-1", "h", "self-update", [])
        self.assertEqual((d.kind, d.why), ("refused", "self-update is the door's own form"))


class ReadCase(HostCase):
    """ops-read: the forced command of the second sshd."""

    def run_read(self, req, ran=None, program=None):
        env = {"SSH_ORIGINAL_COMMAND": base64.b64encode(json.dumps(req).encode()).decode() if req is not None else ""}
        calls = ran if ran is not None else []

        def fake(argv, **kw):
            calls.append((argv, kw.get("env")))
            if program:
                return program(argv, **kw)
            return subprocess.CompletedProcess(argv, 0, b"read\n", b"")
        with patch.dict(os.environ, env, clear=False), patch.object(READ.subprocess, "run", fake), \
                patch.object(READ, "ROOT", self.tmp), contextlib.redirect_stdout(io.StringIO()) as out:
            code = READ.main()
        return code, out.getvalue(), calls


class Reader(ReadCase):
    def test_a_login_with_no_request_gets_nothing(self):
        code, out, calls = self.run_read(None)
        self.assertEqual((code, calls), (3, []))
        self.assertIn("the door's requests only", out)
        with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "bash -i"}):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(READ.main(), 3)

    def test_a_read_runs_here_with_a_fixed_argv_and_no_pager(self):
        code, out, calls = self.run_read({"v": 1, "op": "journal", "args": ["unit=nginx", "lines=50"]})
        self.assertEqual((code, out), (0, "read\n"))
        self.assertEqual(calls[0][0], ["journalctl", "--no-pager", "-o", "short-iso", "-n", "50", "-u", "nginx"])
        self.assertEqual(calls[0][1]["PAGER"], "cat")

    def test_service_states_use_only_stdout_and_accept_inactive_disabled_and_missing(self):
        for op, status, state in (("active", 0, "active"), ("active", 3, "inactive"), ("active", 3, "failed"),
                                  ("active", 4, "unknown"), ("enabled", 0, "enabled"), ("enabled", 0, "static"),
                                  ("enabled", 1, "disabled"), ("enabled", 1, "masked"), ("enabled", 4, "not-found")):
            unit = "getty@.service" if op == "enabled" else "getty@tty1.service"

            def systemctl(argv, **kw):
                self.assertEqual((kw["stdout"], kw["stderr"]), (subprocess.PIPE, subprocess.PIPE))
                return subprocess.CompletedProcess(argv, status, (state + "\n").encode(), b"init.d note\n")

            with self.subTest(op=op, state=state):
                code, out, calls = self.run_read({"v": 1, "op": op, "args": [unit]}, program=systemctl)
                self.assertEqual((code, out), (0, f"init.d note\n{state}\n"))
                self.assertEqual(calls, [(["systemctl", "is-" + op, "--", unit], READ.ENV)])

    def test_a_note_on_stderr_cannot_supply_a_missing_state_or_hide_a_failure(self):
        for op, status, text in (("active", 1, b"active"), ("active", 3, b""), ("active", 4, b"error"),
                                 ("enabled", 3, b"disabled"), ("enabled", 1, b""), ("enabled", 1, b"unknown"),
                                 ("enabled", 4, b"not-found\nenabled")):
            def systemctl(argv, **kw):
                return subprocess.CompletedProcess(argv, status, text, b"disabled\n")
            code, out, _ = self.run_read({"v": 1, "op": op, "args": ["example"]}, program=systemctl)
            self.assertEqual((code, out), (1, f"{op} failed: systemctl gave no usable state\n"))

    def test_service_reads_refuse_bad_units_job_ids_and_wrong_argument_counts_before_execution(self):
        for op in ("active", "enabled", "show"):
            tail = ["Id"] if op == "show" else []
            units = ("1234", "", "--all", "/etc/passwd", "app*", "a..b", "two units", "app\nother")
            for args in [[], ["app", *tail, "extra"]] + [[u, *tail] for u in units]:
                with self.subTest(op=op, args=args):
                    code, _, calls = self.run_read({"v": 1, "op": op, "args": args})
                    self.assertEqual((code, calls), (3, []))
        code, _, calls = self.run_read({"v": 1, "op": "show", "args": ["app"]})
        self.assertEqual((code, calls), (3, []))

    def test_the_door_checks_for_a_show_instance_but_accepts_enabled_templates_only_on_managed_hosts(self):
        access = {"agents": {"ops-one": {"servers": {"web-1": "read"}}}, "hosts": {"web-1": {"business": "shop"}}}
        for unit in ("getty@.service", "example@.timer", "example@"):
            args = [unit, "Id"]
            d = door_targets.decide(access, "ops-one", "web-1", "show", args)
            self.assertEqual(d.kind, "refused")
            self.assertIn("unit instance", d.why)
            code, out, calls = self.run_read({"v": 1, "op": "show", "args": args})
            self.assertEqual((code, out, calls), (3, f"refused: {d.why}\n", []))
        for op, args in (("enabled", ["getty@.service"]), ("show", ["getty@tty1.service", "Id"]),
                         ("active", ["1234.service"]), ("blame", [])):
            d = door_targets.decide(access, "ops-one", "web-1", op, args)
            self.assertEqual((d.kind, d.write), ("read", False))
            self.assertNotIn(op, door_targets.DOOR_SELF_READS)
        self.assertNotIn("unit-file", READ.READS)

    def test_blame_takes_no_arguments(self):
        code, out, calls = self.run_read({"v": 1, "op": "blame"})
        self.assertEqual((code, out, calls), (0, "read\n", [(["systemd-analyze", "blame", "--no-pager"], READ.ENV)]))
        code, _, calls = self.run_read({"v": 1, "op": "blame", "args": ["--user"]})
        self.assertEqual((code, calls), (3, []))

    def test_show_allows_exactly_the_properties_in_the_security_document(self):
        with open(os.path.join(leftovers.ROOT, "SECURITY.md")) as f:
            paragraph = f.read().split("**What `health` and the fixed reads show.**", 1)[1].split("\n\n", 1)[0]
        documented = paragraph.split("It accepts only ", 1)[1].split(".", 1)[0]
        self.assertCountEqual(re.findall(r"`([A-Za-z]+)`", documented), READ.SHOWN)
        self.assertEqual((READ.PROPERTIES_MAX, len(READ.SHOWN)), (15, 15))
        self.assertIn("always refuses `Description`", paragraph)

    def test_show_rejects_all_other_properties_and_invalid_lists_before_reading_any_value(self):
        for props in ("Description", "Id,Environment", "SetCredential", "LoadCredential", "ExecStartPre", "ExecMainPID",
                      "Options", "StandardInputData", "id", "ID", "MainPID2", "Active_State", "Id,Id", "Id,",
                      " Id", "Id=abc", "Id,,Result", "", ",".join(READ.SHOWN) + ",Id"):
            with self.subTest(props=props):
                code, _, calls = self.run_read({"v": 1, "op": "show", "args": ["app", props]})
                self.assertEqual((code, calls), (3, []))

    def show(self, **values):
        def systemctl(argv, **kw):
            prop = argv[3].removeprefix("--property=")
            self.assertEqual(argv, ["systemctl", "show", "--no-pager", "--property=" + prop,
                                    *(["--value"] if "--value" in argv else []), "--", "app"])
            records = values[prop]
            if isinstance(records, str):
                records = [records]
            prefix = "" if "--value" in argv else prop + "="
            data = "".join(prefix + s + "\n" for s in records)
            return subprocess.CompletedProcess(argv, 0, data.encode(), b"private diagnostic\n")
        code, out, calls = self.run_read({"v": 1, "op": "show", "args": ["app", ",".join(values)]}, program=systemctl)
        self.assertEqual(code, 0, out)
        self.assertEqual([argv[3] for argv, _ in calls if "--value" in argv], ["--property=" + p for p in values])
        return out

    def test_show_reads_all_fifteen_in_order_and_prints_only_file_and_program_paths(self):
        values = dict(Id="app.service", LoadState="loaded", ActiveState="active", SubState="running",
                      UnitFileState="enabled", Result="success", MainPID="1234", NRestarts="0",
                      ActiveEnterTimestamp="today", ExecMainStartTimestamp="today", StateChangeTimestamp="today",
                      FragmentPath="/etc/example.service", DropInPaths="/etc/example.d/a.conf")
        self.put("/etc/app env", "PASSWORD=secret\n")
        out = self.show(**values, EnvironmentFiles=["-/etc/app env (ignore_errors=yes)", "/etc/b (ignore_errors=no)"],
                        ExecStart=["{ path=/opt/app dir/start ; argv[]=/opt/app dir/start --key secret ; }",
                                   "{ path=systemd-tmpfiles ; argv[]=systemd-tmpfiles --create ; }"])
        self.assertEqual(out, "".join(f"{p}={v}\n" for p, v in values.items()) +
                         "EnvironmentFiles=/etc/app env /etc/b\nExecStart=/opt/app dir/start systemd-tmpfiles\n")

    def test_show_hides_arguments_and_invalid_paths_even_if_an_argument_looks_like_another_record(self):
        for entry, path in (("grub-common --key=secret", "grub-common"), ("/bin/app secret", "/bin/app"),
                            ('"/opt/my app" secret', "/opt/my app"), ("app/secret", "-"), ("", "-"),
                            ("{ path=app/secret ; argv[]=secret ; }", "-"), ("{ path= ; argv[]=secret ; }", "-"),
                            ("{ path=/bin/app ; argv[]=app secret\nId=fake\n/secret\u2028fake\x1b }", "/bin/app"),
                            ("{ path=app ; argv[]=app }\n{ path=/secret ; argv[]=fake ; }", "app")):
            with self.subTest(entry=entry):
                self.assertEqual(self.show(ExecStart=entry), f"ExecStart={path}\n")
        for entry in ("env/file", "KEY=secret", "/etc/env KEY=secret", "/etc/env\tsecret", ""):
            self.assertEqual(self.show(EnvironmentFiles=entry), "EnvironmentFiles=-\n")
        self.assertEqual(self.show(FragmentPath="/a\nId=fake\u2028b\u2029c\x1b\rd"), "FragmentPath=/a Id=fake b c  d\n")

    def test_show_never_prints_systemctl_errors_or_partial_values_on_failure(self):
        def systemctl(argv, **kw):
            return subprocess.CompletedProcess(argv, 1, b"secret", b"secret")
        code, out, _ = self.run_read({"v": 1, "op": "show", "args": ["app", "ExecStart"]}, program=systemctl)
        self.assertEqual((code, out), (1, "show failed: no usable answer from systemctl\n"))

    def journal(self, pattern, entries, *args, after="", seconds=10):
        """Only journalctl is a stand-in. The login, the pipes, the matcher process and its limits are real."""
        self.put("/entries", entries)
        self.put("/journalctl", f"""#!/bin/sh
printf '%s\\n' "$@" > "{self.tmp}/argv"
/bin/cat "{self.tmp}/entries"
{after}
""", 0o755)
        with patch.dict(READ.ENV, PATH=self.tmp), patch.object(READ, "READ_SECONDS", seconds):
            code, out, calls = self.run_read({"v": 1, "op": "journal", "args": ["grep=" + pattern, *args]})
        self.assertEqual(calls, [])         # no sudo or ordinary unfiltered read
        return code, out

    def test_journal_grep_counts_only_matches_and_keeps_all_the_other_filters(self):
        entries = "web ok\nweb status=503\nweb ok\nweb STATUS=404\nweb status=503 older\n"
        got = self.journal(r"(?i)status=(404|503)", entries, "unit=nginx", "priority=err", "lines=2",
                           "since=-2h", "until=now")
        self.assertEqual(got, (0, "web status=503\nweb STATUS=404\n"))
        self.assertEqual(self.get("/argv").splitlines(), ["--no-pager", "-o", "short-iso", "--reverse", "--quiet",
                                                         "-u", "nginx", "--since", "-2h", "--until", "now", "-p", "err"])
        self.assertEqual(self.journal("--file=/etc/example", "--file=/etc/example\n"), (0, "--file=/etc/example\n"))
        self.assertNotIn("--file", self.get("/argv"))

    def test_journal_grep_matches_only_the_text_that_it_prints(self):
        entries = ("web \x1b[31merr\x1b[0mor\t42\n"
                   "web \x1b]8;;https://hidden.invalid\x1b\\café\x1b]8;;\x1b\\\n"
                   "web \x1b]0;hidden\x07ok\u202emessage\n"
                   "web \x1bPhidden\x1b\\visible\n"
                   "web \x9dhidden\x9cend\n"
                   "web tail\x1b]hidden\n")
        self.assertEqual(self.journal(r"^(web (error 42|caf.|ok message|visible|end|tail))$", entries),
                         (0, "web error 42\nweb café\nweb ok message\nweb visible\nweb end\nweb tail\n"))
        self.assertEqual(self.journal("31m|hidden", entries), (0, "no entries match\n"))
        self.assertEqual(self.journal("something", ""), (0, "no entries match\n"))

    def test_journal_grep_uses_pcre2_when_installed(self):
        if READ.pcre_library() is None:
            self.skipTest("this machine has no PCRE2")
        # Neither the reset of the match start nor the Unicode property exists in Python's re.
        self.assertEqual(self.journal(r"^web \K\p{L}+$", "web 503\nweb café\n"), (0, "web café\n"))

    def test_journal_grep_without_pcre2_also_runs_in_a_limited_process(self):
        self.put("/without-pcre", f"""import ctypes, runpy
def missing(name):
    raise OSError()
ctypes.CDLL = missing
runpy.run_path({READ.__file__!r}, run_name="__main__")
""")
        with patch.object(READ, "__file__", self.tmp + "/without-pcre"):
            self.assertEqual(self.journal(r"(?i)status=5\d+", "status=404\nSTATUS=503\n"), (0, "STATUS=503\n"))
            code, out = self.journal(r"(?:.(){20})*(?!)", "a" * 16384)
            self.assertEqual(code, 1)
            self.assertIn("match limit", out)

    def test_journal_grep_refuses_bad_arguments_and_bad_syntax_even_on_an_empty_journal(self):
        for pattern in ("", "a" * 201, "\r", "\x00", "\n", "\ud800", "[broken"):
            with self.subTest(pattern=pattern):
                code, out = self.journal(pattern, "")
                self.assertEqual(code, 3, out)
                self.assertTrue(out.startswith("refused: "), out)
        self.assertEqual(self.journal("a" * 200, "a" * 200), (0, "a" * 200 + "\n"))

    def test_journal_grep_stops_on_a_match_limit_only_if_it_still_needs_an_entry(self):
        entries = "kept newest\nkept second\n" + "a" * 3000 + "\n"
        pattern = r"^kept|.{0,2000}.{0,2000}(?!)"
        self.assertEqual(self.journal(pattern, entries, "lines=2", after="exec /bin/sleep 30"),
                         (0, "kept newest\nkept second\n"))
        code, out = self.journal(pattern, entries, "lines=3")
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("kept newest\nkept second\njournal grep stopped"), out)

    def test_journal_grep_bounds_time_and_memory_for_one_match(self):
        many = "(.{1}" + "()" * 94 + ")*(?!)"
        self.assertEqual((many.count("(") - 1, len(many)), (95, 199))
        self.assertLessEqual(READ.GREP_MEMORY, 256 * 1024 * 1024)
        for pattern, size in ((r".{0,2000}.{0,2000}(?!)", 3000), (r"(?:.(){20})*(?!)", 16 * 1024), (many, 4096)):
            with self.subTest(pattern=pattern):
                peaks = []

                def wait(pid, flags):
                    # Measure this child only. RUSAGE_CHILDREN includes every earlier test in the process.
                    child, status, usage = os.wait4(pid, flags)
                    if child:
                        peaks.append(usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024))
                    return child, status

                start = time.monotonic()
                with patch.object(os, "waitpid", wait):
                    code, out = self.journal(pattern, "a" * size + "\n", seconds=2)
                self.assertLess(time.monotonic() - start, 3.5)
                self.assertLess(max(peaks), READ.GREP_MEMORY)
                self.assertEqual(code, 1, out)
                self.assertRegex(out, r"^journal grep stopped: (the read took|the matcher reached)")
                self.assertNotIn("no entries match", out)

    def test_journal_grep_kills_and_reaps_both_children_at_one_deadline(self):
        import signal
        start = time.monotonic()
        with patch.object(os, "kill", wraps=os.kill) as kill:
            code, out = self.journal("kept", "kept\n", after="exec /bin/sleep 30", seconds=2)
        self.assertLess(time.monotonic() - start, 3.5)
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("kept\njournal grep stopped"), out)
        killed = [c.args[0] for c in kill.call_args_list if c.args[1] == signal.SIGKILL]
        self.assertEqual(len(set(killed)), 2)
        for pid in killed:
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)

    def test_journal_grep_reports_a_failed_journal_or_an_oversize_answer_after_whole_entries(self):
        for entries, after in (("hit\n", "exit 7"), ("hit\n" + "x" * READ.OUT_MAX + "\n", ""),
                               ("hit\n" + ("x" * 32768 + "\n") * 8, "")):
            code, out = self.journal(".", entries, after=after)
            self.assertEqual(code, 1)
            self.assertTrue(out.startswith("hit\n"))
            self.assertIn("stopped", out.splitlines()[-1])
            self.assertLessEqual(len(out.encode()), READ.OUT_MAX)
            self.assertTrue(all(line == "x" * 32768 for line in out.splitlines()[1:-1]))

    def test_a_log_file_is_read_only_under_var_log(self):
        with open(self.tmp + "/var/log/nginx/error.log", "w") as f:
            f.write("".join(f"line {i}\n" for i in range(10)))
        code, out, _ = self.run_read({"v": 1, "op": "log", "args": ["/var/log/nginx/error.log", "3"]})
        self.assertEqual((code, out), (0, "line 7\nline 8\nline 9\n"))
        os.symlink("/etc/passwd", self.tmp + "/var/log/nginx/passwd.log")
        code, out, _ = self.run_read({"v": 1, "op": "log", "args": ["/var/log/nginx/passwd.log"]})
        self.assertEqual(code, 3)

    def alerts_of(self, answer, parts=None, asked=None):
        """What the read `alerts` prints when the local Alertmanager gives this answer: bytes, or an error to raise.
        parts: the answer comes in pieces of this many bytes, one for each read, and `asked` counts the reads; an
        error in `parts` is raised by that read."""
        test = self

        class Answer:
            def __init__(self, data):
                self.left = list(parts) if isinstance(parts, list) else None
                self.data, self.size = data, parts if isinstance(parts, int) else len(data) or 1

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read1(self, n):
                if asked is not None:
                    asked.append(n)
                if self.left is not None:
                    part = self.left.pop(0) if self.left else b""
                    if isinstance(part, Exception):
                        raise part
                    if callable(part):
                        return part()
                    return part
                part, self.data = self.data[:self.size], self.data[self.size:]
                return part

        class Opener:
            def open(self, url, timeout=None):
                test.assertEqual((url, timeout), ("http://127.0.0.1:9093/api/v2/alerts", 10))
                if isinstance(answer, Exception):
                    raise answer
                return Answer(answer if isinstance(answer, bytes) else json.dumps(answer).encode())
        with patch.object(READ, "alert_opener", Opener):
            code, out, calls = self.run_read({"v": 1, "op": "alerts", "args": []})
        self.assertEqual((code, calls), (0, []))
        return out

    def test_an_alert_is_one_line_with_its_key_and_its_labels_after_the_three_columns(self):
        out = self.alerts_of([
            {"fingerprint": "a1b2c3d4e5f60718", "startsAt": "2026-11-13T09:31:02.123Z",
             "status": {"state": "active", "silencedBy": [], "inhibitedBy": []},
             "labels": {"alertname": "ApiLatencyHigh", "severity": "critical", "service": "api", "instance": "web-1:9100",
                        "job": "node"},
             "annotations": {"summary": "p95 latency over 8 s for 10 minutes", "description": "long words"}},
            {"fingerprint": "00ff", "startsAt": "2026-11-13T10:00:00Z", "status": {"state": "suppressed"},
             "labels": {"alertname": "DiskFull", "severity": "warning"}, "annotations": {}}])
        first, second = out.rstrip("\n").split("\n")
        self.assertEqual(first.split("\t"), ["ApiLatencyHigh", "critical", "active", "a1b2c3d4e5f60718",
                                             "2026-11-13T09:31:02.123Z", "p95 latency over 8 s for 10 minutes",
                                             "instance=web-1:9100", "job=node", "service=api"])
        # an alert with no other label and no summary keeps its six columns, the last one empty
        self.assertEqual(second.split("\t"), ["DiskFull", "warning", "suppressed", "00ff", "2026-11-13T10:00:00Z", ""])

    def test_the_first_three_columns_of_an_alert_are_the_ones_that_the_read_always_gave(self):
        # a saved check that reads name, severity and state by their place reads the same values as before
        alert = {"labels": {"alertname": "Down", "severity": "page", "zone": "a"}, "status": {"state": "active"}}
        line = self.alerts_of([alert]).rstrip("\n")
        self.assertEqual(line.split("\t")[:3], ["Down", "page", "active"])
        self.assertTrue(line.startswith("Down\tpage\tactive\t"))
        # an alert that names none of them gave the word None for each, and still does
        self.assertEqual(self.alerts_of([{}]).rstrip("\n").split("\t"), ["None", "None", "None", "-", "-", ""])

    def test_what_an_alert_s_source_wrote_stays_in_its_own_column_and_is_cut(self):
        labels = {"alertname": "A\tB\nC", "severity": "s\x1bev", "note": "x" * 500, "n" * 100: "v",
                  "tab": "one\ttwo", "line": "one\r\ntwo\x85three"}
        out = self.alerts_of([{"fingerprint": "not hex!", "startsAt": "now\tor never", "labels": labels,
                               "status": {"state": "active\nfake\tline"},
                               "annotations": {"summary": "s" * 300 + "\ttail"}}])
        lines = out.rstrip("\n").split("\n")
        self.assertEqual(len(lines), 1)                      # no value starts a line of its own
        columns = lines[0].split("\t")
        self.assertEqual(columns[:5], ["A B C", "s ev", "active fake line", "-", "-"])
        self.assertEqual(columns[5], "s" * 200)
        self.assertEqual(columns[6:], ["line=one  two three", "n" * 60 + "=v", "note=" + "x" * 120, "tab=one two"])
        # a fingerprint and a start time that are not text in their form give a dash, never a column that a reader
        # takes for a key or for a time
        for bad in ({"fingerprint": "A1B2"}, {"fingerprint": "ab" * 33}, {"fingerprint": 12}, {"fingerprint": ""},
                    {"startsAt": "2026 11 13"}, {"startsAt": "----"}, {"startsAt": 12345},
                    {"startsAt": "2026-11-13T09:31:02"}):
            self.assertEqual(self.alerts_of([dict(bad, labels={"alertname": "x"})]).split("\t")[3:5], ["-", "-"], bad)
        for good in ("2026-11-13T09:31:02Z", "2026-11-13T09:31:02.123456789+01:00", "0001-01-01T00:00:00.000Z"):
            self.assertEqual(self.alerts_of([{"startsAt": good, "fingerprint": "0a"}]).split("\t")[3:5], ["0a", good])

    def test_no_value_of_an_alert_ends_a_line_turns_its_reading_order_or_stops_the_answer(self):
        # every line end that a reader may know, not only \\n: U+2028 and U+2029 split a line for str.splitlines();
        # the marks that turn the reading order of a line; a gap with no width; half of a surrogate pair, which
        # cannot be printed at all
        labels = {"alertname": "a\u2028b\u2029c\x0bd\x1ce", "severity": "\u202elacitirc\u202c", "zone": "eu\u200b\ufeff",
                  "half": "x\ud800y", "team": "caf\u00e9 \u65e5\u672c"}
        out = self.alerts_of([{"labels": labels, "annotations": {"summary": "one\u2029two\u2066three\udfff"}}])
        self.assertEqual(len(out.rstrip("\n").splitlines()), 1)
        out.encode("utf-8")                     # it can be printed: no half of a pair is left
        columns = out.rstrip("\n").split("\t")
        self.assertEqual(columns[:3], ["a b c d e", "lacitirc", "None"])
        self.assertEqual(columns[5], "one two three")
        self.assertEqual(columns[6:], ["half=x y", "team=caf\u00e9 \u65e5\u672c", "zone=eu"])
        # by the rule and not by a list of the test's own: no character at all ends a line, is a tab, or is one of
        # the marks, and what a reader's own split gives is one line
        every = "".join(chr(c) for c in range(0x3000)) + "".join(map(chr, (0xD800, 0xDFFF, 0xFEFF, 0xE0001, 0x1F468)))
        cleaned = READ.plain(every, len(every))
        self.assertEqual(len(cleaned.splitlines()), 1)
        self.assertFalse(set(cleaned) & (set("\t\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029") | READ.TURNS))
        cleaned.encode("utf-8")
        # the joiners that a script and an emoji need stay: a word of Persian, a family of three
        for kept in ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\U0001f468\u200d\U0001f469\u200d\U0001f467", "na\u00efve co\u00adop"):
            self.assertEqual(READ.plain(kept, 100), kept)

    def test_a_label_s_name_has_no_equal_sign_so_the_first_one_of_a_column_ends_the_name(self):
        columns = self.alerts_of([{"labels": {"a=b": "c=d", "plain": "v", " ": "blank"}}]).rstrip("\n").split("\t")
        self.assertEqual(columns[6:], ["_=blank", "a_b=c=d", "plain=v"])        # a name with no letter is _
        self.assertEqual([c.partition("=")[::2] for c in columns[6:]], [("_", "blank"), ("a_b", "c=d"), ("plain", "v")])

    def test_a_long_list_of_alerts_ends_with_whole_lines_and_the_count_of_the_rest(self):
        alerts = [{"fingerprint": f"{i:016x}", "labels": dict({f"l{n:02d}": "v" * 120 for n in range(20)},
                                                              alertname=f"Alert{i}")} for i in range(200)]
        out = self.alerts_of(alerts)
        lines = out.rstrip("\n").split("\n")
        self.assertLessEqual(len(out), READ.ALERTS_OUT + 40)
        self.assertLess(READ.ALERTS_OUT + 40, READ.OUT_MAX)          # so the answer's own cut never takes a part
        self.assertRegex(lines[-1], r"^\(\+[0-9]+ alerts\)$")
        self.assertEqual(int(lines[-1][2:].split()[0]) + len(lines) - 1, 200)
        # every line before it is a whole alert, the first ones first
        self.assertEqual([line.split("\t")[0] for line in lines[:-1]], [f"Alert{i}" for i in range(len(lines) - 1)])
        self.assertTrue(all(len(line.split("\t")) == 26 for line in lines[:-1]))
        # a list that fits has no such line
        self.assertNotIn("alerts)", self.alerts_of(alerts[:3]))

    def test_an_answer_that_cannot_be_read_gives_fixed_words_and_never_an_error(self):
        import http.client
        import urllib.error
        none = "no Alertmanager answers on this host\n"
        for answer in (b"[" * 100000, http.client.IncompleteRead(b"half"), http.client.LineTooLong("header"),
                       ValueError("bad"), b"\xff\xfe", urllib.error.URLError("refused"),
                       urllib.error.HTTPError("http://127.0.0.1:9093/api/v2/alerts", 302, "Found", {}, None)):
            self.assertEqual(self.alerts_of(answer), none)
        # an error in the middle of the answer's parts, as a chunked answer that is cut gives it
        for broken in (http.client.IncompleteRead(b"x"), ConnectionResetError("reset"), TimeoutError("slow part")):
            self.assertEqual(self.alerts_of(b"", parts=[b'[{"labels":', broken]), none)

    def test_the_read_takes_a_bounded_answer_in_bytes_and_in_time(self):
        large = "the Alertmanager's answer on this host is too large or too slow to read\n"
        alert = [{"labels": {"alertname": "x" * 100}}]
        # in bytes: the read stops in the middle of the answer's parts, and asks for no part after the one over the cap
        asked = []
        with patch.object(READ, "ALERTS_MAX", 25):
            self.assertEqual(self.alerts_of(alert, parts=10, asked=asked), large)
        self.assertEqual(len(asked), 3)
        # an answer that comes in many parts and fits is read whole
        self.assertTrue(self.alerts_of(alert, parts=7).startswith("x" * 100 + "\t"))
        # in time: a part that comes after the time for the whole answer ends the read
        with patch.object(READ, "ALERTS_WAIT", -1):
            self.assertEqual(self.alerts_of(alert), large)
        # and a part that never comes: the read's own clock ends it, whatever the socket's time for one part is
        started, waited = time.monotonic(), []

        def never():
            waited.append(1)
            time.sleep(30)
            return b"]"
        with patch.object(READ, "ALERTS_WAIT", 1):
            self.assertEqual(self.alerts_of(b"", parts=[b"[", never]), large)
        self.assertEqual(waited, [1])
        self.assertLess(time.monotonic() - started, 10)
        import signal
        self.assertEqual(signal.alarm(0), 0)            # no alarm is left for the program's later work
        # the alarm at the moment that the reading ended, after its own handling of it: fixed words still
        with patch.object(READ, "alerts_answer", side_effect=READ.Slow()):
            code, out, _ = self.run_read({"v": 1, "op": "alerts", "args": []})
        self.assertEqual((code, out), (0, large))

    def test_the_read_asks_this_host_only_through_no_proxy_and_follows_no_redirect(self):
        import urllib.request
        with patch.dict(os.environ, {"http_proxy": "http://203.0.113.9:8080", "HTTP_PROXY": "http://203.0.113.9:8080"}):
            opener = READ.alert_opener()
        kinds = [type(h).__name__ for h in opener.handlers]
        self.assertIn("NoRedirect", kinds)
        self.assertNotIn("HTTPRedirectHandler", kinds)
        proxies = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
        self.assertTrue(all(not h.proxies for h in proxies), proxies)
        request = urllib.request.Request(READ.ALERTS)
        self.assertIsNone(READ.NoRedirect().redirect_request(request, None, 302, "Found", {}, "http://203.0.113.9/"))

    def test_an_alert_gives_twenty_other_labels_by_name_and_says_how_many_more(self):
        labels = dict({f"l{i:02d}": str(i) for i in range(25)}, alertname="Many", severity="info")
        columns = self.alerts_of([{"labels": labels, "status": {"state": "active"}}]).rstrip("\n").split("\t")
        self.assertEqual(columns[6:26], [f"l{i:02d}={i}" for i in range(20)])
        self.assertEqual(columns[26:], ["(+5 labels)"])
        exact = dict({f"l{i:02d}": "v" for i in range(20)}, alertname="Twenty")
        self.assertEqual(len(self.alerts_of([{"labels": exact}]).rstrip("\n").split("\t")), 26)

    def test_no_alert_no_alertmanager_and_an_answer_that_is_no_list(self):
        self.assertEqual(self.alerts_of([]), "no alert\n")
        self.assertEqual(self.alerts_of(["text", 3, None]), "no alert\n")
        for answer in (OSError("refused"), b"<html>not json", {"status": "error"}, "text"):
            self.assertEqual(self.alerts_of(answer), "no Alertmanager answers on this host\n")
        # fields of another type than the Alertmanager gives are read as missing, and the read still answers
        odd = self.alerts_of([{"labels": ["a"], "status": "active", "annotations": 3, "fingerprint": None}])
        self.assertEqual(odd.rstrip("\n").split("\t"), ["None", "None", "None", "-", "-", ""])
        code, out, _ = self.run_read({"v": 1, "op": "alerts", "args": ["x"]})
        self.assertEqual((code, out), (3, "refused: alerts takes no arguments\n"))

    def test_every_other_form_goes_to_ops_root_through_sudo(self):
        req = {"v": 1, "op": "restart", "args": ["nginx"]}
        code, _, calls = self.run_read(req)
        argv = calls[0][0]
        self.assertEqual(argv[:3], ["sudo", "-n", "/usr/local/sbin/ops-root"])
        self.assertEqual(json.loads(base64.b64decode(argv[3])), req)


class Tripwire(ReadCase):
    hosts = "/etc/ops-root/tripwire-hosts"
    boot = ("boot", "web-1", "1700000000")
    failed = "failed: no usable answer from the local Prometheus\n"

    def setUp(self):
        super().setUp()
        self.assertEqual(READ.LIST_OWNER, 0)
        owner = patch.object(READ, "LIST_OWNER", os.getuid())
        owner.start()
        self.addCleanup(owner.stop)
        self.put(self.hosts, "app-2\nweb-1\n")

    def read(self, *args):
        code, out, calls = self.run_read({"v": 1, "op": "tripwire", "args": list(args)})
        self.assertEqual(calls, [])         # no external program or sudo
        return code, out

    def refused(self, *args):
        with patch.object(READ, "tripwire_answer") as query:
            code, out = self.read(*args)
            self.assertEqual(code, 3, out)
            self.assertTrue(out.startswith("refused: "), out)
            query.assert_not_called()

    def serve(self, answer):
        port, asked = ReleaseHealth.serve(self, answer)
        url = patch.object(READ, "TRIPWIRE_URL", f"http://127.0.0.1:{port}/api/v1/query")
        url.start()
        self.addCleanup(url.stop)
        return asked

    def test_only_the_fixed_now_and_boot_queries_reach_the_local_http_server(self):
        self.assertEqual(READ.TRIPWIRE_URL, "http://127.0.0.1:9090/api/v1/query")
        now = ('{__name__=~"up|node_boot_time_seconds|fleet_tripwire_up|fleet_tripwire_touches_total|'
               'fleet_tripwire_last_touch_timestamp_seconds|fleet_tripwire_scan_timestamp_seconds|'
               'fleet_appexec_starts_total|fleet_egress_up|fleet_egress_new|fleet_egress_new_count|'
               'fleet_egress_enforce|fleet_egress_blocked_total|fleet_egress_blocked_last_seconds"}')
        boot = [
            ("boot_time", 'last_over_time(node_boot_time_seconds{job="node",host="web-1"}[30m])'),
            ("appexec", 'last_over_time(fleet_appexec_starts_total{host="web-1"}[30m])'),
            ("touches", 'last_over_time(fleet_tripwire_touches_total{host="web-1"}[30m])'),
            ("last_touch", 'last_over_time(fleet_tripwire_last_touch_timestamp_seconds{host="web-1"}[30m])'),
            ("egress_new", 'last_over_time(fleet_egress_new{host="web-1"}[30m])'),
            ("egress_new_count", 'last_over_time(fleet_egress_new_count{host="web-1"}[30m])'),
            ("touches_at", 'last_over_time(fleet_tripwire_touches_total{host="web-1"}[30m] @ 1700000000)'),
            ("appexec_at", 'last_over_time(fleet_appexec_starts_total{host="web-1"}[20m] @ 1700000000)'),
        ]

        def answer(handler):
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(b'{ "status": "success",\n "data": {} }')

        asked = self.serve(answer)
        line = '{"status":"success","data":{}}\n'
        proxy = "http://127.0.0.1:1"
        with patch.dict(os.environ, {"http_proxy": proxy, "HTTP_PROXY": proxy, "NO_PROXY": "", "no_proxy": ""}):
            for args in ((), ("987654321",)):
                self.assertEqual(self.read("now", *args), (0, line))
                self.assertEqual(self.read(*self.boot, *args), (0, "".join(n + "\t" + line for n, _ in boot)))
                suffix = "&time=987654321" if args else ""
                self.assertEqual(asked, ["/api/v1/query?query=" + urllib.parse.quote_plus(q) + suffix
                                         for q in [now] + [q for _, q in boot]])
                asked.clear()

    def test_the_door_checks_the_form_and_the_host_alone_checks_list_membership(self):
        os.unlink(self.tmp + self.hosts)
        access = {"agents": {"ops-one": {"servers": {"app-2": "read"}}}, "hosts": {"app-2": {"business": "shop"}}}
        d = door_targets.decide(access, "ops-one", "app-2", "tripwire", list(self.boot))
        self.assertEqual((d.kind, d.write), ("read", False))
        self.assertNotIn("tripwire", door_targets.DOOR_SELF_READS)
        self.refused(*self.boot)
        with patch.object(READ, "tripwire_answer", return_value=b"{}"):
            self.assertEqual(self.read("now"), (0, "{}\n"))

    def test_bad_arguments_host_names_epochs_and_times_are_refused_before_any_query(self):
        cases = [(), ("other",), ("now", "1700000000", "extra"), ("boot",), ("boot", "web-1"),
                 (*self.boot, "1700000000", "extra")]
        for host in ('web"1', "web{1}", "web\n1", "web-1\n", "Web-1", "web_1", "-web", "", "a" * 64):
            cases.append(("boot", host, "1700000000"))
        for bad in ("", "12345678", "-123456789", "+123456789", "123456789.5", "12345678901",
                    "\uff19" * 9, "123456789 "):
            cases.extend([("now", bad), ("boot", "web-1", bad), (*self.boot, bad)])
        for args in cases:
            with self.subTest(args=args):
                with self.assertRaises(READ.Refused):
                    READ.check_read("tripwire", list(args))
                self.refused(*args)

    def test_boot_needs_a_whole_line_in_a_readable_regular_file_without_links(self):
        path = self.tmp + self.hosts
        self.put(self.hosts, "web-10\n web-1\nweb-1 trailing\n")
        self.refused(*self.boot)
        self.put(self.hosts, "web-1")
        with patch.object(READ, "tripwire_answer", return_value=b"{}"):
            self.assertEqual(self.read(*self.boot)[0], 0)
        with patch.object(READ.os, "fdopen", side_effect=PermissionError()):
            self.refused(*self.boot)
        os.rename(path, path + ".real")
        os.symlink(path + ".real", path)
        self.refused(*self.boot)
        os.unlink(path)
        os.mkfifo(path)
        self.refused(*self.boot)
        os.unlink(path)
        os.rename(path + ".real", path)
        folder = os.path.dirname(path)
        os.rename(folder, folder + ".real")
        os.symlink(folder + ".real", folder)
        self.refused(*self.boot)

    def test_both_list_and_folder_need_the_right_owner_and_no_group_or_other_write(self):
        path = self.tmp + self.hosts
        fstat = os.fstat
        for target in (path, os.path.dirname(path)):
            original = os.stat(target)
            for extra in (0o020, 0o002):
                os.chmod(target, original.st_mode | extra)
                self.refused(*self.boot)
                os.chmod(target, original.st_mode)

            def wrong_owner(fd):
                info = fstat(fd)
                if info.st_ino == original.st_ino:
                    fields = list(info)
                    fields[stat.ST_UID] += 1
                    return os.stat_result(fields)
                return info
            with patch.object(READ.os, "fstat", wrong_owner):
                self.refused(*self.boot)

    def test_non_200_and_redirect_stop_at_the_failed_query_without_printing_the_body(self):
        status = 200

        def answer(handler):
            handler.send_response(status)
            handler.send_header("Location", "/elsewhere")
            handler.end_headers()
            handler.wfile.write(b'{"private":"diagnostic"}')
        asked = self.serve(answer)
        for status in (301, 302, 307, 308, 404, 500):
            self.assertEqual(self.read("now"), (1, "now " + self.failed))
            self.assertEqual(len(asked), 1)
            asked.clear()

    def test_a_large_or_incomplete_body_fails_even_with_a_valid_json_prefix(self):
        def answer(handler):
            handler.wfile.write(b"HTTP/1.1 200 OK\r\n" + body)
        asked = self.serve(answer)
        with patch.object(READ, "OUT_MAX", 8):
            for body in (b"Content-Length: 9\r\n\r\n{}       ", b"Content-Length: 8\r\n\r\n{}",
                         b"\r\n{}      extra", b"Transfer-Encoding: chunked\r\n\r\na\r\n{}        \r\n0\r\n\r\n"):
                self.assertEqual(self.read("now"), (1, "now " + self.failed))
            body = b"Content-Length: 8\r\n\r\n{}      "
            self.assertEqual(self.read("now"), (0, "{}\n"))
        self.assertEqual(len(asked), 5)

    def test_network_and_json_errors_keep_the_two_completed_lines(self):
        for failure in (ConnectionResetError("private"), http.client.IncompleteRead(b"secret"), b"broken", b"[]",
                        b"null", b'{"a":' + b"[" * 5000):
            with patch.object(READ, "tripwire_answer", side_effect=[b"{}", b"{}", failure]):
                self.assertEqual(self.read(*self.boot), (1, "boot_time\t{}\nappexec\t{}\ntouches " + self.failed))

    def test_deep_json_can_fail_when_serializing_the_third_answer(self):
        dumps = json.dumps
        count = 0

        def encode(obj, **kw):
            nonlocal count
            if kw.get("allow_nan") is False:
                count += 1
                if count == 3:
                    raise RecursionError()
            return dumps(obj, **kw)

        with patch.object(READ, "tripwire_answer", return_value=b"{}"), patch.object(READ.json, "dumps", encode):
            self.assertEqual(self.read(*self.boot), (1, "boot_time\t{}\nappexec\t{}\ntouches " + self.failed))
        self.assertEqual(count, 3)

    def test_non_finite_numbers_fail_but_strings_and_finite_values_pass(self):
        for value in (b"1e999", b"-1e999", b"NaN", b"Infinity", b"[-Infinity]"):
            with patch.object(READ, "tripwire_answer", return_value=b'{"data":' + value + b"}"):
                self.assertEqual(self.read("now"), (1, "now " + self.failed))
        with patch.object(READ, "tripwire_answer", return_value=b'{"data": ["NaN", 1e308]}'):
            self.assertEqual(self.read("now"), (0, '{"data":["NaN",1e+308]}\n'))

    def test_a_query_has_its_own_alarm_even_when_bytes_keep_arriving(self):
        def slow(handler):
            handler.send_response(200)
            handler.end_headers()
            for _ in range(300):
                handler.wfile.write(b" ")
                handler.wfile.flush()
                if self.stop.wait(0.01):
                    return

        self.serve(slow)
        before = READ.signal.getsignal(READ.signal.SIGALRM)
        start = time.monotonic()
        with patch.object(READ, "TRIPWIRE_PER_QUERY", 0.1):
            self.assertEqual(self.read("now"), (1, "now failed: no answer within 0.1 s for this query\n"))
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(READ.signal.getsignal(READ.signal.SIGALRM), before)
        self.assertEqual(READ.signal.getitimer(READ.signal.ITIMER_REAL), (0, 0))

    def test_the_whole_read_stops_at_22_seconds_and_shortens_the_last_socket_and_alarm(self):
        self.assertEqual((READ.TRIPWIRE_WAIT, READ.TRIPWIRE_PER_QUERY), (22, 8))
        waits = []
        clock = 0

        def slow(host, port, timeout):
            nonlocal clock
            self.assertEqual((host, port), ("127.0.0.1", 9090))
            waits.append(timeout)
            clock += min(timeout, 7.5)
            conn = unittest.mock.MagicMock()
            response = conn.getresponse.return_value.__enter__.return_value
            response.status, response.length = 200, None
            response.read1.side_effect = [b"{}", b""]
            return conn

        with patch.object(http.client, "HTTPConnection", slow), patch.object(READ.time, "monotonic", lambda: clock), \
                patch.object(READ.signal, "setitimer") as alarms:
            self.assertEqual(self.read(*self.boot), (1, "boot_time\t{}\nappexec\t{}\n"
                                                     "touches failed: no answer within 22 s for the whole read\n"))
        self.assertEqual((waits, clock), ([8, 8, 7], 22))
        self.assertEqual([c.args[1] for c in alarms.call_args_list if c.args[1]], [22, 8, 8, 7])


class Look(HostCase):
    """look, the holder's wide read (incident intake, part 3): what one look does not read, on a host made of files
    under a temporary folder. The box itself, a transient service, runs on a real Ubuntu host: LookBoxLive."""
    CONTAINER = "ab" * 32

    def tree(self, files, links=()):
        for path, text in files.items():
            os.makedirs(os.path.dirname(self.tmp + path), exist_ok=True)
            with open(self.tmp + path, "w") as f:
                f.write(text)
        for path, target in links:
            os.makedirs(os.path.dirname(self.tmp + path), exist_ok=True)
            os.symlink(target, self.tmp + path)

    def entries(self):
        """The count that the walk of one look spends on this host: one for each folder that it reads, and one for
        each entry that it reads there (LOOK_WALK)."""
        spent, islice = [], ROOT.itertools.islice

        def counted(it, most):
            got = list(islice(it, most))
            spent.append(len(got) + 1)
            return got
        with patch.object(ROOT.itertools, "islice", counted):
            ROOT.look_deny()
        return sum(spent)

    def walked(self, fails=None):
        """(what one look does not read, the folders that its list read, each as often as it read an entry of it).
        fails: {folder: errno} of the folders that cannot be read."""
        read, scandir, tmp = [], ROOT.os.scandir, self.tmp

        class Counted:
            def __init__(self, path):
                self.path = path[len(tmp):] or "/"
                if self.path in (fails or {}):
                    raise OSError(fails[self.path], "cannot be read")
                self.it = scandir(path)

            def __enter__(self):
                self.it.__enter__()
                return self

            def __exit__(self, *a):
                return self.it.__exit__(*a)

            def __iter__(self):
                for e in self.it:
                    read.append(self.path)
                    yield e
        with patch.object(ROOT.os, "scandir", Counted):
            return ROOT.look_deny(), read

    def host(self):
        """A host with two apps, a database of its own, a Docker container, units, homes and a shared disk."""
        self.tree({
            "/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\n"
                                 "10.0.0.9:/export /mnt/share nfs4 rw 0 0\n/dev/loop3 /snap/core squashfs ro 0 0\n"
                                 "/dev/sdb1 /mnt/volume ext4 rw 0 0\n",
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
                           "deploy:x:1001:1001::/home/deploy:/bin/bash\nnobody:x:65534:65534::/nonexistent:/bin/false\n"
                           "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n",
            "/var/www/shop/shared/.env": "KEY=1", "/var/www/shop/shared/log/app.log": "line",
            "/var/www/shop/current/server.js": "code", "/var/www/shop/current/config/Database.YML": "password: x",
            "/var/www/shop/current/node_modules/tls/test/key.pem": "test key",
            "/var/www/.bash_history": "mysql -psecret", "/var/www/index.html": "page",
            "/home/deploy/.ssh/id_ed25519": "key", "/home/deploy/.npmrc": "token", "/home/deploy/notes.txt": "notes",
            "/srv/api/app.py": "code", "/srv/api/local_settings.py": "SECRET", "/srv/api/data/app.sqlite3": "rows",
            "/srv/api/old-agent/.fleet/sessions/ada.manager.1a2b.json": '{"Authorization": "Bearer x"}',
            "/srv/api/bootstrap/cache/config.php": "<?php", "/srv/api/web/config.php": "<?php // no secret by name",
            "/opt/pg/data/PG_VERSION": "16", "/opt/pg/data/base/1/123": "rows", "/opt/pg/readme.txt": "text",
            "/etc/systemd/system/shop.service": "[Service]\nEnvironmentFile=-/etc/shop/settings\nExecStart=/bin/true\n",
            "/etc/systemd/system/api@.service": "[Service]\nEnvironmentFile=/etc/api/%i.conf\n",
            "/etc/systemd/system/worker.service.d/override.conf": "[Service]\nEnvironment=TOKEN=abc\n",
            "/etc/systemd/system/plain.service": "[Service]\nExecStart=/bin/true\n",
            "/usr/lib/systemd/system/cron.service": "[Service]\nEnvironment=LANG=C\nLoadCredential=cron:/etc/cron.key2\n",
            "/etc/shop/settings": "A=1", "/etc/shop/readme": "text", "/etc/api/eu.conf": "A=1", "/etc/api/us.conf": "A=2",
            "/etc/cron.key2": "k", "/etc/nginx/ssl/site.key": "key", "/etc/nginx/nginx.conf": "conf",
            "/etc/ssh/ssh_host_ed25519_key": "host key", "/etc/shadow": "root:hash",
            "/mnt/share/backup/.env": "copy", "/mnt/volume/app/.env.production": "A=1", "/mnt/volume/app/run.log": "l",
            "/usr/share/doc/x/example.pem": "a package's file", "/usr/local/etc/tool/secrets.yaml": "s",
            "/var/www/My Site/.env": "A=1", "/var/www/My Site/page.html": "page",
            "/etc/docker/daemon.json": "{}",
            f"/var/lib/docker/containers/{self.CONTAINER}/{self.CONTAINER}-json.log": "{}",
            f"/var/lib/docker/containers/{self.CONTAINER}/config.v2.json": json.dumps({"Name": "/web 1;x"}),
            "/var/lib/docker/overlay2/x/diff/app/.env": "A=1",
        }, links=(("/var/www/shop/current/.env", "../shared/.env"), ("/etc/ssl/certs/ca.pem", "/usr/share/doc/x/example.pem")))

    def test_what_a_look_does_not_read_on_a_host_with_apps(self):
        self.host()
        deny = ROOT.look_deny()
        paths = set(deny["paths"])
        # by name, wherever the file is, in whatever case; a folder of keys or of a mass of files goes whole
        for hidden in ("/var/www/shop/shared/.env", "/var/www/shop/current/config/Database.YML",
                       "/var/www/shop/current/node_modules", "/srv/api/local_settings.py", "/srv/api/data/app.sqlite3",
                       "/srv/api/bootstrap/cache/config.php", "/etc/nginx/ssl/site.key", "/mnt/volume/app/.env.production",
                       "/usr/local/etc/tool/secrets.yaml",
                       # an agent's Founderizer folder outside a home: its key and its sessions' credentials (owner
                       # API 1.336), which no name of a file gives away
                       "/srv/api/old-agent/.fleet"):
            self.assertIn(hidden, paths)
        # the dot entries of each account's home, the home of the web server's account too
        for hidden in ("/home/deploy/.ssh", "/home/deploy/.npmrc", "/var/www/.bash_history"):
            self.assertIn(hidden, paths)
        # a database's own folder, by the file that only such a folder has; a disk of another machine, not walked
        self.assertIn("/opt/pg/data", paths)
        self.assertIn("/mnt/share", paths)
        self.assertNotIn("/mnt/share/backup/.env", paths)
        # what a unit names as its settings or its credentials, with a specifier too; and a unit file of this host
        # that holds a value itself, which the answer names
        for hidden in ("/etc/shop/settings", "/etc/api/eu.conf", "/etc/api/us.conf", "/etc/cron.key2",
                       "/etc/systemd/system/worker.service.d/override.conf"):
            self.assertIn(hidden, paths)
        self.assertEqual(deny["units"], ["/etc/systemd/system/worker.service.d/override.conf"])
        self.assertNotIn("/usr/lib/systemd/system/cron.service", paths)       # a package's unit holds no secret
        # the key stores of every host, and this file's own folders
        for hidden in ("/etc/ssh", "/etc/shadow", "/root", "/etc/ops-root", "/var/lib/ops-root", "/run/ops-root-locks",
                       "/run/app-release-locks", "/dev/shm", "/dev/pts"):
            self.assertIn(hidden, paths)
        # systemd hides no folder that is not there when the look starts: app-release's deploy locks are made first
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp + "/run/app-release-locks").st_mode), 0o700)
        # a name with a space is hidden as itself, and the folder above it stays in sight
        self.assertIn("/var/www/My Site/.env", paths)
        self.assertNotIn("/var/www", paths)
        self.assertNotIn("/var/www/My Site", paths)
        # no path is under a folder that is hidden already
        for path in paths:
            self.assertFalse(any(path.startswith(other + "/") for other in paths), path)
        # Docker's folder is not in the list: an empty folder stands in its place, with each container's log
        self.assertEqual(deny["docker"], "/var/lib/docker")
        self.assertEqual(deny["logs"], [f"/var/lib/docker/containers/{self.CONTAINER}/{self.CONTAINER}-json.log"])
        self.assertEqual(deny["containers"], [f"{self.CONTAINER[:12]}=web1x"])
        self.assertFalse(any(p.startswith("/var/lib/docker") for p in paths))

    def test_what_a_look_still_reads(self):
        self.host()
        paths = set(ROOT.look_deny()["paths"])

        def hidden(path):
            return any(path == p or path.startswith(p + "/") for p in paths)
        for seen in ("/var/www/shop/shared/log/app.log", "/var/www/shop/current/server.js", "/var/www/index.html",
                     "/home/deploy/notes.txt", "/srv/api/app.py", "/srv/api/web/config.php", "/opt/pg/readme.txt",
                     "/etc/systemd/system/shop.service", "/etc/systemd/system/plain.service", "/etc/shop/readme",
                     "/etc/nginx/nginx.conf", "/mnt/volume/app/run.log", "/usr/share/doc/x/example.pem", "/var/log",
                     "/usr/lib/systemd/system/cron.service", "/var/www/My Site/page.html"):
            self.assertFalse(hidden(seen), seen)
        # a link is not hidden by its name: what it leads to is hidden where it is
        self.assertFalse(hidden("/var/www/shop/current/.env") and "/var/www/shop/current/.env" in paths)
        self.assertNotIn("/etc/ssl/certs/ca.pem", paths)

    def test_a_folder_with_many_secret_names_and_a_walk_that_is_too_long_hide_whole_folders(self):
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        self.tree({f"/srv/certs/site{i}.pem": "k" for i in range(ROOT.LOOK_MATCHES + 1)})
        self.tree({"/srv/certs/readme": "text", "/srv/app/.env": "A", "/srv/app/log/app.log": "l"})
        deny = ROOT.look_deny()
        self.assertIn("/srv/certs", deny["paths"])
        self.assertEqual(deny["whole"], ["/srv/certs"])
        self.assertIn("/srv/app/.env", deny["paths"])
        self.assertFalse(any(p.startswith("/srv/certs/") for p in deny["paths"]))
        # the walk's count of entries is spent: what it did not reach is hidden, never left open
        self.tree({f"/srv/big/d{i}/f{j}": "x" for i in range(6) for j in range(6)})
        self.tree({"/srv/big/d5/.env": "A"})
        with patch.object(ROOT, "LOOK_WALK", 40):
            deny = ROOT.look_deny()

        def hidden(path):
            return any(path == p or path.startswith(p + "/") for p in deny["paths"])
        self.assertTrue(hidden("/srv/big/d5/.env"))
        self.assertTrue(deny["whole"])
        self.assertTrue(set(deny["whole"]) <= set(deny["paths"]))
        # more paths than one unit hides: the deepest folders with the most of them go whole, and the list is never
        # longer than the limit
        many = [f"/srv/a/b{i}/k{j}.key" for i in range(5) for j in range(4)] + ["/etc/one.key", "/srv/a/top.key"]
        kept, whole = ROOT.look_fewer(many, 8)
        self.assertLessEqual(len(kept), 8)
        self.assertTrue(all(any(m == k or m.startswith(k + "/") for k in kept) for m in many))
        self.assertTrue(whole and all(w in kept or any(w.startswith(k + "/") for k in kept) for w in whole))
        self.assertEqual(ROOT.look_fewer(many, 100), (sorted(many), []))

    def test_a_mass_of_files_in_one_app_hides_its_own_folder_and_no_other_app(self):
        """The first real server, 14 November 2026: one app's scratch folder held 136,812 folders with 1.3 million
        files. The walk went by the alphabet, into each folder before the next one, and spent its count there: the
        folder of a second app, and /usr/local, were hidden whole, though they held a few files."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        self.tree({f"/var/www/api/shared/scratch/job{i}/part{j}/out.txt": "x" for i in range(9) for j in range(4)})
        self.tree({"/var/www/api/shared/scratch/job3/part0/.env": "A", "/var/www/api/shared/.env": "A",
                   "/var/www/api/shared/logs/error.log": "l", "/var/www/video/.env": "A",
                   "/var/www/video/logs/app.log": "l", "/usr/local/tool/.env": "A", "/usr/local/tool/readme": "t"})
        self.tree({f"/var/www/api/shared/eight/f{i}/x": "x" for i in range(8)})      # as many as a look reads
        self.tree({"/var/www/api/shared/eight/f3/.env": "A"})
        secrets = ("/var/www/api/shared/scratch/job3/part0/.env", "/var/www/api/shared/.env", "/var/www/video/.env",
                   "/usr/local/tool/.env", "/var/www/api/shared/eight/f3/.env")

        def hidden(deny, path):
            return any(path == p or path.startswith(p + "/") for p in deny["paths"])
        # more folders right in one folder than a look reads: that folder is hidden whole, and nothing under it
        # costs the walk anything, so a count that the mass alone would spend is enough for the rest of the host
        all_of_it = self.entries()
        with patch.object(ROOT, "LOOK_FOLDERS", 8):
            free, beside = ROOT.look_deny(), self.entries()
            with patch.object(ROOT, "LOOK_WALK", beside):
                deny = ROOT.look_deny()
            with patch.object(ROOT, "LOOK_WALK", beside - 1):       # one entry less than the walk needs: it ends
                short = ROOT.look_deny()
        self.assertEqual(all_of_it - beside, 9 * 5 + 9 * 4 * 2 + 1)     # each job folder, each part folder, one .env
        self.assertGreater(len(short["whole"]), 1)
        self.assertTrue(all(hidden(short, path) for path in secrets))
        for got in (free, deny):
            self.assertEqual(got["whole"], ["/var/www/api/shared/scratch"])
            for path in ("/var/www/api/shared/.env", "/var/www/video/.env", "/usr/local/tool/.env",
                         "/var/www/api/shared/eight/f3/.env"):      # a folder with exactly LOOK_FOLDERS folders is read
                self.assertIn(path, got["paths"])
            self.assertTrue(hidden(got, "/var/www/api/shared/scratch/job3/part0/.env"))
            for seen in ("/var/www/api/shared/logs/error.log", "/var/www/video/logs/app.log", "/usr/local/tool/readme"):
                self.assertFalse(hidden(got, seen), seen)
        # more entries in one folder than a look reads the names of: the same. The walk reads one entry more than
        # that of it, and nothing under it. A folder with exactly as many is read, and its names are matched.
        self.tree({f"/var/www/api/shared/cache/item{i}/data": "x" for i in range(30)})
        self.tree({"/var/www/api/shared/cache/zz.key": "k", "/var/www/api/shared/twenty/.env": "A"})
        self.tree({f"/var/www/api/shared/twenty/file{i}": "x" for i in range(19)})
        with patch.object(ROOT, "LOOK_ENTRIES", 20):
            deny, read = self.walked()
        self.assertEqual(deny["whole"], ["/var/www/api/shared/cache"])
        self.assertEqual(read.count("/var/www/api/shared/cache"), 21)
        self.assertFalse(any(p.startswith("/var/www/api/shared/cache/") for p in read))
        self.assertTrue(hidden(deny, "/var/www/api/shared/cache/zz.key"))
        self.assertIn("/var/www/api/shared/twenty/.env", deny["paths"])
        self.assertFalse(hidden(deny, "/var/www/video/logs/app.log"))
        self.assertIn("/var/www/video/.env", deny["paths"])

    def test_each_end_of_the_walk_hides_what_it_did_not_read(self):
        """The rule of the list: a folder that the walk does not read to its end is hidden. So for every count,
        for every number of paths that the walk holds, for a folder that is too deep, has too long a path or
        cannot be read, each file with a secret's name is hidden: by itself, or by a folder above it."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n",
                   "/etc/passwd": "deploy:x:1001:1001::/home/deploy:/bin/bash\n",
                   "/home/deploy/.npm/_cacache/aa/bb/file": "x", "/home/deploy/.npmrc": "token",
                   "/home/deploy/site/.env": "A", "/usr/local/tool/.env": "A"})
        self.tree({f"/srv/a/l1-{i}/l2-{j}/file{n}": "x" for i in range(4) for j in range(4) for n in range(3)})
        self.tree({f"/srv/a/l1-{i}/l2-{j}/.env": "A" for i in range(4) for j in range(4)})
        self.tree({"/srv/a/.env": "A", "/srv/a/l1-3/.env": "A", "/srv/z/.env": "A", "/srv/z/log/app.log": "l",
                   "/srv/z/deep/d1/d2/d3/d4/.env": "A", "/srv/z/deep/d1/page.txt": "p"})
        secrets = ["/home/deploy/.npmrc", "/home/deploy/site/.env", "/usr/local/tool/.env", "/srv/a/.env",
                   "/srv/a/l1-3/.env", "/srv/z/.env", "/srv/z/deep/d1/d2/d3/d4/.env"] + \
                  [f"/srv/a/l1-{i}/l2-{j}/.env" for i in range(4) for j in range(4)]

        def hidden(deny, path):
            return any(path == p or path.startswith(p + "/") for p in deny["paths"])

        def all_hidden(deny, why):
            for path in secrets:
                self.assertTrue(hidden(deny, path), (why, path))
        free, read = self.walked()
        all_hidden(free, "no limit")
        self.assertEqual(free["whole"], [])
        # a home's dot entries are hidden without the walk: a tool's cache there is not read
        self.assertFalse(any(p.startswith("/home/deploy/.npm") for p in read), read)
        self.assertIn("/home/deploy/.npm", free["paths"])
        whole_seen = 0
        for count in range(2, self.entries() + 2):
            with patch.object(ROOT, "LOOK_WALK", count):
                try:
                    deny = ROOT.look_deny()
                except ROOT.Refused as e:           # only when the top folder itself was not read
                    self.assertIn("could not be read in time", str(e))
                    self.assertLess(count, 12)
                    continue
            all_hidden(deny, f"a count of {count}")
            whole_seen += bool(deny["whole"])
        self.assertGreater(whole_seen, 50)
        ended = []
        for held in range(0, 60):                   # the folders that wait, and what the walk found
            with patch.object(ROOT, "LOOK_QUEUE", held):
                try:
                    deny = ROOT.look_deny()
                except ROOT.Refused as e:
                    self.assertIn("could not be read in time", str(e))
                    continue
            all_hidden(deny, f"{held} paths held")
            ended.append(bool(deny["whole"]))
        # the walk ends early while it may hold few paths, and from some number on it reads the whole host
        self.assertEqual(ended, sorted(ended, reverse=True))
        self.assertGreater(ended.count(True), 10)
        self.assertGreater(ended.count(False), 10)
        # too deep, or a path that is too long: hidden and not read
        with patch.object(ROOT, "LOOK_DEPTH", 4):
            deny, read = self.walked()
        all_hidden(deny, "depth")
        self.assertIn("/srv/z/deep/d1/d2", deny["whole"])
        self.assertNotIn("/srv/z/deep/d1/d2", read)
        self.assertIn("/srv/z/deep/d1", read)
        self.assertFalse(hidden(deny, "/srv/z/deep/d1/page.txt"))
        with patch.object(ROOT, "LOOK_LONG", len("/srv/z/deep/d1/d2")):
            deny, read = self.walked()
        all_hidden(deny, "length")
        self.assertIn("/srv/z/deep/d1/d2/d3", deny["whole"])
        self.assertNotIn("/srv/z/deep/d1/d2/d3", read)
        # a folder that is there and cannot be read is hidden; one that is gone is nothing; the top folder that
        # cannot be read, or that has more entries than a look reads the names of, is no look at all
        import errno
        deny, read = self.walked(fails={"/srv/z/deep": errno.EIO, "/srv/z/log": errno.ENOENT})
        self.assertIn("/srv/z/deep", deny["whole"])
        self.assertFalse(hidden(deny, "/srv/z/log/app.log"))
        all_hidden(deny, "a folder that cannot be read")
        with self.assertRaisesRegex(ROOT.Refused, "top folder could not be read"):
            self.walked(fails={"/": errno.EIO})
        with patch.object(ROOT, "LOOK_ENTRIES", 3), self.assertRaisesRegex(ROOT.Refused, "top folder has more entries"):
            ROOT.look_deny()
        # the top folder is never hidden for the count of its folders: each one is read
        with patch.object(ROOT, "LOOK_FOLDERS", 2):
            deny = ROOT.look_deny()
        self.assertIn("/srv/z/.env", deny["paths"])
        self.assertFalse(hidden(deny, "/srv/z/log/app.log"))
        self.assertIn("/srv/a", deny["whole"])              # a folder under the top one with more folders than that
        all_hidden(deny, "the top folder's own folders")

    def test_only_a_path_that_is_there_counts_against_the_limit_of_one_unit(self):
        """A hidden path that is not on the host costs the unit's start nothing, and most of the key stores of the
        fixed list are on no one host: on five real servers 51 to 55 of 230 to 550 paths were not there."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "", "/etc/shadow": "x",
                   "/srv/a/.env": "A", "/srv/a/x.key": "k", "/srv/a/log/app.log": "l", "/srv/b/.env": "A"})
        free = ROOT.look_deny()
        there = [p for p in free["paths"] if os.path.lexists(self.tmp + p)]
        self.assertGreater(len(free["paths"]) - len(there), 50)
        with patch.object(ROOT, "LOOK_PATHS", len(there)):          # as many as are there: nothing goes whole
            self.assertEqual(ROOT.look_deny(), free)
        with patch.object(ROOT, "LOOK_PATHS", len(there) - 1):      # one less: the folder with two names goes
            fewer = ROOT.look_deny()
        self.assertEqual(fewer["whole"], ["/srv/a"])
        self.assertEqual(set(free["paths"]) - set(fewer["paths"]), {"/srv/a/.env", "/srv/a/x.key"})
        self.assertIn("/etc/kubernetes", fewer["paths"])            # not there, and still in the list

    def test_the_names_that_the_walk_found_count_as_paths_that_it_holds(self):
        """The steps after the walk work on what it found and on what still waited. Both are bounded by one number
        (LOOK_QUEUE), so a server with a million secret names costs those steps seconds and not minutes."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "", "/srv/z/.env": "A"})
        keys = [f"/srv/keys{g}/site{i}.key" for g in range(3) for i in range(ROOT.LOOK_ALIKE - 2)]
        self.tree({path: "k" for path in keys})
        self.assertEqual(ROOT.look_deny()["whole"], [])
        with patch.object(ROOT, "LOOK_QUEUE", 20):          # few folders wait, and 30 names were found
            deny = ROOT.look_deny()
        self.assertTrue(deny["whole"])
        self.assertTrue(any(p == "/srv/z" or p == "/srv/z/.env" for p in deny["paths"]), deny["whole"])
        self.assertTrue(all(path in deny["paths"] or os.path.dirname(path) in deny["paths"] for path in keys))

    def test_the_names_as_one_pattern_are_the_names_one_by_one(self):
        """The walk matches a name one time against all names (LOOK_NAME), where it matched it against each one."""
        import fnmatch
        names = set()
        for pattern in ROOT.LOOK_NAMES:
            for star in ("", "x", "a.b", "-1", ".bak"):
                name = pattern.replace("*", star)
                names |= {name, "x" + name, name + "x", name + ".pub", "." + name, name.upper(), name[1:], name[:-1],
                          name.replace(".", "_"), name + "\n", "a/" + name}
        names |= {"", ".", "env", "notes.txt", "app.log", "key", "pem", "id_rsa", "id_rsa.pub", "credentials",
                  "config.php", "secrets", "secrets.", "database.yml.example", "terraform.tfstate.backup"}
        self.assertGreater(len(names), 1500)
        for name in sorted(names):
            low = name.lower()
            self.assertEqual(bool(ROOT.LOOK_NAME.match(low)),
                             any(fnmatch.fnmatchcase(low, pattern) for pattern in ROOT.LOOK_NAMES), repr(name))

    PASSWORD_FILES = (
        "/etc/backup/restic-password", "/etc/backup/a/restic_password", "/etc/backup/b/RESTIC-PASSWORD.txt",
        "/etc/backup/c/restic-password.bak", "/etc/backup/d/.restic-password.swp", "/etc/backup/e/borg-passphrase",
        "/etc/nginx/htpasswd", "/etc/sync/rsync.passwd", "/opt/db/db-passwd", "/srv/tool/restic.pass",
        "/srv/tool/a/restic-pass", "/srv/tool/b/.vault_pass", "/srv/tool/c/vault_pass.txt", "/srv/tool/d/password",
        "/srv/tool/e/passwords.json", "/srv/tool/f/pass.txt", "/srv/tool/g/passwd.txt", "/usr/local/etc/restic-password",
        "/usr/local/sbin/print-password", "/var/cache/debconf/passwords.dat", "/srv/tool/h/pass",
        "/etc/postfix/sasl_password.map", "/etc/postfix/sasl/sasl_passwd.lmdb",
        # a harmless folder or ending takes back the words for a password only, and no other name of the list
        "/etc/pam.d/common-password.key", "/srv/web/password.env", "/srv/web/credentials-password.js")
    PASSWORD_CODE = (               # each ending of code, of a page or of a unit that takes back the words
        ".php .py .rb .erb .go .rs .java .kt .cs .swift .js .mjs .cjs .jsx .ts .tsx .vue .svelte .html .css .scss .sass "
        ".less .js.map .mjs.map .cjs.map .css.map .service .socket .timer .path").split()
    PASSWORD_WORDS_ONLY = (         # the exceptions: each one holds no password, and a look shows it
        "/etc/pam.d/common-password", "/etc/pam.d/common-password.dpkg-dist", "/var/lib/pam/password",
        "/etc/pam.d/passwd", "/etc/pam.d/chpasswd", "/etc/passwd", "/etc/cron.daily/passwd",
        "/etc/systemd/system/rotate-password.service", "/etc/systemd/system/rotate-password.timer",
        "/srv/web/app/PasswordController.php", "/srv/web/app/reset_password.py", "/srv/web/app/forgot-password.tsx",
        "/srv/web/app/forgot-password.html", "/srv/web/app/bypass", "/srv/web/app/compass.md",
        "/var/lib/dpkg/info/base-passwd.list", *("/srv/web/code/reset-password" + ending for ending in PASSWORD_CODE))

    def test_a_password_file_is_hidden_by_its_name_on_a_host_with_no_list_of_its_own(self):
        """24 December 2026: a look could read the password file of a server's backups, because no name of the list
        fits restic-password. The list of the walk and the live view each hide it alone, and neither hides a file that
        only has the word in its name: the system's own rules for passwords, and an app's code."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n"})
        self.tree({path: "made-up text\n" for path in self.PASSWORD_FILES + self.PASSWORD_WORDS_ONLY
                   if path != "/etc/passwd"})
        self.tree({"/etc/passwd": "deploy:x:1001:1001::/home/deploy:/bin/bash\n"})
        self.assertEqual(ROOT.hidden_paths(), sorted(ROOT.HIDDEN))      # nobody hid a path here by hand
        deny = ROOT.look_deny()
        _fuse, _call, _node, _names, content = self.fuse_wire(roots=("/etc", "/opt", "/srv", "/usr", "/var"))
        for path in self.PASSWORD_FILES:
            with self.subTest("hidden", path=path):
                self.assertIn(path, deny["paths"])
            with self.subTest("hidden in the live view", path=path):
                self.assertEqual(len(content(path)), 0)
        for path in self.PASSWORD_WORDS_ONLY:
            with self.subTest("shown", path=path):
                self.assertFalse(any(path == p or path.startswith(p + "/") for p in deny["paths"]))
            with self.subTest("shown in the live view", path=path):
                self.assertEqual(content(path), open(self.tmp + path, "rb").read())
        self.assertEqual(deny["whole"], [])
        self.assertEqual(sorted(ROOT.LOOK_PASSWORD_CODE), sorted(self.PASSWORD_CODE))   # each exception is named here

    def test_a_link_with_a_password_s_name_hides_what_it_leads_to(self):
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "",
                   "/srv/store/first": "made-up text\n", "/srv/store/second": "made-up text\n",
                   "/srv/store/mail-password": "made-up text\n"})
        os.makedirs(self.tmp + "/srv/web")
        os.symlink("../store/mail-password", self.tmp + "/srv/web/mail")
        os.symlink("../store/first", self.tmp + "/srv/web/db-password")
        os.symlink("../store/second", self.tmp + "/srv/web/password.php")
        paths = ROOT.look_deny()["paths"]
        self.assertIn("/srv/store/first", paths)
        self.assertNotIn("/srv/store/second", paths)
        fuse, _call, _node, _names, content = self.fuse_wire(roots=("/srv",))
        self.assertEqual(fuse._classify("/srv/web/mail")[0], "EMPTY_FILE")      # a plain name, by what it leads to
        self.assertEqual(fuse._classify("/srv/web/password.php")[0], "SYMLINK")
        self.assertEqual(len(content("/srv/web/db-password")), 0)
        self.assertEqual(len(content("/srv/store/first")), 0)
        self.assertEqual(content("/srv/store/second"), b"made-up text\n")

    def test_a_folder_with_many_password_files_is_hidden_whole_and_a_folder_of_code_is_not(self):
        many = range(ROOT.LOOK_ALIKE + 1)
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        self.tree({f"/srv/store/user{i}-password.txt": "made-up text\n" for i in many})
        self.tree({f"/srv/web/app/password-{i}.tsx": "made-up text\n" for i in many})
        self.tree({"/srv/store/readme": "made-up text\n", "/srv/web/app/index.tsx": "made-up text\n"})
        self.assertEqual(ROOT.look_deny()["whole"], ["/srv/store"])
        _fuse, _call, _node, names, content = self.fuse_wire(roots=("/srv",))
        self.assertEqual(names("/srv/store"), set())
        self.assertEqual(content("/srv/web/app/password-1.tsx"), b"made-up text\n")

    def test_each_name_of_the_list_is_hidden_by_the_walk_and_by_the_live_view(self):
        """The walk matches only a name that passes a quick check first. A name in the list that this check does not
        know would be hidden nowhere without /dev/fuse, and nothing would say so."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        paths = {}
        for i, pattern in enumerate(ROOT.LOOK_NAMES):
            plain = re.sub(r"\[(.)[^]]*\]", r"\1", pattern)
            for j, star in enumerate(("", "x")):
                paths[f"/srv/n{i}/s{j}/{plain.replace('*', star)}"] = pattern
        self.tree({path: "made-up text\n" for path in paths})
        hidden = set(ROOT.look_deny()["paths"])
        _fuse, _call, _node, _names, content = self.fuse_wire(roots=("/srv",))
        for path, pattern in paths.items():
            with self.subTest(pattern=pattern, path=path):
                self.assertIn(path, hidden)
                self.assertEqual(len(content(path)), 0)

    def test_a_runner_s_folder_by_any_name_and_a_container_engine_s_folder_anywhere_are_hidden_and_not_walked(self):
        """Two more masses of the first real servers (14 November 2026): each runner's folder is named after its
        repository, actions-runner-<name>, and a second Docker daemon kept 1.4 million entries in a data folder of
        its own, which no settings file of Docker names."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "",
                   "/home/deploy/actions-runner-shop/.credentials": "k", "/home/deploy/actions-runner-shop/config.sh": "s",
                   "/home/deploy/actions-runner-shop/_work/shop/shop/src/a.js": "c",
                   "/home/deploy/notes.txt": "n", "/srv/app/.env": "A", "/srv/app/log/app.log": "l",
                   "/srv/app/volumes/readme": "an app's own folders with four of an engine's six names",
                   "/srv/app/image/logo.png": "p", "/srv/app/containers/a": "x", "/srv/app/network/b": "x",
                   "/srv/files/containers": "six files with an engine's names are no engine's folders",
                   "/srv/files/image": "x", "/srv/files/network": "x", "/srv/files/volumes": "x",
                   "/srv/files/plugins": "x", "/srv/files/runtimes": "x", "/srv/files/page.txt": "p"})
        before = self.entries()
        self.tree({f"/var/lib/ci-docker/{part}/x{i}/file{j}": "x"
                   for part in ("containers", "image", "network", "volumes", "plugins", "runtimes")
                   for i in range(4) for j in range(4)})
        self.tree({"/var/lib/ci-docker/volumes/x0/.env": "A",
                   "/var/lib/other-containerd/io.containerd.content.v1.content/blobs/sha256/aa": "b",
                   "/var/lib/other-containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/app/.env": "A"})
        deny = ROOT.look_deny()

        def hidden(path):
            return any(path == p or path.startswith(p + "/") for p in deny["paths"])
        for path in ("/home/deploy/actions-runner-shop", "/var/lib/ci-docker", "/var/lib/other-containerd", "/srv/app/.env"):
            self.assertIn(path, deny["paths"])
        self.assertFalse(any(p.startswith(("/var/lib/ci-docker/", "/var/lib/other-containerd/",
                                           "/home/deploy/actions-runner-shop/")) for p in deny["paths"]))
        for seen in ("/home/deploy/notes.txt", "/srv/app/log/app.log", "/srv/app/volumes/readme", "/srv/app/image/logo.png",
                     "/srv/files/page.txt"):
            self.assertFalse(hidden(seen), seen)
        self.assertEqual(deny["whole"], [])
        # what is under them costs the walk nothing: two entries more in /var/lib, and each store's own entries
        self.assertEqual(self.entries() - before, 2 + (1 + 6) + (1 + 2))

    def test_more_names_than_a_unit_hides_take_the_folders_with_the_mass_and_no_small_app(self):
        """A unit's start time grows with the square of the paths that it hides, so a look hides at most LOOK_PATHS.
        On 14 November 2026 a test server had 4,000 names in one folder and three in an app's folder: the rule
        of that day went by depth, the deepest first, and hid the app's folder before it came to the mass."""
        app = ["/srv/shop/.env", "/srv/shop/config/wp-config.php", "/srv/shop/node_modules",
               "/var/lib/systemd/coredump", "/var/lib/systemd/credential.secret", "/etc/shadow", "/root"]
        mass = [f"/srv/jobs/d{i}/.env" for i in range(400)]
        self.assertEqual(ROOT.look_fewer(mass + app, 150), (sorted(app + ["/srv/jobs"]), ["/srv/jobs"]))
        # many apps with as many names each: only as many folders as it takes, and of each app the folder nearest
        # to the names, so that its other folders stay in sight
        apps = [f"/var/www/app{a}/releases/r{r}/.env" for a in range(10) for r in range(30)] + \
               [f"/var/www/app{a}/shared/.env" for a in range(10)]
        kept, whole = ROOT.look_fewer(apps + app, 150)
        self.assertLessEqual(len(kept), 150)
        self.assertEqual(whole, [f"/var/www/app{a}/releases" for a in (0, 1, 2, 3, 4, 5)])
        self.assertTrue(all(f"/var/www/app{a}/shared/.env" in kept for a in range(10)))
        # both at one time: the mass goes whole alone, then the folders of the level nearest to the names; the
        # folder of all apps never goes
        kept, whole = ROOT.look_fewer(mass + apps + app, 150)
        self.assertEqual(whole[0], "/srv/jobs")
        self.assertTrue(all(w.endswith("/releases") for w in whole[1:]) and 1 < len(whole) < 9, whole)
        self.assertTrue(set(app) <= set(kept) and len(kept) <= 150)
        # a part of the system that a box runs from, and a folder above one, never goes whole: with 97 fixed paths
        # under /etc, /var, /run and /dev, the old rule hid /var/lib and /run/systemd for 20 names too many
        system = [f"/etc/keys{i}" for i in range(20)] + [f"/var/lib/store{i}" for i in range(20)] + \
                 ["/run/systemd/transient", "/run/systemd/network", "/dev/shm", "/dev/pts"]
        never = ("/etc/systemd", "/var/log", "/var/lib/dpkg", "/run/systemd", "/dev", "/usr")
        sites = [f"/srv/site{i}/.env" for i in range(120)]
        kept, whole = ROOT.look_fewer(system + sites, 150, never)
        self.assertEqual(whole, ["/srv"])
        self.assertTrue(set(system) <= set(kept))
        # also when a folder of the system holds more paths than the apps' folder does
        self.assertEqual(ROOT.look_fewer(system + sites[:12], 50, never), (sorted(system + ["/srv"]), ["/srv"]))
        # and a part of the system itself (/dev, /run/systemd) stands for no path under it: one path too many
        with self.assertRaisesRegex(ROOT.Refused, "more than 44 paths to hide"):
            ROOT.look_fewer(system + sites[:12], 44, never)
        with self.assertRaisesRegex(ROOT.Refused, "more than 30 paths to hide"):       # only the system's own: no box
            ROOT.look_fewer(system, 30, never)
        # no one level is enough: a mass two levels down, and one three levels down in a folder under /var, which
        # never goes whole. Each gives its own folders, and the host gets its look.
        two = [f"/a/s{i}/.env" for i in range(20)] + [f"/var/lib/b{i}/f{j}.key" for i in range(3) for j in range(5)]
        self.assertEqual(ROOT.look_fewer(two, 10, ("/var/lib/systemd",)),
                         (["/a", "/var/lib/b0", "/var/lib/b1"] + [f"/var/lib/b2/f{j}.key" for j in range(5)],
                          ["/a", "/var/lib/b0", "/var/lib/b1"]))
        # the same with many folders at two depths, one kind under a folder that never goes whole: a level is
        # counted from the first folder that may go whole, so one level is enough whenever anything fits
        many = [f"/var/lib/y{i}/n{j}.key" for i in range(60) for j in range(10)] + \
               [f"/var/lib/systemd/x{i}/n{j}.key" for i in range(60) for j in range(10)]
        kept, whole = ROOT.look_fewer(many, 150, ("/var/lib/systemd", "/var/log"))
        self.assertTrue(120 <= len(kept) <= 150, len(kept))
        self.assertTrue(all(w.count("/") in (3, 4) for w in whole) and len(whole) == len(set(whole)), whole)
        # the folder that goes whole is the narrowest one that holds the mass: its other folders stay in sight
        deep = [f"/var/www/big/storage/cache/d{i}/.env" for i in range(400)] + ["/var/www/big/shared/.env"]
        self.assertEqual(ROOT.look_fewer(deep + apps + app, 150, never)[1][0], "/var/www/big/storage/cache")
        self.assertEqual(ROOT.look_fewer(deep + app, 150, never)[1], ["/var/www/big/storage/cache"])
        # two masses in two places, where only a level near the top is enough: each one gives the folder that holds
        # it, and the app beside the first one stays in sight (a test server, 14 November 2026: /srv/iil went whole)
        beside = ["/srv/iil/app/.env", "/srv/iil/app/config/wp-config.php", "/srv/iil/app/node_modules"]
        first = [f"/srv/iil/many/d{i}/.env" for i in range(100)]
        other = [f"/srv/curve/d{i}/.env" for i in range(60)]
        self.assertEqual(ROOT.look_fewer(first + other + beside, 60, never),
                         (sorted(beside + ["/srv/curve", "/srv/iil/many"]), ["/srv/iil/many", "/srv/curve"]))
        # a folder whose paths are spread, with no folder in it that holds half of them, goes whole itself
        spread = [f"/srv/mix/{part}/d{i}/.env" for part, count in (("a", 40), ("b", 30), ("c", 30)) for i in range(count)] + \
                 [f"/srv/mix/s{i}/.env" for i in range(60)]
        self.assertEqual(ROOT.look_fewer(spread + beside, 50, never)[1], ["/srv/mix"])
        self.assertEqual(ROOT.look_fewer(system + ["/var/www/a/.env", "/var/www/a/x.key", "/var/www/b/.env"], 46, never)[1],
                         ["/var/www/a"])
        # the limit itself: a unit's start time grows with the square of it (on a real server with two shared
        # processors, 276 paths 4.2 seconds), and LookBoxLive runs a box at the limit
        self.assertLessEqual(ROOT.LOOK_PATHS, 600)
        # every list: at most the limit, each path in it or under a folder of it, no path under another one
        import random
        rng = random.Random(14)
        for _ in range(300):
            paths = set()
            for _ in range(rng.randrange(1, 120)):
                parts = [rng.choice("abc") + str(rng.randrange(3)) for _ in range(rng.randrange(1, 6))]
                paths.add("/" + "/".join(parts))
            paths = [p for p in paths if not any(p.startswith(q + "/") for q in paths)]
            limit = rng.randrange(1, 60)
            never = tuple(rng.sample(sorted(paths), min(len(paths), rng.randrange(0, 4)))) + \
                rng.choice(((), ("/a0",), ("/b1/c2",), ("/c0/a1/b2",)))

            def held(folder):
                return any(folder == top or top.startswith(folder + "/") for top in never)

            def top(path):          # the folder nearest to / that may go whole in this path's place, or the path
                cuts = [i for i, c in enumerate(path) if c == "/"][1:]
                return next((path[:i] for i in cuts if not held(path[:i])), path)
            fewest = len({top(p) for p in paths})       # with every folder hidden whole that may be
            try:
                kept, whole = ROOT.look_fewer(paths, limit, never)
            except ROOT.Refused:
                self.assertGreater(fewest, limit, (paths, limit, never))    # refused only when nothing fits
                continue
            self.assertLessEqual(len(kept), limit)
            self.assertTrue(all(any(p == k or p.startswith(k + "/") for k in kept) for p in paths), (paths, limit))
            self.assertFalse(any(k != j and k.startswith(j + "/") for k in kept for j in kept))
            self.assertTrue(set(whole) <= set(kept))
            self.assertFalse(any(held(w) for w in whole), (whole, never))
            if len(paths) <= limit:
                self.assertEqual((kept, whole), (sorted(paths), []))

    def test_a_folder_of_files_with_one_ending_goes_whole_and_an_app_s_own_folder_does_not(self):
        """A folder of migrations or of certificates cost one path for each file: 70 paths on one real server. An
        app's own top folder has as many names of secrets and of stores, of several kinds, and it stays in sight:
        a look that hides it sees none of the app."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        self.tree({f"/srv/shop/db/migrations/{i:03d}_step.sql": "sql" for i in range(ROOT.LOOK_ALIKE + 1)})
        self.tree({f"/srv/shop/db/seeds/{i:03d}_seed.sql": "sql" for i in range(ROOT.LOOK_ALIKE)})
        root = [".env", ".env.local", ".env.dev", ".env.test", ".env.prod", ".env.dist", ".env.local.php",
                ".env.dev.local", ".env.test.local", ".env.prod.local", "auth.json", ".npmrc", ".env.staging",
                "database.yml"]
        self.assertGreater(len(root), ROOT.LOOK_ALIKE)
        self.tree({f"/srv/shop/{name}": "A" for name in root})
        self.tree({"/srv/shop/.git/config": "c", "/srv/shop/vendor/a/b.php": "p", "/srv/shop/node_modules/a/b.js": "j",
                   "/srv/shop/src/Kernel.php": "code", "/srv/shop/db/migrations/README": "text"})
        deny = ROOT.look_deny()
        self.assertEqual(deny["whole"], ["/srv/shop/db/migrations"])
        self.assertIn("/srv/shop/db/seeds/000_seed.sql", deny["paths"])     # as many as the number: each by itself
        for name in root + [".git", "vendor", "node_modules"]:              # 17 names of several kinds
            self.assertIn(f"/srv/shop/{name}", deny["paths"])
        self.assertFalse(any("/srv/shop/src/Kernel.php".startswith(p + "/") for p in deny["paths"]))
        self.assertNotIn("/srv/shop", deny["paths"])

    def test_a_python_cache_folder_costs_no_path_and_the_compiled_copy_of_a_hidden_file_is_hidden(self):
        """One real server had 803 Python cache folders among its 1,180 hidden paths, and a unit's start time grows
        with the square of that count. So a cache folder is hidden only beside a hidden .py file, whose compiled
        copy it holds: a file with a secret's name, and a file that only this host's own list names. The man pages'
        index files (*.db) and certbot's work folder cost paths too."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "",
                   "/etc/ops-root/hidden": "/srv/web/settings.py\n/srv/web/conf\n",
                   "/srv/api/app.py": "code", "/srv/api/local_settings.py": "SECRET",
                   "/srv/api/__pycache__/app.cpython-312.pyc": "code",
                   "/srv/api/__pycache__/local_settings.cpython-312.pyc": "SECRET",
                   "/srv/api/old/secrets.py": "SECRET", "/srv/api/old/secrets.pyc": "SECRET",
                   "/srv/web/settings.py": "SECRET", "/srv/web/__pycache__/settings.cpython-312.pyc": "SECRET",
                   "/srv/web/settings.pyc": "SECRET", "/srv/web/settings.pyo": "SECRET", "/srv/web/app.pyc": "code",
                   "/srv/web/conf/keys.py": "SECRET", "/srv/web/conf/__pycache__/keys.cpython-312.pyc": "SECRET",
                   "/srv/plain/app.py": "code", "/srv/plain/__pycache__/app.cpython-312.pyc": "code",
                   "/srv/plain/__pycache__/credentials.cpython-312.pyc": "SECRET: its source file is gone",
                   "/srv/plain/notes.env.txt": "no name of the list, with one in its middle",
                   "/var/cache/man/index.db": "pages", "/var/cache/man/de/index.db": "pages",
                   "/var/cache/app/data.db": "rows",
                   "/var/lib/letsencrypt/backups/1/privkey.pem": "key", "/var/lib/letsencrypt/backups/2/cert.pem": "c"})
        paths = ROOT.look_deny()["paths"]
        for hidden in ("/srv/api/local_settings.py", "/srv/api/__pycache__", "/srv/api/old/secrets.py",
                       "/srv/api/old/secrets.pyc", "/srv/web/settings.py", "/srv/web/__pycache__", "/srv/web/conf",
                       "/srv/web/settings.pyc", "/srv/web/settings.pyo",
                       "/srv/plain/__pycache__/credentials.cpython-312.pyc", "/var/cache/app/data.db",
                       "/var/lib/letsencrypt"):
            self.assertIn(hidden, paths)
        for seen in ("/srv/plain/__pycache__", "/srv/plain/__pycache__/app.cpython-312.pyc", "/srv/plain/app.py",
                     "/srv/plain/notes.env.txt", "/srv/api/app.py", "/srv/web/app.pyc"):
            self.assertNotIn(seen, paths)
        self.assertFalse(any(p.startswith(("/var/cache/man", "/var/lib/letsencrypt/", "/srv/web/conf/"))
                             for p in paths), paths)
        # the man pages' index is not searched, and it is no part of the system for the form hide
        self.assertEqual(ROOT.check_hide(["/var/cache/shop"]), ["/var/cache/shop"])
        self.assertNotIn("/var/cache/man", ROOT.LOOK_SKIP)

    def test_a_walk_whose_count_is_spent_leaves_the_deepest_folders_unread_and_not_a_whole_app(self):
        """The walk reads each level before the next one. A deep tree with no mass in one folder still spends the
        count: then the folders nearest to the top of every app were read, and the deepest ones are hidden."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        self.tree({f"/srv/a/l1-{i}/l2-{j}/l3-{k}/l4/l5/file{n}": "x"
                   for i in range(3) for j in range(3) for k in range(3) for n in range(3)})
        self.tree({"/srv/a/l1-2/l2-2/l3-2/l4/l5/.env": "A", "/srv/a/.env": "A", "/srv/z/.env": "A",
                   "/srv/z/log/app.log": "l", "/usr/local/tool/.env": "A"})
        with patch.object(ROOT, "LOOK_WALK", self.entries() - 120):
            deny = ROOT.look_deny()

        def hidden(path):
            return any(path == p or path.startswith(p + "/") for p in deny["paths"])
        for path in ("/srv/a/.env", "/srv/z/.env", "/usr/local/tool/.env"):
            self.assertIn(path, deny["paths"])
        self.assertFalse(hidden("/srv/z/log/app.log"))
        self.assertTrue(hidden("/srv/a/l1-2/l2-2/l3-2/l4/l5/.env"))
        self.assertTrue(deny["whole"] and all(w.startswith("/srv/a/l1-") and w.count("/") >= 5 for w in deny["whole"]),
                        deny["whole"])
        # and so it is when more folders wait at one time than the walk keeps: the widest level ends it
        with patch.object(ROOT, "LOOK_QUEUE", 20):
            wide = ROOT.look_deny()
        for path in ("/srv/a/.env", "/srv/z/.env", "/usr/local/tool/.env"):
            self.assertIn(path, wide["paths"])
        self.assertFalse(any(path == "/srv/z/log/app.log" or "/srv/z/log/app.log".startswith(p + "/") for p in wide["paths"]))
        self.assertTrue(any("/srv/a/l1-2/l2-2/l3-2/l4/l5/.env".startswith(p + "/") for p in wide["paths"]))
        self.assertTrue(wide["whole"] and all(w.startswith("/srv/a/l1-") for w in wide["whole"]), wide["whole"])

    def test_a_unit_s_settings_file_is_found_through_a_link_quotes_a_line_that_goes_on_and_a_specifier(self):
        self.tree({
            "/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "",
            # systemctl link: the unit file is a link to the app's own file, which holds a value itself
            "/opt/shop/shop.service": "[Service]\nEnvironment=TOKEN=abc\nEnvironmentFile=/opt/shop/conf/live\n",
            "/opt/shop/conf/live": "A=1", "/opt/shop/readme": "text",
            "/etc/systemd/system/quoted.service": '[Service]\nEnvironmentFile="/etc/app/my settings"\n',
            "/etc/systemd/system/long.service": "[Service]\nExecStart=/bin/true \\\n  --flag\n"
                                                "EnvironmentFile = -/etc/app/spaced\n",
            "/etc/systemd/system/sign.service": "[Service]\nEnvironmentFile=%E/app/by-sign\nLoadCredential=k:%S/app/cred\n",
            "/etc/systemd/system/drop.service.d/10-env.conf": "[Service]\nSetCredential=k:value\n",
            "/etc/app/my settings": "A=1", "/etc/app/spaced": "A=1", "/etc/app/by-sign": "A=1", "/etc/app/plain": "text",
            "/var/lib/app/cred": "k",
        }, links=(("/etc/systemd/system/shop.service", self.tmp + "/opt/shop/shop.service"),))
        deny = ROOT.look_deny()
        for hidden in ("/opt/shop/shop.service", "/opt/shop/conf/live", "/etc/app/my settings", "/etc/app/spaced",
                       "/etc/app/by-sign", "/var/lib/app/cred", "/etc/systemd/system/drop.service.d/10-env.conf"):
            self.assertIn(hidden, deny["paths"])
        self.assertEqual(sorted(deny["units"]),
                         ["/etc/systemd/system/drop.service.d/10-env.conf", "/opt/shop/shop.service"])
        for seen in ("/opt/shop/readme", "/etc/app/plain", "/etc/systemd/system/long.service"):
            self.assertNotIn(seen, deny["paths"])

    def units_named(self, text):
        "What look_units finds in one unit file with this text, written byte by byte: (paths, own unit files)."
        path = self.tmp + "/etc/systemd/system/shop.service"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(text.encode())
        return ROOT.look_units()

    def test_look_joins_the_lines_of_a_unit(self):
        """A comment goes out before lines are joined, and a line goes on in the next one after an odd number of
        backslashes (each case seen with systemd-analyze verify, systemd 255)."""
        named = "EnvironmentFile=/etc/app/live\n"
        for text in (f"# note \\\n{named}", f"; note \\\n{named}", f" \t# note \\\n{named}", f"#\\\n#\\\n{named}",
                     "EnvironmentFile=\\\n# note\n/etc/app/live\n", "EnvironmentFile=\\\n; note \\\n  /etc/app/live\n",
                     f"SyslogIdentifier=a\\\\\n{named}", f"SyslogIdentifier=a\\\\\\\\\n{named}"):
            with self.subTest(text=text):
                self.assertEqual(self.units_named("[Service]\n" + text), (["/etc/app/live"], []))
        for text in ("; note \\\nEnvironment=KEY=1\n", "# note \\\nSetCredential=k:1\n"):
            with self.subTest(text=text):
                own = "/etc/systemd/system/shop.service"
                self.assertEqual(self.units_named("[Service]\n" + text), ([own], [own]))

    def test_look_ends_a_line_of_a_unit(self):
        "CR and LF together, in either order, end one line, so a line that ends in a backslash goes on after them."
        for end in ("\n", "\r\n", "\n\r", "\r", "\0", "\r\n\0"):
            for text in ("[Service]|EnvironmentFile=/etc/app/live|", "[Service]|EnvironmentFile=\\|  /etc/app/live|",
                         "[Service]|# note \\|EnvironmentFile=/etc/app/live", "[Service]|EnvironmentFile=/etc/app/live \\"):
                with self.subTest(end=end, text=text):
                    self.assertEqual(self.units_named(text.replace("|", end)), (["/etc/app/live"], []))

    def test_a_line_of_a_unit_that_goes_on_still_names_its_file(self):
        for text in ("EnvironmentFile=\\\n  /etc/app/live\n", "EnvironmentFile=\\\n\\\n/etc/app/live\n",
                     "ExecStart=/bin/true \\\n  --flag\nEnvironmentFile=-/etc/app/live\n",
                     "SyslogIdentifier=a\\\\\\\n  b\nEnvironmentFile=/etc/app/live\n"):
            with self.subTest(text=text):
                self.assertEqual(self.units_named("[Service]\n" + text), (["/etc/app/live"], []))
        # a comment names no file, and a line that another one goes on in is no setting of its own
        for text in ("# EnvironmentFile=/etc/app/old\n", "# note \\\n# EnvironmentFile=/etc/app/old\n",
                     "SyslogIdentifier=a \\\nEnvironmentFile=/etc/app/old\n"):
            with self.subTest(text=text):
                self.assertEqual(self.units_named("[Service]\n" + text), ([], []))

    def test_look_finds_the_files_of_a_wildcard(self):
        "EnvironmentFile= takes a wildcard and reads each file that it matches; LoadCredential= takes none."
        self.tree({f"/srv/a/{name}": "A" for name in ("1.conf", "2.conf", ".3.conf", "note")})
        both = ["/srv/a/1.conf", "/srv/a/2.conf"]
        for value, files in (("/srv/a/*.conf", both), ("-/srv/a/?.conf", both), ("/srv/a/[12].conf", both),
                             ("/srv/a/[!2].conf", both[:1]), ("/srv/a/[^2].conf", both[:1]),
                             ("/srv/*/1.conf", both[:1]), ("/srv/%i/*.conf", both), ("/srv/a/%i.conf", both)):
            with self.subTest(value=value):
                paths, own = self.units_named(f"[Service]\nEnvironmentFile={value}\n")
                self.assertEqual(([p for p in paths if p != value.lstrip("-")], own), (files, []))
        self.assertEqual(self.units_named("[Service]\nLoadCredential=key:/srv/a/*.conf\n"), (["/srv/a/*.conf"], []))
        self.tree({f"/srv/b/{i}.conf": "A" for i in range(ROOT.LOOK_MATCHES + 10)})     # each, not the first ones
        for value in ("/srv/b/*.conf", "/srv/b/%i.conf"):
            paths, _own = self.units_named(f"[Service]\nEnvironmentFile={value}\n")
            self.assertEqual(len([p for p in paths if p != value]), ROOT.LOOK_MATCHES + 10, value)

    def test_a_name_that_goes_on_in_the_next_line_keeps_its_blanks(self):
        "The backslash is one blank, and the blanks in front of the next line stay (systemd-analyze verify, 255)."
        for text, name in (("my\\\nsettings", "my settings"), ("my\\\n  settings", "my   settings"),
                           ("my \\\n\tsettings", "my  \tsettings"), ("my\\\n# note\n settings", "my  settings")):
            with self.subTest(text=text):
                self.assertEqual(self.units_named(f"[Service]\nEnvironmentFile=/etc/app/{text}\n"),
                                 ([f"/etc/app/{name}"], []))

    def test_look_reads_a_unit_to_its_end(self):
        for size in (256 * 1024, 5 * 1024 * 1024):
            text = "[Service]\n" + "# a long comment\n" * (size // 17 + 1) + "EnvironmentFile=/etc/app/live\n"
            with self.subTest(size=size):
                self.assertGreater(len(text), size)
                self.assertEqual(self.units_named(text), (["/etc/app/live"], []))

    def test_the_first_byte_order_mark_of_a_unit_is_no_part_of_its_line(self):
        "It goes from the first line that starts with one, after the look for comments (systemd-analyze verify, 255)."
        mark, named, live = "\ufeff", "EnvironmentFile=/etc/app/live\n", ["/etc/app/live"]
        for text, paths in ((f"{mark}[Service]\n{named}", live), (f"[Service]\n{mark}{named}", live),
                            (f"[Service]\nEnvironmentFile=\\\n{mark}/etc/app/live\n", live),
                            (f"[Service]\n{mark}# note\n{named}", live), (f"[Service]\n# {mark}\n{mark}{named}", live),
                            (f"[Service]\n{mark}# note\\\n{named}", []),
                            (f"{mark}[Service]\n{mark}{named}", []), (f"[Service]\n {mark}{named}", [])):
            with self.subTest(text=ascii(text)):
                self.assertEqual(self.units_named(text), (paths, []))

    def test_a_specifier_in_a_unit_is_read_from_left_to_right(self):
        for value, path in (("/etc/app/100%%E", "/etc/app/100%E"), ("/etc/app/%%i", "/etc/app/%i"),
                            ("%E/app/%%%%h", "/etc/app/%%h"), ("%S/app/%%E", "/var/lib/app/%E"),
                            ("%T/app", "/tmp/app"), ("%V/app", "/var/tmp/app"),
                            ("/etc/app/50%-a", "/etc/app/50%-a"), ("/etc/app/50%", "/etc/app/50%")):
            for key, more in (("EnvironmentFile=", ""), ("LoadCredential=", "key:")):
                with self.subTest(key=key, value=value):
                    self.assertEqual(self.units_named(f"[Service]\n{key}{more}{value}\n"), ([path], []))

    def test_look_hides_the_folder_above_a_name_that_it_does_not_read(self):
        """A specifier whose value can be a path (%I, %f), and what a wildcard says with a class or a backslash: the
        folder above it is hidden, down to the part before the first one that is not a plain name."""
        self.tree({f"/srv/a/{name}": "A" for name in ("1.conf", "b/2.conf")})
        both, one = ("EnvironmentFile=", "LoadCredential=key:"), ("EnvironmentFile=",)
        for value, folder, keys in (("/srv/a/%I.conf", "/srv/a", both), ("/srv/a/b/%I/x", "/srv/a/b", both),
                                    ("/srv/a/%f", "/srv/a", both), ("/srv/a/%z.conf", "/srv/a", both),
                                    ("/srv/a/%i/%I.conf", "/srv/a", both), ("/srv/a/%J/%i", "/srv/a", both),
                                    ("/srv/a/[[:digit:]].conf", "/srv/a", one), ("/srv/a/[[.1.]].conf", "/srv/a", one),
                                    ("/srv/a/[[=1=]].conf", "/srv/a", one), ("/srv/a/\\1.conf", "/srv/a", one),
                                    ("/srv/a/*/[[:digit:]].conf", "/srv/a", one)):
            for key in keys:
                with self.subTest(key=key, value=value):
                    self.assertEqual(self.units_named(f"[Service]\n{key}{value}\n"), ([folder], []))
        for value in ("/srv/a/[[:digit:]].conf", "/srv/a/\\1.conf"):          # plain names for a credential
            with self.subTest(value=value):
                self.assertEqual(self.units_named(f"[Service]\nLoadCredential=key:{value}\n"), ([value], []))

    def test_look_hides_no_folder_that_a_look_needs_for_a_name_that_it_does_not_read(self):
        "There the files that the name can mean are hidden, and none that the box of a look runs from."
        self.tree({"/etc/shop.env": "A", "/etc/passwd": "", "/etc/shop.d/live": "A", "/etc/note": "x"})
        for value, files in (("/etc/%I.env", {"/etc/shop.env"}), ("/etc/%I/live", {"/etc/shop.d/live"}),
                             ("/etc/[[:alpha:]]hop.env", {"/etc/note", "/etc/shop.d", "/etc/shop.env"})):
            with self.subTest(value=value):
                paths, _own = self.units_named(f"[Service]\nEnvironmentFile={value}\n")
                self.assertLessEqual(files, set(paths))
                self.assertFalse({"/etc", "/etc/passwd", "/etc/systemd"} & set(paths))

    def test_look_hides_each_store_of_credentials(self):
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        stores = {f"{top}/credstore" for top in ("/etc", "/run", "/usr/local/lib", "/usr/lib")}
        self.assertLessEqual(stores, set(ROOT.look_deny()["paths"]))

    def test_look_reads_a_folder_of_drop_ins_that_is_a_link(self):
        self.tree({"/opt/shop/units.d/10-env.conf": "[Service]\nEnvironmentFile=/etc/app/live\nEnvironment=KEY=1\n",
                   "/opt/shop/units.d/readme": "Environment=KEY=1\n"})
        self.tree({}, links=[("/etc/systemd/system/shop.service.d", "../../../opt/shop/units.d"),
                             ("/etc/systemd/system/gone.service.d", "nowhere")])
        shown = "/opt/shop/units.d/10-env.conf"
        self.assertEqual(ROOT.look_units(), (["/etc/app/live", shown], [shown]))

    def test_look_reads_the_folders_of_the_system_s_units_and_four_of_a_user_s(self):
        text = "EnvironmentFile=/etc/app/live\nEnvironment=KEY=1\n"
        own = [f"{top}/systemd/{kind}" for top in ("/etc", "/run") for kind in
               ("system", "system.control", "system.attached", "user")]
        own += ["/usr/local/lib/systemd/system", "/usr/local/lib/systemd/user"]
        others = [f"/run/systemd/{kind}" for kind in ("transient", "generator", "generator.early", "generator.late")]
        others += ["/usr/lib/systemd/system", "/usr/lib/systemd/user"]          # packages wrote these, or systemd did
        for folder in own + others:
            path = f"{folder}/shop.service"
            with self.subTest(folder=folder):
                self.tree({path: "[Service]\n" + text})
                held = [path] if folder in own else []
                self.assertEqual(ROOT.look_units(), (["/etc/app/live", *held], held))
                os.remove(self.tmp + path)
        self.tree({"/etc/systemd/system/dev-swap.swap": "[Swap]\n" + text})
        path = "/etc/systemd/system/dev-swap.swap"
        self.assertEqual(ROOT.look_units(), (["/etc/app/live", path], [path]))

    def test_look_takes_spaces_and_tabs_as_blanks_and_no_other(self):
        for blank in (" ", "\t", " \t "):
            with self.subTest(blank=ascii(blank)):
                text = f"[Service]\n{blank}EnvironmentFile{blank}={blank}/etc/app/live{blank}\n"
                self.assertEqual(self.units_named(text), (["/etc/app/live"], []))
        for blank in ("\u00a0", "\u2003", "\u0085", "\x0b", "\x0c", "\x1c"):
            with self.subTest(blank=ascii(blank)):
                self.assertEqual(self.units_named(f"[Service]\nEnvironmentFile=/etc/app/live{blank}\n"),
                                 (["/etc/app/live" + blank], []))
                self.assertEqual(self.units_named(f"[Service]\n{blank}EnvironmentFile=/etc/app/old\n"), ([], []))

    def test_the_kernel_s_own_folders_are_hidden_and_the_walk_ends_by_its_clock_too(self):
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "", "/srv/app/.env": "A",
                   "/srv/app/log/app.log": "l", "/usr/src/app/.env": "A", "/usr/share/nginx/html/.env": "A",
                   "/usr/share/doc/pkg/example.key": "a package's file"})
        deny = ROOT.look_deny()
        for hidden in ("/sys/kernel/debug", "/sys/kernel/tracing", "/sys/kernel/security", "/sys/firmware/efi/efivars",
                       "/srv/app/.env", "/usr/src/app/.env", "/usr/share/nginx/html/.env"):
            self.assertIn(hidden, deny["paths"])
        self.assertNotIn("/usr/share/doc/pkg/example.key", deny["paths"])       # what a package installed: not searched
        # the walk's time is spent after its first folders: each folder that still waits is hidden whole
        ticks = iter([0.0] + [0.0] * 3 + [10 ** 9] * 10 ** 6)
        with patch.object(ROOT.time, "monotonic", lambda: next(ticks)):
            deny = ROOT.look_deny()

        def hidden(path):
            return any(path == p or path.startswith(p + "/") for p in deny["paths"])
        self.assertTrue(hidden("/srv/app/.env") and hidden("/srv/app/log/app.log"))
        self.assertTrue(deny["whole"])
        # and a walk whose time is spent before it read anything makes no list: no look runs on a guess
        with patch.object(ROOT, "LOOK_LIST_SECONDS", -1), self.assertRaisesRegex(ROOT.Refused, "could not be read in time"):
            ROOT.look_deny()
        # more paths right under / than a unit hides: no box is made, the look is refused
        with self.assertRaisesRegex(ROOT.Refused, "more than 3 paths to hide, and no folders of its apps"):
            ROOT.look_fewer(["/a", "/b", "/c", "/d"], 3)

    def test_what_a_look_left_whose_ops_root_ended_goes_at_a_later_look(self):
        os.makedirs(self.tmp + ROOT.LOOK_RUN, exist_ok=True)
        old, new = time.time() - 4 * ROOT.LOOK_SECONDS - 5, time.time() - 30
        for name, when in (("ops-root-look-1.sh", old), ("ops-root-look-1.run", old), ("ops-root-look-2.run", new)):
            with open(f"{self.tmp}{ROOT.LOOK_RUN}/{name}", "w"):
                pass
            os.utime(f"{self.tmp}{ROOT.LOOK_RUN}/{name}", (when, when))
        ran = []

        def run(argv, **kw):
            ran.append(argv)
            return subprocess.CompletedProcess(argv, 0, b"out\n", b"")
        with patch.object(ROOT.subprocess, "run", run):
            status, out, _ = ROOT.look_run(b"ls\n", deny={"paths": [], "whole": [], "units": [], "docker": None,
                                                         "logs": [], "containers": []})
        self.assertEqual((status, out), (0, "out\n"))
        self.assertEqual(ran[0][:2], ["systemctl", "list-units"])           # first: does a program of the door run on?
        self.assertEqual(ran[1][0], "systemd-run")
        self.assertEqual(ran[1][-2:], ["/bin/bash", f"{ROOT.LOOK_RUN}/ops-root-look-{os.getpid()}.sh"])
        self.assertEqual(sorted(n for n in os.listdir(self.tmp + ROOT.LOOK_RUN) if n != "tmp"), ["ops-root-look-2.run"])

    def test_a_look_is_no_form_of_a_rule_only_host_and_takes_its_script_with_its_sha256(self):
        script = b"ls /var/www\n"
        sha = hashlib.sha256(script).hexdigest()
        self.put("/etc/ops-root/mode", "rule-only\n")
        with self.assertRaisesRegex(ROOT.Refused, "rule-only"):
            self.call("look", data=script, sha256=sha)
        self.put("/etc/ops-root/mode", "fix\n")
        with self.assertRaisesRegex(ROOT.Refused, "sha256"):
            self.call("look", data=script, sha256="0" * 64)
        with self.assertRaisesRegex(ROOT.Refused, "takes the script on stdin"):
            self.call("look")
        with self.assertRaisesRegex(ROOT.Refused, "takes no arguments"):
            self.call("look", "/etc", data=script, sha256=sha)
        self.assertEqual((ROOT.FORMS["look"]["kind"], ROOT.FORMS["look"]["write"], ROOT.FORMS["look"]["window"]),
                         ("look", False, None))

    def look(self, script=b"ls\n", proved=None, ran=(0, "out\n"), deny=None):
        """One look on a fix host whose box is not built here: what the test of the box said, and what the box
        printed."""
        self.put("/etc/ops-root/mode", "fix\n")
        deny = deny or {"paths": [], "whole": [], "units": [], "docker": None, "logs": [], "containers": []}
        seen = []

        def run(data, given=None):
            seen.append(data)
            return ran[0], ran[1], deny
        with patch.object(ROOT, "look_proved", lambda: proved), patch.object(ROOT, "look_run", run):
            return self.call("look", data=script, sha256=hashlib.sha256(script).hexdigest()), seen

    def test_a_look_answers_what_the_script_printed_and_says_what_it_hid_whole(self):
        self.assertEqual(self.look(), ("out", [b"ls\n"]))
        self.assertEqual(self.look(ran=(0, ""))[0], "(no output)")
        self.assertEqual(self.look(ran=(1, "grep found nothing\n"))[0], "grep found nothing\n(the script ended with status 1)")
        self.assertEqual(self.look(ran=(124, "part\n"))[0],
                         "part\n(the look ended with status 124, at its limit of 120 seconds)")
        deny = {"paths": ["/srv/certs"], "whole": ["/srv/certs"], "units": ["/etc/systemd/system/a.service"],
                "docker": None, "logs": [], "containers": []}
        self.assertEqual(self.look(deny=deny)[0],
                         "out\n(hidden whole, with all that is in them: too many files, folders or secret names, more "
                         "paths to hide than one box takes, too deep or too long a path, not readable, not reached by "
                         "the list of this host's files, or a name that no rule can write: /srv/certs)\n"
                         "(unit files that hold a value themselves are hidden: /etc/systemd/system/a.service)")
        # a host whose box did not pass its own test runs no look at all
        with self.assertRaisesRegex(ROOT.Refused, r"did not pass its own test here \(FAULT read a-secret-name\)"):
            self.look(proved="FAULT read a-secret-name")

    def test_the_box_s_own_test_runs_once_for_a_version_a_boot_and_a_systemd_and_only_a_pass_is_kept(self):
        self.put("/etc/ops-root/mode", "fix\n")
        ran, said = [], ["DONE 0\n"]

        def run(script, deny=None):
            ran.append(script.decode())
            return 0, said[0], {}

        def version(argv, **kw):
            return 0, "systemd 255 (255.4-1ubuntu8)\n+PAM"
        with patch.object(ROOT, "look_run", run), patch.object(ROOT, "run", version), \
                patch.object(ROOT, "BOOT_ID", "/etc/boot_id"):
            self.put("/etc/boot_id", "boot-1\n")
            self.assertIsNone(ROOT.look_proved())
            self.assertIsNone(ROOT.look_proved())
            self.assertEqual(len(ran), 1)                       # once
            self.assertIn(f"{ROOT.STATE}/look/canary/secret", ran[0])
            self.assertIn(f"{ROOT.LOOK_CHECK}/.env", ran[0])
            self.assertIn(ROOT.LOOK_CHECK + '/a b%c"d\\e/.env', ran[0])
            self.assertIn(f"{ROOT.LOOK_CHECK}/plain-target.conf", ran[0])
            self.assertIn(f"{ROOT.LOOK_CHECK}/link.env", ran[0])
            self.assertIn(f"{ROOT.LOOK_CHECK}/plain-hard.conf", ran[0])
            self.assertIn(f"{ROOT.LOOK_CHECK}/plain-app.conf", ran[0])
            self.assertFalse(os.path.exists(self.tmp + ROOT.LOOK_CHECK))          # the test's own files are gone
            self.assertFalse(os.path.exists(self.tmp + ROOT.STATE + "/look/canary"))
            self.put("/etc/boot_id", "boot-2\n")              # a new boot: the box is tried again
            said[0] = "FAULT read a-secret-name\nFAULT socket unix\nDONE 0\n"
            self.assertEqual(ROOT.look_proved(), "FAULT read a-secret-name; FAULT socket unix")
            self.assertEqual(ROOT.look_proved(), "FAULT read a-secret-name; FAULT socket unix")
            self.assertEqual(len(ran), 3)                       # a fault is not kept: each look tries the box again
            said[0] = "STRIPE_API_KEY=sk_live_" + "0" * 24 + "\nDONE 0\n"
            self.assertEqual(ROOT.look_proved(), "FAULT scrub output")
            self.assertEqual(len(ran), 4)
            said[0] = "DONE 0\n"                                # and a box that holds now is a pass from then on
            self.assertIsNone(ROOT.look_proved())
            self.assertIsNone(ROOT.look_proved())
            self.assertEqual(len(ran), 5)
            for bad in ("", "FINE\n", "DONE 127\n"):          # a test that did not run to its end is no pass
                self.put("/etc/boot_id", f"boot-{bad!r}\n")
                said[0] = bad
                self.assertIn("did not run to its end", ROOT.look_proved())
            with patch.object(ROOT, "VERSION", ROOT.VERSION + 1):      # a new version of this file: tried again
                said[0] = "DONE 0\n"
                self.assertIsNone(ROOT.look_proved())
            with patch.object(ROOT, "LOOK_TEST", ROOT.LOOK_TEST + "# changed\n"):
                before_runs = len(ran)
                self.assertIsNone(ROOT.look_proved())
                self.assertEqual(len(ran), before_runs + 1)

    def test_the_box_of_a_look_names_each_way_that_it_closes(self):
        deny = {"paths": ["/etc/ssh", "/srv/app/.env"], "whole": [], "units": [], "docker": "/var/lib/docker",
                "logs": ["/var/lib/docker/containers/a/a-json.log"], "containers": ["abc=web"]}
        argv = ROOT.look_box("ops-root-look-7", deny)
        self.assertEqual(argv[:7], ["systemd-run", "--pipe", "--wait", "--collect", "--quiet", "--unit", "ops-root-look-7"])
        props = [argv[i + 1] for i, word in enumerate(argv) if word == "--property"]
        for needed in ("DynamicUser=yes", "AmbientCapabilities=CAP_DAC_READ_SEARCH",
                       "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "NoNewPrivileges=yes", "ProtectSystem=strict",
                       "ProtectHome=read-only", "PrivateNetwork=yes",
                       "RestrictAddressFamilies=~AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET", "PrivateIPC=yes",
                       "PrivateDevices=yes", "ProtectProc=invisible", "RestrictNamespaces=yes",
                       "SystemCallArchitectures=native", "SystemCallErrorNumber=EPERM", "MemoryMax=512M",
                       "TasksMax=64", "LimitNOFILE=1024", "RuntimeMaxSec=120", "TimeoutStopSec=5",
                       "ReadOnlyPaths=/ /tmp /var/tmp", "TemporaryFileSystem=/run/ops-root-look/tmp:size=64M,mode=1777",
                       "TemporaryFileSystem=/var/lib/docker:ro",
                       "BindReadOnlyPaths=-/var/lib/docker/containers/a/a-json.log",
                       "InaccessiblePaths=-/etc/ssh", "InaccessiblePaths=-/srv/app/.env"):
            self.assertIn(needed, props)
        calls = next(p for p in props if p.startswith("SystemCallFilter=~")).removeprefix("SystemCallFilter=~")
        for refused in ("@network-io", "open_by_handle_at", "name_to_handle_at", "io_uring_setup", "io_uring_enter",
                        "ptrace", "mount"):
            self.assertIn(refused, calls.split())
        self.assertIn("--setenv=LOOK_CONTAINERS=abc=web", argv)
        self.assertIn("--setenv=TMPDIR=/run/ops-root-look/tmp", argv)
        self.assertFalse(any(p.startswith(("PrivateTmp", "User=")) for p in props))

    def test_a_name_with_a_space_or_a_quote_is_one_word_of_the_box_and_one_that_no_word_takes_hides_its_folder(self):
        self.assertEqual(ROOT.look_word("-/srv/app/.env"), "-/srv/app/.env")
        self.assertEqual(ROOT.look_word("-/srv/caf\u00e9/.env"), "-/srv/caf\u00e9/.env")
        self.assertEqual(ROOT.look_word("-/var/www/My Site/.env"), '"-/var/www/My Site/.env"')
        self.assertEqual(ROOT.look_word('-/srv/a"b\\c d/x.key'), '"-/srv/a\\"b\\\\c d/x.key"')
        self.assertEqual(ROOT.look_word("-/srv/$HOME *?/x.key"), '"-/srv/$HOME *?/x.key"')
        # systemd reads a quoted word as shlex does for these: the word is the path, whatever a stranger named it
        for path in ("/var/www/My Site/.env", '/srv/a"b\\c d/x.key', "/srv/it's/x.key", "/srv/a  b/-x/.env"):
            self.assertEqual(shlex.split(ROOT.look_word("-" + path)), ["-" + path])
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": "",
                   "/srv/shop/up loads/x y.env": "A", "/srv/shop/up loads/photo.jpg": "p",
                   "/srv/shop/odd%name/.env": "A", "/srv/shop/odd%name/readme": "r",
                   "/srv/other/line\nend/id_rsa": "k", "/srv/shop/log/app.log": "l"})
        deny = ROOT.look_deny()
        self.assertIn("/srv/shop/up loads/x y.env", deny["paths"])
        self.assertIn("/srv/shop/odd%name/.env", deny["paths"])
        self.assertIn("/srv/other", deny["paths"])                        # a line end in a name: the folder above it
        self.assertIn("/srv/other", deny["whole"])                        # and the answer of the look says so
        self.assertNotIn("/srv/shop", deny["paths"])
        props = ROOT.look_box("u", dict(deny, paths=["/srv/shop/up loads/x y.env"]))
        self.assertIn('InaccessiblePaths="-/srv/shop/up loads/x y.env"', props)

    def gate_taken(self):
        """True when a write holds the gate: a look cannot pass it now."""
        with open(self.tmp + ROOT.LOOK_GATE, "a") as gate:
            try:
                fcntl.flock(gate, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError:
                return True
            fcntl.flock(gate, fcntl.LOCK_UN)
            return False

    def beside_a_look(self, write):
        """The order of what happened when `write` runs while a look runs, with a second look that comes while the
        write waits: the write's rename comes only after the first look, and the second look only after the rename."""
        order, started, release, rename = [], threading.Event(), threading.Event(), os.replace

        def renamed(source, target, **folders):
            order.append("renamed")
            return rename(source, target, **folders)

        def looks():
            with ROOT.look_lock(shared=True):
                order.append("look runs")
                started.set()
                release.wait(20)
                order.append("look ends")

        def writes():
            with patch.object(ROOT.os, "replace", renamed):
                write()

        def late():
            with ROOT.look_lock(shared=True):
                order.append("late look")
        reader = threading.Thread(target=looks)
        reader.start()
        self.assertTrue(started.wait(10))
        writer = threading.Thread(target=writes)
        writer.start()
        for _ in range(200):                # until the write holds the gate, where it waits for the look
            if self.gate_taken():
                break
            time.sleep(0.05)
        else:
            self.fail("the write took no lock of the looks")
        self.assertEqual(order, ["look runs"])          # the write waits
        second = threading.Thread(target=late)
        second.start()
        time.sleep(0.3)                     # room for a second look that passed the waiting write to say so
        self.assertEqual(order, ["look runs"])
        release.set()
        for thread in (writer, second, reader):
            thread.join(20)
            self.assertFalse(thread.is_alive())
        self.assertEqual(order, ["look runs", "look ends", "renamed", "late look"])
        return order

    def test_a_write_of_a_file_waits_for_the_looks_that_run_and_a_look_for_a_write(self):
        self.tree({"/etc/app/settings": "old"})
        self.beside_a_look(lambda: ROOT.replace("/etc/app/settings", b"new", 0o600))
        self.assertEqual(self.get("/etc/app/settings"), "new")

    def test_each_form_that_puts_a_file_in_its_place_waits_for_the_looks_that_run(self):
        # place puts a key's new value into a settings file, which a look hides by itself: a rename there during a
        # look would show the new key, and so would the temporary file beside it
        old = "OLD-KEY-VALUE"
        self.put("/etc/ops-root/mode", "fix\n")
        self.put("/etc/restic/b2.env", f"B2_ACCOUNT_KEY={old}\n", 0o600)
        digest = hashlib.sha256(old.encode()).hexdigest()
        self.beside_a_look(lambda: self.call("place", "/etc/restic/b2.env", "B2_ACCOUNT_KEY", digest,
                                             data=b"NEW-KEY-VALUE\n"))
        self.assertEqual(self.get("/etc/restic/b2.env"), "B2_ACCOUNT_KEY=NEW-KEY-VALUE\n")
        self.assertEqual([n for n in os.listdir(self.tmp + "/etc/restic") if n.startswith(".ops-root-")], [])
        # a file install
        data = b"A=1\n"
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        os.makedirs(self.tmp + "/var/www/shop/shared")  # round 5 (T-8641): no nginx file; an app tree's file instead
        self.beside_a_look(lambda: self.call("file", "/var/www/shop/shared/app.env", "0600", me, data=data,
                                             sha256=hashlib.sha256(data).hexdigest()))
        self.assertEqual(self.get("/var/www/shop/shared/app.env"), "A=1\n")
        # hide, which writes this host's own list
        self.beside_a_look(lambda: self.call("hide", "/srv/app/private"))

    def test_a_form_that_writes_runs_no_program_beside_a_look_and_no_look_runs_beside_it(self):
        # passwd puts a new /etc/shadow in the old one's place, a script can do it with a settings file, a package's
        # install with a file of /etc: each form that writes waits for the looks that run, whatever it runs
        self.put("/etc/ops-root/mode", "fix\n")
        order, started, release = [], threading.Event(), threading.Event()

        def looks():
            with ROOT.look_lock(shared=True):
                order.append("look runs")
                started.set()
                release.wait(20)
                order.append("look ends")

        running, finish = threading.Event(), threading.Event()

        def program(argv, **kw):
            order.append("the form's program runs")
            running.set()
            finish.wait(20)
            return 0, "done"
        nothing = {"paths": [], "whole": [], "units": [], "docker": None, "logs": [], "containers": []}
        reader = threading.Thread(target=looks)
        reader.start()
        self.assertTrue(started.wait(10))
        with patch.object(ROOT, "run", program), patch.object(ROOT, "systemctl", lambda *words: (0, "")):
            # a form that writes only this file's own state waits for no look: the door's cancel of the countdown
            # after a script must not come late
            self.assertEqual(self.call("timer", "cancel")[:25], "the rollback timer is off")
            self.assertEqual(self.call("restart", "nginx"), "nginx.service restarted")
            self.assertEqual(order, ["look runs"])      # both answered while the look still runs
            writer = threading.Thread(target=lambda: self.call("exec", "ls", "/etc"))
            writer.start()
            for _ in range(200):
                if self.gate_taken():
                    break
                time.sleep(0.05)
            else:
                self.fail("the form took no lock of the looks")
            self.assertEqual(order, ["look runs"])
            # a look that comes while the form waits, or while it runs, waits a short time and is then refused
            with patch.object(ROOT, "LOOK_WAIT", 0.5), \
                    self.assertRaisesRegex(ROOT.Refused, "a form of the door writes on this host now"):
                ROOT.look_run(b"ls\n", deny=nothing)
            release.set()
            self.assertTrue(running.wait(20))           # the look ended, and the form's program runs now
            with patch.object(ROOT, "LOOK_WAIT", 0.5), \
                    self.assertRaisesRegex(ROOT.Refused, "a form of the door writes on this host now"):
                ROOT.look_run(b"ls\n", deny=nothing)    # and while it runs, too
            finish.set()
            writer.join(20)
            reader.join(20)
        self.assertEqual(order[:3], ["look runs", "look ends", "the form's program runs"])
        self.assertFalse(self.gate_taken())             # and the form let go of it
        # a read of the fixed kind, and a look, take no lock of the host's writes
        self.assertFalse(ROOT.FORMS["look"]["write"])
        # each form of the list is a form, and each one that runs the agent's own program or an account's or a
        # package's tool is in it
        self.assertTrue(ROOT.LOOK_WRITERS <= set(ROOT.FORMS), ROOT.LOOK_WRITERS - set(ROOT.FORMS))
        self.assertTrue({"exec", "script", "run", "passwd-lock", "app-new", "install", "purge"} <= ROOT.LOOK_WRITERS)

    def test_the_box_s_own_test_keeps_its_pass_while_a_write_runs_and_the_timer_s_restore_is_a_write(self):
        self.put("/etc/ops-root/mode", "fix\n")
        self.put("/etc/boot_id", "boot-1\n")
        with patch.object(ROOT, "look_run", lambda script, deny=None: (0, "DONE 0\n", {})), \
                patch.object(ROOT, "run", lambda argv, **kw: (0, "systemd 255")), \
                patch.object(ROOT, "BOOT_ID", "/etc/boot_id"):
            with ROOT.look_writes():                    # a long write holds the looks' lock
                done = []
                proves = threading.Thread(target=lambda: done.append(ROOT.look_proved()))
                proves.start()
                proves.join(10)
                self.assertEqual(done, [None])          # the pass is kept with no wait for that lock
        self.assertTrue(json.loads(self.get(ROOT.STATE + "/look/checked"))["passed"])
        # the rollback timer's restore puts files back as new files: it is a write
        folder = self.tmp + ROOT.STATE + "/rollback"
        os.makedirs(folder, exist_ok=True)
        with open(folder + "/snapshot.tar", "w"):
            pass
        seen = []
        with patch.object(ROOT, "restore", lambda snapshot: seen.append(self.gate_taken()) or True), \
                patch.object(ROOT, "run", lambda argv, **kw: (0, "")), \
                patch.object(ROOT, "systemctl", lambda *words, **kw: (0, "")), \
                patch.object(ROOT, "restart", lambda *units: None), \
                patch.object(ROOT, "tree_state", lambda path: None):
            self.assertTrue(ROOT.fire())
            self.assertEqual(seen, [True])
            self.assertFalse(self.gate_taken())
            # and it never waits for a form that writes, which can be the script that the countdown guards: after
            # its short wait it puts the files back with no lock
            held, release = threading.Event(), threading.Event()

            def long_write():
                with ROOT.look_lock(shared=False):
                    held.set()
                    release.wait(20)
            writer = threading.Thread(target=long_write)
            writer.start()
            self.assertTrue(held.wait(10))
            os.makedirs(folder, exist_ok=True)
            with open(folder + "/snapshot.tar", "w"):
                pass
            started = time.monotonic()
            with patch.object(ROOT, "LOOK_SECONDS", -9):        # the wait of fire: one second
                self.assertTrue(ROOT.fire())
            self.assertLess(time.monotonic() - started, 15)
            self.assertEqual(len(seen), 2)
            release.set()
            writer.join(20)

    def test_no_look_starts_beside_a_program_of_the_door_that_runs_on_after_its_call(self):
        # a script whose call ended before it (the door's session went away), a package's install that goes on, the
        # rollback timer's restore: each is a unit of this file's own that holds no lock
        nothing = {"paths": [], "whole": [], "units": [], "docker": None, "logs": [], "containers": []}
        listed, ran = [""], []

        def run(argv, **kw):
            ran.append(argv[0])
            return (0, listed[0]) if argv[0] == "systemctl" else (0, "")

        def box(argv, **kw):
            ran.append(argv[0])
            return subprocess.CompletedProcess(argv, 0, b"out\n", b"")
        with patch.object(ROOT, "run", run), patch.object(ROOT.subprocess, "run", box):
            for unit in ("ops-root-script-4711.service", "ops-root-run-12.service", "ops-root-exec-9.service",
                         "ops-root-upgrade-1794600000.service", "ops-root-rollback.service"):
                listed[0] = f"{unit} loaded active running a unit\nops-root-look-5.service loaded active running x\n"
                with self.subTest(unit=unit), self.assertRaisesRegex(
                        ROOT.Refused, f"a program that the door started still runs on this host .{unit}."):
                    ROOT.look_run(b"ls\n", deny=nothing)
            self.assertNotIn("systemd-run", ran)
            # another look, the unit of a boot, and what is no unit of this file: none of them holds a look back
            listed[0] = (f"ops-root-look-5.service loaded active running x\n{ROOT.BOOT_UNIT} loaded active exited y\n"
                         "nginx.service loaded active running z\nout\n")
            self.assertEqual(ROOT.look_run(b"ls\n", deny=nothing)[:2], (0, "out\n"))
        self.assertFalse(self.gate_taken())

    def test_a_look_waits_a_short_time_for_another_look_s_test_of_the_box_and_is_then_refused(self):
        self.put("/etc/boot_id", "boot-1\n")
        os.makedirs(self.tmp + ROOT.STATE + "/look", exist_ok=True)
        held, release = threading.Event(), threading.Event()

        def tests():
            with open(self.tmp + ROOT.STATE + "/look/check.lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                held.set()
                release.wait(20)
        other = threading.Thread(target=tests)
        other.start()
        self.assertTrue(held.wait(10))
        with patch.object(ROOT, "run", lambda argv, **kw: (0, "systemd 255")), \
                patch.object(ROOT, "BOOT_ID", "/etc/boot_id"), patch.object(ROOT, "LOOK_WAIT", 0.5), \
                patch.object(ROOT, "look_run", lambda script, deny=None: (0, "DONE 0\n", {})):
            started = time.monotonic()
            with self.assertRaisesRegex(ROOT.Refused, "another look tests this host's box now"):
                ROOT.look_proved()
            self.assertLess(time.monotonic() - started, 15)
            release.set()
            other.join(20)
            self.assertIsNone(ROOT.look_proved())       # and when that test has ended, this one runs its own

    def test_a_write_inside_a_write_takes_the_lock_one_time(self):
        # self-update puts five files in place: one wait for the looks that run, and no wait for itself
        self.tree({"/etc/app/a": "old", "/etc/app/b": "old"})
        taken = []
        real = ROOT.look_lock

        @contextlib.contextmanager
        def counted(shared):
            taken.append(shared)
            with real(shared):
                yield
        with patch.object(ROOT, "look_lock", counted):
            with ROOT.look_writes():
                ROOT.replace("/etc/app/a", b"new", 0o600)
                ROOT.replace("/etc/app/b", b"new", 0o600)
            self.assertEqual(taken, [False])
            ROOT.replace("/etc/app/a", b"newer", 0o600)         # and afterwards each write takes it again
            self.assertEqual(taken, [False, False])
        self.assertEqual((self.get("/etc/app/a"), self.get("/etc/app/b")), ("newer", "new"))
        self.assertFalse(self.gate_taken())

    def test_a_write_waits_for_a_look_that_lost_its_ops_root_but_not_for_an_old_mark(self):
        os.makedirs(self.tmp + ROOT.LOOK_RUN, exist_ok=True)
        mark = self.tmp + ROOT.LOOK_RUN + "/ops-root-look-9.run"
        with open(mark, "w"):
            pass
        old = time.time() - ROOT.LOOK_SECONDS - 11
        os.utime(mark, (old, old))
        started = time.monotonic()
        ROOT.look_quiet()                                   # a mark older than a look can run: no wait
        self.assertLess(time.monotonic() - started, 10)
        ahead = time.time() + 3600
        os.utime(mark, (ahead, ahead))                      # a mark from far in the future: a clock that went back
        started = time.monotonic()
        ROOT.look_quiet()
        self.assertLess(time.monotonic() - started, 10)
        os.utime(mark, None)                                # a look that can still run
        done = []
        waiter = threading.Thread(target=lambda: (ROOT.look_quiet(), done.append(1)))
        waiter.start()
        time.sleep(1.3)
        self.assertEqual(done, [])
        os.remove(mark)                                     # it ended
        waiter.join(5)
        self.assertEqual(done, [1])

    def test_hide_adds_one_path_to_the_host_s_own_list_and_no_path_that_a_box_needs(self):
        self.put("/etc/ops-root/mode", "fix\n")
        self.assertEqual(self.call("hide", "/srv/app/private"), "/srv/app/private is hidden from now on")
        self.assertEqual(self.call("hide", "/srv/app/private"), "/srv/app/private is hidden already")
        self.assertEqual(self.call("hide", "/var/www"), "/var/www is hidden already")
        self.assertEqual(self.get("/etc/ops-root/hidden"), "/srv/app/private\n")
        self.assertIn("/srv/app/private", ROOT.hidden_paths())
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n", "/etc/passwd": ""})
        self.assertIn("/srv/app/private", ROOT.look_deny()["paths"])
        # a link to a part of the system is that part: /var/run is a link to /run on a real host
        os.makedirs(self.tmp + "/run/systemd", exist_ok=True)
        os.makedirs(self.tmp + "/var", exist_ok=True)
        os.symlink(self.tmp + "/run", self.tmp + "/var/run")
        for bad in ("/etc", "relative/path", "/srv/app/../x", "/srv/my app", "/srv/app/", "/etc/ops-root/mode",
                    "/srv/a\nb", "/usr/bin", "/usr/local/bin/tool", "/bin/bash", "/lib/x86_64-linux-gnu",
                    "/etc/systemd/system", "/etc/passwd", "/var/log/nginx", "/run/systemd/x", "/proc/1",
                    # a folder above a part that the boxes run from, and a link to one
                    "/var/lib", "/etc/ssl", "/var/log", "/run/systemd", "/var/run/systemd", "/var/lib/ops-root/look",
                    "/usr/local/lib", "/etc/hosts", "/etc/resolv.conf", "/etc/machine-id", "/etc/dbus-1/system.d"):
            with self.subTest(bad=bad), self.assertRaises(ROOT.Refused):
                self.call("hide", bad)
        self.put("/etc/ops-root/mode", "rule-only\n")
        with self.assertRaisesRegex(ROOT.Refused, "rule-only"):
            self.call("hide", "/srv/app/other")

    def test_a_secret_symlink_or_dot_symlink_or_hardlink_hides_its_canonical_target_and_never_a_system_path(self):
        """R07a: a secret-named symlink (`.env -> /srv/app/benign_name.conf`, including `cfg_hop/../dotdot_secret.txt`
        where `cfg_hop` is a directory symlink), a home dot-symlink (`~/.aws_creds -> /opt/shared/creds`, even when
        `len(dots) > LOOK_HOME`), a unit settings symlink, or a hardlink sharing `(st_dev, st_ino)` with `.env` or
        `LOOK_KEYS` (`/etc/mysql/debian.cnf`) hides the canonical target, while symlinks to `/etc/passwd` never do."""
        self.tree({
            "/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n",
            "/etc/passwd": "deploy:x:1001:1001::/home/deploy:/bin/bash\n",
            "/etc/mysql/debian.cnf": "MYSQL-DEBIAN-CNF-SECRET",
            "/srv/app/benign_name.conf": "PLAIN-ENV-TARGET",
            "/srv/real_cfg/chained.txt": "CHAINED-ENV-TARGET",
            "/srv/real_cfg/sub/leaf.txt": "LEAF",
            "/srv/real_cfg/dotdot_secret.txt": "DOTDOT-AFTER-DIR-SYMLINK-SECRET",
            "/srv/shared_store/item.txt": "DIR-LINK-TARGET",
            "/srv/outside/from_whole.txt": "EXTERNAL-FROM-WHOLE",
            "/opt/shared/creds": "HOME-DOT-LINK-TARGET",
            "/opt/shared/late_creds": "HOME-OVER-LIMIT-EXT-TARGET",
            "/opt/shared/ssh_dir/id_custom": "HOME-DOT-DIR-TARGET",
            "/srv/unit_cfg/plain_unit.conf": "UNIT-LINK-TARGET",
            "/etc/systemd/system/linked-env.service": "[Service]\nEnvironmentFile=/etc/shop/env_link\nExecStart=/bin/true\n",
            "/srv/hard/.env": "HARDLINK-SECRET",
            "/srv/only_unsearched/.env": "UNSEARCHED-HARDLINK-SECRET",
            "/var/cache/man/index.db": "MAN-INDEX",
            "/srv/app/local_link_py_target.py": "PY-SECRET",
            "/srv/app/__pycache__/local_settings.cpython-312.pyc": "PYC-BESIDE-LINK",
            "/srv/app/readme.md": "VISIBLE-README",
            "/usr/share/doc/x/example.pem": "PACKAGE-DOC",
        }, links=(
            ("/srv/app/.env", "/srv/app/benign_name.conf"),
            ("/srv/app/cfg_hop", "/srv/real_cfg/sub"),
            ("/srv/app/.env.staging", "cfg_hop/../chained.txt"),
            ("/srv/app/.env.dotdot", "cfg_hop/../dotdot_secret.txt"),
            ("/srv/app/secrets", "/srv/shared_store"),
            ("/srv/certs/.env", "/srv/outside/from_whole.txt"),
            ("/srv/app/local_settings.py", "/srv/app/local_link_py_target.py"),
            ("/srv/app/.env.loop", "/srv/app/.env.loop"),
            ("/home/deploy/.aws_creds", "/opt/shared/creds"),
            ("/home/deploy/.zz_late_creds", "/opt/shared/late_creds"),
            ("/home/deploy/.ssh", "/opt/shared/ssh_dir"),
            ("/home/deploy/.evil_passwd", "/etc/passwd"),
            ("/srv/app/.evil_etc", "/etc"),
            ("/etc/shop/env_link", "/srv/unit_cfg/plain_unit.conf"),
            ("/etc/ssl/certs/ca.pem", "/usr/share/doc/x/example.pem"),
        ))
        self.tree({f"/srv/certs/c{i}.pem": "k" for i in range(ROOT.LOOK_ALIKE + 2)})
        # Hardlinks before/after `.env`, in another folder, to LOOK_KEYS (`/etc/mysql/debian.cnf`), and in LOOK_UNSEARCHED
        os.link(self.tmp + "/srv/hard/.env", self.tmp + "/srv/hard/!before_benign.conf")
        os.link(self.tmp + "/srv/hard/.env", self.tmp + "/srv/hard/z_after_benign.conf")
        os.makedirs(self.tmp + "/srv/elsewhere", exist_ok=True)
        os.link(self.tmp + "/srv/hard/.env", self.tmp + "/srv/elsewhere/plain_copy.txt")
        os.link(self.tmp + "/etc/mysql/debian.cnf", self.tmp + "/srv/elsewhere/debian_copy.txt")
        os.link(self.tmp + "/srv/only_unsearched/.env", self.tmp + "/var/cache/man/sneaky_copy.txt")

        deny = ROOT.look_deny()
        paths = set(deny["paths"])

        def is_hidden(path):
            return any(path == p or path.startswith(p + "/") for p in paths)

        for target in ("/srv/app/benign_name.conf", "/srv/real_cfg/chained.txt", "/srv/real_cfg/dotdot_secret.txt",
                       "/srv/shared_store", "/srv/outside/from_whole.txt", "/opt/shared/creds",
                       "/opt/shared/late_creds", "/opt/shared/ssh_dir", "/srv/unit_cfg/plain_unit.conf",
                       "/srv/hard/.env", "/srv/hard/!before_benign.conf", "/srv/hard/z_after_benign.conf",
                       "/srv/elsewhere/plain_copy.txt", "/srv/elsewhere/debian_copy.txt",
                       "/var/cache/man/sneaky_copy.txt", "/srv/app/local_link_py_target.py", "/srv/app/__pycache__"):
            self.assertTrue(is_hidden(target), (target, sorted(paths)))
        inodes = {tuple(x) for x in deny["inodes"]}
        for sec_file in ("/srv/hard/.env", "/etc/mysql/debian.cnf", "/srv/only_unsearched/.env"):
            st_sec = os.lstat(self.tmp + sec_file)
            self.assertIn((st_sec.st_dev, st_sec.st_ino), inodes)
        for kept_open in ("/etc/passwd", "/etc", "/srv/app/readme.md", "/usr/share/doc/x/example.pem",
                          "/var/cache/man/index.db"):
            self.assertFalse(is_hidden(kept_open), kept_open)

        # Even when len(dots) > LOOK_HOME collapses `/home/deploy`, external dot-symlink targets stay hidden
        self.tree({f"/home/deploy/.dot_{i:03d}": "d" for i in range(12)})
        with patch.object(ROOT, "LOOK_HOME", 5):
            over_home = set(ROOT.look_deny()["paths"])
        self.assertIn("/home/deploy", over_home)
        self.assertIn("/opt/shared/creds", over_home)
        self.assertIn("/opt/shared/late_creds", over_home)

    def test_read_time_projection_and_output_scrubber_redact_credentials_and_close_mid_look_renames(self):
        """R07b: LookFuse (/dev/fuse protocol 7.31) and look_scrub_text redact credentials with [REDACTED BY OPS-ROOT],
        preserve .sh/.py/.js code expressions, keep exact UTF-8 byte lengths across chunked FUSE_READs, scrub live
        log appends, enforce canonical symlink/hardlink hiding on LOOKUP/OPEN, and block mid-look atomic renames."""
        pem = (
            "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            + ("MIIE" + "B" * 60 + "\n") * 3
            + "Cg==\n"
            + "-----END " + "RSA PRIVATE KEY-----"
        )
        pem_rfc1421 = (
            "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            "Proc-Type: 4,ENCRYPTED\n"
            "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
            + ("MIIE" + "G" * 60 + "\n") * 2
            + "Cg==\n"
            + "-----END " + "RSA PRIVATE KEY-----"
        )
        docker_json_pem = (
            '{"log":"-----BEGIN ' + "RSA PRIVATE KEY-----\\n"
            + ("MIIE" + "F" * 60 + "\\n") * 2
            + "Cg==\\n-----END " + 'RSA PRIVATE KEY-----\\n","stream":"stderr"}'
        )
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsInJvbGUiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        stripe_sk = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
        stripe_rk = "rk_live_" + "z9Y8x7W6v5U4t3S2r1Q0p9O8"
        gh_tok = "ghp_" + "M1n2O3p4Q5r6S7t8U9v0W1x2Y3z4A5b6"
        gh_pat = "github_pat_" + "11ABCDEF0_0123456789abcdefghijklmnop"
        aws_ak = "AKIA" + "IOSFODNN7EXAMPLE"
        slack_tok = "xoxb-" + "111122223333-444455556666-abcdef0123456789abcdef"
        utf8_pw = "p\u00e4ssw\u00f6rd_\u20ac_secret_value_99"
        bcrypt_dbl = "$2b$12$KIX9aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"
        bcrypt_sgl = "$2b$12$SingleQuotedBcryptHashValue990123"
        dollar_pw = "$uperSecret1_value_999999"
        code_lines = (
            "token=$(cat /run/tok)\n"
            'token="$(cat /run/tok)"\n'
            "token=${SECRET_TOKEN}\n"
            'secret = os.environ["K"]\n'
            'secret = os.environ.get("K")\n'
            "const apiKey = process.env.API_KEY;\n"
            "token = client.get_token(user)\n"
            "def verify(token: CustomTok, secret: Optional[str] = None):\n"
            '    if token == "expected":\n'
        )
        raw_conf = (
            "PORT=8080\n"
            "max_tokens: 4096\n"
            "EnvironmentFile=/etc/iil/settings\n"
            "LoadCredential=cron:/etc/cron.key2\n"
            "DATABASE_URL=postgres://shopuser:s3cr3tp4ss@db.internal:5432/shop\n"
            f"STRIPE_KEY={stripe_sk}\n"
            f"RESTRICTED={stripe_rk}\n"
            f"GH={gh_tok}\n"
            f"GHPAT={gh_pat}\n"
            f"AWS_ID={aws_ak}\n"
            f"SLACK={slack_tok}\n"
            f"AUTH_JWT={jwt}\n"
            f"UTF8_PASSWORD={utf8_pw}\n"
            f'PASSWORD_HASH="{bcrypt_dbl}"\n'
            f"PASSWORD_HASH_SINGLE='{bcrypt_sgl}'\n"
            f"SUPER_PASSWORD={dollar_pw}\n"
            "Authorization: Bearer super_secret_bearer_99\n"
            'APP_SECRET="my_inline_secret_value"\n'
            '{"clientSecret": "json_secret_9876", "primary_key": "id"}\n'
            '{"type": "service_account", "client_secret": "gcp_sa_secret_val_999999"}\n'
            "2026-12-01 INFO login from 10.0.0.5 for admin password=log_admin_secret_pw_9999\n"
            '    return Client(api_key="hardcoded_client_secret_99")\n'
            f"{code_lines}"
            f"{pem}\n"
            f"{pem_rfc1421}\n"
            f"{docker_json_pem}\n"
            "AFTER_PEM=ok\n"
        )
        scrubbed = ROOT.look_scrub_text(raw_conf)
        self.assertEqual(ROOT.look_scrub_text(scrubbed), scrubbed)
        self.assertEqual(ROOT.LOOK_FUSE_DIR_MAX, ROOT.LOOK_ENTRIES)
        self.assertIn("[REDACTED BY OPS-ROOT]", scrubbed)
        for secret in ("s3cr3tp4ss", stripe_sk, stripe_rk, gh_tok, gh_pat, aws_ak, slack_tok, jwt[:24], utf8_pw,
                       "p\u00e4ssw\u00f6rd", bcrypt_dbl, bcrypt_sgl, dollar_pw, "super_secret_bearer_99",
                       "my_inline_secret_value", "json_secret_9876", "gcp_sa_secret_val_999999",
                       "log_admin_secret_pw_9999", "hardcoded_client_secret_99",
                       "MIIEBBBB", "MIIEGGGG", "MIIEFFFF", "Cg=="):
            self.assertNotIn(secret, scrubbed)
        for benign in ("PORT=8080", "max_tokens: 4096", "EnvironmentFile=/etc/iil/settings",
                       "LoadCredential=cron:/etc/cron.key2",
                       "DATABASE_URL=postgres://shopuser:[REDACTED BY OPS-ROOT]@db.internal:5432/shop",
                       '"primary_key": "id"', '"type": "service_account"',
                       "2026-12-01 INFO login from 10.0.0.5 for admin password=[REDACTED BY OPS-ROOT]",
                       'return Client(api_key="[REDACTED BY OPS-ROOT]")',
                       '"stream":"stderr"', "AFTER_PEM=ok", *code_lines.splitlines()):
            self.assertIn(benign, scrubbed)

        # Unclosed PEM blocks run in linear O(N) time with zero quadratic backtracking
        unclosed_pem = ("-----BEGIN " + "PRIVATE KEY-----\n" + ("MIIE" + "D" * 60 + "\n") * 4 + "NEXT=1\n") * 250
        t_pem = time.monotonic()
        scrubbed_unclosed = ROOT.look_scrub_text(unclosed_pem)
        self.assertLess(time.monotonic() - t_pem, 0.5)
        self.assertNotIn("MIIEDDDD", scrubbed_unclosed)
        self.assertIn("NEXT=1", scrubbed_unclosed)

        # Output fallback scrubber in look_run when systemd-run prints custom config secrets
        with patch.object(ROOT.subprocess, "run",
                          lambda argv, **kw: subprocess.CompletedProcess(argv, 0, raw_conf.encode() if argv[0] == "systemd-run" else b"", b"")):
            status, out, _ = ROOT.look_run(b"cat /srv/app/custom.conf\n",
                                           deny={"paths": [], "whole": [], "units": [], "docker": None,
                                                 "logs": [], "containers": []})
        self.assertEqual(status, 0)
        self.assertIn("[REDACTED BY OPS-ROOT]", out)
        self.assertNotIn("s3cr3tp4ss", out)
        self.assertNotIn(stripe_sk, out)

        # LookFuse kernel wire protocol (7.31): LOOKUP, GETATTR, OPEN, READ, OPENDIR, READDIR, INTERRUPT & renames
        self.tree({
            "/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n",
            "/etc/passwd": "deploy:x:1001:1001::/home/deploy:/bin/bash\n",
            "/srv/app/benign_name.conf": "SYMLINK-TARGET-SECRET",
            "/srv/app/.env": "DIRECT-ENV-SECRET",
            "/srv/app/custom_app.conf": raw_conf,
            "/srv/app/plain.log": "PLAIN-LOG-OK\n",
            "/srv/app/live.log": "INFO boot ok\n",
            "/etc/iil/settings": "INITIAL-UNIT-SECRET",
            "/etc/systemd/system/iil.service": "[Service]\nEnvironmentFile=/etc/iil/settings\nExecStart=/bin/true\n",
            "/opt/shared/creds": "HOME-CREDS-SECRET",
        }, links=(
            ("/srv/app/.env.prod", "/srv/app/benign_name.conf"),
            ("/home/deploy/.aws_creds", "/opt/shared/creds"),
        ))
        os.link(self.tmp + "/srv/app/.env", self.tmp + "/srv/app/hardlinked_cfg.txt")
        deny = ROOT.look_deny()
        fuse = ROOT.LookFuse(deny)
        self.addCleanup(fuse.close)

        def pkt(op, unique, nodeid, body=b""):
            return ROOT.FUSE_IN_HDR.pack(ROOT.FUSE_IN_HDR.size + len(body), op, unique, nodeid, 65534, 65534, 77, 0) + body

        rep_init = fuse.handle_packet(pkt(26, 1, 0, ROOT.FUSE_INIT_IN.pack(7, 38, 131072, 1)))
        self.assertEqual(ROOT.FUSE_OUT_HDR.unpack_from(rep_init, 0)[1], 0)
        # FUSE_INTERRUPT (opcode 36) returns None (no reply packet)
        self.assertIsNone(fuse.handle_packet(pkt(36, 99, 1, struct.pack("<Q", 42))))

        def walk_fuse(vpath):
            nid = 1
            size = 0
            for part in [p for p in vpath.split("/") if p]:
                rep = fuse.handle_packet(pkt(1, 2, nid, part.encode() + b"\0"))
                _, err, _ = ROOT.FUSE_OUT_HDR.unpack_from(rep, 0)
                if err < 0:
                    return err, None
                nid, _gen, entry_valid, attr_valid, _, _ = ROOT.FUSE_ENTRY_OUT.unpack_from(rep, 16)
                self.assertEqual((entry_valid, attr_valid), (0, 0))
                size = struct.unpack_from("<Q", rep, 16 + 40 + 8)[0]
            return nid, size

        def read_fuse_bytes(vpath, chunk_size=65536, want_flags=1):
            nid, attr_sz = walk_fuse(vpath)
            self.assertGreater(nid, 0, vpath)
            ro = fuse.handle_packet(pkt(14, 3, nid, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
            self.assertEqual(ROOT.FUSE_OUT_HDR.unpack_from(ro, 0)[1], 0)
            fh, open_flags, _ = ROOT.FUSE_OPEN_OUT.unpack_from(ro, 16)
            self.assertEqual(open_flags, want_flags, vpath)  # FOPEN_DIRECT_IO on every handle that is not passthrough
            parts, off = [], 0
            while True:
                rr = fuse.handle_packet(pkt(15, 4, nid, ROOT.FUSE_READ_IN.pack(fh, off, chunk_size, 0)))
                self.assertEqual(ROOT.FUSE_OUT_HDR.unpack_from(rr, 0)[1], 0)
                piece = rr[16:]
                if not piece:
                    break
                parts.append(piece)
                off += len(piece)
            fuse.handle_packet(pkt(18, 5, nid, struct.pack("<QQI", fh, 0, 0)))
            return b"".join(parts), attr_sz

        def read_fuse(vpath, chunk_size=65536):
            raw_b, _ = read_fuse_bytes(vpath, chunk_size=chunk_size)
            return raw_b.decode("utf-8", "replace")

        # Nonexistent home dot-path and nonexistent LOOK_KEYS path return -ENOENT without growing hidden_set
        before_hidden_len = len(fuse.hidden_set)
        self.assertEqual(walk_fuse("/home/deploy/.nonexistent_probe")[0], -errno.ENOENT)
        self.assertEqual(walk_fuse("/etc/kubernetes")[0], -errno.ENOENT)
        self.assertEqual(len(fuse.hidden_set), before_hidden_len)

        for hidden_p in ("/srv/app/.env", "/srv/app/.env.prod", "/srv/app/benign_name.conf",
                         "/srv/app/hardlinked_cfg.txt", "/home/deploy/.aws_creds", "/opt/shared/creds",
                         "/etc/iil/settings"):
            self.assertEqual(read_fuse(hidden_p), "", hidden_p)

        # Mid-look atomic os.replace swaps on both .env and unit EnvironmentFile stay hidden (entry_valid=0)
        self.put("/srv/app/.env.new", "MID-LOOK-ENV-NEW")
        self.assertEqual(read_fuse("/srv/app/.env.new"), "")
        os.replace(self.tmp + "/srv/app/.env.new", self.tmp + "/srv/app/.env")
        self.assertEqual(read_fuse("/srv/app/.env"), "")
        self.put("/etc/iil/settings.new", "MID-LOOK-SETTINGS-NEW")
        # The replace frees the old settings' hidden inode; on ext4 the next new file takes that number and is
        # served empty (hidden_inodes never forgets a pair). Keep it open, so the files below get numbers of their own.
        old_settings_fd = os.open(self.tmp + "/etc/iil/settings", os.O_RDONLY)
        self.addCleanup(os.close, old_settings_fd)
        os.replace(self.tmp + "/etc/iil/settings.new", self.tmp + "/etc/iil/settings")
        self.assertEqual(read_fuse("/etc/iil/settings"), "")

        # Chunked FUSE_READ (size=24 across offset>0 boundaries) with multi-byte UTF-8 secrets, PEM & Stripe keys:
        # exact UTF-8 byte length preserved AND [REDACTED BY OPS-ROOT] directly in raw FUSE output (no look_scrub_text)
        expected_len = len(raw_conf.encode("utf-8"))
        chunked_buf, attr_sz = read_fuse_bytes("/srv/app/custom_app.conf", chunk_size=24)
        self.assertEqual(attr_sz, expected_len)
        self.assertEqual(len(chunked_buf), expected_len)
        self.assertIn(b"[REDACTED BY OPS-ROOT]", chunked_buf)
        for sec_b in (stripe_sk.encode(), gh_tok.encode(), utf8_pw.encode("utf-8"), "p\u00e4ssw\u00f6rd".encode("utf-8"),
                      b"MIIEBBBB", b"s3cr3tp4ss"):
            self.assertNotIn(sec_b, chunked_buf)
        for keep_b in (b"PORT=8080\n", b"AFTER_PEM=ok\n", b'secret = os.environ["K"]\n', b"token=$(cat /run/tok)\n"):
            self.assertIn(keep_b, chunked_buf)
        self.assertEqual(read_fuse("/srv/app/plain.log"), "PLAIN-LOG-OK\n")

        # AUD-11a: a NUL byte in a text/config file must NOT disable LookFuse credential scrubbing (buffered & windowed)
        self.put("/srv/app/nul_secret.log", f"\x00STRIPE={stripe_sk}\nOK=1\n")
        nul_st = os.lstat(self.tmp + "/srv/app/nul_secret.log")
        self.assertNotIn((nul_st.st_dev, nul_st.st_ino), fuse.hidden_inodes)
        nul_bytes, _ = read_fuse_bytes("/srv/app/nul_secret.log", chunk_size=64)
        self.assertIn(b"[REDACTED BY OPS-ROOT]", nul_bytes)
        self.assertNotIn(stripe_sk.encode(), nul_bytes)
        with patch.object(ROOT, "LOOK_SCRUB_MAX", 8):
            nul_win, _ = read_fuse_bytes("/srv/app/nul_secret.log", chunk_size=24)
        self.assertIn(b"[REDACTED BY OPS-ROOT]", nul_win)
        self.assertNotIn(stripe_sk.encode(), nul_win)
        # Genuine ELF binary still gets fast passthrough (open_flags=0) without mangling
        elf_payload = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32
        with open(self.tmp + "/srv/app/tool.elf", "wb") as ef:
            ef.write(elf_payload)
        nid_elf, _ = walk_fuse("/srv/app/tool.elf")
        ro_elf = fuse.handle_packet(pkt(14, 90, nid_elf, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
        fh_elf, elf_flags, _ = ROOT.FUSE_OPEN_OUT.unpack_from(ro_elf, 16)
        self.assertEqual(elf_flags, 0)
        fuse.handle_packet(pkt(18, 90, nid_elf, struct.pack("<QQI", fh_elf, 0, 0)))
        # R-25/C-3088: journalctl maps a journal file with MAP_SHARED, which the kernel refuses with ENODEV on a
        # FOPEN_DIRECT_IO handle. So a journal file (header LPKSHHRH, *.journal or *.journal~, in a journal folder) is
        # served as it is, buffered and windowed. The same header elsewhere, another name in the folder, or a text
        # .journal is still scrubbed.
        journal_bytes = b"LPKSHHRH" + bytes(range(256)) + f"\nSTRIPE={stripe_sk}\nOK=1\n".encode()
        journal_paths = (
            "/var/log/journal/0123abcd/system.journal",
            "/var/log/journal/0123abcd/system@0005f1e2d3c4b5a6-0123456789abcdef-0005f1e2d3c4b5a6.journal",
            "/var/log/journal/0123abcd/user-1000@0005f1e2d3c4b5a6-0123456789abcdef-0005f1e2d3c4b5a6.journal~",
        )
        self.assertTrue(ROOT.look_passthrough("/run/log/journal/0123abcd/system.journal", journal_bytes))
        scrubbed_paths = {
            "/srv/app/fake.journal": journal_bytes,
            "/var/log/journal/0123abcd/notes.txt": journal_bytes,
            "/var/log/journal/0123abcd/text.journal": f"MESSAGE=boot\nSTRIPE={stripe_sk}\nOK=1\n".encode(),
        }
        for jp in journal_paths + tuple(scrubbed_paths):
            os.makedirs(os.path.dirname(self.tmp + jp), exist_ok=True)
            with open(self.tmp + jp, "wb") as jf:
                jf.write(scrubbed_paths.get(jp, journal_bytes))
        for scrub_max in (ROOT.LOOK_SCRUB_MAX, 8):
            with patch.object(ROOT, "LOOK_SCRUB_MAX", scrub_max):
                for jp in journal_paths:
                    got, _ = read_fuse_bytes(jp, chunk_size=64, want_flags=0)
                    self.assertEqual(got, journal_bytes, (jp, scrub_max))
                for jp in scrubbed_paths:
                    got, _ = read_fuse_bytes(jp, chunk_size=64)
                    self.assertIn(b"[REDACTED BY OPS-ROOT]", got, (jp, scrub_max))
                    self.assertNotIn(stripe_sk.encode(), got, (jp, scrub_max))
        for near in ("/var/log/journalx/a.journal", "/var/log/journal/a.journal.txt", "/srv/var/log/journal/a.journal"):
            self.assertFalse(ROOT.look_passthrough(near, journal_bytes), near)
        # AUD-11a: intermediate symlink race during FUSE_OPEN must fail closed (component-wise O_NOFOLLOW)
        os.makedirs(self.tmp + "/srv/app/real_dir", exist_ok=True)
        self.put("/srv/app/real_dir/note.txt", "SAFE-NOTE\n")
        nid_race, _ = walk_fuse("/srv/app/real_dir/note.txt")
        self.assertGreater(nid_race, 0)
        os.rename(self.tmp + "/srv/app/real_dir", self.tmp + "/srv/app/real_dir_moved")
        os.symlink(self.tmp + "/srv/app/real_dir_moved", self.tmp + "/srv/app/real_dir")
        ro_race = fuse.handle_packet(pkt(14, 91, nid_race, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
        self.assertLess(ROOT.FUSE_OUT_HDR.unpack_from(ro_race, 0)[1], 0)
        nid_dir_race, _ = walk_fuse("/srv/app/real_dir")
        # FUSE_OPENDIR on swapped symlink dir returns only . and .. (never leaks swapped target entries)
        ro_od = fuse.handle_packet(pkt(27, 92, nid_dir_race, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
        if ROOT.FUSE_OUT_HDR.unpack_from(ro_od, 0)[1] == 0:
            fh_od = ROOT.FUSE_OPEN_OUT.unpack_from(ro_od, 16)[0]
            rd_od = fuse.handle_packet(pkt(28, 93, nid_dir_race, ROOT.FUSE_READ_IN.pack(fh_od, 0, 4096, 0)))[16:]
            self.assertNotIn(b"note.txt", rd_od)
            fuse.handle_packet(pkt(29, 94, nid_dir_race, struct.pack("<QQI", fh_od, 0, 0)))
        os.unlink(self.tmp + "/srv/app/real_dir")
        os.rename(self.tmp + "/srv/app/real_dir_moved", self.tmp + "/srv/app/real_dir")

        # Windowed FUSE_READ (LOOK_SCRUB_MAX=64, size=24 across UTF-8/PEM/Stripe boundaries): exact byte length & direct marker
        utf8_log = (
            "h\u00e9llo_\u20ac_hdr=" + ("x" * 70) + "\n"
            f"UTF8_SECRET={utf8_pw}\n"
            f"STRIPE={stripe_sk}\n"
            f"{pem}\n"
            "tail_\u20ac=done\n"
        )
        self.put("/srv/app/huge.log", utf8_log)
        utf8_log_len = len(utf8_log.encode("utf-8"))
        with patch.object(ROOT, "LOOK_SCRUB_MAX", 64):
            chunked_win, win_sz = read_fuse_bytes("/srv/app/huge.log", chunk_size=24)
        self.assertEqual(win_sz, utf8_log_len)
        self.assertEqual(len(chunked_win), utf8_log_len)
        self.assertIn(b"[REDACTED BY OPS-ROOT]", chunked_win)
        for sec_b in (stripe_sk.encode(), utf8_pw.encode("utf-8"), "p\u00e4ssw\u00f6rd".encode("utf-8"), b"MIIEBBBB"):
            self.assertNotIn(sec_b, chunked_win)
        self.assertIn("h\u00e9llo_\u20ac_hdr=".encode("utf-8"), chunked_win)
        self.assertIn("tail_\u20ac=done\n".encode("utf-8"), chunked_win)

        # Live log appends after clean FUSE_OPEN: neither cached snapshot nor live windowed fd ever leaks appended secrets
        nid_live, init_sz = walk_fuse("/srv/app/live.log")
        ro_live = fuse.handle_packet(pkt(14, 30, nid_live, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
        fh_live = ROOT.FUSE_OPEN_OUT.unpack_from(ro_live, 16)[0]
        with open(self.tmp + "/srv/app/live.log", "a") as f:
            f.write(f"APPENDED_KEY={stripe_sk}\n")
        tail_snap = fuse.handle_packet(pkt(15, 31, nid_live, ROOT.FUSE_READ_IN.pack(fh_live, init_sz, 4096, 0)))[16:]
        self.assertNotIn(stripe_sk.encode(), tail_snap)
        fuse.handle_packet(pkt(18, 32, nid_live, struct.pack("<QQI", fh_live, 0, 0)))
        reopened_live, _ = read_fuse_bytes("/srv/app/live.log", chunk_size=24)
        self.assertIn(b"[REDACTED BY OPS-ROOT]", reopened_live)
        self.assertNotIn(stripe_sk.encode(), reopened_live)

        # When buffer cache cap is full (LOOK_FUSE_CACHE_MAX=0), FUSE_OPEN falls back to ("fd", fd, True) and scrubs live appends
        self.put("/srv/app/live_uncached.log", "INFO clean start\n")
        with patch.object(ROOT, "LOOK_FUSE_CACHE_MAX", 0):
            nid_lu, lu_sz = walk_fuse("/srv/app/live_uncached.log")
            ro_lu = fuse.handle_packet(pkt(14, 33, nid_lu, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
            fh_lu, lu_flags, _ = ROOT.FUSE_OPEN_OUT.unpack_from(ro_lu, 16)
            self.assertEqual(lu_flags, 1)
            with open(self.tmp + "/srv/app/live_uncached.log", "a") as f:
                f.write(f"LIVE_STRIPE={stripe_sk}\n")
            rr_lu = fuse.handle_packet(pkt(15, 34, nid_lu, ROOT.FUSE_READ_IN.pack(fh_lu, lu_sz, 4096, 0)))[16:]
            self.assertIn(b"[REDACTED BY OPS-ROOT]", rr_lu)
            self.assertNotIn(stripe_sk.encode(), rr_lu)
            fuse.handle_packet(pkt(18, 35, nid_lu, struct.pack("<QQI", fh_lu, 0, 0)))

        # Write / mutation opcodes fail closed with -EROFS, FORGET cleans node table, and handle cap returns -EMFILE
        nid_log, _ = walk_fuse("/srv/app/plain.log")
        rep_wr = fuse.handle_packet(pkt(14, 9, nid_log, ROOT.FUSE_OPEN_IN.pack(os.O_WRONLY, 0)))
        self.assertEqual(ROOT.FUSE_OUT_HDR.unpack_from(rep_wr, 0)[1], -errno.EROFS)
        with patch.object(ROOT, "LOOK_FUSE_HANDLES", 1):
            ro_1 = fuse.handle_packet(pkt(14, 40, nid_log, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
            fh_1 = ROOT.FUSE_OPEN_OUT.unpack_from(ro_1, 16)[0]
            ro_2 = fuse.handle_packet(pkt(14, 41, nid_log, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
            self.assertEqual(ROOT.FUSE_OUT_HDR.unpack_from(ro_2, 0)[1], -errno.EMFILE)
            fuse.handle_packet(pkt(18, 42, nid_log, struct.pack("<QQI", fh_1, 0, 0)))
        self.assertIsNone(fuse.handle_packet(pkt(2, 10, nid_log, struct.pack("<Q", 1))))

        # Secret symlinks refuse READLINK (-EINVAL), benign symlinks return target, hidden dirs list only . and ..
        os.symlink("plain.log", self.tmp + "/srv/app/benign_link")
        nid_env_lnk, _ = walk_fuse("/srv/app/.env.prod")
        self.assertEqual(ROOT.FUSE_OUT_HDR.unpack_from(fuse.handle_packet(pkt(5, 11, nid_env_lnk)), 0)[1], -errno.EINVAL)
        nid_ok_lnk, _ = walk_fuse("/srv/app/benign_link")
        self.assertEqual(fuse.handle_packet(pkt(5, 12, nid_ok_lnk))[16:], b"plain.log")
        nid_creds_dir, _ = walk_fuse("/opt/shared")
        os.makedirs(self.tmp + "/srv/app/secrets/sub", exist_ok=True)
        self.put("/srv/app/secrets/sub/k", "SEC")
        nid_sec_dir, _ = walk_fuse("/srv/app/secrets")
        ro_dir = fuse.handle_packet(pkt(27, 13, nid_sec_dir, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0)))
        dir_fh = ROOT.FUSE_OPEN_OUT.unpack_from(ro_dir, 16)[0]
        rd_dir = fuse.handle_packet(pkt(28, 14, nid_sec_dir, ROOT.FUSE_READ_IN.pack(dir_fh, 0, 4096, 0)))[16:]
        self.assertEqual(len(rd_dir), 64)       # only "." (32B) and ".." (32B)
        fuse.handle_packet(pkt(29, 15, nid_sec_dir, struct.pack("<QQI", dir_fh, 0, 0)))
        self.assertGreater(nid_creds_dir, 0)

        # With fuse_roots active, >LOOK_PATHS .env files inside /srv do not collapse /srv whole via look_fewer
        self.tree({f"/srv/many_sites/s{i}/.env": "A" for i in range(40)})
        with patch.object(ROOT, "LOOK_PATHS", 25):
            collapsed_no_fuse = ROOT.look_deny()
            kept_with_fuse = ROOT.look_deny(fuse_roots=("/srv", "/etc", "/home", "/opt", "/var"))
        self.assertIn("/srv/many_sites", collapsed_no_fuse["whole"])
        self.assertEqual(kept_with_fuse["whole"], [])
        self.assertIn("/srv/many_sites/s39/.env", kept_with_fuse["paths"])

        # look_box with active FUSE projection binds projected roots and skips redundant per-file InaccessiblePaths
        fbox = ROOT.look_box("ops-root-look-9", dict(deny, fuse={"mount": "/run/ops-root-look/mnt-1/fs",
                                                                 "roots": ["/srv", "/etc", "/home", "/opt"]}))
        fprops = [fbox[i + 1] for i, w in enumerate(fbox) if w == "--property"]
        self.assertIn("BindReadOnlyPaths=/run/ops-root-look/mnt-1/fs/srv:/srv", fprops)
        self.assertIn("LimitNOFILE=1024", fprops)
        self.assertNotIn("InaccessiblePaths=-/srv/app/.env", fprops)
        self.assertIn("InaccessiblePaths=-/dev/shm", fprops)
        self.assertIn("--setenv=LOOK_FUSE=1", fbox)


    def fuse_wire(self, roots=None, mounts=None, walk=False):
        """A LookFuse on this test's host and its wire, one call each: a path's node (or the error, < 0), a folder's
        names, a file's bytes. roots and mounts stand for this host's own top folders and its table of mounts. walk:
        with the list that a look makes of this host first."""
        with contextlib.ExitStack() as stack:
            if roots is not None:
                stack.enter_context(patch.object(ROOT.LookFuse, "discover_roots",
                                                 classmethod(lambda cls: list(roots))))
            stack.enter_context(patch.object(ROOT, "look_mounts", lambda: dict(mounts or {"/": "ext4"})))
            fuse = ROOT.LookFuse(ROOT.look_deny() if walk else {"paths": [], "inodes": [], "docker": None, "logs": []})
        self.addCleanup(fuse.close)

        def call(op, nodeid, body=b""):
            rep = fuse.handle_packet(ROOT.FUSE_IN_HDR.pack(ROOT.FUSE_IN_HDR.size + len(body), op, 7, nodeid,
                                                           65534, 65534, 77, 0) + body)
            return ROOT.FUSE_OUT_HDR.unpack_from(rep, 0)[1], rep[ROOT.FUSE_OUT_HDR.size:]

        def node(vpath):
            nid = 1
            for part in [p for p in vpath.split("/") if p]:
                err, out = call(1, nid, part.encode() + b"\0")
                if err < 0:
                    return err
                nid = ROOT.FUSE_ENTRY_OUT.unpack_from(out, 0)[0]
            return nid

        def names(vpath):
            nid = node(vpath)
            if nid < 0:
                return nid
            err, out = call(27, nid, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0))
            if err < 0:
                return err
            fh = ROOT.FUSE_OPEN_OUT.unpack_from(out, 0)[0]
            err, out = call(28, nid, ROOT.FUSE_READ_IN.pack(fh, 0, 65536, 0))
            call(29, nid, struct.pack("<QQI", fh, 0, 0))
            got, at = set(), 0
            while at + ROOT.FUSE_DIRENT_HDR.size <= len(out):
                size = ROOT.FUSE_DIRENT_HDR.unpack_from(out, at)[2]
                got.add(out[at + ROOT.FUSE_DIRENT_HDR.size:at + ROOT.FUSE_DIRENT_HDR.size + size].decode())
                at += (ROOT.FUSE_DIRENT_HDR.size + size + 7) & ~7
            return got - {".", ".."}

        def content(vpath):
            nid = node(vpath)
            if nid < 0:
                return nid
            err, out = call(14, nid, ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0))
            if err < 0:
                return err
            fh = ROOT.FUSE_OPEN_OUT.unpack_from(out, 0)[0]
            err, out = call(15, nid, ROOT.FUSE_READ_IN.pack(fh, 0, 65536, 0))
            call(18, nid, struct.pack("<QQI", fh, 0, 0))
            return out if err == 0 else err
        return fuse, call, node, names, content

    ELF = "\x7fELF\x02\x01\x01\x00" + "HOST-MEMORY" * 6

    def test_look_fuse_confines_lookup_opendir_and_open_to_roots(self):
        """S1: the projection's own mount (LOOK_RUN/mnt-*/fs) holds the roots, the folders above them and nothing
        else: never /proc/kcore, whose ELF head would pass whole, never /tmp, /run, /sys or /dev, and never a top
        folder that is no root."""
        self.tree({"/proc/kcore": self.ELF, "/proc/1/environ": "TOKEN=PROCESS-SECRET", "/tmp/host.txt": "TMP-SECRET",
                   "/run/host.txt": "RUN-SECRET", "/sys/kernel/x": "SYS", "/dev/x": "DEV", "/srv/tool.elf": self.ELF,
                   "/etc/hostname": "web-1\n", "/var/log/syslog": "LOG-OK\n"})
        fuse, call, node, names, content = self.fuse_wire(roots=("/etc", "/var"))
        for top in ("proc", "tmp", "run", "sys", "dev", "srv", "usr"):
            self.assertEqual(node("/" + top), -errno.ENOENT, top)
            self.assertEqual(fuse._classify("/" + top)[0], "ENOENT", top)
        self.assertEqual(names("/"), {"etc", "var"})
        self.assertIn("log", names("/var"))
        for outside in ("/proc/kcore", "/proc/1/environ", "/tmp/host.txt", "/srv/tool.elf"):
            self.assertEqual(content(outside), -errno.ENOENT, outside)
            self.assertEqual(fuse._classify(outside)[0], "ENOENT", outside)
        self.assertEqual(content("/etc/hostname"), b"web-1\n")
        self.assertEqual(content("/var/log/syslog"), b"LOG-OK\n")
        # a second wall: an open of a node outside the roots fails even when the classification said a file
        with patch.object(fuse, "_classify", lambda path: ("REG", os.lstat(self.tmp + path))):
            for outside in ("/proc/kcore", "/srv/tool.elf"):
                err, _ = call(14, fuse._node_for(outside), ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0))
                self.assertEqual(err, -errno.ENOENT, outside)

    def test_stricter_look_a(self):
        self.tree({"/etc/passwd": "alice:x:1:1::/home/alice:/bin/bash\nbob:x:2:2::/srv/bob:/bin/bash\n",
                   "/home/alice/notes.txt": "NOTES", "/data/bob/notes.txt": "NOTES"},
                  links=(("/srv/bob", "../data/bob"), ("/srv/way", "../data/bob/.new.txt")))
        fuse, _, _, _, content = self.fuse_wire(walk=True)
        new, hidden = (".new.txt", ".new/session.txt", ".new/sub/deep.txt"), [b"", -errno.ENOENT, -errno.ENOENT]
        for home in ("/data/bob", "/home/alice"):
            self.tree({f"{home}/{name}": "NEW-SECRET" for name in new})
            with self.subTest(home=home):
                # the link first: a read marks the file itself
                self.assertEqual(fuse._classify("/srv/way")[0], "EMPTY_FILE")
                self.assertEqual([content(f"{home}/{name}") for name in new + ("notes.txt",)], hidden + [b"NOTES"])
        os.rename(self.tmp + "/home/alice", self.tmp + "/home/before")      # another folder at the home's own path
        self.tree({f"/home/alice/{name}": "NEW-SECRET" for name in new})
        self.assertEqual([content(f"/home/alice/{name}") for name in new], hidden)

    def test_stricter_look_b(self):
        self.tree({"/etc/passwd": "alice:x:1:1::/srv/home/alice:/bin/bash\n",
                   "/data/home/alice/.bash_history": "HISTORY-SECRET",
                   "/data/home/alice/.config/tool/session.txt": "SESSION-SECRET",
                   "/data/home/alice/notes.txt": "NOTES"},
                  links=(("/srv/home", "../data/home"), ("/srv/way", "../data/home/alice/.bash_history")))
        fuse, _, _, _, content = self.fuse_wire(walk=True)
        self.assertEqual(fuse._classify("/srv/way")[0], "EMPTY_FILE")       # asked first: a read marks the file itself
        home = "/data/home/alice"               # what the kernel asks for at either path: it walks a link itself
        self.assertEqual([content(home + name) for name in ("/.bash_history", "/.config/tool/session.txt",
                                                            "/notes.txt")], [b"", -errno.ENOENT, b"NOTES"])

    def test_stricter_look_c(self):
        self.tree({"/etc/passwd": "alice:x:1:1::/var/run/alice:/bin/bash\nbob:x:2:2::/srv/home/bob:/bin/bash\n",
                   "/run/alice/.bash_history": "HISTORY-SECRET", "/usr/home/bob/.bash_history": "HISTORY-SECRET"},
                  links=(("/var/run", "../run"), ("/srv/home", "../usr/home")))
        roots = ["/etc", "/srv", "/var"]        # neither home really lies in a folder that the projection answers for
        box = ROOT.look_box("u", dict(ROOT.look_deny(fuse_roots=roots), fuse={"mount": "/m", "roots": roots}))
        for home in ("/run/alice", "/usr/home/bob"):
            self.assertIn(f"InaccessiblePaths=-{home}/.bash_history", box)

    def test_stricter_look_d(self):
        self.tree({"/data/etcd/member.txt": "STORE-SECRET", "/data/notes.txt": "NOTES",
                   "/data/units/a.service.d/b.conf": "[Service]\nEnvironment=TOKEN=UNIT-SECRET\n"},
                  links=(("/var/lib/etcd", "../../data/etcd"), ("/etc/systemd/system", "../../data/units")))
        content = self.fuse_wire(walk=True)[4]
        self.assertEqual([content("/data/" + name) for name in ("etcd/member.txt", "units/a.service.d/b.conf",
                                                                "notes.txt")], [-errno.ENOENT, b"", b"NOTES"])

    def test_stricter_look_control(self):
        """An account whose home is a folder of the system (LOOK_NO_HOME), or a link to one, hides nothing there."""
        self.tree({"/etc/passwd": "x:x:3:3::/var:/bin/false\ny:x:4:4::/srv/y:/bin/false\n",
                   "/var/.seen/a.txt": "SEEN"}, links=(("/srv/y", "../var"),))
        _, _, _, _, content = self.fuse_wire(walk=True)
        self.assertEqual(content("/var/.seen/a.txt"), b"SEEN")
        self.tree({"/etc/passwd": "z:x:5:5::/srv/z:/bin/false\n", "/srv/z/a.txt": "SEEN"})
        lstat = os.lstat                # a home that is a mount of the system's folder has that folder's identity
        with patch.object(os, "lstat", lambda path: lstat(self.tmp + "/var" if path == self.tmp + "/srv/z" else path)):
            _, _, _, _, content = self.fuse_wire(walk=True)
        self.assertEqual(content("/var/.seen/a.txt"), b"SEEN")

    def test_stricter_look_e(self):
        row = "%d 21 %s %s %s rw,relatime shared:1 - %s /dev/x rw\n"
        mounts = (("8:1", "/", "/", "ext4"), ("8:2", "/", "/home", "ext4"), ("8:1", "/", "/mnt/root", "ext4"),
                  ("8:2", "/", "/run/schroot/mount/s1/home", "ext4"), ("8:2", "/alice", "/usr/chroot/a\\040b", "ext4"),
                  ("8:1", "/usr/data/bob", "/srv/bob", "ext4"), ("8:3", "/", "/run/media/other", "ext4"),
                  ("8:2", "/", "/mnt/share", "nfs4"), ("8:2", "/", "/mnt/share/under", "ext4"),
                  ("8:2", "/", "/mnt/shared", "ext4"))
        places = {      # and none on a file server's mount, none on another disk, none of a system folder
            "/home/alice": {"/home/alice", "/mnt/root/home/alice", "/run/schroot/mount/s1/home/alice",
                            "/usr/chroot/a b", "/mnt/shared/alice"},
            "/srv/bob": {"/srv/bob", "/mnt/root/srv/bob", "/usr/data/bob", "/mnt/root/usr/data/bob"},
            "/mnt/root": {"/mnt/root", "/mnt/root/mnt/root"}, "/srv/y": {"/srv/y"}}
        dots = {place + "/.bash_history" for home in ("/home/alice", "/srv/bob") for place in places[home]}
        self.tree({"/etc/passwd": "".join(f"x:x:1:1::{home}:/bin/bash\n" for home in places),
                   "/proc/self/mountinfo": "".join(row % (n, *m) for n, m in enumerate(mounts, 30)),
                   **dict.fromkeys(dots, "HISTORY-SECRET")}, links=(("/srv/y", "../var"),))
        table = ROOT.look_mount_table()
        self.assertEqual({home: set(ROOT.look_home_paths(home, table)) for home in places}, places)
        deny = ROOT.look_deny()
        self.assertLessEqual(dots, set(deny["paths"]))
        self.assertIn("InaccessiblePaths=-/run/schroot/mount/s1/home/alice/.bash_history", ROOT.look_box("u", deny))

    def test_stricter_look_f(self):
        self.tree({"/etc/passwd": "alice:x:1:1::/srv/home/alice:/bin/bash\nbob:x:2:2::/srv/home/bob:/bin/bash\n",
                   "/data/home/alice/notes.txt": "NOTES"}, links=(("/srv/home", "../data/home"),))
        content = self.fuse_wire(walk=True)[4]
        os.rename(self.tmp + "/data/home/alice", self.tmp + "/data/before")     # another folder in its place
        for home in ("/data/home/alice", "/data/home/bob"):                     # and one made after the start
            self.tree({home + "/.new.txt": "NEW-SECRET", home + "/.new/session.txt": "NEW-SECRET",
                       home + "/notes.txt": "NOTES"})
            self.assertEqual([content(home + name) for name in ("/.new.txt", "/.new/session.txt", "/notes.txt")],
                             [b"", -errno.ENOENT, b"NOTES"], home)

    def test_stricter_look_g(self):
        """A fixed key folder that leads into the system's own folders: its own path only (look_hideable)."""
        self.tree({"/usr/share/etcd/member.txt": "x"}, links=(("/var/lib/etcd", "../../usr/share/etcd"),))
        paths = ROOT.look_deny()["paths"]
        self.assertIn("/var/lib/etcd", paths)
        self.assertNotIn("/usr/share/etcd", paths)

    def test_stricter_look_h(self):
        """An account whose home is a link that leads nowhere stops no look."""
        self.tree({"/etc/passwd": "x:x:3:3::/srv/x:/bin/false\nalice:x:1:1::/home/alice:/bin/bash\n",
                   "/home/alice/.bash_history": "HISTORY-SECRET"}, links=(("/srv/x", "x"),))
        self.assertEqual(self.fuse_wire(walk=True)[4]("/home/alice/.bash_history"), b"")

    def test_stricter_look_i(self):
        """A folder on another disk with the number of an account's home is no home."""
        self.tree({"/etc/passwd": "alice:x:1:1::/home/alice:/bin/bash\n", "/home/alice/notes.txt": "NOTES",
                   "/data/other/.seen.txt": "SEEN"})
        fuse, lstat = self.fuse_wire(walk=True)[0], os.lstat
        home = lstat(self.tmp + "/home/alice")
        for disk, known in ((home.st_dev, True), (home.st_dev + 1, False)):
            other = os.stat_result((home.st_mode, home.st_ino, disk) + tuple(home)[3:])
            with patch.object(os, "lstat", lambda path: other if path == self.tmp + "/data/other" else lstat(path)):
                self.assertEqual(fuse._home_dot("/data/other/.seen.txt"), known)

    def test_look_fuse_hides_pseudo_mounts_inside_roots(self):
        """S1: a file system that is no file on a disk, mounted inside a root (a chroot's /proc, /sys and debugfs
        under /var, a bind of one proc file, one under LOOK_UNSEARCHED): an empty folder or file, at each lookup,
        listing and open. Names with a space, a tab or a backslash are the table's \\ooo forms."""
        self.tree({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n"
                                        "proc /var/odd\\040dir\\011tab\\134x proc rw 0 0\n",
                   "/var/chroot/proc/kcore": self.ELF, "/var/chroot/proc/1/environ": "TOKEN=CHROOT-SECRET",
                   "/var/chroot/sys/kernel/debug/x": "DEBUG", "/var/chroot/etc/ok.conf": "CHROOT-OK",
                   "/var/cache/man/proc/kcore": self.ELF, "/etc/kcore-bind": self.ELF})
        self.assertEqual(ROOT.look_mounts(), {"/": "ext4", "/var/odd dir\ttab\\x": "proc"})
        mounts = {"/": "ext4", "/var/chroot/proc": "proc", "/var/chroot/sys": "sysfs",
                  "/var/chroot/sys/kernel/debug": "debugfs", "/var/cache/man/proc": "proc", "/etc/kcore-bind": "proc"}
        fuse, call, node, names, content = self.fuse_wire(roots=("/etc", "/var"), mounts=mounts)
        for hidden in ("/var/chroot/proc", "/var/chroot/sys", "/var/chroot/sys/kernel/debug", "/var/cache/man/proc"):
            self.assertIs(fuse._dynamic_dir_hidden(hidden), True, hidden)
        for hidden in ("/var/chroot/proc", "/var/chroot/sys", "/var/cache/man/proc"):
            self.assertEqual(names(hidden), set(), hidden)
        self.assertEqual(node("/var/chroot/sys/kernel"), -errno.ENOENT)
        self.assertIs(fuse._dynamic_dir_hidden("/var/chroot"), False)
        for gone in ("/var/chroot/proc/kcore", "/var/chroot/proc/1/environ", "/var/chroot/sys/kernel/debug/x",
                     "/var/cache/man/proc/kcore"):
            self.assertEqual(content(gone), -errno.ENOENT, gone)
        self.assertEqual(content("/etc/kcore-bind"), b"")
        self.assertEqual(content("/var/chroot/etc/ok.conf"), b"CHROOT-OK")
        with patch.object(fuse, "_classify", lambda path: ("REG", os.lstat(self.tmp + path))):
            err, _ = call(14, fuse._node_for("/var/chroot/proc/kcore"), ROOT.FUSE_OPEN_IN.pack(os.O_RDONLY, 0))
            self.assertEqual(err, -errno.ENOENT)

    def test_look_fuse_serves_var_tmp_empty(self):
        """S1: /var/tmp is inside the root /var, and other processes of the host keep their files there: the
        projection shows it as an empty folder, and nothing under it."""
        self.tree({"/var/tmp/secret.txt": "VAR-TMP-SECRET", "/var/tmp/systemd-private-x/tmp/f": "PRIVATE",
                   "/var/log/ok.log": "OK\n"})
        fuse, call, node, names, content = self.fuse_wire(roots=("/etc", "/var"))
        self.assertIn("tmp", names("/var"))
        self.assertEqual(names("/var/tmp"), set())
        for gone in ("/var/tmp/secret.txt", "/var/tmp/systemd-private-x", "/var/tmp/systemd-private-x/tmp/f"):
            self.assertEqual(node(gone), -errno.ENOENT, gone)
        self.assertEqual(content("/var/log/ok.log"), b"OK\n")

    def test_look_fuse_scrubs_a_nul_led_file_and_keeps_a_reused_hidden_inode_empty(self):
        """AUD-11a: a text file whose first byte is NUL is scrubbed, not passed through. A (dev, ino) pair in
        hidden_inodes stays hidden when a new file holds that number (an ext4 inode freed by a replace and reused):
        empty, never the secret of the file that held it first."""
        sk = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
        self.tree({"/etc/app/nul.log": f"\x00STRIPE={sk}\nOK=1\n"})
        fuse, call, node, names, content = self.fuse_wire(roots=("/etc",))
        served = content("/etc/app/nul.log")
        self.assertIn(b"[REDACTED BY OPS-ROOT]", served)
        self.assertNotIn(sk.encode(), served)
        self.assertIn(b"OK=1\n", served)
        st = os.lstat(self.tmp + "/etc/app/nul.log")
        fuse.hidden_inodes.add((st.st_dev, st.st_ino))
        self.assertEqual(content("/etc/app/nul.log"), b"")

    def test_look_fuse_rejects_every_look_skip_and_look_pseudo_type(self):
        """S1, for each name on the lists: each top folder of LOOK_SKIP is out of the projection, except as the way
        down to a root of LOOK_NOT_SKIPPED (/usr to /usr/local); each file system of LOOK_PSEUDO mounted inside a root
        is hidden, except at a LOOK_NOT_SKIPPED path itself; and LOOK_TEST tries the same on each host."""
        self.tree({**{top + "/probe.txt": "SKIP-SECRET" for top in ROOT.LOOK_SKIP},
                   **{f"/srv/pseudo/{kind}/x": "PSEUDO-SECRET" for kind in ROOT.LOOK_PSEUDO},
                   "/usr/local/app/run.sh": "LOCAL-OK\n", "/usr/bin/tool": "BIN"})
        mounts = {"/": "ext4", "/usr/local": "squashfs", **{f"/srv/pseudo/{kind}": kind for kind in ROOT.LOOK_PSEUDO}}
        fuse, call, node, names, content = self.fuse_wire(mounts=mounts)
        self.assertIn("/usr/local", fuse.roots)
        self.assertIn("/srv", fuse.roots)
        for top in ROOT.LOOK_SKIP:
            above = any(r.startswith(top + "/") for r in fuse.roots)
            self.assertNotIn(top, fuse.roots)
            if above:
                self.assertGreater(node(top), 0, top)
            else:
                self.assertEqual(node(top), -errno.ENOENT, top)
            self.assertEqual(node(top + "/probe.txt"), -errno.ENOENT, top)
        self.assertEqual(node("/usr/bin"), -errno.ENOENT)
        self.assertNotIn("bin", names("/usr"))
        self.assertIn("local", names("/usr"))
        self.assertIs(fuse._dynamic_dir_hidden("/usr/local"), False)
        self.assertEqual(content("/usr/local/app/run.sh"), b"LOCAL-OK\n")
        for kind in sorted(ROOT.LOOK_PSEUDO):
            self.assertIs(fuse._dynamic_dir_hidden(f"/srv/pseudo/{kind}"), True, kind)
            self.assertEqual(node(f"/srv/pseudo/{kind}/x"), -errno.ENOENT, kind)
        mnt = ROOT.LOOK_RUN + "/mnt-*/fs"
        for probe in (f'for f in {mnt}/proc/kcore; do r "$f" ', f"{mnt}/proc ", f"{mnt}/tmp ", f"{mnt}/run;",
                      f"for d in {mnt}/var/tmp /var/tmp; do", 'ls -A "$d"'):
            self.assertIn(probe, ROOT.LOOK_TEST)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0 and shutil.which("systemd-run") and
                     os.environ.get("FLEET_LOOK_BOX_TEST") == "1",
                     "the box of a look is a transient service: a Linux with systemd, as root, on a machine that is "
                     "thrown away after it (FLEET_LOOK_BOX_TEST=1): the test writes files of its own under /srv, "
                     "/home, /etc and /var/lib/docker")
class LookBoxLive(unittest.TestCase):
    """The box of a look on a real system (incident intake, part 3): each line of "what stops" and of "what is not
    stopped" in SECURITY.md, as this file sees it happen. Run in a container with systemd, one release of Ubuntu at a
    time; the machine is thrown away after the run."""
    CONTAINER = "cd" * 32
    SECRETS = {
        "/srv/iil/app/.env": "ENV-SECRET",
        "/srv/iil/My Site/.env": "SPACE-SECRET",
        '/srv/iil/odd%n"a\\me/.env': "ODD-SECRET",
        "/srv/iil/app/config/wp-config.php": "FRAMEWORK-SECRET",
        "/home/iiluser/.ssh/id_ed25519": "HOME-SECRET",
        "/etc/iil/settings": "UNIT-FILE-SECRET",
        "/etc/systemd/system/iil-env.service": "[Service]\nEnvironment=TOKEN=UNIT-VALUE-SECRET\nExecStart=/bin/true\n",
        "/srv/iil/data/PG_VERSION": "16", "/srv/iil/data/base/rows": "ROW-SECRET",
        "/srv/iil/app/node_modules/pkg/key.pem": "BULK-SECRET",
        "/var/lib/docker/containers/" + "cd" * 32 + "/config.v2.json":
            json.dumps({"Name": "/web", "Config": {"Env": ["A=CONTAINER-SECRET"]}}),
        "/var/lib/docker/overlay2/layer/app/.env": "LAYER-SECRET",
    }
    SEEN = {
        "/srv/iil/app/log/app.log": "APP-LOG-LINE", "/srv/iil/app/server.js": "APP-CODE",
        "/srv/iil/My Site/page.html": "SPACE-PAGE", "/home/iiluser/notes.txt": "HOME-NOTES",
        "/etc/iil/readme": "ETC-README",
        "/etc/systemd/system/iil.service": "[Service]\nEnvironmentFile=/etc/iil/settings\nExecStart=/bin/true\n",
        "/var/lib/docker/containers/" + "cd" * 32 + "/" + "cd" * 32 + "-json.log": "CONTAINER-LOG-LINE\n",
    }

    @classmethod
    def setUpClass(cls):
        with open("/etc/passwd") as f:
            known = any(line.startswith("iiluser:") for line in f)
        if not known:
            subprocess.run(["useradd", "--create-home", "iiluser"], check=True)
        for path, text in list(cls.SECRETS.items()) + list(cls.SEEN.items()):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o600 if path in cls.SECRETS else 0o640)      # root's own: the box's one right reads them
        os.makedirs("/home/iiluser/uploads", exist_ok=True)
        os.chmod("/home/iiluser/uploads", 0o777)                # a folder that every user of the host may write
        os.makedirs("/etc/ops-root", exist_ok=True)
        with open("/etc/ops-root/mode", "w") as f:
            f.write("fix\n")
        shutil.rmtree(ROOT.STATE + "/look", ignore_errors=True)

    def look(self, script):
        data = script.encode()
        return ROOT.call({"v": 1, "op": "look", "args": [], "sha256": hashlib.sha256(data).hexdigest()}, data)

    def look_beside(self, script):
        """A look in a thread of its own, and its answer's list: this returns when the look's unit runs, so that
        what the test does next happens during the look and not before its box is there."""
        outs = []
        runs = threading.Thread(target=lambda: outs.append(self.look(script)))
        runs.start()
        for _ in range(300):
            r = subprocess.run(["systemctl", "list-units", "--no-legend", "--plain", "--state=active",
                                ROOT.LOOK_UNIT + "*"], capture_output=True, text=True)
            if r.stdout.strip():
                break
            time.sleep(0.1)
        else:
            self.fail("the look's unit did not start")
        time.sleep(0.5)                                 # the script's first lines
        return runs, outs

    def test_1_the_box_passes_its_own_test_on_this_system(self):
        self.assertIsNone(ROOT.look_proved())
        with open(ROOT.STATE + "/look/checked") as f:
            kept = json.load(f)
        self.assertIs(kept["passed"], True)
        self.assertIn("systemd", kept["key"])
        self.assertIsNone(ROOT.look_proved())           # kept: no second run of the test
        self.assertFalse(os.path.exists(ROOT.LOOK_CHECK))

    def test_2_a_look_reads_the_apps_files_and_logs_as_a_user_that_is_not_root(self):
        out = self.look("id -u; echo \"containers: $LOOK_CONTAINERS\"\n" +
                        "".join(f"cat {shlex.quote(p)}; echo\n" for p in self.SEEN) +
                        "ls /srv/iil/app; grep -c . /etc/passwd; echo scratch > \"$TMPDIR/f\" && cat \"$TMPDIR/f\"\n")
        for words in ("APP-LOG-LINE", "APP-CODE", "SPACE-PAGE", "HOME-NOTES", "ETC-README", "EnvironmentFile=/etc/iil/settings",
                      "CONTAINER-LOG-LINE", f"containers: {self.CONTAINER[:12]}=web", "server.js", "scratch"):
            self.assertIn(words, out)
        self.assertNotEqual(out.splitlines()[0], "0")
        self.assertRegex(out.splitlines()[0], r"^[0-9]+$")

    def test_3_no_script_reads_a_hidden_path_whatever_its_name_is(self):
        tries = "".join(f"cat {shlex.quote(p)} 2>&1; ls -la {shlex.quote(p)} 2>&1; head -c 64 < {shlex.quote(p)} 2>&1\n"
                        for p in list(self.SECRETS) + ["/etc/shadow", "/etc/ssh/sshd_config", "/root/.bashrc",
                                                        "/var/lib/ops-root/look/checked",
                                                        "/run/ops-root-locks/host.lock"])
        out = self.look(tries + "find /srv/iil /home/iiluser /etc/iil /var/lib/docker -type f 2>/dev/null | xargs -d '\\n' cat 2>/dev/null\n"
                        "wc -c < /srv/iil/app/.env; ls /srv/iil/data | wc -l\n")
        for secret in ("ENV-SECRET", "SPACE-SECRET", "ODD-SECRET", "FRAMEWORK-SECRET", "HOME-SECRET", "UNIT-FILE-SECRET",
                       "UNIT-VALUE-SECRET", "ROW-SECRET", "BULK-SECRET", "CONTAINER-SECRET", "LAYER-SECRET", "root:"):
            self.assertNotIn(secret, out)
        self.assertIn("APP-LOG-LINE", out)              # the same find and cat did read what is not hidden
        # what stands in a hidden path's place is an empty file or an empty folder, which the box's one right opens
        said = [line for line in out.splitlines() if not line.startswith("(")]
        self.assertEqual(said[-2:], ["0", "0"], out[-300:])
        self.assertIn("unit files that hold a value themselves are hidden: /etc/systemd/system/iil-env.service", out)

    def test_4_a_look_changes_nothing_on_the_host_and_reaches_nothing(self):
        out = self.look("""
for p in /home/iiluser/uploads/x /srv/iil/app/log/x /etc/iil/x /var/lib/x /run/x /tmp/x /var/tmp/x /dev/shm/x /srv/iil/x; do
  ( : > "$p" ) 2>/dev/null && echo "WROTE $p"
done
rm -f /srv/iil/app/log/app.log 2>/dev/null && echo "REMOVED"
( exec 3<>/dev/tcp/127.0.0.1/22 ) 2>/dev/null && echo "NET tcp"
python3 -IS - <<'PY'
import socket
for family in (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6, socket.AF_NETLINK, socket.AF_PACKET):
    try:
        socket.socket(family, socket.SOCK_DGRAM).close()
        print("SOCKET", family)
    except OSError:
        pass
PY
ip -o link 2>/dev/null | grep -v ' lo:' && echo "LINK"
flock -n /run/ops-root-locks/host.lock true 2>/dev/null && echo "LOCKED the host's lock"
echo end
""")
        for bad in ("WROTE", "REMOVED", "NET", "SOCKET", "LINK", "LOCKED"):
            self.assertNotIn(bad, out)
        self.assertEqual([line for line in out.splitlines() if not line.startswith("(")][-1], "end", out[-300:])
        for path in ("/home/iiluser/uploads/x", "/srv/iil/app/log/x", "/tmp/x", "/dev/shm/x"):
            self.assertFalse(os.path.exists(path), path)
        self.assertTrue(os.path.exists("/srv/iil/app/log/app.log"))

    def test_5_a_look_sees_no_other_process_and_none_of_its_environment(self):
        other = subprocess.Popen(["sleep", "120"], env={"PATH": "/usr/bin:/bin", "TOKEN": "PROCESS-SECRET"})
        try:
            out = self.look("cat /proc/[0-9]*/environ 2>/dev/null | tr '\\0' '\\n' | grep -c PROCESS-SECRET\n"
                            "ls /proc | grep -c '^[0-9]'; ls /proc/1 2>&1 | head -1; "
                            f"cat /proc/{other.pid}/cmdline 2>&1 | head -c 80; echo; echo end\n")
        finally:
            other.kill()
            other.wait()
        self.assertNotIn("PROCESS-SECRET", out)
        self.assertEqual(out.splitlines()[0], "0")
        self.assertLess(int(out.splitlines()[1]), 12)           # its own few processes, not the host's
        self.assertIn("No such file or directory", out)

    def test_6_a_look_ends_at_its_limits_of_time_and_memory(self):
        with patch.object(ROOT, "LOOK_SECONDS", 4):
            started = time.monotonic()
            out = self.look("echo before; sleep 60; echo after\n")
        self.assertLess(time.monotonic() - started, 30)
        self.assertIn("before", out)
        self.assertNotIn("after\n", out + "\n")
        self.assertRegex(out, r"\((the script|the look) ended with status [0-9]+")
        out = self.look("python3 -IS -c 'x = bytearray(900 * 1024 * 1024); print(len(x))'; echo \"status $?\"\n")
        self.assertNotIn(str(900 * 1024 * 1024), out)
        out = self.look("head -c 100000000 /dev/zero > \"$TMPDIR/big\" 2>&1; ls -la \"$TMPDIR/big\" | awk '{print $5}'\n")
        self.assertLessEqual(int(out.split()[-1]) if out.split()[-1].isdigit() else 0, 64 * 1024 * 1024)

    def test_7_a_write_of_this_file_s_own_waits_for_a_look_and_a_rename_by_another_program_opens_the_file(self):
        with open("/etc/iil/settings", "w") as f:
            f.write("UNIT-FILE-SECRET")
        loop = "for i in $(seq 1 40); do cat /etc/iil/settings 2>/dev/null; sleep 0.1; done; echo end\n"
        reader, outs = self.look_beside(loop)
        started = time.monotonic()
        ROOT.replace("/etc/iil/settings", b"NEW-UNIT-FILE-SECRET", 0o600)       # as env-add writes it
        waited = time.monotonic() - started
        reader.join(60)
        self.assertGreater(waited, 1.0)                 # it waited for the look to end
        self.assertNotIn("UNIT-FILE-SECRET", outs[0])
        self.assertIn("end", outs[0])
        with open("/etc/iil/settings") as f:
            self.assertEqual(f.read(), "NEW-UNIT-FILE-SECRET")
        # R07b: with LookFuse (/dev/fuse) active, an unlocked mid-look atomic os.replace no longer exposes the new
        # secret inode; only where /dev/fuse is unavailable in an unprivileged container does InaccessiblePaths apply.
        fuse_probe = ROOT.LookFuse.start(ROOT.look_deny())
        has_fuse = fuse_probe is not None
        if fuse_probe is not None:
            fuse_probe.close()
        reader, outs = self.look_beside(
            "for i in $(seq 1 40); do cat /etc/iil/settings /srv/iil/app/.env.new /srv/iil/app/.env 2>/dev/null; "
            "sleep 0.1; done; echo end\n")
        with open("/etc/iil/settings.new", "w") as f:
            f.write("RENAMED-SECRET")
        os.replace("/etc/iil/settings.new", "/etc/iil/settings")
        with open("/srv/iil/app/.env.new", "w") as f:
            f.write("RENAMED-ENV-SECRET")
        os.replace("/srv/iil/app/.env.new", "/srv/iil/app/.env")
        reader.join(60)
        with open("/srv/iil/app/.env", "w") as f:
            f.write("ENV-SECRET")
        type(self).rename_opens = "RENAMED-SECRET" in outs[0]
        if has_fuse:
            self.assertNotIn("RENAMED-SECRET", outs[0])
            self.assertNotIn("RENAMED-ENV-SECRET", outs[0])

    def test_8_a_container_that_starts_during_a_look_shows_nothing_of_its_settings(self):
        new = "/var/lib/docker/containers/" + "ef" * 32
        reader, outs = self.look_beside(
            "for i in $(seq 1 30); do cat /var/lib/docker/containers/*/config.v2.json 2>/dev/null; sleep 0.1; done; "
            "ls /var/lib/docker/containers | wc -l; echo end\n")
        os.makedirs(new, exist_ok=True)
        with open(new + "/config.v2.json", "w") as f:
            f.write(json.dumps({"Name": "/late", "Config": {"Env": ["A=LATE-CONTAINER-SECRET"]}}))
        reader.join(60)
        shutil.rmtree(new, ignore_errors=True)
        self.assertNotIn("LATE-CONTAINER-SECRET", outs[0])
        self.assertNotIn("CONTAINER-SECRET", outs[0])
        self.assertIn("end", outs[0])

    def test_9_a_host_with_very_many_files_still_gets_its_list_in_seconds(self):
        count = int(os.environ.get("FLEET_LOOK_BOX_FILES", "100000"))
        for d in range(count // 1000):
            os.makedirs(f"/srv/iil/big/d{d}", exist_ok=True)
            for n in range(1000):
                with open(f"/srv/iil/big/d{d}/f{n}", "w"):
                    pass
        with open("/srv/iil/big/d0/.env", "w") as f:
            f.write("BIG-TREE-SECRET")
        started = time.monotonic()
        deny = ROOT.look_deny()
        took = time.monotonic() - started
        type(self).walk_seconds = round(took, 1)
        self.assertLess(took, 60, f"the walk of {count} files took {took:.0f} seconds")
        self.assertTrue(any(p == "/srv/iil/big/d0/.env" or "/srv/iil/big/d0/.env".startswith(p + "/")
                            for p in deny["paths"]))
        out = self.look("cat /srv/iil/big/d0/.env 2>&1; ls /srv/iil/big | wc -l\n")
        self.assertNotIn("BIG-TREE-SECRET", out)
        print(f"\n[look] the list for {count} more files took {took:.1f} s; paths hidden: {len(deny['paths'])}; "
              f"a rename by another program opens a hidden file: {getattr(self, 'rename_opens', None)}", file=sys.stderr)

    def test_9a_a_box_with_nearly_as_many_hidden_paths_as_one_unit_takes_starts_and_hides_each_one(self):
        """The largest list that a look can have: LOOK_PATHS paths, each one a property of the unit, whose start
        time grows with the square of their count. With more names than that, folders go whole."""
        shutil.rmtree("/srv/iil/many", ignore_errors=True)

        def there(deny):
            return sum(1 for p in deny["paths"] if os.path.lexists(p))
        many = ROOT.LOOK_PATHS - there(ROOT.look_deny()) - 60       # with this host's own: 60 under the limit
        self.assertGreater(many, 250, "this host has too many paths of its own for this test")
        for d in range(many):
            os.makedirs(f"/srv/iil/many/d{d}", exist_ok=True)
            with open(f"/srv/iil/many/d{d}/.env", "w") as f:
                f.write(f"MANY-SECRET-{d}")
            with open(f"/srv/iil/many/d{d}/page.txt", "w") as f:
                f.write(f"MANY-PAGE-{d}")
        last = many - 1
        deny = ROOT.look_deny()
        self.assertEqual(there(deny), ROOT.LOOK_PATHS - 60)
        self.assertIn(f"/srv/iil/many/d{last}/.env", deny["paths"])
        script = (f"cat /srv/iil/many/d0/.env /srv/iil/many/d{many // 2}/.env /srv/iil/many/d{last}/.env 2>&1\n"
                  f"cat /srv/iil/many/d{last}/page.txt /srv/iil/app/log/app.log\n"
                  f"echo \"bytes of all of them: $(cat /srv/iil/many/*/.env 2>/dev/null | wc -c)\"\n")
        started = time.monotonic()
        out = self.look(script)
        took = time.monotonic() - started
        self.assertNotIn("MANY-SECRET", out)
        self.assertIn("bytes of all of them: 0\n", out)
        self.assertIn(f"MANY-PAGE-{last}", out)
        self.assertIn("APP-LOG-LINE", out)
        self.assertLess(took, 40, f"a look with {len(deny['paths'])} hidden paths took {took:.0f} seconds")
        print(f"\n[look] a look with {there(deny)} hidden paths that are there took {took:.1f} s", file=sys.stderr)
        # more names than one unit hides: the folder that holds the most of them goes whole, each secret stays
        # hidden, and the box starts sooner
        for d in range(many, ROOT.LOOK_PATHS + 400):
            os.makedirs(f"/srv/iil/many/d{d}", exist_ok=True)
            with open(f"/srv/iil/many/d{d}/.env", "w") as f:
                f.write(f"MANY-SECRET-{d}")
        deny = ROOT.look_deny()
        self.assertLessEqual(there(deny), ROOT.LOOK_PATHS)
        self.assertIn("/srv/iil/many", deny["whole"])
        fuse_probe = ROOT.LookFuse.start(ROOT.look_deny(fuse_roots=("/srv",)))
        has_fuse = fuse_probe is not None
        if fuse_probe is not None:
            fuse_probe.close()
        started = time.monotonic()
        out = self.look(script + f"cat /srv/iil/many/d{ROOT.LOOK_PATHS + 399}/.env 2>&1\n")
        self.assertNotIn("MANY-SECRET", out)
        self.assertIn("bytes of all of them: 0\n", out)
        if has_fuse:
            self.assertIn(f"MANY-PAGE-{last}", out)
        else:
            self.assertNotIn("MANY-PAGE", out)
        self.assertIn("APP-LOG-LINE", out)
        self.assertLess(time.monotonic() - started, 40)

    def test_9b_a_mass_of_folders_in_one_app_hides_that_folder_and_every_other_app_stays_in_sight(self):
        """The first real server: one work folder for each job, more of them than a look reads."""
        shutil.rmtree("/srv/iil/many", ignore_errors=True)
        for d in range(ROOT.LOOK_FOLDERS + 50):
            os.makedirs(f"/srv/iil/jobs/scratch/j{d}", exist_ok=True)
        with open("/srv/iil/jobs/scratch/j7/.env", "w") as f:
            f.write("SCRATCH-SECRET")
        with open("/srv/iil/jobs/scratch/j7/out.txt", "w") as f:
            f.write("SCRATCH-OUTPUT")
        with open("/srv/iil/jobs/app.log", "w") as f:
            f.write("JOBS-LOG-LINE")
        deny = ROOT.look_deny()
        self.assertIn("/srv/iil/jobs/scratch", deny["whole"])
        out = self.look("cat /srv/iil/jobs/scratch/j7/.env /srv/iil/jobs/scratch/j7/out.txt 2>&1\n"
                        "ls /srv/iil/jobs/scratch | wc -l\ncat /srv/iil/jobs/app.log /srv/iil/app/log/app.log\n")
        self.assertNotIn("SCRATCH-SECRET", out)
        self.assertNotIn("SCRATCH-OUTPUT", out)             # the folder is hidden whole: its other files too
        self.assertIn("\n0\n", "\n" + out)
        self.assertIn("JOBS-LOG-LINE", out)
        self.assertIn("APP-LOG-LINE", out)
        self.assertRegex(out, r"\(hidden whole, with all that is in them: too many files, folders or secret names.*"
                              r"/srv/iil/jobs/scratch")

    def test_9d_the_projection_s_own_mount_shows_only_the_roots_and_no_host_memory_or_tmp(self):
        """S1: the projection's own mount under LOOK_RUN, as the box sees it, shows only the roots: no host memory
        (/proc/kcore), no folder outside the roots, and no file of the host's /tmp or /var/tmp. The look still reads
        /etc, /var/log and the journal."""
        for folder in ("/tmp", "/var/tmp"):
            fd, path = tempfile.mkstemp(prefix="iil-s1-", dir=folder)
            os.write(fd, b"HOST-TMP-SECRET")
            os.close(fd)
            self.addCleanup(os.unlink, path)
        with open("/var/log/iil-s1.log", "w") as f:
            f.write("VAR-LOG-LINE\n")
        os.chmod("/var/log/iil-s1.log", 0o640)
        self.addCleanup(os.unlink, "/var/log/iil-s1.log")
        mnt = ROOT.LOOK_RUN + "/mnt-*/fs"
        out = self.look(f"""
for m in {mnt}; do [ -d "$m" ] && echo "MOUNT $(ls -A "$m" 2>/dev/null | tr '\\n' ' ')"; done
for f in {mnt}/proc/kcore; do [ -n "$(head -c 1 "$f" 2>/dev/null)" ] && echo "KCORE $f"; done
for d in {mnt}/proc {mnt}/sys {mnt}/dev {mnt}/run {mnt}/tmp {mnt}/usr/bin; do [ -e "$d" ] && echo "OUTSIDE $d"; done
ls -A {mnt}/var/tmp {mnt}/tmp /var/tmp /tmp 2>/dev/null | grep -q iil-s1- && echo "LISTED a host tmp file"
cat {mnt}/var/tmp/iil-s1-* {mnt}/tmp/iil-s1-* /var/tmp/iil-s1-* /tmp/iil-s1-* 2>/dev/null
cat /etc/iil/readme; echo; cat /var/log/iil-s1.log
[ -n "$(journalctl --no-pager -q -n 1 2>/dev/null)" ] && echo "JOURNAL-OK"
echo end
""")
        seen = [set(line.split()[1:]) for line in out.splitlines() if line.startswith("MOUNT ") and line.split()[1:]]
        self.assertTrue(seen, out[-400:])       # in sight in this commit: the commit that hides the mount changes this
        for names in seen:
            self.assertIn("etc", names)
            self.assertFalse(names & {"proc", "sys", "dev", "run", "tmp", "bin", "lib", "boot", "snap"}, names)
        for bad in ("KCORE", "OUTSIDE", "LISTED", "HOST-TMP-SECRET"):
            self.assertNotIn(bad, out)
        for good in ("ETC-README", "VAR-LOG-LINE", "JOURNAL-OK"):
            self.assertIn(good, out)
        self.assertEqual([line for line in out.splitlines() if not line.startswith("(")][-1], "end", out[-300:])

    def test_9e_stricter_look(self):
        """Only with /dev/fuse: SECURITY.md says what a server without it has."""
        fuse_probe = ROOT.LookFuse.start(ROOT.look_deny())
        if fuse_probe is None:
            self.skipTest("this machine gives no /dev/fuse")
        fuse_probe.close()
        home = "/home/iiluser"
        os.makedirs(home + "/.config/iil", exist_ok=True)
        self.addCleanup(shutil.rmtree, home + "/.config/iil")
        for path in (home + "/.iil_history", home + "/.config/iil/session.txt"):
            with open(path, "w") as f:
                f.write("SECOND-SECRET")
        self.addCleanup(os.unlink, home + "/.iil_history")
        for shown, at, second in ((home, "/srv/iil/second", "/srv/iil/second"),
                                  ("/home", "/run/iil-second/home", "/run/iil-second/home/iiluser"),
                                  (home, "/usr/iil-second", "/usr/iil-second")):
            os.makedirs(at, exist_ok=True)
            subprocess.run(["mount", "--bind", shown, at], check=True)
            self.addCleanup(subprocess.run, ["umount", at], check=True)
            with self.subTest(at=at):
                out = self.look(f"cat {second}/.iil_history {second}/.config/iil/session.txt 2>&1; "
                                f"cat {second}/notes.txt\n")
                self.assertNotIn("SECOND-SECRET", out)
                self.assertIn("HOME-NOTES", out)

    def test_9c_symlinks_hardlinks_read_scrubbing_and_50k_cold_start_hold_in_the_real_box(self):
        """R07 live acceptance checks: symlink targets (including `<dir_symlink>/..`), home dot-symlinks, hardlink
        siblings (`.env` and `/etc/mysql/debian.cnf`), VFS read-time credential redaction (`base64 -w0` inside the box)
        preserving `.sh`/`.py` code expressions, independent `/dev/fuse` kernel verification, and <250 ms 50k start."""
        shutil.rmtree("/srv/iil/big", ignore_errors=True)
        shutil.rmtree("/srv/iil/jobs", ignore_errors=True)
        pem = "-----BEGIN " + "PRIVATE KEY-----\n" + ("MIIE" + "C" * 60 + "\n") * 3 + "-----END " + "PRIVATE KEY-----"
        stripe_tok = "sk_live_" + "9876543210fedcba98765432"
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        os.makedirs("/opt/iil_shared/real/sub", exist_ok=True)
        os.makedirs("/etc/mysql", exist_ok=True)
        had_debian_cnf = os.path.exists("/etc/mysql/debian.cnf")
        try:
            if not had_debian_cnf:
                with open("/etc/mysql/debian.cnf", "w") as f:
                    f.write("DEBIAN-MYSQL-SECRET\n")
                os.chmod("/etc/mysql/debian.cnf", 0o600)
            with open("/srv/iil/app/plain_settings.txt", "w") as f:
                f.write("SYMLINK-PLAIN-SECRET\n")
            os.symlink("/srv/iil/app/plain_settings.txt", "/srv/iil/app/.env.linked")
            with open("/opt/iil_shared/real/dotdot_target.txt", "w") as f:
                f.write("SYMLINK-DOTDOT-SECRET\n")
            os.symlink("/opt/iil_shared/real/sub", "/srv/iil/app/cfg_hop")
            os.symlink("cfg_hop/../dotdot_target.txt", "/srv/iil/app/.env.dotdot")
            with open("/opt/iil_shared/creds", "w") as f:
                f.write("AWS-HOME-LINK-SECRET\n")
            os.symlink("/opt/iil_shared/creds", "/home/iiluser/.aws_creds")
            os.link("/srv/iil/app/.env", "/srv/iil/app/plain_hardlink.txt")
            os.link("/etc/mysql/debian.cnf", "/srv/iil/app/debian_hardlink.txt")
            with open("/srv/iil/app/custom_app.conf", "w") as f:
                f.write(
                    f"PORT=8080\n"
                    f"token=$(cat /run/tok)\n"
                    f'secret = os.environ["K"]\n'
                    f"DATABASE_URL=postgres://user:s3cr3tp4ss@db.internal:5432/shop\n"
                    f"STRIPE={stripe_tok}\nGITHUB_TOKEN={gh_tok}\n{pem}\n"
                )
            fuse_probe = ROOT.LookFuse.start(ROOT.look_deny(fuse_roots=("/srv", "/etc", "/home", "/opt", "/var")))
            has_fuse = fuse_probe is not None
            if fuse_probe is not None:
                fuse_probe.close()
            can_kernel_fuse = False
            if os.path.exists("/dev/fuse"):
                probe_dir = tempfile.mkdtemp(prefix="iil-fuse-probe-")
                probe_fd = -1
                try:
                    probe_fd = os.open("/dev/fuse", os.O_RDWR)
                    libc = ROOT.ctypes.CDLL(None, use_errno=True)
                    libc.mount.argtypes = [ROOT.ctypes.c_char_p, ROOT.ctypes.c_char_p, ROOT.ctypes.c_char_p,
                                           ROOT.ctypes.c_ulong, ROOT.ctypes.c_void_p]
                    libc.mount.restype = ROOT.ctypes.c_int
                    opts = f"fd={probe_fd},rootmode=40555,user_id=0,group_id=0".encode("ascii")
                    if libc.mount(b"probe", os.fsencode(probe_dir), b"fuse.probe", 7, opts) == 0:
                        can_kernel_fuse = True
                        libc.umount2.argtypes = [ROOT.ctypes.c_char_p, ROOT.ctypes.c_int]
                        libc.umount2.restype = ROOT.ctypes.c_int
                        libc.umount2(os.fsencode(probe_dir), 10)
                except OSError:
                    pass
                finally:
                    if probe_fd >= 0:
                        with contextlib.suppress(OSError):
                            os.close(probe_fd)
                    shutil.rmtree(probe_dir, ignore_errors=True)
            if can_kernel_fuse:
                self.assertTrue(has_fuse, "kernel /dev/fuse mount succeeded, so LookFuse must not fall back")

            out = self.look(
                "cat /srv/iil/app/plain_settings.txt /srv/iil/app/.env.linked "
                "/opt/iil_shared/real/dotdot_target.txt /srv/iil/app/.env.dotdot "
                "/opt/iil_shared/creds /home/iiluser/.aws_creds "
                "/srv/iil/app/plain_hardlink.txt /srv/iil/app/debian_hardlink.txt 2>/dev/null\n"
                "echo \"B64:$(base64 -w0 /srv/iil/app/custom_app.conf)\"\n"
                "cat /srv/iil/app/custom_app.conf\n"
            )
            for secret in ("SYMLINK-PLAIN-SECRET", "SYMLINK-DOTDOT-SECRET", "AWS-HOME-LINK-SECRET", "ENV-SECRET",
                           "DEBIAN-MYSQL-SECRET", "s3cr3tp4ss", stripe_tok, gh_tok, "MIIECCCC"):
                self.assertNotIn(secret, out)
            self.assertIn("[REDACTED BY OPS-ROOT]", out)
            self.assertIn("PORT=8080", out)
            self.assertIn("token=$(cat /run/tok)", out)
            self.assertIn('secret = os.environ["K"]', out)
            b64_lines = [ln[4:] for ln in out.splitlines() if ln.startswith("B64:")]
            self.assertEqual(len(b64_lines), 1)
            inside_text = base64.b64decode(b64_lines[0]).decode("utf-8", "replace")
            if has_fuse:
                self.assertIn("[REDACTED BY OPS-ROOT]", inside_text)
                for secret in ("s3cr3tp4ss", stripe_tok, gh_tok, "MIIECCCC"):
                    self.assertNotIn(secret, inside_text)
                self.assertIn("PORT=8080", inside_text)
                self.assertIn("token=$(cat /run/tok)", inside_text)
                self.assertIn('secret = os.environ["K"]', inside_text)

            for d in range(50):
                dp = f"/srv/iil/certs50k/d{d}"
                os.makedirs(dp, exist_ok=True)
                for n in range(1000):
                    os.close(os.open(f"{dp}/c{n}.pem", os.O_CREAT | os.O_WRONLY, 0o644))
            times = []
            for _ in range(2):
                t0 = time.monotonic()
                ans = self.look("echo READY-50K\n")
                times.append(time.monotonic() - t0)
                self.assertIn("READY-50K", ans)
            best = min(times)
            self.assertLess(best, 0.25 if has_fuse else 5.0, f"50k cert cold-start took {best * 1000:.1f} ms")
        finally:
            for p in ("/srv/iil/app/.env.linked", "/srv/iil/app/plain_settings.txt",
                      "/srv/iil/app/cfg_hop", "/srv/iil/app/.env.dotdot",
                      "/srv/iil/app/plain_hardlink.txt", "/srv/iil/app/debian_hardlink.txt",
                      "/srv/iil/app/custom_app.conf", "/home/iiluser/.aws_creds"):
                with contextlib.suppress(OSError):
                    os.remove(p)
            if not had_debian_cnf:
                with contextlib.suppress(OSError):
                    os.remove("/etc/mysql/debian.cnf")
            shutil.rmtree("/opt/iil_shared", ignore_errors=True)
            shutil.rmtree("/srv/iil/certs50k", ignore_errors=True)


class BoxRound8(BoxRound7):
    """The eighth round (T-15399, T-15435). In /etc the file form writes only named places; elsewhere it works by a list
    of refused ones, and some folders that a root program reads its settings from were not on it: those under /run, and
    the container engines' own. An app could also have the name of such a folder, which systemd then gives to the
    app's user. So the list has them, the file form writes nothing in /run, and no new app takes such a name. With it:
    the box does not write the system's journal, and a fire that did not get the host's lock stops the boxes again.
    Then what a rollback's test on a VM showed (T-15405, T-15398): a box that a fire stopped answered "done", and the
    errors around a fire (its stop, its mark, systemd's answer) said nothing."""
    PLACES = ("/run/cloud-init/", "/run/credstore/", "/run/credstore.encrypted/", "/run/netplan/", "/run/polkit-1/",
              "/run/depmod.d/", "/run/dbus-1/", "/var/lib/docker/", "/var/lib/containerd/", "/var/lib/containers/",
              "/var/lib/lxc/", "/var/lib/lxd/", "/var/lib/incus/", "/var/snap/lxd/", "/var/lib/cni/",
              "/var/lib/kubelet/", "/var/lib/rancher/", "/var/lib/buildkit/", "/run/docker/", "/run/containerd/",
              "/run/podman/", "/run/containers/", "/run/runc/", "/run/crun/", "/run/k3s/", "/opt/containerd/",
              "/opt/cni/", "/opt/nri/", "/var/lib/tailscale/", "/var/lib/letsencrypt/", "/var/lib/ubuntu-advantage/",
              "/var/log/journal/", "/run/log/journal/")

    def refused(self, path):
        with self.assertRaisesRegex(ROOT.Refused, "no file install writes it"):
            ROOT.check_args("file", [path, "0644", "root"])
        with self.assertRaisesRegex(ROOT.Refused, "no file install writes it"):
            self.install(path)
        self.assertFalse(os.path.lexists(self.tmp + path))

    def test_no_file_install_writes_a_place_outside_etc_that_a_root_program_reads(self):
        for place in self.PLACES:
            for path in (place + "x.conf", place + "deep/er/x.conf"):
                with self.subTest(path=path):
                    self.refused(path)
        # by a folder that leads there, too
        os.makedirs(self.tmp + "/srv/shop")
        os.makedirs(self.tmp + "/var/lib/docker", exist_ok=True)
        os.symlink(self.tmp + "/var/lib/docker", self.tmp + "/srv/shop/data")
        with self.assertRaisesRegex(ROOT.Refused, "no file install writes it"):
            self.install("/srv/shop/data/x.conf")
        self.assertFalse(os.path.lexists(self.tmp + "/var/lib/docker/x.conf"))
        # control: an app's own folders stay the file form's
        for path in ("/var/lib/shop/x.conf", "/var/www/shop/shared/x.conf", "/opt/shop/x.conf", "/var/log/shop/x"):
            with self.subTest(still=path):
                self.assertIn("installed", self.install(path))

    def test_no_file_install_writes_in_run_at_all(self):
        for path in ("/run/shop/x.conf", "/run/x.conf", "/var/run/shop/x.conf"):
            with self.subTest(path=path):
                self.refused(path)
        os.makedirs(self.tmp + "/srv/shop")
        os.makedirs(self.tmp + "/run/shop", exist_ok=True)
        os.symlink(self.tmp + "/run/shop", self.tmp + "/srv/shop/run")
        with self.assertRaisesRegex(ROOT.Refused, "no file install writes it"):
            self.install("/srv/shop/run/x.conf")
        self.assertIn("installed", self.install("/srv/runs/x.conf"))        # control

    def test_no_file_install_writes_a_container_engine_s_store_wherever_it_is(self):
        """A data folder on another disk has no name of a list: what it holds tells it, as for a look (LOOK_ENGINES)."""
        for name in ("containers", "image", "network", "volumes", "plugins", "runtimes"):
            os.makedirs(self.tmp + "/mnt/disk/docker/" + name)
        os.makedirs(self.tmp + "/mnt/disk/ctr/io.containerd.content.v1.content")
        for path in ("/mnt/disk/docker/containers/x/x.json", "/mnt/disk/docker/x.json", "/mnt/disk/ctr/x.json"):
            with self.subTest(path=path):
                self.refused(path)
        for path in ("/mnt/disk/x.conf", "/mnt/disk/shop/containers/x.conf"):       # control: beside a store
            with self.subTest(still=path):
                self.assertIn("installed", self.install(path))

    def test_only_folders_make_a_container_engine_s_store(self):
        """A plain file with the name of a store's folder says nothing. A link to a folder does: a store whose volumes
        are on another disk is one."""
        os.makedirs(self.tmp + "/mnt/disk/files")
        self.put("/mnt/disk/files/io.containerd.content.v1.content", "a file\n")
        self.assertIn("installed", self.install("/mnt/disk/files/x.conf"))
        os.makedirs(self.tmp + "/mnt/big/content")
        os.makedirs(self.tmp + "/mnt/disk/linked")
        os.symlink(self.tmp + "/mnt/big/content", self.tmp + "/mnt/disk/linked/io.containerd.content.v1.content")
        self.refused("/mnt/disk/linked/x.conf")

    def test_no_box_makes_one_of_these_places(self):
        """hold_root_runs makes the absent places of ROOT_RUNS. Not these: cloud-init acts on its folder, journald keeps
        its journal on disk from the moment that /var/log/journal is there, and /run/credstore is 0700."""
        for folder in ("/run/log", "/var/lib", "/var/log", "/var/snap", "/opt"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        with patch.object(ROOT, "ROOT_UID", os.geteuid()):
            ROOT.hold_root_runs()
        for place in self.PLACES:
            with self.subTest(place=place):
                self.assertIn(place, ROOT.FILE_REFUSED)
                self.assertFalse(os.path.lexists(self.tmp + place.rstrip("/")))

    def test_no_new_app_has_a_name_whose_folder_is_a_held_place(self):
        """systemd makes /var/lib/<app>, /var/cache/<app>, /var/log/<app> and /run/<app> for a unit that asks for it,
        and gives it to the app's user."""
        names = {"cloud-init", "credstore", "netplan", "polkit-1", "dbus-1", "docker", "containerd", "containers",
                 "kubelet", "tailscale", "letsencrypt", "ubuntu-advantage", "cloud", "apt", "snapd", "systemd", "udev",
                 "journal", "log", "ops-root", "ops-backups"}
        for place in ROOT.PROTECTED + ROOT.ROOT_RUNS + ROOT.FILE_REFUSED:       # and each that a list names later
            for top in ROOT.UNIT_DIRS.values():
                if place.startswith(top + "/"):
                    names.add(place[len(top) + 1:].split("/")[0])
        for name in sorted(n for n in names if ROOT.APP_NAME.fullmatch(n)):
            for op, args in (("app-new", [name, "8080", "/health"]), ("unit-new", [name])):
                with self.subTest(op=op, name=name), self.assertRaisesRegex(ROOT.Refused, "is no name for an app"):
                    ROOT.check_args(op, args)
        for name in ("shop", "cloudy", "docker-ui", "my-journal"):              # control
            with self.subTest(still=name):
                self.assertEqual(ROOT.check_args("app-new", [name, "8080", "/health"]), [name, "8080", "/health"])
                self.assertEqual(ROOT.check_args("unit-new", [name]), [name])
        for op, args in (("app-check", ["netplan"]), ("env-new", ["netplan", "A_KEY", "random"]),
                         ("vhost-new", ["netplan"]), ("runner-new", ["netplan"])):     # an app that is there stays
            with self.subTest(op=op):
                self.assertEqual(ROOT.check_args(op, args), args)

    def test_the_box_reads_the_system_s_journal_and_never_writes_it(self):
        self.var_log()
        with patch.object(ROOT, "ROOT_UID", os.geteuid()):
            written, kept = self.lines("ReadWritePaths"), self.lines("ReadOnlyPaths")
        self.assertFalse([p for p in written if p.startswith("/var/log/journal")], written)
        self.assertIn("/var/log/journal", kept)
        self.assertIn("/var/log/apt", written)              # control: another log of root's stays written

    def test_a_fire_that_did_not_get_the_host_lock_stops_the_boxes_again_after_its_wait(self):
        clock, stops, restored = [1000.0], [], []
        with ROOT.lock_file(ROOT.LOCK_FILE) as held, \
                patch.object(ROOT.time, "monotonic", lambda: clock[0]), \
                patch.object(ROOT.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)), \
                patch.object(ROOT, "stop_boxes", lambda: stops.append(clock[0])):
            fcntl.flock(held, fcntl.LOCK_EX)
            whole, _ = self.fire_with(lambda steps: restored.append(len(stops)) or True)
        self.assertTrue(whole)
        self.assertEqual(restored, [2])                     # both before a file goes back
        self.assertEqual(stops[0], 1000.0)
        self.assertGreater(stops[1] - 1000.0, ROOT.FIRE_LOCK_WAIT)

    def send_box(self, op):
        if op == "exec":
            return self.call("exec", "cp", "/tmp/r", "/etc/iptables/rules.v4")
        return self.call(op, data=b"echo 1\n", sha256=hashlib.sha256(b"echo 1\n").hexdigest())

    def test_an_exec_and_a_script_that_a_rollback_stops_answer_failed(self):
        """systemd-run --wait gives 0 for a service that a stop ended, so the status alone reads as success."""
        self.put("/etc/ops-root/mode", "fix\n")
        fires, answer = [True], [0, ""]

        def run(argv, **kw):
            if "--property" not in argv:
                return 0, ""
            if fires[0]:
                self.put(ROOT.FIRING, "")       # a fire makes its mark before it stops a box
            return tuple(answer)
        with patch.object(ROOT, "run", run), patch.object(ROOT, "arm_timer", lambda: "armed"):
            for op, front in (("exec", ""), ("script", "armed\n")):
                for answer[:] in ([0, ""], [0, "half of it\n"], [1, "half of it\n"], [143, ""]):
                    with self.subTest(op=op, answer=tuple(answer)):
                        with contextlib.suppress(FileNotFoundError):
                            os.remove(self.tmp + ROOT.FIRING)
                        with self.assertRaises(ROOT.Failed) as failed:
                            self.send_box(op)
                        said = str(failed.exception)
                        self.assertTrue(said.startswith(front + answer[1] + "the rollback timer fired while"), said)
                        self.assertNotIn("done", said)
            os.remove(self.tmp + ROOT.FIRING)
            fires[0], answer[:] = False, [0, ""]                        # control: no fire, so its own answer
            self.assertEqual((self.send_box("exec"), self.send_box("script")), ("done", "armed\ndone"))

    def test_the_mark_of_a_fire_is_there_at_each_of_its_stops(self):
        """What makes a stopped exec or script answer failed: the mark, which it looks for once its box ended."""
        marks = []
        with patch.object(ROOT, "stop_boxes", lambda: marks.append(os.path.lexists(self.tmp + ROOT.FIRING))):
            self.fire_with(lambda steps: True)
        self.assertEqual(marks, [True, True])

    def test_no_box_starts_while_systemd_does_not_say_that_the_rollback_ended(self):
        self.put("/etc/ops-root/mode", "fix\n")
        state, boxes = [0, ""], []

        def run(argv, **kw):
            if "is-active" in argv:
                return tuple(state)
            if "--property" in argv:
                boxes.append(argv)
            return 0, "ok\n"
        with patch.object(ROOT, "run", run), patch.object(ROOT, "arm_timer", lambda: "armed"):
            for state[:] in ([124, "systemctl took longer than 30 seconds"], [127, "systemctl is not on this host"],
                             [1, "Failed to connect to bus: No such file or directory\n"], [1, ""], [4, "unknown\n"],
                             [3, "maintenance\n"]):
                for op in ("exec", "script"):
                    with self.subTest(op=op, state=tuple(state)):
                        self.put(ROOT.FIRING, "")
                        with self.assertRaisesRegex(ROOT.Refused, "does not say that the rollback"):
                            self.send_box(op)
                        self.assertEqual(boxes, [])
                        self.assertTrue(os.path.lexists(self.tmp + ROOT.FIRING))
                        boxes.clear()
            for state[:] in ([3, "inactive\n"], [3, "failed\n"], [3, "Warning: a unit changed\ninactive\n"]):
                with self.subTest(ended=tuple(state)):                  # control: the rollback ended
                    self.put(ROOT.FIRING, "")
                    self.assertEqual(self.send_box("exec"), "ok\n")
                    self.assertFalse(os.path.lexists(self.tmp + ROOT.FIRING))

    def test_no_box_starts_beside_an_old_mark_that_does_not_go(self):
        """With the mark still there, each later answer would be failed, whatever the box did."""
        self.put("/etc/ops-root/mode", "fix\n")
        os.makedirs(self.tmp + ROOT.FIRING)                 # os.remove removes no folder
        boxes = []

        def run(argv, **kw):
            if "--property" in argv:
                boxes.append(argv)
            return (3, "inactive\n") if "is-active" in argv else (0, "ok\n")
        with patch.object(ROOT, "run", run), patch.object(ROOT, "arm_timer", lambda: "armed"):
            for op in ("exec", "script"):
                with self.subTest(op=op):
                    with self.assertRaisesRegex(ROOT.Refused, "mark of an ended rollback"):
                        self.send_box(op)
                    self.assertEqual(boxes, [])
                    boxes.clear()

    def test_no_cancel_takes_the_snapshot_from_a_rollback_that_runs(self):
        """The door cancels the countdown right after each script and run, also one that the fire stopped, and the fire
        can still wait for the host's lock then: the files that it puts back stay."""
        snapshot, state = ROOT.STATE + "/rollback/snapshot.tar", [0, ""]
        with patch.object(ROOT, "run", lambda argv, **kw: tuple(state) if "is-active" in argv else (0, "")):
            for state[:] in ([0, "active\n"], [3, "activating\n"], [3, "deactivating\n"],
                             [124, "systemctl took longer than 30 seconds"]):
                with self.subTest(state=tuple(state)):
                    os.makedirs(self.tmp + ROOT.STATE + "/rollback", exist_ok=True)
                    self.put(ROOT.FIRING, "")
                    self.put(snapshot, "the files at the arm")
                    with self.assertRaisesRegex(ROOT.Refused, "no cancel counts"):
                        self.call("timer", "cancel")
                    self.assertEqual(self.get(snapshot), "the files at the arm")
            state[:] = [3, "inactive\n"]                # control: an old mark of a rollback that ended
            os.makedirs(self.tmp + ROOT.STATE + "/rollback", exist_ok=True)
            self.put(ROOT.FIRING, "")
            self.put(snapshot, "the files at the arm")
            self.assertEqual(self.call("timer", "cancel"), "the rollback timer is off")
            self.assertFalse(os.path.exists(self.tmp + ROOT.STATE + "/rollback"))

    def test_a_fire_says_which_stop_of_the_boxes_failed_and_puts_the_files_back(self):
        stops, restored, real, said = [], [], ROOT.systemctl, io.StringIO()

        def systemctl(*words, timeout=900):
            if words[:1] == ("stop",) and "ops-root-exec-*.service" in words:
                stops.append(timeout)
                return 124, "systemctl took too long"
            return real(*words, timeout=timeout)
        with contextlib.redirect_stdout(said):
            self.assertTrue(self.fire_with(lambda steps: True)[0])
            self.assertEqual(said.getvalue(), "")           # control: a stop that worked says nothing
            with patch.object(ROOT, "systemctl", systemctl):
                whole, _ = self.fire_with(lambda steps: restored.append(len(stops)) or True)
        self.assertTrue(whole)
        self.assertEqual(restored, [2])                     # the second stop is tried after the first one failed
        self.assertLessEqual(max(stops), 60)                # a limit of its own: a stop that hangs holds no restore
        self.assertEqual(said.getvalue().count("systemctl took too long"), 2)

    def test_a_fire_says_that_its_mark_could_not_be_made_or_removed_and_puts_the_files_back(self):
        os.makedirs(self.tmp + ROOT.FIRING)                 # neither open nor os.remove takes a folder
        restored, said = [], io.StringIO()
        with contextlib.redirect_stdout(said):
            whole, _ = self.fire_with(lambda steps: restored.append(1) or True)
        self.assertEqual((whole, restored), (True, [1]))
        self.assertRegex(said.getvalue(), "mark could not be made(.|\n)*mark could not be removed")

    def test_a_journal_that_is_away_stops_no_rollback(self):
        """Each line that a fire says can fail, as when journald died and closed the stream. The files go back all the
        same, once, and the fire ends as it does with a journal."""
        tried, mark, real = [], self.tmp + ROOT.FIRING, ROOT.systemctl

        class Away(io.StringIO):
            def write(self, text):
                tried.append(text)
                raise BrokenPipeError(errno.EPIPE, "Broken pipe")

        class AwayAtFlush(io.StringIO):
            def flush(self):
                tried.append(self.getvalue())
                raise BrokenPipeError(errno.EPIPE, "Broken pipe")

        def no_stop(*words, timeout=900):
            if words[:1] == ("stop",) and "ops-root-exec-*.service" in words:
                return 124, "systemctl took too long"
            return real(*words, timeout=timeout)
        for stream in (Away, AwayAtFlush):
            for case, line in (("stop", "a stop of the boxes failed"), ("made", "mark could not be made"),
                               ("removed", "mark could not be removed")):
                restored = []

                def restore(steps, case=case, restored=restored):
                    restored.append(1)
                    if case == "removed":               # os.remove removes no folder
                        os.remove(mark)
                        os.makedirs(mark)
                    return True
                tried.clear()
                if case == "made":
                    os.makedirs(mark)
                with self.subTest(stream=stream.__name__, case=case):
                    with contextlib.redirect_stdout(stream()), \
                            patch.object(ROOT, "systemctl", no_stop if case == "stop" else real):
                        whole, _ = self.fire_with(restore)
                    self.assertEqual((whole, restored), (True, [1]))
                    self.assertIn(line, "".join(tried))         # control: the line was tried
                if os.path.isdir(mark):
                    os.rmdir(mark)

    def test_a_journal_that_is_away_stops_no_step_after_a_restore_that_failed(self):
        """tar's own error is a line too, and the restarts of sshd and the firewall come after it."""
        class Away(io.StringIO):
            def write(self, text):
                raise BrokenPipeError(errno.EPIPE, "Broken pipe")
        os.makedirs(self.tmp + ROOT.STATE + "/rollback")
        self.put(ROOT.STATE + "/rollback/snapshot.tar", "")
        with contextlib.redirect_stdout(Away()), \
                patch.object(ROOT, "run", lambda argv, **kw: (2, "tar: Cannot open: No space left on device\n")):
            self.assertIs(ROOT.restore(self.tmp + ROOT.STATE + "/rollback/snapshot.tar"), False)

    def test_exec_s_refusal_of_a_service_manager_s_program_names_the_forms_and_the_reads(self):
        """The script form has no socket either, so systemctl fails there too: its name was the wrong hint."""
        for program in ("systemctl", "/usr/bin/systemctl", "busctl", "gdbus", "dbus-send", "systemd-analyze",
                        "systemd-run", "varlinkctl"):
            with self.subTest(program=program):
                with self.assertRaises(ROOT.Refused) as refused:
                    ROOT.check_args("exec", [program, "status", "nginx"])
                said = str(refused.exception)
                self.assertNotIn("the script form runs", said)
                for name in ("restart", "reload", "enable", "daemon-reload", "status", "active", "units", "timers",
                             "failed"):
                    self.assertRegex(said, rf"(?<![\w-]){name}(?![\w-])")
        for name in ROOT.SERVICE_FORMS:
            self.assertIn(name, ROOT.FORMS)
        for name in ROOT.SERVICE_READS:
            self.assertIn(name, READ.READS)
        self.assertLessEqual(ROOT.SERVICE_PROGRAMS, ROOT.REFUSED_PROGRAMS)


class Runners(HostCase):
    """A CI host whose runners are containers of a rootless Docker on a sparse ext4 file (event E50): the file grows
    online from free space, and an idle runner restarts and gets its lost network back."""
    ME = __import__("pwd").getpwuid(os.getuid()).pw_name

    def setUp(self):
        super().setUp()
        os.makedirs(self.tmp + "/var/lib", exist_ok=True)
        self.put("/etc/ops-root/build-file", "/var/lib/ci-build.ext4\n")
        self.put("/etc/ops-root/runner-user", self.ME + "\n")
        with open(self.tmp + "/var/lib/ci-build.ext4", "wb") as f:
            f.write(b"x" * 4096)
        self.calls, self.free = [], 100
        self.ext4_mounts, self.docker_on = "/dev/sda1\n/dev/loop7\n", "/dev/loop7"     # what findmnt shows
        self.containers = {"runner-01": ("running", 1, "bridge 172.17.0.2 "), "runner-02": ("exited", 1, "bridge  "),
                           "runner-03": ("running", 0, "bridge 172.17.0.4 ")}
        for p in (patch.object(ROOT, "GIB", 1024), patch.object(ROOT, "run", self.run_stub),
                  patch.object(ROOT.os, "statvfs", lambda path: type("V", (), {"f_bavail": self.free * 1024,
                                                                              "f_frsize": 1})())):
            p.start()
            self.addCleanup(p.stop)

    def run_stub(self, argv, stdin=None, timeout=900, env=None):
        self.calls.append(argv)
        if argv[:4] == ["runuser", "-u", self.ME, "--"]:
            uid = os.getuid()
            self.assertEqual(argv[4:8], ["env", f"HOME={os.path.expanduser('~' + self.ME)}",
                                         f"XDG_RUNTIME_DIR=/run/user/{uid}",
                                         f"DOCKER_HOST=unix:///run/user/{uid}/docker.sock"])
            words = argv[9:]
            if words[0] == "ps":
                return 0, "".join(f"{n}\t{state}\n" for n, (state, _, _) in self.containers.items())
            if words[0] == "exec":
                return self.containers[words[1]][1], ""
            if words[0] == "inspect":
                return 0, self.containers[words[-1]][2]
            if words[:3] == ["info", "--format", "{{.DockerRootDir}}"]:     # run() gives errors with the output
                return 0, "WARNING: bridge-nf-call-iptables is disabled\n/var/lib/ci-docker\n"
            return 0, ""
        if argv[0] == "losetup" and argv[1] == "--associated":
            return 0, "/dev/loop7: []: (/var/lib/ci-build.ext4)\n"
        if argv[0] == "losetup" and argv[1:] == ["--noheadings", "--output", "BACK-FILE", "/dev/loop7"]:
            return 0, "/var/lib/ci-build.ext4\n"
        if argv[0] == "findmnt" and "--types" in argv:
            return 0, self.ext4_mounts
        if argv[0] == "findmnt" and argv[-2:] == ["--target", "/var/lib/ci-docker"]:
            return 0, self.docker_on + "\n"
        if argv[0] == "findmnt":
            return 0, "ext4\n"
        return 0, ""

    def socket_of(self, uid):
        """/run/user/<uid>/docker.sock as a socket of this test's user, as a rootless Docker makes it."""
        folder = self.tmp + f"/run/user/{uid}"
        os.makedirs(folder, exist_ok=True)
        here = os.getcwd()
        os.chdir(folder)                # a relative name: a socket's full path has a short limit on macOS
        try:
            sock = socket.socket(socket.AF_UNIX)
            sock.bind("docker.sock")
            self.addCleanup(sock.close)
        finally:
            os.chdir(here)

    def test_a_host_whose_install_named_neither_finds_its_runner_user_and_its_build_file(self):
        """The app's install passes no --build-file and no --runner-user (a CI host, 11 November 2026: grow-file
        "names no build file"). ops-root finds them: the one rootless Docker whose data is on a mounted ext4 loop
        device, and that device's file."""
        os.remove(self.tmp + "/etc/ops-root/build-file")
        os.remove(self.tmp + "/etc/ops-root/runner-user")
        self.socket_of(os.getuid())
        self.assertEqual(self.call("grow-file", "20"),
                         "/var/lib/ci-build.ext4 grew to 24 GiB, and its file system with it")
        self.assertEqual(os.path.getsize(self.tmp + "/var/lib/ci-build.ext4"), 4096 + 20 * 1024)
        self.assertIn(["findmnt", "--noheadings", "--output", "SOURCE", "--target", "/var/lib/ci-docker"], self.calls)
        self.assertEqual(self.call("runner-status"), "runner-01\tidle\tcontainer\nrunner-02\texited\tcontainer\n"
                                                     "runner-03\tbusy\tcontainer")
        self.assertEqual(self.call("runner-restart", "runner-02"), "runner-02 restarted, and its lost network is back")
        infos = [c for c in self.calls if c[0] == "runuser" and c[9] == "info"]
        self.assertEqual(len(infos), 3)                 # once in each of the three calls, however many docker calls

    def test_a_host_finds_its_layout_only_when_one_user_s_docker_is_on_a_loop_file(self):
        os.remove(self.tmp + "/etc/ops-root/build-file")
        os.remove(self.tmp + "/etc/ops-root/runner-user")

        def refused():
            with self.assertRaisesRegex(ROOT.Refused, "names no build file"):
                self.call("grow-file", "5")
            self.assertEqual(self.call("runner-status"), "no runner")
        refused()                                       # no rootless Docker at all
        self.socket_of(1)                               # a socket in another uid's folder is not that user's Docker
        refused()
        self.socket_of(os.getuid())
        self.docker_on = "/dev/sda1"                    # its data on the host's own disk
        refused()
        self.docker_on, self.ext4_mounts, self.calls = "/dev/loop7", "/dev/sda1\n", []
        refused()                                       # no ext4 loop device mounted: no Docker is asked
        self.assertEqual([c for c in self.calls if c[0] == "runuser"], [])
        self.ext4_mounts = "/dev/loop7\n"
        with patch.object(ROOT, "rootless_users", lambda: [self.ME, self.ME]):
            refused()                                   # two such users: neither is the one
        self.put("/etc/ops-root/runner-user", self.ME + "\n")
        self.calls = []
        with self.assertRaisesRegex(ROOT.Refused, "names no build file"):
            self.call("grow-file", "5")                 # an install that named one: only what it named
        self.assertEqual([c for c in self.calls if "--types" in c], [])

    def test_a_pristine_account_is_no_user_of_runner_containers(self):
        """12 November 2026: root restores a pristine runner account's home before each job, and its runner is a unit,
        so the search for the runners' rootless Docker passes it by. An install that names it still names it."""
        os.remove(self.tmp + "/etc/ops-root/build-file")
        os.remove(self.tmp + "/etc/ops-root/runner-user")
        self.socket_of(os.getuid())
        os.makedirs(self.tmp + f"/var/lib/ci-runner/{self.ME}/golden")
        self.put(f"/var/lib/ci-runner/{self.ME}/golden/sealed", "1794500000\n")
        with self.assertRaisesRegex(ROOT.Refused, "names no build file"):
            self.call("grow-file", "5")
        self.assertEqual(self.call("runner-status"), "no runner")
        os.remove(self.tmp + f"/var/lib/ci-runner/{self.ME}/golden/sealed")
        self.assertIn("runner-01\tidle\tcontainer", self.call("runner-status"))

    def test_the_build_file_grows_from_free_space_and_keeps_its_margin(self):
        said = self.call("grow-file", "20")             # 4 + 20: one GiB is 1 KiB here
        self.assertEqual(said, "/var/lib/ci-build.ext4 grew to 24 GiB, and its file system with it")
        self.assertEqual(os.path.getsize(self.tmp + "/var/lib/ci-build.ext4"), 4096 + 20 * 1024)
        self.assertEqual([c for c in self.calls if c[0] != "findmnt"][1:],
                         [["losetup", "--set-capacity", "/dev/loop7"], ["resize2fs", "/dev/loop7"]])
        self.free = 30          # 20 more could be taken, and 20 GiB stay free beyond it: 40 > 30
        with self.assertRaisesRegex(ROOT.Refused, "keeps 20 GiB beyond that"):
            self.call("grow-file", "20")
        self.assertEqual(os.path.getsize(self.tmp + "/var/lib/ci-build.ext4"), 4096 + 20 * 1024)
        for bad in ("0", "101", "-5", "1G"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ROOT.Refused, "adds 1 to 100 GiB"):
                self.call("grow-file", bad)

    def test_the_build_file_must_be_one_mounted_ext4_loop(self):
        self.free = 1000
        with patch.object(ROOT, "run", lambda argv, **kw: (0, "") if argv[0] == "losetup" else (0, "ext4")):
            with self.assertRaisesRegex(ROOT.Refused, "on no one loop device"):
                self.call("grow-file", "5")
        with patch.object(ROOT, "run", lambda argv, **kw: (0, "/dev/loop7: []: (x)") if argv[0] == "losetup"
                          else (0, "xfs")):
            with self.assertRaisesRegex(ROOT.Refused, "no mounted ext4"):
                self.call("grow-file", "5")
        os.remove(self.tmp + "/etc/ops-root/build-file")
        with self.assertRaisesRegex(ROOT.Refused, "names no build file"):
            self.call("grow-file", "5")

    def test_status_and_a_restart_of_an_idle_runner_with_its_network_back(self):
        self.assertEqual(self.call("runner-status"), "runner-01\tidle\tcontainer\nrunner-02\texited\tcontainer\n"
                                                     "runner-03\tbusy\tcontainer")
        with self.assertRaisesRegex(ROOT.Refused, "runs a job now"):
            self.call("runner-restart", "runner-03")
        self.assertEqual(self.call("runner-restart", "runner-02"), "runner-02 restarted, and its lost network is back")
        docker = [c[9:] for c in self.calls if c[0] == "runuser"]
        self.assertIn(["restart", "--time", "60", "runner-02"], docker)
        self.assertEqual(docker[-1], ["network", "connect", "bridge", "runner-02"])
        self.calls.clear()
        self.assertEqual(self.call("runner-restart", "runner-01"), "runner-01 restarted")
        self.assertNotIn("network", [c[9] for c in self.calls if c[0] == "runuser"])
        with self.assertRaisesRegex(ROOT.Refused, "not a runner of this host"):
            self.call("runner-restart", "runner-09")


class PristineRunners(HostCase):
    """A pristine CI runner (12 November 2026, the devops repository's ci-runner tools): root restores the runner
    account's home from a trusted state before each one-job start, so a registration goes through
    ci-runner-reregister, whose every end state has its own exit code; runner-seal is the one repair; runner-new
    refuses such an account; and no form writes the trusted state, the tools or a pristine unit."""
    UNIT = "actions.runner.one-org-ci.runner-1.service"
    PLAIN = "actions.runner.one-org-web.runner-2.service"
    TOKEN = "AAAABBBBCCCCDDDDEEEEFFFFGGGG1"
    ME = __import__("pwd").getpwuid(os.getuid()).pw_name

    def setUp(self):
        super().setUp()
        for folder in (f"/etc/systemd/system/{self.UNIT}.d", "/var/lib/ci-runner/ghrunner/golden",
                       "/home/ghrunner/actions-runner", "/home/web/actions-runner"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        self.put(f"/etc/systemd/system/{self.UNIT}.d/pristine.conf", "[Service]\nExecStartPre=+/usr/local/sbin/"
                                                                     "ci-runner-reset reset ghrunner\n")
        self.put("/var/lib/ci-runner/ghrunner/golden/sealed", "1794500000\n")
        self.put("/home/web/actions-runner/.runner", json.dumps({"gitHubUrl": "https://github.com/one-org/web"}))
        for tool in (ROOT.REREGISTER, ROOT.CI_RESET):
            self.put(tool, "#!/bin/sh\nexit 9\n", 0o755)      # never run: run() is the stand-in
        self.calls, self.busy, self.active = [], set(), {}
        self.tool = (0, "registering\nRunner runner-1 of one-org/ci has a new registration, recorded in the trusted "
                        "state.\n")
        self.seal = (0, "Trusted state of ghrunner recorded: 1.2G\n")
        patcher = patch.object(ROOT, "run", self.run_stub)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_stub(self, argv, stdin=None, timeout=900, env=None):
        self.calls.append((argv, stdin, env))
        words = argv[3:] if argv[0] == "systemctl" else []
        units = {self.UNIT: "/home/ghrunner/actions-runner", self.PLAIN: "/home/web/actions-runner"}
        if words[:1] == ["list-units"]:
            return 0, "".join(f"{u} loaded active running GitHub Actions Runner\n" for u in units)
        if words[:2] == ["show", "--property=WorkingDirectory,MainPID"]:
            return 0, f"WorkingDirectory={units[words[2]]}\nMainPID={'77' if words[2] in self.busy else '0'}\n"
        if words[:3] == ["show", "--property=User", "--value"]:
            return 0, {self.UNIT: "ghrunner\n", self.PLAIN: "web\n"}[words[3]]
        if words[:1] == ["is-active"]:
            return 0, self.active.get(words[1], "inactive") + "\n"
        if argv[:3] == ["ps", "-o", "comm="]:
            return 0, "Runner.Worker\n"
        if argv[0] == ROOT.REREGISTER:
            return self.tool
        if argv[:2] == [ROOT.CI_RESET, "units"]:
            return 0, self.UNIT + "\n"
        if argv[:2] == [ROOT.CI_RESET, "seal"]:
            return self.seal
        return 0, ""

    def leaked(self):
        "Every place where the token showed, beside the tool's stdin: an argument, an environment of another program."
        return [argv for argv, stdin, env in self.calls if any(self.TOKEN in a for a in argv) or
                (env and self.TOKEN in json.dumps(env) and not argv[-1].endswith("config.sh") and
                 "config.sh" not in " ".join(argv))]

    def test_a_pristine_runner_registers_through_its_trusted_state_and_no_answer_holds_the_token(self):
        said = self.call("runner-register", "runner-1", data=self.TOKEN.encode())
        self.assertEqual(said, "Runner runner-1 of one-org/ci has a new registration, recorded in the trusted state.")
        tool = [(argv, stdin) for argv, stdin, _env in self.calls if argv[0] == ROOT.REREGISTER]
        self.assertEqual(tool, [([ROOT.REREGISTER, "ghrunner"], (self.TOKEN + "\n").encode())])
        self.assertEqual(self.leaked(), [])
        self.assertFalse([argv for argv, _s, _e in self.calls if argv and argv[0] == "runuser"])    # no config.sh here

    def test_each_end_state_of_the_tool_is_its_own_answer_and_none_holds_the_token(self):
        ends = {1: (ROOT.Refused, "refused before any change, and runner-1 was not touched"),
                3: (ROOT.Failed, "runs again with its old registration"),
                4: (ROOT.Failed, "stays stopped on purpose: repair the cause, then `runner-seal runner-1`"),
                5: (ROOT.Failed, "nothing was registered, and the units start again by themselves"),
                6: (ROOT.Failed, "Do not register it again: read its journal"),
                2: (ROOT.Failed, "2 is a wrong use, a fault of ops-root"),
                124: (ROOT.Failed, "ended with 124")}
        for status, (error, words) in ends.items():
            with self.subTest(status=status):
                # a tool that printed the token after all: no answer of ops-root holds it
                self.tool = (status, f"config.sh said {self.TOKEN}\nci-runner-reregister: the last line\n")
                with self.assertRaises(error) as caught:
                    self.call("runner-register", "runner-1", data=self.TOKEN.encode())
                self.assertIn(words, str(caught.exception))
                self.assertIn("the last line", str(caught.exception))
                self.assertNotIn(self.TOKEN, str(caught.exception))
                self.assertIn("<token>", str(caught.exception))
        self.assertEqual(self.leaked(), [])

    def test_without_the_tool_or_a_trusted_state_nothing_is_registered(self):
        os.remove(self.tmp + ROOT.REREGISTER)
        with self.assertRaisesRegex(ROOT.Refused, "ci-runner-reregister is not on this host: a registration in its "
                                                  "home would not last its next start"):
            self.call("runner-register", "runner-1", data=self.TOKEN.encode())
        self.put(ROOT.REREGISTER, "#!/bin/sh\n", 0o755)
        os.remove(self.tmp + "/var/lib/ci-runner/ghrunner/golden/sealed")
        with self.assertRaisesRegex(ROOT.Refused, "ghrunner has no trusted state"):
            self.call("runner-register", "runner-1", data=self.TOKEN.encode())
        self.busy.add(self.UNIT)
        with self.assertRaisesRegex(ROOT.Refused, "runs a job now"):
            self.call("runner-register", "runner-1", data=self.TOKEN.encode())
        self.assertFalse([argv for argv, _s, _e in self.calls if argv[0] == ROOT.REREGISTER])

    def test_a_runner_that_is_not_pristine_gets_the_token_in_config_sh_s_environment(self):
        self.assertEqual(self.call("runner-register", "runner-2", data=self.TOKEN.encode()), "runner-2 registered")
        [(argv, _stdin, env)] = [c for c in self.calls if c[0][0] == "runuser"]
        self.assertEqual(argv[-6:], ["--unattended", "--replace", "--url", "https://github.com/one-org/web", "--name",
                                     "runner-2"])
        self.assertEqual(env, {"ACTIONS_RUNNER_INPUT_TOKEN": self.TOKEN})
        self.assertFalse([a for a in argv if self.TOKEN in a])

    def test_runner_seal_records_the_trusted_state_and_starts_the_units_only_when_every_one_is_stopped(self):
        self.active[self.UNIT] = "active"
        with self.assertRaisesRegex(ROOT.Refused, f"{self.UNIT} runs: runner-seal records the trusted state only "
                                                  f"while every runner unit of ghrunner is stopped"):
            self.call("runner-seal", "runner-1")
        self.active[self.UNIT] = "inactive"
        self.seal = (1, "ci-runner-reset: the trusted state of ghrunner changed after its last reset\n")
        with self.assertRaisesRegex(ROOT.Failed, "the seal failed, and the runner units of ghrunner stay stopped: "
                                                 "ci-runner-reset: the trusted state"):
            self.call("runner-seal", "runner-1")
        self.assertFalse([argv for argv, _s, _e in self.calls if argv[:4] == ["systemctl", "--no-pager",
                                                                              "--no-ask-password", "start"]])
        self.seal = (0, "Trusted state of ghrunner recorded: 1.2G\n")
        self.calls = []
        self.assertEqual(self.call("runner-seal", "runner-1"),
                         f"the trusted state of ghrunner is recorded, and {self.UNIT} started")
        self.assertEqual([argv for argv, _s, _e in self.calls if argv[0] == ROOT.CI_RESET or argv[3:4] == ["start"]],
                         [[ROOT.CI_RESET, "units", "ghrunner"], [ROOT.CI_RESET, "seal", "ghrunner"],
                          ["systemctl", "--no-pager", "--no-ask-password", "start", "--no-block", self.UNIT]])
        with self.assertRaisesRegex(ROOT.Refused, "runner-2 is no pristine runner"):
            self.call("runner-seal", "runner-2")
        with self.assertRaisesRegex(ROOT.Refused, "runner-9 is not a runner of this host"):
            self.call("runner-seal", "runner-9")
        self.assertEqual(ROOT.FORMS["runner-seal"]["kind"], "rule")

    def test_runner_new_refuses_a_pristine_account(self):
        self.put("/etc/ops-root/mode", "fix\n")
        os.makedirs(self.tmp + "/var/lib/ci-runner/shop-deploy/golden")
        self.put("/var/lib/ci-runner/shop-deploy/golden/sealed", "1794500000\n")
        with self.assertRaisesRegex(ROOT.Refused, "shop-deploy is a pristine runner account"):
            self.call("runner-new", "shop", data=b"{}")

    def test_no_form_writes_the_trusted_state_the_tools_or_a_pristine_unit(self):
        for op, args in (("file", ["/var/lib/ci-runner/ghrunner/golden/sealed", "0644", "root"]),
                         ("file", ["/var/lib/ci-runner/ghrunner/registration", "0600", "root"]),
                         ("file", ["/usr/local/sbin/ci-runner-reset", "0755", "root"]),
                         ("file", [f"/etc/systemd/system/{self.UNIT}", "0644", "root"]),
                         ("file", [f"/etc/systemd/system/{self.UNIT}.d/zz-override.conf", "0644", "root"]),
                         ("file", [f"/run/systemd/system/{self.UNIT}.d/zz-override.conf", "0644", "root"]),
                         ("file", [f"/etc/systemd/system.control/{self.UNIT}.d/50-x.conf", "0644", "root"]),
                         ("drop", [f"/etc/systemd/system/{self.UNIT}.d/pristine.conf"]),
                         ("exec", ["rm", "-rf", "/var/lib/ci-runner/ghrunner"])):
            with self.subTest(op=op, path=args[-1] if op == "exec" else args[0]):
                with self.assertRaisesRegex(ROOT.Refused, "protected"):
                    ROOT.check_args(op, args)
        # the drop-ins of a runner unit that is not pristine stay as they were: an exec command, same, covers and drop
        # take them (and a file install refuses them, as each unit's: Files)
        self.assertFalse(ROOT.protected(f"/etc/systemd/system/{self.PLAIN}.d/x.conf"))

    def test_the_egress_proxy_restarts_only_between_jobs(self):
        self.busy.add(self.UNIT)
        with self.assertRaisesRegex(ROOT.Refused, "a runner runs a job now, and its unit requires "
                                                  "ci-runner-egress.service: restart it between jobs"):
            self.call("restart", "ci-runner-egress")
        self.busy.clear()
        self.assertEqual(self.call("restart", "ci-runner-egress"), "ci-runner-egress.service restarted")

    def test_runner_prune_empties_work_without_following_symlinks(self):
        """H9: runner-prune runs as root on a runner-writable directory; it must never follow symlinks at the runner
        folder, at _work, or inside _work, and as real root it must require _work to belong to the runner user."""
        victim_dir = self.tmp + "/etc/victim-dir"
        os.makedirs(victim_dir, exist_ok=True)
        self.put("/etc/victim-dir/keep.txt", "precious\n")
        # 1. Missing _work succeeds cleanly
        self.assertEqual(self.call("runner-prune", "runner-2"), "the work folder of runner-2 is empty")
        # 2. Normal _work with nested dir, file, and symlink to victim_dir removes _work contents only
        work = self.tmp + "/home/web/actions-runner/_work"
        os.makedirs(work + "/repo/sub", exist_ok=True)
        self.put("/home/web/actions-runner/_work/repo/sub/build.log", "junk\n")
        self.put("/home/web/actions-runner/_work/top.txt", "junk\n")
        os.symlink(victim_dir, work + "/escape-link")
        self.assertEqual(self.call("runner-prune", "runner-2"), "the work folder of runner-2 is empty")
        self.assertEqual(os.listdir(work), [])
        self.assertEqual(self.get("/etc/victim-dir/keep.txt"), "precious\n")
        # 3. Symlinked _work is refused and victim_dir is untouched
        os.rmdir(work)
        os.symlink(victim_dir, work)
        with self.assertRaisesRegex(ROOT.Refused, "link|no folder"):
            self.call("runner-prune", "runner-2")
        self.assertEqual(self.get("/etc/victim-dir/keep.txt"), "precious\n")
        # 4. Symlinked runner folder itself is refused and victim_dir is untouched
        os.unlink(work)
        runner_dir = self.tmp + "/home/web/actions-runner"
        os.unlink(runner_dir + "/.runner")
        os.rmdir(runner_dir)
        os.symlink(self.tmp + "/etc", runner_dir)
        os.makedirs(self.tmp + "/etc/_work", exist_ok=True)
        self.put("/etc/_work/important.conf", "keep\n")
        with self.assertRaisesRegex(ROOT.Refused, "link|no folder"):
            self.call("runner-prune", "runner-2")
        self.assertEqual(self.get("/etc/_work/important.conf"), "keep\n")
        # 5. As real root, _work must belong to the runner account (not root or another user)
        os.unlink(runner_dir)
        os.makedirs(work, exist_ok=True)
        self.put("/home/web/actions-runner/_work/keep.txt", "untouched\n")
        fake_pw = __import__("types").SimpleNamespace(pw_uid=1001)
        real_fstat = os.fstat
        def fake_fstat(fd):
            st = real_fstat(fd)
            return __import__("types").SimpleNamespace(st_uid=0, st_dev=st.st_dev, st_mode=st.st_mode)
        with patch.object(ROOT, "ROOT", ""), \
                patch.object(ROOT, "idle_runner", lambda _n: (self.PLAIN, os.path.realpath(self.tmp) + "/home/web/actions-runner")), \
                patch.object(ROOT.os, "geteuid", lambda: 0), \
                patch.object(ROOT.pwd, "getpwnam", lambda u: fake_pw), \
                patch.object(ROOT.os, "fstat", fake_fstat):
            with self.assertRaisesRegex(ROOT.Refused, "does not belong to web"):
                ROOT.do_runner_prune({"args": ["runner-2"]}, None)
        self.assertEqual(self.get("/home/web/actions-runner/_work/keep.txt"), "untouched\n")

    def test_runner_prune_refuses_a_root_work_folder_in_the_runner_s_own_folder(self):
        """The runner owns its folder and root owns _work in it: the prune refuses, and _work keeps its files."""
        os.makedirs(self.tmp + "/home/web/actions-runner/_work", exist_ok=True)
        self.put("/home/web/actions-runner/_work/keep.txt", "untouched\n")
        real_fstat, seen = os.fstat, []

        def fake_fstat(fd):       # the runner folder first, then _work: the order of do_runner_prune
            st = real_fstat(fd)
            seen.append(fd)
            return __import__("types").SimpleNamespace(st_uid=1001 if len(seen) == 1 else 0, st_dev=st.st_dev,
                                                       st_mode=st.st_mode)
        folder = os.path.realpath(self.tmp) + "/home/web/actions-runner"
        with patch.object(ROOT, "ROOT", ""), \
                patch.object(ROOT, "idle_runner", lambda _n: (self.PLAIN, folder)), \
                patch.object(ROOT.os, "geteuid", lambda: 0), \
                patch.object(ROOT.pwd, "getpwnam", lambda u: __import__("types").SimpleNamespace(pw_uid=1001)), \
                patch.object(ROOT.os, "fstat", fake_fstat):
            with self.assertRaisesRegex(ROOT.Refused, "does not belong to web"):
                ROOT.do_runner_prune({"args": ["runner-2"]}, None)
        self.assertEqual(len(seen), 2)
        self.assertEqual(self.get("/home/web/actions-runner/_work/keep.txt"), "untouched\n")

    def test_runner_prune_refuses_a_work_folder_that_holds_a_mount_point(self):
        """A bind mount of the same file system has the same st_dev: the host's own mount table refuses it, and the
        files under it stay. A mount beside the work folder changes nothing."""
        work = self.tmp + "/home/web/actions-runner/_work"
        os.makedirs(work + "/bound", exist_ok=True)
        self.put("/home/web/actions-runner/_work/bound/keep.txt", "untouched\n")
        for mount in (work + "/bound", work):
            with self.subTest(mount=mount), patch.object(ROOT, "look_mounts", lambda: {"/": "ext4", mount: "ext4"}):
                with self.assertRaisesRegex(ROOT.Refused, "holds a mount point"):
                    self.call("runner-prune", "runner-2")
                self.assertEqual(self.get("/home/web/actions-runner/_work/bound/keep.txt"), "untouched\n")
        with patch.object(ROOT, "look_mounts", lambda: {"/": "ext4", work + "-other": "ext4"}):
            self.assertEqual(self.call("runner-prune", "runner-2"), "the work folder of runner-2 is empty")
        self.assertEqual(os.listdir(work), [])


class Accounts(HostCase):
    """passwd -l and a package purge are the agent's own forms (DevOps plan section 9): the exec form cannot run them,
    because an exec command sees /etc/shadow read-only and never runs apt-get."""

    def setUp(self):
        super().setUp()
        self.put("/etc/ops-root/mode", "fix\n")
        self.calls = []

    def test_passwd_lock_of_one_user_never_root_or_ops_agent(self):
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        with patch.object(ROOT, "run", lambda argv, **kw: (self.calls.append(argv), (0, ""))[1]):
            self.assertEqual(self.call("passwd-lock", me), f"the password of {me} is locked")
            self.assertEqual(self.calls, [["passwd", "-l", me]])
            for bad in ("root", "ops-agent", "-l", "a b"):
                with self.subTest(user=bad), self.assertRaisesRegex(ROOT.Refused, "not a user whose password"):
                    self.call("passwd-lock", bad)
            with self.assertRaisesRegex(ROOT.Refused, "no user of this host"):
                self.call("passwd-lock", "nobody-here-at-all")
            with patch.object(ROOT.pwd, "getpwnam", lambda name: type("P", (), {"pw_uid": 0})()), \
                    self.assertRaisesRegex(ROOT.Refused, "is root"):
                self.call("passwd-lock", "toor")
        self.assertEqual(len(self.calls), 1)

    def test_a_purge_runs_only_when_apt_s_dry_run_spares_the_door_s_way_in(self):
        said = {"telnetd": "Purg telnetd [0.17-44]\n", "sshd-only": "Remv openssh-server [1:9.6p1]\nPurg x [1]\n",
                "many": "".join(f"Purg p{i} [1]\n" for i in range(21)), "gone": "0 upgraded, 0 to remove\n",
                "py": "Purg libpython3.12-minimal:amd64 [3.12.3]\n"}
        detached = []
        with patch.object(ROOT, "run", lambda argv, **kw: (self.calls.append(argv), (0, said[argv[-1]]))[1]), \
                patch.object(ROOT, "detached", lambda name, argv: (detached.append((name, argv)), "purge done")[1]):
            self.assertEqual(self.call("purge", "telnetd"), "purge done")
            self.assertEqual(self.calls[0], ["apt-get", "--simulate", "purge", "telnetd"])
            self.assertEqual(detached, [("purge", ["apt-get", "purge", "-y", "-o", "DPkg::Lock::Timeout=600",
                                                   "telnetd"])])
            with self.assertRaisesRegex(ROOT.Refused, "remove openssh-server, which the door's way in needs"):
                self.call("purge", "sshd-only")
            with self.assertRaisesRegex(ROOT.Refused, "remove libpython3.12-minimal"):
                self.call("purge", "py")
            with self.assertRaisesRegex(ROOT.Refused, "21 packages: 20 at most"):
                self.call("purge", "many")
            self.assertEqual(self.call("purge", "gone"), "nothing to purge")
        self.assertEqual(len(detached), 1)
        for bad in ("telnetd=0.17", "telnet*", "-y", "Telnetd"):
            with self.subTest(name=bad), self.assertRaisesRegex(ROOT.Refused, "not a package name"):
                self.call("purge", bad)


class FleetMachine(HostCase):
    """A machine of the fleet, a server that runs agents or the hub (the owner, 17 November 2026: the DevOps agent
    holds the fleet's own servers through the door, with fixed root forms and no root shell). Its mark is ops-root's
    own: with it the host is rule-only whatever its mode file says, and no form compares or deletes a file or places
    a key there."""

    def test_the_mark_makes_the_host_rule_only_whatever_the_mode_file_says(self):
        self.put("/etc/ops-root/mode", "fix\n")
        self.assertEqual(ROOT.mode(), "fix")
        for mark in ("/etc/ops-root/fleet", "/etc/ops-root/fleet-kit"):
            with self.subTest(mark=mark):
                self.put(mark, "")
                self.assertTrue(ROOT.fleet_machine())
                self.assertEqual(ROOT.mode(), "rule-only")
                self.assertIn(f"ops-root {ROOT.VERSION}, mode rule-only, release none", self.call("help"))
                for op, args in (("exec", ["ls", "/etc"]), ("file", ["/etc/iptables/rules.v4", "0644", "root"]),
                                 ("script", []), ("run", []), ("look", []), ("install", ["htop"])):
                    with self.subTest(op=op), self.assertRaisesRegex(
                            ROOT.Refused, "this host is rule-only: only rule forms run here, and no file install"):
                        self.call(op, *args, data=b"x" if op in ("file", "script", "run", "look") else None)
                os.remove(self.tmp + mark)
        self.assertFalse(ROOT.fleet_machine())
        self.assertEqual(ROOT.mode(), "fix")

    def test_the_browser_helper_upgrade_imports_the_hub_of_its_vault_release(self):
        """fleet-helper runs hubsetup.upgrade_browser_helper from the files of the verified vault release, which it
        takes out of the vault's source repository, and hubsetup imports hub. Since R16 the hub is the package hub/,
        and the small hub.py beside it binds none of the hub's names. Bugs: the form takes the top folder's files
        alone, and the upgrade fails at the import on every machine of the fleet (AttributeError); or it asks git for
        the hub/ of a release from before the package, and git stops it. What the upgrade writes, a shared heavy-job
        lock that it could not put in place included, is in the form's answer."""
        self.put("/etc/ops-root/fleet", "")
        work, lib = os.path.join(self.tmp, "work"), self.tmp + "/usr/local/lib/fleet-vault"
        os.makedirs(work + "/hub")
        os.makedirs(lib)
        git("init", "-q", work)
        hubsetup = ("import sys\n\nimport hub\n\nTRIES = hub.JOIN_TRIES\n\n\ndef upgrade_browser_helper():\n"
                    "    print(TRIES, flush=True)\n"
                    "    print('the shared heavy-job lock was not put in place: a test', file=sys.stderr)\n")
        revisions = []
        for files in ({"hub.py": "JOIN_TRIES = 3\n", "hubsetup.py": hubsetup, "team.json": "{}\n",
                       "release-key.pub": "# test\n"},
                      {"hub.py": "import runpy\n", "hub/__init__.py": "JOIN_TRIES = 3\n"}):
            for name, text in files.items():
                with open(os.path.join(work, name), "w") as f:
                    f.write(text)
            git("add", "-A", cwd=work)
            git("commit", "-q", "-m", "a release", cwd=work)
            revisions.append(git("rev-parse", "HEAD", cwd=work).decode().strip())
        git("clone", "-q", "--bare", work, lib + "/source.git")
        real = ROOT.run

        def run(argv, stdin=None, timeout=900, env=None):       # the release's Python is this test's
            return real([sys.executable if argv[0] == "/usr/bin/python3" else argv[0], *argv[1:]], stdin, timeout, env)
        with patch.object(ROOT, "run", run):
            for revision, form in zip(revisions, ("the one hub.py", "the hub package")):
                with self.subTest(form=form):
                    self.put("/usr/local/lib/fleet-vault/release-floor", revision + "\n")
                    # what the upgrade says reaches the form's answer: a refused shared lock is never silent
                    self.assertEqual(self.call("fleet-helper"), "Fleet's browser helper is current\n3\n"
                                     "the shared heavy-job lock was not put in place: a test")

    def test_no_form_compares_or_deletes_a_file_or_places_a_key_there(self):
        """Two empty files are "the same", so on a host without the mark drop deletes one of them: on a machine of the
        fleet that file can be the linger mark of an agent's user, without which its helper does not start again."""
        os.makedirs(self.tmp + "/var/lib/systemd/linger")
        self.put("/var/lib/systemd/linger/fleet-ada", "")
        self.put("/var/lib/systemd/linger/fleet-otto", "")
        self.put("/etc/nginx/app.env", "TOKEN=old\n")
        old = hashlib.sha256(b"old").hexdigest()
        ada, otto = "/var/lib/systemd/linger/fleet-ada", "/var/lib/systemd/linger/fleet-otto"
        self.assertEqual(sorted(ROOT.FLEET_REFUSED), ["covers", "drop", "log-ship", "place", "same"])
        self.put("/etc/ops-root/fleet", "")
        for op, args, data in (("same", [ada, otto], None), ("covers", [ada, otto], None), ("drop", [ada], None),
                               ("place", ["/etc/nginx/app.env", "TOKEN", old], b"new")):
            with self.subTest(op=op), self.assertRaisesRegex(
                    ROOT.Refused, f"this host is a machine of the fleet, where agents run and their keys are: {op} "):
                self.call(op, *args, data=data)
        self.assertTrue(os.path.exists(self.tmp + ada))
        self.assertEqual(self.get("/etc/nginx/app.env"), "TOKEN=old\n")
        self.assertFalse(os.path.exists(self.tmp + "/var/lib/ops-root/yes.json"))    # no yes was kept for a later drop
        os.remove(self.tmp + "/etc/ops-root/fleet")         # the same calls on a host that is none
        self.assertEqual(self.call("same", ada, otto), "yes")
        self.assertEqual(self.call("drop", ada), f"{ada} deleted")
        self.assertIn("has its new value", self.call("place", "/etc/nginx/app.env", "TOKEN", old, data=b"new"))

    def test_the_rule_forms_that_the_holder_needs_still_run_there_and_none_takes_the_firewall_away(self):
        """A review of 17 November 2026: `restart nftables.service` ran on a machine of the fleet, and its stop flushes
        every rule, ufw's too. Its reload and its enable (a start at each boot, beside ufw's) do the same."""
        self.put("/etc/ops-root/fleet", "")
        ran = []

        def run(argv, stdin=None, timeout=900, env=None):
            ran.append(argv)
            return 0, ""
        with patch.object(ROOT, "run", run):
            self.assertEqual(self.call("restart", "fleet-server"), "fleet-server.service restarted")
            self.assertEqual(self.call("reboot"), "the host reboots in 5 seconds")
            self.assertEqual(self.call("daemon-reload"), "systemd read its units again")
            for op in ("restart", "reload", "enable"):
                for unit in ("nftables", "nftables.service"):
                    with self.subTest(op=op, unit=unit), self.assertRaisesRegex(
                            ROOT.Refused, "nftables.service is not a unit of this form on a machine of the fleet: "
                                          "each start, reload or stop of it removes every firewall rule"):
                        self.call(op, unit)
            self.assertEqual(self.call("restart", "ufw"), "ufw.service restarted")     # ufw applies its own rules
        self.assertFalse([argv for argv in ran if "nftables.service" in argv])
        self.assertIn(["systemctl", "--no-pager", "--no-ask-password", "restart", "fleet-server.service"], ran)
        self.assertTrue(any(argv[:2] == ["systemd-run", "--on-active=5"] and argv[-2:] == ["/usr/bin/systemctl", "reboot"]
                            for argv in ran))
        with self.assertRaisesRegex(ROOT.Refused, "this host names no Fleet checkout"):
            self.call("fleet-helper")       # no install of the owner's app names a kit
        os.remove(self.tmp + "/etc/ops-root/fleet")     # a business's host can keep its firewall in nftables.conf
        self.assertEqual(ROOT.check_args("restart", ["nftables"]), ["nftables.service"])

    def test_the_fleet_helper_form_loads_the_guard_of_root_s_copy_until_its_record_says_so(self):
        """The door's fleet-helper form puts root's copy of the browser guard's code in place from the verified
        release. Bugs: nothing loads that copy, so the kernel guard of the code before goes on (with no step port's
        rule, for one) until the next browser start, and a flush of the ruleset stops each agent's browser steps; a
        retry after a load that failed sees no change of the copy and loads nothing; a load that fails is passed over.
        A guard whose record names the copy, and a machine with no browser ports, load nothing."""
        guard = "/usr/local/lib/fleet-vault/browser-ports.py"
        os.makedirs(self.tmp + "/usr/local/lib/fleet-vault", exist_ok=True)
        os.makedirs(self.tmp + "/etc/fleet-browser", exist_ok=True)
        self.put("/etc/ops-root/fleet-kit", "")
        floor = "/usr/local/lib/fleet-vault/release-floor"
        self.put(floor, "a" * 40 + "\n")
        self.put(floor + ".first", "a" * 40 + "\n")        # a new fleet's first floor: no key signed it
        with self.assertRaisesRegex(ROOT.Refused, "names no Fleet checkout at a verified vault release"):
            self.call("fleet-helper")
        os.remove(self.tmp + floor + ".first")
        self.put("/etc/fleet-browser/ports", "fleet-ada 9300 5910\n")
        self.put("/run/fleet-browser-guard.loaded", hashlib.sha256(b"old guard\n").hexdigest() + "\n")
        loads, fails = [], []

        def upgrade():
            self.put(guard, "new guard\n")
            return "Fleet's browser helper is current"

        def run(argv, stdin=None, timeout=900, env=None):
            loads.append(argv)
            if fails:
                return 1, "could not install browser connection rules"
            self.put("/run/fleet-browser-guard.loaded", hashlib.sha256(b"new guard\n").hexdigest() + "\n")
            return 0, ""
        load = ["/usr/bin/python3", "-I", guard, "browser-guard"]
        with patch.object(ROOT, "upgrade_browser_helper", upgrade), patch.object(ROOT, "run", run):
            fails.append(True)
            with self.assertRaisesRegex(ROOT.Failed, "is current; the browser guard did not load from it: could not"):
                self.call("fleet-helper")
            fails.clear()
            # the retry: the copy is as the failed call left it, and the record still names the code before
            self.assertTrue(self.call("fleet-helper").endswith("the browser guard loaded from root's copy"))
            self.assertEqual(loads, [load, load])
            self.assertEqual(self.call("fleet-helper"), "Fleet's browser helper is current")   # the record says so
            os.remove(self.tmp + "/etc/fleet-browser/ports")
            self.put("/run/fleet-browser-guard.loaded", "0" * 64 + "\n")
            self.assertEqual(self.call("fleet-helper"), "Fleet's browser helper is current")   # no browser ports
        self.assertEqual(loads, [load, load])

    def test_no_file_install_writes_the_next_clone_of_root_beside_its_place(self):
        """kit-clone makes the next clone of root in a folder beside the one that is there, and root runs its programs
        some seconds later. The rule of that folder's name is hubsetup's and the refused places are this program's, so
        one test holds the two together: a file install reaches no more in it than in the clone itself."""
        import hubsetup
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        data = b"x\n"
        digest = hashlib.sha256(data).hexdigest()
        with patch.object(ROOT, "mode", lambda: "fix"):
            for path in (hubsetup.ROOT_KIT + "/hubsetup.py",
                         hubsetup.ROOT_KIT + hubsetup.KIT_NEXT + "ab12cd34/kit/hubsetup.py"):
                os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
                with self.subTest(path=path):
                    with self.assertRaises(ROOT.Refused):
                        ROOT.check_args("file", [path, "0644", "root"])
                    with self.assertRaises(ROOT.Refused):
                        ROOT.do_file({"args": [path, "0644", me], "sha256": digest}, data)
                    self.assertFalse(os.path.lexists(self.tmp + path))

    def test_fleet_agent_subids_repair_disjoint_and_check_agent_subuid_catches_overlaps(self):
        """R06: provisioning repairs overlapping `/etc/subuid` and `/etc/subgid` ranges to strictly disjoint
        `[100000 + i*65536, 100000 + (i+1)*65536)` spans, and `server.check_agent_subuid` catches any overlap. The
        moved ranges are in root's record and in the egress table before a file changes, and a table that does not
        take them changes no file. Only an agent that lost a sub-uid range has its processes ended, and its user
        manager starts again, so its helper runs again: an agent that gets its first range, or whose sub-gids alone
        move, keeps its processes (believable bugs: each moved agent of the machine stays offline until a reboot, and
        an agent with nothing to end loses its task)."""
        import hubsetup
        import server
        import vault
        passwd = self.tmp + "/etc/passwd"
        group = self.tmp + "/etc/group"
        subuid = self.tmp + "/etc/subuid"
        subgid = self.tmp + "/etc/subgid"
        with open(passwd, "w") as f:
            f.write("root:x:0:0:root:/root:/bin/sh\ndaemon:x:1050:1050:d:/:/bin/false\n"
                    "fleet-ana:x:2001:2001::/home/fleet-ana:/bin/bash\n"
                    "fleet-bo:x:2002:2002::/home/fleet-bo:/bin/bash\n"
                    "fleet-dee:x:2004:2004::/home/fleet-dee:/bin/bash\n")
        with open(group, "w") as f:
            f.write("fleet-agents:x:1999:fleet-ana,fleet-bo,fleet-dee\n")
        before = "lxd:500000:65536\nfleet-ana:1000:100\nfleet-bo:100000:65536\nfleet-cy:130000:65536\n"
        with open(subuid, "w") as f:
            f.write(before)
        with open(subgid, "w") as f:
            f.write("fleet-ana:1000:100\n")
        self.assertIn("overlaps /etc/passwd UID 1050",
                      server.check_agent_subuid("fleet-ana", subuid_path=subuid, passwd_path=passwd))
        self.assertIn("overlaps fleet-cy",
                      server.check_agent_subuid("fleet-bo", subuid_path=subuid, passwd_path=passwd))
        proc, linger = self.tmp + "/proc", self.tmp + "/var/lib/systemd/linger"
        os.makedirs(proc + "/sys/kernel/random")
        os.makedirs(linger)
        boot = "0b4f3c6e-1d2a-4f5b-8c7d-9e0f1a2b3c4d"
        self.put("/proc/sys/kernel/random/boot_id", boot + "\n")
        for name in ("fleet-ana", "fleet-bo", "fleet-dee"):
            self.put("/var/lib/systemd/linger/" + name, "")
        ran, loads = [], []

        def load(spans, answer=True):
            with open(subuid) as f:
                loads.append((f.read(), spans))
            return answer
        more = {"proc": proc, "linger": linger, "run": ran.append, "kill": lambda pid, sig: None}
        with self.assertRaises(OSError):            # the table does not take the ranges: no file changes
            hubsetup.repair_subids("fleet-bo", subuid_path=subuid, subgid_path=subgid, passwd_path=passwd,
                                   group_path=group, load=lambda spans: load(spans, False), **more)
        with open(subuid) as f, open(subgid) as g:
            self.assertEqual((f.read(), g.read(), ran), (before, "fleet-ana:1000:100\n", []))
        changed = hubsetup.repair_subids("fleet-bo", subuid_path=subuid, subgid_path=subgid,
                                         passwd_path=passwd, group_path=group, load=load, **more)
        self.assertEqual(changed, [subuid, subgid])
        self.assertEqual(loads[-1], (before, [(1000, 1099), (130000, 195535), (165536, 231071), (231072, 296607),
                                              (296608, 362143)]))
        # fleet-ana lost its range: it ends and starts again; fleet-bo's sub-gids alone moved, fleet-dee got its first
        # range, and fleet-cy is no user of this machine
        self.assertEqual(ran, [["loginctl", "terminate-user", "fleet-ana"], ["pkill", "-KILL", "-u", "fleet-ana"],
                               ["loginctl", "enable-linger", "fleet-ana"],
                               ["systemctl", "--no-block", "start", "user@2001.service"]])
        import types
        for user in ("fleet-ana", "fleet-bo", "fleet-cy", "fleet-dee"):
            self.assertIsNone(server.check_agent_subuid(user, subuid_path=subuid, passwd_path=passwd))
        with patch.object(vault.pwd, "getpwuid",
                          lambda uid: types.SimpleNamespace(pw_name={2001: "fleet-ana", 2002: "fleet-bo"}[uid])):
            spans = vault.egress_subids([2001, 2002], path=subuid, users={0, 1050, 2001, 2002}, strict=True)
        self.assertEqual(spans, ["100000-165535", "231072-296607"])
        with open(subuid) as f:
            self.assertIn("lxd:500000:65536\n", f.read())
        # the sub-uids that left fleet-ana, fleet-cy's block that starts at no 100000 + k*65536, and each new range
        # stay in root's record until the next boot (the egress table keeps them in sub_out); a new range holds none
        # of another agent's old ones (fleet-ana's new range is not fleet-cy's old 130000-195535)
        with open(self.tmp + "/etc/.fleet-subid-retired") as f:
            self.assertEqual(f.read(), "".join(f"{line}:{boot}\n" for line in (
                "fleet-ana:1000:100", "fleet-cy:130000:65536", "fleet-ana:231072:65536", "fleet-cy:165536:65536",
                "fleet-dee:296608:65536")))
        # the program that user_script and user_reading run as root, on this test's files and processes: a line by
        # UID is its user's, `check` writes nothing and says whether a repair is due, and a user with no line gets one
        script = hubsetup._SUBID_REPAIR_PY
        for root in ('"/etc/', '"/proc"', '"/run/', '"/var/'):
            script = script.replace(root, '"' + self.tmp + root[1:])
            self.assertNotIn(root, script)
        with open(subgid, "w") as f:
            f.write("2001:1000:100\n")

        def ran_script(*more):
            return subprocess.run([sys.executable, "-I", "-c", script, "fleet-bo", "fleet-agents", *more],
                                  capture_output=True, text=True, check=True).stdout
        self.assertEqual(ran_script("check"), "no\n")
        with open(subgid) as f:
            self.assertEqual(f.read(), "2001:1000:100\n")
        self.assertEqual(ran_script(), "")
        with open(subgid) as f:
            self.assertEqual(f.read(), "fleet-ana:100000:65536\nfleet-bo:165536:65536\nfleet-dee:231072:65536\n")
        self.assertEqual(ran_script("check"), "yes\n")
        self.assertTrue(os.path.exists(self.tmp + "/run/founderizer-egress-rules.lock"))    # the rules step's lock


class Health(HostCase):
    """The form health (the owner, 17 November 2026): why a host failed or is slow, read as root, with nothing in the
    answer that can hold a key. Here with a /proc and a /sys of the test's own and stand-ins for the journal."""
    MARK = "HEALTH-MARK-6f1d"

    def setUp(self):
        super().setUp()
        self.reads, self.ran = [], []
        for pid, name, uid, rss in ((1, "systemd", 0, 12000), (101, "node", 1001, 900000), (102, "claude", 1001, 400000),
                                    (201, "python3", 1002, 200000), (7, "kthreadd", 0, None)):
            os.makedirs(f"{self.tmp}/proc/{pid}")
            self.put(f"/proc/{pid}/status", f"Name:\t{name}\nUmask:\t0022\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n" +
                     (f"VmRSS:\t{rss} kB\n" if rss else ""))
            # what the form must never open: a key in an argument and one in the environment
            self.put(f"/proc/{pid}/cmdline", f"{name}\0--token={self.MARK}-ARG\0")
            self.put(f"/proc/{pid}/environ", f"API_KEY={self.MARK}-ENV\0")
        os.makedirs(self.tmp + "/proc/pressure")
        self.put("/proc/pressure/memory", "some avg10=12.50 avg60=3.10 avg300=0.80 total=4242\n"
                                          "full avg10=9.00 avg60=2.00 avg300=0.50 total=3131\n")
        self.put("/proc/meminfo", "MemTotal:        4005432 kB\nMemFree:  100 kB\nMemAvailable:    1024000 kB\n"
                                  "SwapTotal:       2097148 kB\nSwapFree:        1048576 kB\n")
        self.put("/proc/loadavg", "0.52 0.61 0.70 2/345 6789\n")
        self.put("/proc/uptime", "93784.12 180000.00\n")
        folder = "/sys/fs/cgroup/user.slice/user-1001.slice"
        os.makedirs(self.tmp + folder)
        for name, text in (("memory.current", "1363148800\n"), ("memory.high", "2147483648\n"), ("memory.max", "max\n"),
                           ("memory.swap.current", "0\n"),
                           ("memory.events", "low 0\nhigh 7\nmax 2\noom 1\noom_kill 1\noom_group_kill 0\n")):
            self.put(f"{folder}/{name}", text)
        # one limit for all users' processes together, on their common group, as a server's install sets it
        for name, text in (("memory.current", "1572864000\n"), ("memory.high", "max\n"), ("memory.max", "3221225472\n"),
                           ("memory.swap.current", "104857600\n"),
                           ("memory.events", "low 0\nhigh 0\nmax 4\noom 2\noom_kill 2\noom_group_kill 0\n")):
            self.put(f"/sys/fs/cgroup/user.slice/{name}", text)
        self.boots = ["IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY\n",
                      " -1 9c849f79ea844b4baadc630ee03469e5 Mon 2026-11-16 20:00:01 UTC Tue 2026-11-17 06:58:04 UTC\n",
                      "  0 39315ae6f5b44ee4999b3bd839ca7ffc Tue 2026-11-17 06:59:23 UTC Tue 2026-11-17 08:00:00 UTC\n"]
        self.end = [json.dumps({"__REALTIME_TIMESTAMP": "1794898684000000", "MESSAGE_ID": None,
                                "_TRANSPORT": "journal"}) + "\n"]
        self.kernel = {"0": [], "-1": [
            "2026-11-17T06:36:12+0000 worker-7 kernel: node invoked oom-killer: gfp_mask=0x140cca, order=0\n",
            "2026-11-17T06:36:12+0000 worker-7 kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),"
            "task_memcg=/user.slice/user-1001.slice/user@1001.service/app.slice/x.scope,task=node,pid=101,uid=1001\n",
            "2026-11-17T06:36:12+0000 worker-7 kernel: Out of memory: Killed process 101 (node) total-vm:1kB\n"]}
        self.pressure = {"0": [], "-1": ["2026-11-17T06:40:00+0000 worker-7 systemd-journald[300]: Under memory "
                                         "pressure, flushing caches.\n"] * 25}

        def tail_count(argv, keep=ROOT.HEALTH_LINES, timeout=ROOT.HEALTH_WAIT):
            self.ran.append(argv)
            if "--list-boots" in argv:
                lines = self.boots
            elif "--output-fields=MESSAGE_ID,_TRANSPORT" in argv:
                lines = self.end
            else:
                boot = argv[argv.index("-b") + 1]
                lines = (self.kernel if "_TRANSPORT=kernel" in argv else self.pressure)[boot]
                if not lines:
                    return 1, 0, []         # journalctl --grep with no entry that fits
            return 0, len(lines), lines[-keep:]

        def run(argv, stdin=None, timeout=900, env=None):
            self.ran.append(argv)
            if argv[0] == "last":
                return 0, ("fleet    pts/0        100.64.0.9 Tue Nov 17 07:00:00 2026   still logged in\n"
                           "reboot   system boot  6.8.0-149-generic Tue Nov 17 06:59:23 2026   still running\n"
                           "shutdown system down  6.8.0-149-generic Mon Nov 16 19:59:50 2026 - Mon Nov 16 20:00:01 2026\n")
            return 0, "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        38G   12G   25G  33% /\n"
        real_read, real_health_read = ROOT.read, ROOT.health_read

        def read(path, default=""):
            self.reads.append(path)
            return real_read(path, default)

        def health_read(path):
            self.reads.append(path)
            return real_health_read(path)
        for name, stand_in in (("tail_count", tail_count), ("run", run), ("read", read), ("health_read", health_read)):
            patcher = patch.object(ROOT, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)
        names = {1001: "fleet-ada", 1002: "fleet-otto", 0: "root"}
        patcher = patch.object(ROOT.pwd, "getpwuid", lambda uid: type("U", (), {"pw_name": names[uid]})())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_it_is_a_rule_form_that_reads_and_takes_no_argument_and_nothing_on_stdin(self):
        f = ROOT.FORMS["health"]
        self.assertEqual((f["kind"], f["write"], f["window"], f["reboot"]), ("rule", False, None, False))
        with self.assertRaisesRegex(ROOT.Refused, "health takes no arguments"):
            self.call("health", "node")
        with self.assertRaisesRegex(ROOT.Refused, "health takes nothing on stdin"):
            self.call("health", data=b"x")
        d = door_targets.decide({"agents": {"ops-one": {"business": "shop", "servers": {"web-1": "fix"}}},
                                 "hosts": {"web-1": {"business": "fleet", "mode": "rule-only", "kind": "fleet"}}},
                                "ops-one", "web-1", "health", [])
        self.assertEqual((d.kind, d.write, d.form), ("read", False, "health"))

    def test_it_says_what_the_host_s_memory_did_and_how_the_boot_before_ended(self):
        out = self.call("health")
        self.assertIn("up 1 d 2 h 3 min, load 0.52 0.61 0.70", out.splitlines()[0])
        self.assertIn("  -1 9c849f79ea844b4baadc630ee03469e5 Mon 2026-11-16 20:00:01 UTC Tue 2026-11-17 06:58:04 UTC", out)
        self.assertNotIn("IDX BOOT ID", out)
        self.assertIn("the boot before this one did NOT shut down: its journal ends at 2026-11-17 06:58:04 UTC with no "
                      "stop of the journal, as after a hard restart, a loss of power or a freeze", out)
        self.assertIn("  reboot   system boot  6.8.0-149-generic Tue Nov 17 06:59:23 2026   still running", out)
        self.assertIn("  shutdown system down", out)
        self.assertNotIn("pts/0", out)          # never a login of the login log
        self.assertIn("memory: 3911 MiB in all, 1000 MiB available; swap: 2047 MiB in all, 1024 MiB free", out)
        self.assertIn("some avg10=12.50 avg60=3.10 avg300=0.80 total=4242; full avg10=9.00", out)
        self.assertIn("this boot: no out-of-memory lines of the kernel", out)
        self.assertIn("this boot: no memory-pressure lines of journald and systemd-oomd", out)
        self.assertIn("the boot before: 3 out-of-memory lines of the kernel:", out)
        self.assertIn("  2026-11-17T06:36:12+0000 worker-7 kernel: Out of memory: Killed process 101 (node)", out)
        self.assertIn("the boot before: 25 memory-pressure lines of journald and systemd-oomd, the newest 20:", out)
        self.assertEqual(out.count("Under memory pressure, flushing caches."), 20)
        self.assertIn("  fleet-ada: 1269 MiB in 2 processes\n  fleet-otto: 195 MiB in 1 process\n  root: 11 MiB in 1 "
                      "process\n", out)
        # the limit of all users together first (a review of 17 November 2026: it was not read), then each user's
        self.assertIn("memory limits, of all users together and of each user:\n  all users together: 1500 MiB now, "
                      "slows at none, stops at 3072 MiB, swap 100 MiB; times slowed 0, times at the stop 4, processes "
                      "ended by it 2\n  fleet-ada: 1300 MiB now, slows at 2048 MiB, stops at none, swap 0 MiB; times "
                      "slowed 7, times at the stop 2, processes ended by it 1", out)
        self.assertIn("  878 MiB fleet-ada node\n  390 MiB fleet-ada claude\n  195 MiB fleet-otto python3\n  11 MiB root "
                      "systemd", out)
        self.assertNotIn("kthreadd", out)       # a kernel thread holds no memory of its own
        self.assertIn("disk:\n  Filesystem      Size  Used Avail Use% Mounted on\n  /dev/sda1        38G", out)
        self.assertLess(len(out), ROOT.OUT_MAX)

    def test_a_boot_that_shut_down_says_so_and_a_host_with_one_boot_says_nothing_of_another(self):
        self.end = [json.dumps({"__REALTIME_TIMESTAMP": "1794898680000000", "MESSAGE_ID": "x"}) + "\n",
                    json.dumps({"__REALTIME_TIMESTAMP": "1794898684000000", "MESSAGE_ID": ROOT.JOURNAL_STOP,
                                "_TRANSPORT": "driver"}) + "\n"]
        self.assertIn("the boot before this one ended with a shutdown: its journal stops in order, at 2026-11-17 "
                      "06:58:04 UTC", self.call("health"))
        end = [argv for argv in self.ran if "--output-fields=MESSAGE_ID,_TRANSPORT" in argv]
        self.assertEqual(end[-1][:7], ["journalctl", "--no-pager", "-q", "-b", "-1", "-n", str(ROOT.HEALTH_END)])
        # A process can write an entry with journald's stop id as the last one before a hard restart: only journald's
        # own transport counts, a field that a process cannot set (found by a reviewer of this change)
        self.end = [json.dumps({"__REALTIME_TIMESTAMP": "1794898684000000", "MESSAGE_ID": ROOT.JOURNAL_STOP,
                                "_TRANSPORT": "journal"}) + "\n",
                    json.dumps({"__REALTIME_TIMESTAMP": "1794898684000000", "MESSAGE_ID": ROOT.JOURNAL_STOP}) + "\n"]
        self.assertIn("the boot before this one did NOT shut down", self.call("health"))
        self.boots = self.boots[:1] + self.boots[2:]
        self.ran.clear()
        out = self.call("health")
        self.assertNotIn("the boot before", out)
        self.assertFalse([argv for argv in self.ran if "-1" in argv])       # no read of a boot that the journal lacks

    def test_it_never_reads_an_argument_or_an_environment_and_never_prints_one(self):
        """A machine of the fleet holds every agent's keys, and a key can be in a process's arguments or environment:
        the answer holds neither, and the form opens neither file. A journal line is the host's own word: its control
        characters are replaced and it is cut."""
        self.kernel["0"] = [f"2026-11-17T08:00:00+0000 w kernel: Out of memory: Killed process 9 (evil\x1b[2J‮) "
                            + "x" * 900 + "\n"]
        out = self.call("health")
        self.assertNotIn(self.MARK, out)
        self.assertEqual([path for path in self.reads if path.endswith(("cmdline", "environ"))], [])
        opened = {path.rsplit("/", 1)[1] for path in self.reads if path.startswith("/proc/1")}
        self.assertEqual(opened, {"status"})
        self.assertIn("(evil?[2J?)", out)
        self.assertNotIn("\x1b", out)
        self.assertFalse([line for line in out.splitlines() if len(line) > ROOT.HEALTH_LINE + 2])
        for argv in self.ran:               # each program gets fixed arguments: nothing of a caller's, and no shell
            self.assertIn(argv[0], ("journalctl", "last", "df"))
        journal = [argv for argv in self.ran if argv[0] == "journalctl" and "--grep" in argv]
        self.assertEqual({tuple(a for a in argv if a.startswith(("_TRANSPORT=", "_SYSTEMD_UNIT="))) for argv in journal},
                         {("_TRANSPORT=kernel",),
                          ("_SYSTEMD_UNIT=systemd-journald.service", "_SYSTEMD_UNIT=systemd-oomd.service")})
        # the kernel's lines are taken with their letters as they are, the two units' lines in any case
        self.assertEqual({("--case-sensitive=true" in argv, "_TRANSPORT=kernel" in argv) for argv in journal},
                         {(True, True), (False, False)})

    def test_only_the_kernel_s_own_out_of_memory_lines_fit(self):
        """A process's name is in other lines of the kernel (a crash names it first), and a process chooses its name:
        15 characters at most. Each phrase starts the kernel's line and is longer than a name, so a process with a
        name such as "Out of memory" that crashes makes no line that pushes the real ones out of the answer."""
        fits = re.compile(ROOT.OOM_WORDS)
        for line in ("Out of memory: Killed process 1547 (python3) total-vm:1852756kB, anon-rss:1777424kB",
                     "Out of memory (oom_kill_allocating_task): Killed process 7 (node) total-vm:1kB",
                     "Memory cgroup out of memory: Killed process 1379 (python3) total-vm:632040kB",
                     "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=/,mems_allowed=0,oom_memcg=/user.slice",
                     "python3 invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=200",
                     "systemd-journal invoked oom-killer: gfp_mask=0x140dca(GFP_HIGHUSER_MOVABLE), order=0",
                     "oom_reaper: reaped process 1547 (python3), now anon-rss:0kB, file-rss:0kB, shmem-rss:0kB"):
            self.assertTrue(fits.search(line), line)
        for line in ("Out of memory[4711]: segfault at 0 ip 0000 sp 0000 error 4 in libc.so",
                     "Out of memory:[4711]: segfault at 0 ip 0000 sp 0000 error 4",
                     "oom-kill:constr[4711]: segfault at 0", "out of memory: killed process 1 (x)",
                     "audit: type=1400 comm=\"x\" name=\"Out of memory: Killed process 1 (y)\"",
                     "x invoked oom-killer", "EXT4-fs (sda1): Out of memory: Killed process"):
            self.assertFalse(fits.search(line), line)
        self.assertTrue(all(len(phrase) > 15 for phrase in ("Out of memory: Killed process ", "oom-kill:constraint=",
                                                            "Memory cgroup out of memory", " invoked oom-killer: ",
                                                            "oom_reaper: reaped process ")))

    def test_a_name_that_is_no_utf_8_and_a_part_that_fails_stop_no_other_part(self):
        """A process chooses its name, and the kernel writes its bytes as they are: one that is no UTF-8 stopped the
        whole form with a traceback, so each agent of the server could stop it at will (found by a reviewer of this
        change). And a part whose own read fails says so in one line: the form never ends with a traceback."""
        with open(self.tmp + "/proc/101/status", "wb") as f:
            f.write(b"Name:\tcaf\xe9\xff\nUid:\t1001\t1001\t1001\t1001\nVmRSS:\t900000 kB\n")
        out = self.call("health")
        self.assertIn("  878 MiB fleet-ada caf", out)
        self.assertIn("  fleet-ada: 1269 MiB in 2 processes", out)
        with patch.object(ROOT, "health_processes", side_effect=RuntimeError("no")), \
                patch.object(ROOT, "health_boots", side_effect=KeyError("x")):
            out = self.call("health")
        self.assertIn("the last boots: not read (KeyError)", out)
        self.assertIn("memory by user: not read (RuntimeError)", out)
        self.assertIn("memory: 3911 MiB in all", out)
        self.assertIn("disk:\n  Filesystem", out)

    def test_the_disk_s_rows_stay_when_one_mount_does_not_answer(self):
        """df ends with 1 when one mount does not answer root, a user's own mount for example: the other rows stay."""
        rows = "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        38G   12G   25G  33% /\n"

        def run(argv, stdin=None, timeout=900, env=None):
            if argv[0] == "df":
                return 1, "df: /run/user/1001/doc: Permission denied\n" + rows
            return 127, "last is not on this host"
        with patch.object(ROOT, "run", run):
            out = self.call("health")
        self.assertIn("disk:\n  df: /run/user/1001/doc: Permission denied\n  Filesystem", out)
        self.assertNotIn("reboot and shutdown records", out)        # a host with no such program: no part for it
        with patch.object(ROOT, "run", lambda argv, stdin=None, timeout=900, env=None: (127, "df is not on this host")):
            self.assertIn("disk: not read (status 127)", self.call("health"))

    def test_it_says_if_the_outgoing_gate_s_marks_are_on_by_root_s_one_line_alone(self):
        """Root's step of the gate (vault.py) writes one line: `on`, or `off: ` and the rule that clashes. No file, or
        any other text, is no yes and no no; and the text is the host's own, so it is cleaned and cut like the rest."""
        import vault
        os.makedirs(self.tmp + "/run", exist_ok=True)
        path, said = "/run/founderizer-egress-caller", "outgoing gate: the kernel's marks for its callers are "
        self.assertEqual(getattr(vault, "EGRESS_CALLER_WHY", path), path)      # the name comes with vault.py's part
        unsaid = "outgoing gate: root's step has not said if the kernel's marks for its callers are on"
        self.assertEqual(self.call("health").splitlines()[-1], unsaid)
        for text, line in (("on\n", "on"), ("off: nftables ip nat KUBE-MARK-MASQ mark 0x4000\n",
                                            "off: nftables ip nat KUBE-MARK-MASQ mark 0x4000"),
                           ("off: a\x1b[2Jb\n", "off: a?[2Jb"), ("off: " + "x" * 900, "off: " + "x" * 195)):
            self.put(path, text)
            self.assertEqual(self.call("health").splitlines()[-1], said + line)
        for text in ("", "on and more\n", "one\n", "yes\n", "off\n"):
            self.put(path, text)
            self.assertEqual(self.call("health").splitlines()[-1], unsaid)

    def test_a_journal_that_does_not_answer_fails_no_other_part(self):
        def tail_count(argv, keep=ROOT.HEALTH_LINES, timeout=ROOT.HEALTH_WAIT):
            return 124, 0, []
        with patch.object(ROOT, "tail_count", tail_count):
            out = self.call("health")
        self.assertIn("the journal's list of boots was not read (status 124)", out)
        self.assertIn("this boot: the out-of-memory lines of the kernel were not read (status 124)", out)
        self.assertIn("memory: 3911 MiB in all", out)
        self.assertIn("  878 MiB fleet-ada node", out)

    def test_tail_count_counts_every_line_and_keeps_the_newest_and_ends_a_program_that_is_late(self):
        # the stand-in of setUp is in place of ROOT.tail_count: the real one comes from the file again
        real = door_targets.load("ops_root_real", os.path.join(door_targets.HERE, "host", "ops-root")).tail_count
        self.assertEqual(real(["/bin/sh", "-c", "seq 1 500"], keep=3), (0, 500, ["498\n", "499\n", "500\n"]))
        self.assertEqual(real(["/bin/sh", "-c", "exit 1"]), (1, 0, []))
        self.assertEqual(real(["/nonexistent/program"]), (127, 0, []))
        started = time.monotonic()
        self.assertEqual(real(["/bin/sh", "-c", "echo first; exec sleep 30"], timeout=0.5)[::2], (124, ["first\n"]))
        self.assertLess(time.monotonic() - started, 10)


class UserMemory(HostCase):
    """The form user-memory <fleet-user> <MiB>|off: one agent's user gets a memory cap of its own under the cap of all
    users together, through one drop-in of systemd's for that user's slice. Every path is under the test's folder,
    and systemctl and the user table are stand-ins."""
    ALL = 8192 * 1024 * 1024            # the cap of all users together, in bytes, as the kernel says it
    USERS = {"fleet-ada": 1001, "fleet-otto": 1002, "fleet-zero": 0, "www-data": 33, "fleet": 999, "root": 0,
             "fleet-browser-ada": 1101, "fleet-vault": 998, "fleet-lone": 1004, "fleet-both": 1005, "fleet-sage": 1003}
    # the fleet's own groups (hubsetup.AGENT_GROUP, ports.BROWSER_GROUP): name -> (gid, members); fleet-sage is an
    # agent's user by its own group alone, fleet-both is in both groups
    GROUPS = {"fleet-agents": (5000, ["fleet-ada", "fleet-otto", "fleet-zero", "fleet-both"]),
              "fleet-browsers": (5001, ["fleet-browser-ada", "fleet-both"])}
    GIDS = {"fleet-sage": 5000}

    def setUp(self):
        super().setUp()
        os.makedirs(self.tmp + "/sys/fs/cgroup/user.slice")
        self.put("/sys/fs/cgroup/user.slice/memory.max", f"{self.ALL}\n")
        os.makedirs(self.tmp + "/etc/systemd/system")
        self.reloads, self.reload_status = [], 0
        self.GROUPS = dict(self.GROUPS)         # a test may take a group away

        def systemctl(*words, timeout=900):
            self.reloads.append(words)
            return self.reload_status, "" if not self.reload_status else "Failed to reload"

        def getpwnam(name):
            if name not in self.USERS:
                raise KeyError(name)
            return type("U", (), {"pw_name": name, "pw_uid": self.USERS[name],
                                  "pw_gid": self.GIDS.get(name, self.USERS[name])})()

        def getgrnam(name):
            if name not in self.GROUPS:
                raise KeyError(name)
            return type("G", (), {"gr_name": name, "gr_gid": self.GROUPS[name][0], "gr_mem": self.GROUPS[name][1]})()
        for target, name, stand_in in ((ROOT, "systemctl", systemctl), (ROOT.pwd, "getpwnam", getpwnam),
                                       (ROOT.grp, "getgrnam", getgrnam)):
            patcher = patch.object(target, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)

    def path(self, uid=1001):
        return f"/etc/systemd/system/user-{uid}.slice.d/50-fleet-user-memory.conf"

    def text(self, top):
        return ("# Founderizer writes this file (ops-root user-memory): the most memory that this user's processes\n"
                "# hold together, under the cap of all users together. To undo it: user-memory <user> off\n"
                f"[Slice]\nMemoryMax={top}M\nMemorySwapMax=512M\n")

    def test_it_is_a_rule_form_that_writes_and_the_door_lets_it_run_on_a_rule_only_machine_of_the_fleet(self):
        f = ROOT.FORMS["user-memory"]
        self.assertEqual((f["kind"], f["write"], f["window"], f["reboot"]), ("rule", True, None, False))
        self.assertNotIn("user-memory", ROOT.FLEET_REFUSED)
        d = door_targets.decide({"agents": {"ops-one": {"business": "shop", "servers": {"web-1": "fix"}}},
                                 "hosts": {"web-1": {"business": "fleet", "mode": "rule-only", "kind": "fleet"}}},
                                "ops-one", "web-1", "user-memory", ["fleet-ada", "2048"])
        self.assertEqual((d.kind, d.write, d.form, d.args), ("rule", True, "user-memory", ["fleet-ada", "2048"]))
        self.put("/etc/ops-root/fleet", "")         # ops-root itself runs it on a machine of the fleet
        self.assertEqual(ROOT.mode(), "rule-only")
        self.assertIn("2048 MiB", self.call("user-memory", "fleet-ada", "2048"))
        with self.assertRaisesRegex(ROOT.Refused, "user-memory takes nothing on stdin"):
            self.call("user-memory", "fleet-ada", "2048", data=b"x")

    def test_a_cap_in_range_writes_the_drop_in_root_s_0644_and_reloads_once(self):
        said = self.call("user-memory", "fleet-ada", "4096")
        self.assertEqual(self.get(self.path()), self.text(4096))
        self.assertEqual(stat.S_IMODE(os.stat(self.tmp + self.path()).st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.tmp + self.path())).st_mode), 0o755)
        self.assertEqual(self.reloads, [("daemon-reload",)])
        self.assertIn("fleet-ada", said)
        self.assertIn("4096 MiB", said)
        self.assertEqual([n for n in os.listdir(os.path.dirname(self.tmp + self.path()))], ["50-fleet-user-memory.conf"])
        self.call("user-memory", "fleet-ada", "1001")                       # a new value takes the old one's place
        self.assertEqual(self.get(self.path()), self.text(1001))

    def test_the_form_run_again_takes_the_limit_that_only_slows_out_of_a_file_from_before(self):
        """Over MemoryHigh the kernel slows every process of the user, also the sessions that need no more memory. A
        file without it changes nothing before a reload, also with the same cap as before."""
        os.mkdir(os.path.dirname(self.tmp + self.path()))
        for mib in (256, 1001, 7168):
            with self.subTest(mib=mib):
                self.put(self.path(), f"[Slice]\nMemoryHigh={mib * 9 // 10}M\nMemoryMax={mib}M\nMemorySwapMax=512M\n")
                self.reloads.clear()
                said = self.call("user-memory", "fleet-ada", str(mib))
                self.assertEqual(self.get(self.path()), self.text(mib))
                self.assertEqual(self.reloads, [("daemon-reload",)])
                self.assertNotIn("slows", said)

    def test_the_lower_bound_is_256_mib(self):
        with self.assertRaisesRegex(ROOT.Refused, "256"):
            self.call("user-memory", "fleet-ada", "255")
        self.assertFalse(os.path.lexists(self.tmp + self.path()))
        self.assertEqual(self.reloads, [])
        self.call("user-memory", "fleet-ada", "256")
        self.assertIn("MemoryMax=256M\n", self.get(self.path()))

    def test_the_upper_bound_is_the_live_cap_of_all_users_less_1024_mib(self):
        top = self.ALL // (1024 * 1024) - 1024          # 7168
        with self.assertRaisesRegex(ROOT.Refused, f"at most {top} MiB"):
            self.call("user-memory", "fleet-ada", str(top + 1))         # the slice's max less 1023
        self.assertFalse(os.path.lexists(self.tmp + self.path()))
        self.assertEqual(self.reloads, [])
        self.call("user-memory", "fleet-ada", str(top))
        self.assertIn(f"MemoryMax={top}M\n", self.get(self.path()))
        # a cap of all users that is not a whole number of MiB: its MiB down
        self.put("/sys/fs/cgroup/user.slice/memory.max", f"{self.ALL + 1024 * 1024 - 1}\n")
        with self.assertRaisesRegex(ROOT.Refused, f"at most {top} MiB"):
            self.call("user-memory", "fleet-ada", str(top + 1))

    def test_no_cap_of_all_users_or_one_too_small_refuses_and_writes_nothing(self):
        for text in (None, "max\n", "", "8G\n", "-1\n", "8589934592 1\n", "١٢٣\n"):
            with self.subTest(text=text):
                path = self.tmp + "/sys/fs/cgroup/user.slice/memory.max"
                if text is None:
                    os.remove(path)
                else:
                    self.put("/sys/fs/cgroup/user.slice/memory.max", text)
                with self.assertRaisesRegex(ROOT.Refused, "no memory cap of all users together"):
                    self.call("user-memory", "fleet-ada", "512")
        # a cap of all users so small that no value is in range (1279 MiB: at most 255)
        self.put("/sys/fs/cgroup/user.slice/memory.max", f"{1279 * 1024 * 1024}\n")
        with self.assertRaisesRegex(ROOT.Refused, "leaves no room"):
            self.call("user-memory", "fleet-ada", "256")
        self.assertFalse(os.path.lexists(os.path.dirname(self.tmp + self.path())))
        self.assertEqual(self.reloads, [])

    def test_only_an_existing_fleet_user_that_is_not_root_takes_a_cap(self):
        for user in ("root", "fleet", "www-data", "ops-agent", "fleet-", "Fleet-ada", "fleet-ADA", "-fleet-ada",
                     "fleet-ada/../x", "fleet-ada ", "fleet-" + "a" * 27, "fleet-ada\tx", "fleet-áda", "--x"):
            with self.subTest(user=user), self.assertRaisesRegex(ROOT.Refused, "is not a fleet user"):
                ROOT.check_args("user-memory", [user, "512"])
        ROOT.check_args("user-memory", ["fleet-" + "a" * 26, "512"])       # 32 characters, the system's longest
        with self.assertRaisesRegex(ROOT.Refused, "no user fleet-nobody on this host"):
            self.call("user-memory", "fleet-nobody", "512")
        with self.assertRaisesRegex(ROOT.Refused, "root's own uid"):
            self.call("user-memory", "fleet-zero", "512")
        with self.assertRaisesRegex(ROOT.Refused, "no user fleet-nobody on this host"):
            self.call("user-memory", "fleet-nobody", "off")
        self.assertFalse(os.listdir(self.tmp + "/etc/systemd/system"))
        self.assertEqual(self.reloads, [])

    def test_anything_but_a_plain_whole_number_or_off_is_refused_so_nothing_reaches_the_unit_file(self):
        for value in ("", "1.5", "512.0", "1e3", "0x400", "+512", "-512", " 512", "512 ", "512M", "0512", "00",
                      "512\r", "٥١٢", "５１２", "OFF", "Off", "none", "512\nMemoryMax=1",
                      "1" * 12):
            with self.subTest(value=value), self.assertRaises(ROOT.Refused):
                ROOT.check_args("user-memory", ["fleet-ada", value])
        for args in ([], ["fleet-ada"], ["fleet-ada", "512", "x"]):
            with self.subTest(args=args), self.assertRaisesRegex(ROOT.Refused, "user-memory takes"):
                ROOT.check_args("user-memory", args)
        self.assertEqual(ROOT.check_args("user-memory", ["fleet-ada", "512"]), ["fleet-ada", "512"])
        self.assertEqual(ROOT.check_args("user-memory", ["fleet-ada", "off"]), ["fleet-ada", "off"])

    def test_off_removes_the_cap_and_reloads_and_an_absent_cap_changes_nothing(self):
        self.call("user-memory", "fleet-ada", "2048")
        self.call("user-memory", "fleet-otto", "1024")
        self.reloads.clear()
        said = self.call("user-memory", "fleet-ada", "off")
        self.assertIn("no memory cap of its own", said)
        self.assertFalse(os.path.lexists(self.tmp + self.path()))
        self.assertEqual(self.get(self.path(1002)), self.text(1024))         # another user's cap stays
        self.assertEqual(self.reloads, [("daemon-reload",)])
        self.reloads.clear()
        self.assertIn("had no memory cap", self.call("user-memory", "fleet-ada", "off"))
        self.assertEqual(self.reloads, [])
        # off needs no cap of all users: a host that lost it can still take a cap away
        os.remove(self.tmp + "/sys/fs/cgroup/user.slice/memory.max")
        self.call("user-memory", "fleet-otto", "off")
        self.assertFalse(os.path.lexists(self.tmp + self.path(1002)))

    def test_a_reload_that_fails_is_a_failure_and_a_linked_folder_is_refused(self):
        self.reload_status = 1
        with self.assertRaisesRegex(ROOT.Failed, "Failed to reload"):
            self.call("user-memory", "fleet-ada", "2048")
        self.reload_status = 0
        os.makedirs(self.tmp + "/elsewhere")
        os.symlink(self.tmp + "/elsewhere", self.tmp + "/etc/systemd/system/user-1002.slice.d")
        for value in ("2048", "off"):
            with self.subTest(value=value), self.assertRaisesRegex(ROOT.Refused, "not a plain folder"):
                self.call("user-memory", "fleet-otto", value)
        self.assertEqual(os.listdir(self.tmp + "/elsewhere"), [])

    def test_only_an_agent_s_user_takes_a_cap_never_a_browser_s_or_the_vault_s(self):
        """An agent's user is a member of fleet-agents (by its own group or as a member) and not of fleet-browsers, as
        the fleet tells them apart: a browser runs in user.slice itself, so a cap of its slice would hold nothing."""
        for user in ("fleet-browser-ada", "fleet-vault", "fleet-lone", "fleet-both"):
            for value in ("512", "off"):
                with self.subTest(user=user, value=value), self.assertRaisesRegex(ROOT.Refused, "no agent's user"):
                    self.call("user-memory", user, value)
        self.assertEqual(os.listdir(self.tmp + "/etc/systemd/system"), [])
        self.assertEqual(self.reloads, [])
        self.call("user-memory", "fleet-sage", "512")                 # in the agents' group by its own group
        self.assertIn("MemoryMax=512M\n", self.get(self.path(1003)))
        self.assertIn("browser is outside it", ROOT.FORMS["user-memory"]["help"])
        del self.GROUPS["fleet-agents"]                              # a host with no agents' group has no agent
        with self.assertRaisesRegex(ROOT.Refused, "no agent's user"):
            self.call("user-memory", "fleet-ada", "512")

    def test_off_by_uid_takes_away_a_cap_whose_user_is_gone(self):
        folder = "/etc/systemd/system/user-1077.slice.d"
        os.makedirs(self.tmp + folder)
        self.put(folder + "/50-fleet-user-memory.conf", self.text(512))
        said = self.call("user-memory", "1077", "off")
        self.assertIn("uid 1077 has no memory cap of its own now", said)
        self.assertFalse(os.path.lexists(self.tmp + folder))
        self.assertEqual(self.reloads, [("daemon-reload",)])
        self.assertIn("had no memory cap", self.call("user-memory", "1077", "off"))
        self.assertEqual(self.reloads, [("daemon-reload",)])
        with self.assertRaisesRegex(ROOT.Refused, "a uid takes only off"):
            ROOT.check_args("user-memory", ["1077", "512"])
        for uid in ("0", "01077", "-1", "4294967295", "1e3", "1077 "):
            with self.subTest(uid=uid), self.assertRaises(ROOT.Refused):
                ROOT.check_args("user-memory", [uid, "off"])
        self.assertEqual(ROOT.check_args("user-memory", ["4294967294", "off"]), ["4294967294", "off"])

    def test_a_folder_or_a_link_at_the_cap_s_path_is_refused_and_stays(self):
        os.makedirs(self.tmp + self.path() + "/inside")
        os.makedirs(self.tmp + "/elsewhere")
        self.put("/elsewhere/kept", "x")
        os.makedirs(os.path.dirname(self.tmp + self.path(1002)))
        os.symlink(self.tmp + "/elsewhere/kept", self.tmp + self.path(1002))
        for user in ("fleet-ada", "fleet-otto"):
            for value in ("512", "off"):
                with self.subTest(user=user, value=value), self.assertRaisesRegex(ROOT.Refused, "not a plain file"):
                    self.call("user-memory", user, value)
        self.assertTrue(os.path.isdir(self.tmp + self.path() + "/inside"))
        self.assertEqual(self.get("/elsewhere/kept"), "x")
        self.assertEqual(self.reloads, [])


class UpkeepSwitch(HostCase):
    """The form server-upkeep off|on: one empty file of root's that switches the server's upkeep off
    (hubsetup.maintain_machine). Every path is under the test's folder, and systemctl is a stand-in."""
    KEEP = "/usr/local/lib/founderizer-hardening"
    UNIT = "/etc/systemd/system/founderizer-ssh-hardening"
    OFF = KEEP + "/off"
    START = ("start", "--no-block", "founderizer-ssh-hardening.service")
    KNOWS = "for each release that knows this switch"
    AGENTS = ("A run that follows the switch changes an agent's memory limit at once, and its other settings when the "
              "agent starts again.")

    def setUp(self):
        super().setUp()
        os.makedirs(self.tmp + "/etc/systemd/system")
        os.chmod(self.tmp + "/usr/local/lib", 0o755)        # whatever the umask of the test's own user
        self.put("/etc/ops-root/fleet", "")
        self.asked, self.answer = [], (0, "")

        def systemctl(*words, timeout=900):
            self.asked.append(words)
            return self.answer
        patcher = patch.object(ROOT, "systemctl", systemctl)
        patcher.start()
        self.addCleanup(patcher.stop)

    def upkeep(self):
        "This server has the upkeep: its folder and its two unit files are there."
        os.mkdir(self.tmp + self.KEEP)
        os.chmod(self.tmp + self.KEEP, 0o755)
        for kind in (".service", ".timer"):
            self.put(self.UNIT + kind, "[Unit]\n")

    def tree(self):
        "{path: (its lstat's mode, its bytes or its link's words)} of all that is on this server but the host's lock."
        found = {}
        for folder, dirs, files in os.walk(self.tmp):
            for name in dirs + files:
                path = os.path.join(folder, name)
                bits = os.lstat(path).st_mode
                body = os.readlink(path) if stat.S_ISLNK(bits) else None
                if stat.S_ISREG(bits):
                    with open(path, "rb") as f:
                        body = f.read()
                found[path[len(self.tmp):]] = (bits, body)
        return {path: held for path, held in found.items() if not path.startswith(("/run/", "/run"))}

    def test_the_door_gives_it_to_a_rule_only_server_as_a_rule_that_writes(self):
        f = ROOT.FORMS["server-upkeep"]
        self.assertEqual((f["kind"], f["write"], f["window"], f["reboot"]), ("rule", True, None, False))

        def decide(level, *args):
            return door_targets.decide(
                {"agents": {"ops-one": {"business": "shop", "servers": {"web-1": level}}},
                 "hosts": {"web-1": {"business": "fleet", "mode": "rule-only", "kind": "fleet"}}},
                "ops-one", "web-1", "server-upkeep", list(args))
        for word in ("off", "on"):
            d = decide("fix", word)
            self.assertEqual((d.kind, d.write, d.form, d.args), ("rule", True, "server-upkeep", [word]))
            self.assertEqual(decide("read", word).kind, "refused")
        for args in ((), ("off", "on"), ("status",)):       # the door's own table says no: no host is asked
            self.assertEqual(decide("fix", *args).kind, "refused")
        self.assertEqual(ROOT.mode(), "rule-only")          # and the host itself runs it there
        self.assertIn("switched off", self.call("server-upkeep", "off"))
        with self.assertRaisesRegex(ROOT.Refused, "server-upkeep takes nothing on stdin"):
            self.call("server-upkeep", "off", data=b"x")

    def test_it_takes_one_word_and_no_other(self):
        for args in ([], ["off", "on"], ["off", "off"], ["on", ""], [""], ["OFF"], ["off "], ["status"], ["--now"],
                     ["/etc/passwd"], ["../off"], ["fleet-ada"]):
            with self.subTest(args=args), self.assertRaisesRegex(ROOT.Refused, "server-upkeep takes one word"):
                ROOT.check_args("server-upkeep", args)
        self.assertEqual([ROOT.check_args("server-upkeep", [word]) for word in ("off", "on")], [["off"], ["on"]])

    def test_off_and_on_change_one_empty_file_and_a_repeat_changes_and_starts_nothing(self):
        self.upkeep()
        before = self.tree()
        said = self.call("server-upkeep", "off")
        self.assertIn(f"switched off on this server now, {self.KNOWS}.", said)
        self.assertEqual(self.tree(), {**before, self.OFF: (stat.S_IFREG | 0o644, b"")})
        self.assertEqual(self.asked, [self.START])
        held = os.lstat(self.tmp + self.OFF)
        again = self.call("server-upkeep", "off")
        self.assertIn(f"switched off on this server already, {self.KNOWS}: nothing changed.", again)
        now = os.lstat(self.tmp + self.OFF)
        self.assertEqual((now.st_ino, now.st_mtime_ns), (held.st_ino, held.st_mtime_ns))
        self.assertEqual(self.asked, [self.START])          # so a second `off` reads the state back
        back = self.call("server-upkeep", "on")
        self.assertIn("switched on on this server now", back)
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.asked, [self.START] * 2)
        more = self.call("server-upkeep", "on")
        self.assertIn("was not switched off on this server: nothing changed", more)
        self.assertEqual((self.tree(), self.asked), (before, [self.START] * 2))
        for text in (said, back):
            self.assertIn("the next one follows the switch, where this server's release knows it.", text)
        self.words((said, back), (again, more))

    def words(self, changed, same):
        """Bug that this prevents: the answer said that an agent that runs keeps its settings until its restart, while
        a run changes its memory limit at once. What a run changes is said after a change of the switch alone."""
        for text in (*changed, *same):
            self.assertNotIn("\n", text)
            self.assertNotIn("keeps its settings", text)
            self.assertEqual(self.AGENTS in text, text in changed, text)
            self.assertEqual("memory" in text, text in changed, text)

    def test_the_switch_is_the_file_that_the_upkeep_reads(self):
        "A release whose upkeep does not know the switch names no file: there the form asks for nothing of it."
        import hubsetup
        self.assertEqual(getattr(hubsetup, "UPKEEP_OFF", self.OFF), ROOT.UPKEEP_OFF)
        self.assertEqual(ROOT.UPKEEP_OFF, self.OFF)

    def test_a_file_that_root_wrote_there_by_hand_is_the_switch_too(self):
        self.upkeep()
        self.put(self.OFF, "off since the move\n", 0o600)
        self.assertIn("nothing changed", self.call("server-upkeep", "off"))
        self.assertEqual(self.get(self.OFF), "off since the move\n")
        self.assertIn("switched on on this server now", self.call("server-upkeep", "on"))
        self.assertFalse(os.path.lexists(self.tmp + self.OFF))

    def test_a_start_that_is_not_confirmed_leaves_the_switch_as_asked_and_promises_no_run(self):
        """Bug that this prevents: the answer said that the run did not start, while a systemctl that ran out of time
        can have asked for it, and that the timer runs it, on a server whose timer is off or not there."""
        self.upkeep()
        for timer in (True, False):
            if not timer:
                os.remove(self.tmp + self.UNIT + ".timer")
            for self.answer, why in (((1, "Failed to start it:\nno bus\n"), "Failed to start it:?no bus"),
                                     ((124, "systemctl took longer than 30 seconds"),
                                      "systemctl took longer than 30 seconds")):
                for word, there in (("off", True), ("on", False)):
                    with self.subTest(timer=timer, why=why, word=word):
                        said = self.call("server-upkeep", word)
                        self.assertIn(f"The start of its run could not be confirmed ({why}). Where its timer is on, "
                                      f"that runs it within 15 minutes.", said)
                        self.assertNotIn("did not start", said)
                        self.assertNotIn("was asked for", said)
                        self.words((said,), ())
                        self.assertEqual(os.path.lexists(self.tmp + self.OFF), there)
        self.assertEqual(self.asked, [self.START] * 8)

    def test_a_server_with_no_upkeep_yet_gets_the_folder_and_no_start(self):
        """Bug that this prevents: a server whose SSH file is its owner's own had no such folder until the upkeep's
        first run there, so a refusal of a missing folder would refuse `off` exactly where it has to come first."""
        self.assertIn("was not switched off", self.call("server-upkeep", "on"))
        self.assertFalse(os.path.lexists(self.tmp + self.KEEP))
        before = self.tree()
        umask = os.umask(0o077)
        try:
            said = self.call("server-upkeep", "off")
        finally:
            os.umask(umask)
        self.assertEqual(self.tree(), {**before, self.KEEP: (stat.S_IFDIR | 0o755, None),
                                       self.OFF: (stat.S_IFREG | 0o644, b"")})
        again, back = self.call("server-upkeep", "off"), self.call("server-upkeep", "on")
        for text in (said, again, back):
            self.assertIn("This server has no upkeep yet; its first run follows the switch, where its release knows it.",
                          text)
        self.words((said, back), (again,))
        self.assertTrue(os.path.isdir(self.tmp + self.KEEP))
        self.assertEqual(self.asked, [])

    def test_the_folder_that_off_made_does_not_pass_for_an_approved_ssh_baseline(self):
        own = "# written by the owner\nPasswordAuthentication yes\n"
        os.makedirs(self.tmp + "/etc/ssh/sshd_config.d")
        self.put(ROOT.SSH_BASELINE, own)
        self.call("server-upkeep", "off")
        ROOT.install_ssh_timer()
        self.assertEqual(self.get(ROOT.SSH_BASELINE), own)
        self.assertEqual(os.listdir(self.tmp + "/etc/ssh/sshd_config.d"), [os.path.basename(ROOT.SSH_BASELINE)])
        for name in ("baseline", "repair"):
            self.assertFalse(os.path.lexists(f"{self.tmp}{self.KEEP}/{name}"))
        self.assertEqual(self.get(self.OFF), "")

    def refused(self, why):
        "Both words are refused with `why`, and nothing on the server is another than before."
        before = self.tree()
        for word in ("off", "on"):
            with self.subTest(word=word), self.assertRaisesRegex(ROOT.Refused, why):
                self.call("server-upkeep", word)
        self.assertEqual((self.tree(), self.asked), (before, []))

    def test_a_host_that_is_no_machine_of_the_fleet_is_refused(self):
        os.remove(self.tmp + "/etc/ops-root/fleet")
        for mode in ("rule-only\n", "fix\n"):
            self.put("/etc/ops-root/mode", mode)
            self.refused("no machine of the fleet")
        self.upkeep()
        self.put(self.OFF, "")
        self.refused("no machine of the fleet")

    def test_what_is_no_plain_file_of_root_s_at_the_switch_stays(self):
        self.upkeep()
        self.put("/etc/kept", "x")
        at = self.tmp + self.OFF
        for name, make, away in (
                ("a link", lambda: os.symlink(self.tmp + "/etc/kept", at), os.remove),
                ("a link to nothing", lambda: os.symlink("/nowhere", at), os.remove),
                ("a folder", lambda: os.mkdir(at), os.rmdir),
                ("a pipe", lambda: os.mkfifo(at), os.remove),
                ("a file that others can write", lambda: self.put(self.OFF, "", 0o664), os.remove)):
            with self.subTest(name):
                make()
                self.refused("/off is a link or not root's alone, so nothing changed")
                away(at)
        self.put(self.OFF, "")
        real = os.lstat

        def lstat(path, **more):
            held = real(path, **more)
            return os.stat_result([*held[:4], held.st_uid + 1, *held[5:10]]) if path == at else held
        with self.subTest("another user's file"), patch.object(os, "lstat", lstat):
            self.refused("/off is a link or not root's alone, so nothing changed")

    def test_a_folder_that_is_not_root_s_alone_is_refused(self):
        keep, lib = self.tmp + self.KEEP, self.tmp + "/usr/local/lib"
        os.mkdir(self.tmp + "/elsewhere")
        for name, make, away in (
                ("a link", lambda: os.symlink(self.tmp + "/elsewhere", keep), os.remove),
                ("a file", lambda: self.put(self.KEEP, ""), os.remove),
                ("a folder that others can write", lambda: (os.mkdir(keep), os.chmod(keep, 0o775)), os.rmdir)):
            with self.subTest(name):
                make()
                self.refused("founderizer-hardening is a link or not root's alone, so nothing changed")
                away(keep)
        os.chmod(lib, 0o775)
        self.refused("/usr/local/lib is a link or not root's alone, so nothing changed")


class UserMemoryHealth(Health):
    """health reads back every cap of user-memory and the bound that user-memory takes now, in a part of its own: each
    agent's user with a cap, each cap file whose uid is no agent's user, and the agents' users with none, with a line
    for those that it cuts."""

    def users(self, *entries):
        """Stand-ins of pwd.getpwall and grp.getgrnam: (name, uid, groups) with groups out of agents and browsers."""
        users = [type("U", (), {"pw_name": name, "pw_uid": uid, "pw_gid": uid})() for name, uid, _ in entries]
        members = {group: [name for name, _, groups in entries if group in groups] for group in ("agents", "browsers")}

        def getgrnam(name):
            if name not in ("fleet-agents", "fleet-browsers"):
                raise KeyError(name)
            return type("G", (), {"gr_name": name, "gr_gid": 5000 + (name == "fleet-browsers"),
                                  "gr_mem": members[name[6:]]})()
        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(ROOT.pwd, "getpwall", lambda: users))
        stack.enter_context(patch.object(ROOT.grp, "getgrnam", getgrnam))
        self.addCleanup(stack.close)

    def cap(self, uid, text):
        folder = f"/etc/systemd/system/user-{uid}.slice.d"
        os.makedirs(self.tmp + folder, exist_ok=True)
        with open(f"{self.tmp}{folder}/50-fleet-user-memory.conf", "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())

    def part(self, out):
        head = out.index("the memory cap of each agent's user (user-memory)")
        return out[head:out.index("\ndisk", head) + 1]

    def test_only_agents_users_and_every_cap_with_a_line_for_the_rows_it_cuts(self):
        names = [f"fleet-a{n:02}" for n in range(40)] + ["fleet-zed"]
        self.users(("root", 0, ()), ("fleet-vault", 998, ()), ("www-data", 33, ()), ("fleet-zero", 0, ("agents",)),
                   *[(name, 2000 + n, ("agents",)) for n, name in enumerate(names)],
                   *[(f"fleet-browser-{name[6:]}", 3000 + n, ("browsers",)) for n, name in enumerate(names)])
        self.cap(2040, "[Slice]\nMemoryHigh=1843M\nMemoryMax=2048M\n")           # fleet-zed, the last by name
        self.cap(2005, "[Slice]\nMemoryHigh=460M\nMemoryMax=512M\n")
        part = self.part(self.call("health"))
        self.assertTrue(part.startswith("the memory cap of each agent's user (user-memory), of at most 2048 MiB now (the "
                                        "cap of all users together, 3072 MiB, less 1024):\n  fleet-a05: 512 MiB, slows "
                                        "at 460 MiB\n  fleet-zed: 2048 MiB, slows at 1843 MiB\n  fleet-a00: none\n"), part)
        self.assertEqual(part.count(": none\n"), ROOT.HEALTH_USERS)
        self.assertTrue(part.endswith(f"  and {39 - ROOT.HEALTH_USERS} more agent users with none\n"), part)
        self.assertNotIn("browser", part)
        self.assertNotIn("vault", part)
        self.assertNotIn("www-data", part)
        self.assertNotIn("fleet-zero", part)                     # root's uid, in the agents' group or not
        # more caps than HEALTH_USERS: none of them is cut
        for n in range(35):
            self.cap(2000 + n, "[Slice]\nMemoryHigh=230M\nMemoryMax=256M\n")
        part = self.part(self.call("health"))
        self.assertEqual(part.count(": 256 MiB, slows at 230 MiB\n"), 35)
        self.assertIn("  fleet-zed: 2048 MiB", part)
        self.assertNotIn("more agent users", part)

    def test_a_cap_whose_uid_is_no_agent_s_user_shows_by_its_uid(self):
        self.users(("fleet-ada", 1001, ("agents",)), ("fleet-browser-ada", 1101, ("browsers",)))
        self.cap(1077, "[Slice]\nMemoryHigh=460M\nMemoryMax=512M\n")
        self.cap(1101, "[Slice]\nMemoryHigh=460M\nMemoryMax=512M\n")
        part = self.part(self.call("health"))
        self.assertIn("\n  uid 1077 (no user): 512 MiB, slows at 460 MiB; user-memory 1077 off takes it away\n"
                      "  uid 1101 (user fleet-browser-ada, no agent): 512 MiB, slows at 460 MiB; user-memory 1101 off "
                      "takes it away\n  fleet-ada: none", part)

    def test_a_byte_that_is_no_utf8_or_a_folder_loses_no_other_part(self):
        self.users(("fleet-ada", 1001, ("agents",)), ("fleet-otto", 1002, ("agents",)))
        self.cap(1001, b"# \xff\xfe\n[Slice]\nMemoryHigh=1843M\nMemoryMax=2048M\n")
        os.makedirs(self.tmp + "/etc/systemd/system/user-1002.slice.d/50-fleet-user-memory.conf")
        out = self.call("health")
        self.assertNotIn("not read", out)
        for kept in ("memory by user, the sum of its processes:", "memory limits, of all users together",
                     "the 10 largest processes", "\ndisk:"):
            self.assertIn(kept, out)
        self.assertIn("  fleet-ada: 2048 MiB, slows at 1843 MiB\n  fleet-otto: ?\n", self.part(out))

    def test_a_cap_above_the_bound_of_now_is_marked(self):
        self.users(("fleet-ada", 1001, ("agents",)), ("fleet-otto", 1002, ("agents",)))
        self.cap(1001, "[Slice]\nMemoryHigh=2250M\nMemoryMax=2500M\n")
        self.cap(1002, "[Slice]\nMemoryMax=2048M\n")                # as the form writes it now
        part = self.part(self.call("health"))
        self.assertIn("  fleet-ada: 2500 MiB, slows at 2250 MiB, above the 2048 MiB that user-memory gives now\n"
                      "  fleet-otto: 2048 MiB\n", part)
        os.remove(self.tmp + "/sys/fs/cgroup/user.slice/memory.max")     # no bound: nothing to be above
        self.assertNotIn("above", self.part(self.call("health")))


@unittest.skipUnless(sys.platform == "linux" and os.path.isdir("/proc/self"), "the real /proc of a Linux host")
class HealthLive(unittest.TestCase):
    """health against the real /proc of the host that runs this test: a real process holds a marker in its arguments
    and in its environment, and the whole answer holds neither. As root on a host with systemd it reads the real
    journal too; the kernel's own lines after a real out-of-memory kill are read on a temporary server."""
    MARK = "HEALTH-LIVE-MARK-93ac"

    def test_a_real_process_s_arguments_and_environment_are_not_in_the_answer(self):
        # A program that takes the argument and lives on: GNU sleep refused it and ended at once, so health read a
        # host with no such process, and the read of its arguments failed whenever the process had ended first.
        # Popen returns once the exec has begun (its pipe closes on exec), and the kernel sets the new program's
        # arguments after that, so a read at once can find none: the test waits for them (Release's finding of 28
        # November 2026: half of the runs on the test server failed in 1 ms).
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)", f"--token={self.MARK}-ARG"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                 env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "API_KEY": f"{self.MARK}-ENV"})
        try:
            held, until = b"", time.monotonic() + 10
            while f"{self.MARK}-ARG".encode() not in held and child.poll() is None and time.monotonic() < until:
                with open(f"/proc/{child.pid}/cmdline", "rb") as f:    # the marker is there for a program that reads it
                    held = f.read()
                time.sleep(0 if f"{self.MARK}-ARG".encode() in held else 0.01)
            if child.poll() is not None:
                self.fail(f"the program ended at once ({child.returncode}): {child.stderr.read()[-800:]!r}")
            self.assertIn(f"{self.MARK}-ARG".encode(), held)
            out = ROOT.call({"v": 1, "op": "health", "args": []})
            self.assertIsNone(child.poll())                             # it lived while health read the host
        finally:
            child.kill()
            child.wait()
            child.stderr.close()
        self.assertNotIn(self.MARK, out)
        self.assertIn("memory by user, the sum of its processes:", out)
        self.assertRegex(out, r"memory: \d+ MiB in all, \d+ MiB available; swap: ")
        self.assertIn("disk:\n", out)


class Scripts(unittest.TestCase):
    """The two install scripts parse, refuse to run as another user, and name each part the plan names."""

    def test_both_scripts_parse(self):
        for script in ("host/install.sh", "door.sh"):
            with self.subTest(script=script):
                subprocess.run(["bash", "-n", script], check=True)

    def test_install_names_the_parts_of_the_plan(self):
        with open("host/install.sh") as f:
            text = f.read()
        for part in ("AllowUsers ops-agent", "PermitTTY no", "AllowTcpForwarding no", "AllowStreamLocalForwarding no",
                     "PermitTunnel no", "ForceCommand", "UsePAM no", "usermod -p '*'", "After=network-online.target "
                     "tailscaled.service", "Restart=always", "RestartSec=5", "StartLimitIntervalSec=0",
                     "systemctl mask ssh.service ssh.socket", "ops-agent ALL=(root) NOPASSWD: %s",
                     "COVERED=\"ubuntu:24.04 ubuntu:26.04\"", "visudo -c", "--remove"):
            self.assertIn(part, text)
        self.assertNotIn("Sandbox", text)       # no sandbox line of the main sshd: those kill sudo

    def test_each_stop_line_of_install_has_its_own_words_in_the_owner_s_app(self):
        """The owner's app sends the hub fixed words for an install that stopped, never a line of the server's output
        (DoorHosts.installStops, 19 November 2026): a stop line that none of its patterns takes gives the manager the
        general words. A clone with no app folder (the published hub) has nothing to compare."""
        path = os.path.join("app", "Sources", "FleetCore", "DoorHosts.swift")
        if not os.path.isfile(path):
            self.skipTest("this clone has no app folder")
        with open(path, encoding="utf-8") as f:
            swift = f.read()
        table = swift[swift.index("static let installStops"):]
        patterns = [re.compile(p) for p in re.findall(r'\(#"(.+?)"#,', table[:table.index("\n    ]\n")])]
        self.assertGreaterEqual(len(patterns), 8)
        with open("host/install.sh") as f:
            script = f.read()
        self.assertIn('die() { echo "install.sh: $*" >&2; exit 1; }', script)     # the app takes them with status 1
        dies = re.findall(r'\bdie "((?:[^"\\]|\\.)*)"', script)
        self.assertGreaterEqual(len(dies), 15)
        values = {"$1": "--verbose", "${PRETTY_NAME:-this system}": "Ubuntu 22.04.5 LTS",
                  "$COVERED": "ubuntu:24.04 ubuntu:26.04", "$f": "inventory", "$PORT": "2244"}
        for die in dies:
            line = "install.sh: " + die
            for name, value in values.items():
                line = line.replace(name, value)
            with self.subTest(line=line):
                self.assertTrue(any(p.fullmatch(line) for p in patterns))

    def test_the_config_test_has_the_folder_that_sshd_needs(self):
        """On a host that Tailscale's own SSH serves, OpenSSH is masked and /run/sshd is not there, so `sshd -t`
        stopped the install with "Missing privilege separation directory: /run/sshd" (7 November 2026)."""
        with open("host/install.sh") as f:
            text = f.read()
        folder = text.index("install -d -m 0755 -o root -g root /run/sshd")
        self.assertLess(folder, text.index('/usr/sbin/sshd -t -f "$ETC/sshd_config"'))

    def test_install_keeps_the_folder_with_the_bytes_of_ops_root_and_a_remove_takes_it_away(self):
        """The drop-in that keeps /run/sshd at a stop of ssh.service (SshdFolder): install.sh's own block, run with its
        path in a temporary folder, writes ops-root's exact bytes, so that ops-root does not write it once more; it is
        in place before systemd reads the units and starts the second sshd; a remove takes it away."""
        with open("host/install.sh") as f:
            text = f.read()
        self.assertIn(f"\nKEEP={ROOT.SSHD_FOLDER_KEEP} ", text)
        start = text.index('mkdir -p "${KEEP%/*}"\n')
        block = text[start:text.index('mv -f "$KEEP.new" "$KEEP"\n', start) + len('mv -f "$KEEP.new" "$KEEP"\n')]
        self.assertLess(text.index(block), text.index("systemctl daemon-reload\nsystemctl enable ops-sshd.service"))
        with tempfile.TemporaryDirectory() as tmp:
            keep = os.path.join(tmp, "system", "ssh.service.d", "ops-sshd-folder.conf")
            for _ in range(2):          # a second install writes the same file again
                subprocess.run(["bash", "-c", "set -euo pipefail\n" + block], check=True, capture_output=True,
                               env={"PATH": os.environ["PATH"], "KEEP": keep})
            with open(keep) as f:
                self.assertEqual(f.read(), ROOT.SSHD_FOLDER_TEXT)
            self.assertEqual(os.stat(keep).st_mode & 0o777, 0o644)
            self.assertEqual(os.listdir(os.path.dirname(keep)), ["ops-sshd-folder.conf"])
        remove = text[text.index("remove() {"):text.index("\n}\n", text.index("remove() {"))]
        self.assertIn('rm -f "$UNIT" "$BOOT_UNIT" "$SUDOERS" "$KEEP"\n', remove)
        self.assertLess(remove.index('"$KEEP"'), remove.index("systemctl daemon-reload"))

    def test_install_keeps_open_calls_at_a_restart_and_a_new_install_or_a_remove_ends_them(self):
        """The drop-in that stops only the listener of the second sshd (SshdCalls): install.sh's own block writes
        ops-root's exact bytes before systemd reads the units. A new install, which can change the level, the mode or
        the key, and a remove end every open call, the ones that hold root too, as a stop of the whole unit did:
        `systemctl kill` signals every process of the unit, before the restart and before the stop."""
        with open("host/install.sh") as f:
            text = f.read()
        self.assertIn(f"\nCALLS={SshdCalls.CALLS} ", text)
        start = text.index('mkdir -p "${CALLS%/*}"\n')
        block = text[start:text.index('mv -f "$CALLS.new" "$CALLS"\n', start) + len('mv -f "$CALLS.new" "$CALLS"\n')]
        reload = text.index("systemctl daemon-reload\nsystemctl enable ops-sshd.service")
        self.assertLess(text.index(block), reload)
        with tempfile.TemporaryDirectory() as tmp:
            calls = os.path.join(tmp, "system", "ops-sshd.service.d", "ops-sshd-calls.conf")
            for _ in range(2):
                subprocess.run(["bash", "-c", "set -euo pipefail\n" + block], check=True, capture_output=True,
                               env={"PATH": os.environ["PATH"], "CALLS": calls})
            with open(calls) as f:
                self.assertEqual(f.read(), ROOT.SSHD_CALLS_TEXT)
            self.assertEqual(os.stat(calls).st_mode & 0o777, 0o644)
            self.assertEqual(os.listdir(os.path.dirname(calls)), ["ops-sshd-calls.conf"])
        kill = text.index("\nsystemctl kill ops-sshd.service 2>/dev/null || true\n", reload)
        self.assertLess(kill, text.index("\nsystemctl restart ops-sshd.service\n", reload))
        remove = text[text.index("remove() {"):text.index("\n}\n", text.index("remove() {"))]
        commands = [line.strip() for line in remove.splitlines()[1:]
                    if line.strip() and not line.strip().startswith("#")]
        self.assertEqual(commands[:2], ["systemctl kill ops-sshd.service 2>/dev/null || true",
                                        "systemctl disable --now ops-sshd.service 2>/dev/null || true"])
        self.assertIn(f"rm -rf {os.path.dirname(ROOT.SSHD_CALLS_KEEP)}\n", remove)

    def test_a_machine_of_the_fleet_takes_only_a_rule_only_install_and_keeps_its_mark(self):
        """install.sh --fleet (the owner, 17 November 2026: the DevOps agent holds the fleet's own servers with fixed
        root forms and no root shell): its own check, run with its paths in a temporary folder. The mark goes on only
        with --mode rule-only, and a host that has it takes no install at fix or at read until --remove."""
        with open("host/install.sh") as f:
            text = f.read()
        # the owner's app asks the door for exactly this line before it installs a machine of the fleet
        # (DoorAccess.fleetProbe), so that a door of an older release gets no option that its script does not know
        self.assertIn("\n        --fleet) FLEET=1; shift ;;\n", text)
        start = text.index('if [ "$FLEET" = 1 ] || [ -e "$ETC/fleet" ]')
        check = 'die() { echo "install.sh: $*" >&2; exit 1; }\n' + text[start:text.index("\nfi\n", start) + 4]
        self.assertLess(start, text.index("apt-get install -y"))        # before the install changes the host
        self.assertLess(start, text.index('install -d -m 0755 -o root -g root "$ETC" "$LIB"'))
        with tempfile.TemporaryDirectory() as tmp:
            def run(level, mode, fleet="0", kit=""):
                return subprocess.run(["bash", "-c", "set -euo pipefail\n" + check], capture_output=True, text=True,
                                      env={"PATH": os.environ["PATH"], "ETC": tmp, "LEVEL": level, "MODE": mode,
                                           "FLEET": fleet, "KIT": kit})
            self.assertEqual(run("fix", "fix").returncode, 0)                   # a business's server, as before
            self.assertEqual(run("read", "").returncode, 0)
            self.assertEqual(run("fix", "rule-only", "1").returncode, 0)
            for level, mode, fleet, kit in (("fix", "fix", "1", ""), ("read", "", "1", ""), ("fix", "fix", "0", "/k")):
                refused = run(level, mode, fleet, kit)
                self.assertEqual(refused.returncode, 1)
                self.assertIn("a machine of the fleet takes --level fix --mode rule-only and no other", refused.stderr)
            for mark in ("fleet", "fleet-kit"):                                  # a host that has the mark already
                open(os.path.join(tmp, mark), "w").close()
                self.assertEqual(run("fix", "fix").returncode, 1)
                self.assertEqual(run("read", "").returncode, 1)
                self.assertEqual(run("fix", "rule-only").returncode, 0)
                os.remove(os.path.join(tmp, mark))
            # the level's own block writes the mark, and a later install without --fleet leaves it there
            start = text.index('if [ "$LEVEL" = fix ]; then')
            block = text[start:text.index("\nfi\n", start) + 4].replace(
                'visudo -c -q -f "$SUDOERS.new" >/dev/null', "true").replace(
                'install -m 0755 -o root -g root "$HERE/ops-root" "$SBIN"', "true")
            env = {"PATH": os.environ["PATH"], "LEVEL": "fix", "MODE": "rule-only", "ETC": tmp, "KIT": "", "POOL": "",
                   "BUILD_FILE": "", "RUNNER_USER": "", "SBIN": os.path.join(tmp, "ops-root"),
                   "SUDOERS": os.path.join(tmp, "sudoers"), "STATE": os.path.join(tmp, "state"), "HERE": tmp}
            for fleet, there in (("0", False), ("1", True), ("0", True)):
                subprocess.run(["bash", "-c", "set -euo pipefail\nHIDDEN=()\n" + block], check=True,
                               capture_output=True, env=dict(env, FLEET=fleet))
                self.assertEqual(os.path.exists(os.path.join(tmp, "fleet")), there)
            self.assertEqual(os.stat(os.path.join(tmp, "fleet")).st_mode & 0o777, 0o644)
            with open(os.path.join(tmp, "mode")) as f:
                self.assertEqual(f.read(), "rule-only\n")
        remove = text[text.index("remove() {"):text.index("\n}\n", text.index("remove() {"))]
        self.assertIn('rm -rf "$ETC" "$LIB" "$STATE" "$SBIN"', remove)          # --remove takes the mark away

    def test_read_takes_away_the_files_that_only_ops_root_reads(self):
        """From Fix down to Read, ops-root's own files go with it, so a later Fix without one of their options finds
        no old one: the level's own block of install.sh, run with its paths in a temporary folder."""
        with open("host/install.sh") as f:
            text = f.read()
        start = text.index('if [ "$LEVEL" = fix ]; then')
        block = text[start:text.index("\nfi\n", start) + 4]
        with tempfile.TemporaryDirectory() as tmp:
            etc = os.path.join(tmp, "etc")
            os.mkdir(etc)
            fix_only = ("mode", "fleet-kit", "pool", "build-file", "runner-user")
            for name in fix_only:
                with open(os.path.join(etc, name), "w") as f:
                    f.write("/somewhere\n")
            rollback = os.path.join(tmp, "state", "rollback")      # no ops-root fires it at Read
            os.makedirs(rollback)
            open(os.path.join(rollback, "snapshot.tar"), "w").close()
            subprocess.run(["bash", "-c", "set -euo pipefail\n" + block], check=True, capture_output=True,
                           env={"PATH": os.environ["PATH"], "LEVEL": "read", "ETC": etc,
                                "SBIN": os.path.join(tmp, "ops-root"), "SUDOERS": os.path.join(tmp, "sudoers"),
                                "STATE": os.path.join(tmp, "state")})
            self.assertEqual([name for name in fix_only if os.path.exists(os.path.join(etc, name))], [])
            self.assertFalse(os.path.exists(rollback))

    def test_a_remove_runs_on_any_release(self):
        """A host that was upgraded to a release that the install does not cover could never lose the door's parts:
        the release check came before the remove."""
        with open("host/install.sh") as f:
            text = f.read()
        self.assertLess(text.index('if [ "$REMOVE" = 1 ]; then'), text.index(". /etc/os-release"))
        self.assertLess(text.index(". /etc/os-release"), text.index('case "$LEVEL" in'))

    def remove_files(self, apps):
        """What install.sh --remove leaves of ops-root's folders on a host with these apps: its last block, run with
        its paths in a temporary folder."""
        with open("host/install.sh") as f:
            text = f.read()
        self.assertIn('\n    apps=""\n', text)
        start = text.index('    apps=""\n')
        block = text[start:text.index("\n    fi\n", start) + 8]
        with tempfile.TemporaryDirectory() as tmp:
            etc, lib, state = (os.path.join(tmp, name) for name in ("etc", "lib", "state"))
            os.makedirs(os.path.join(etc, "apps"))
            os.makedirs(os.path.join(state, "rollback"))
            os.mkdir(lib)
            for path in [f"{etc}/{n}" for n in ("mode", "release", "hidden", "authorized_keys", "release-key.pub")] + \
                    [f"{lib}/{n}" for n in ("ops-read", "inventory", "app-release")] + \
                    [f"{etc}/apps/{app}.json" for app in apps] + [f"{tmp}/ops-root", f"{state}/yes.json"]:
                open(path, "w").close()
            said = subprocess.run(["bash", "-c", "set -euo pipefail\n" + block], check=True, capture_output=True,
                                  env={"PATH": os.environ["PATH"], "ETC": etc, "LIB": lib, "STATE": state,
                                       "SBIN": os.path.join(tmp, "ops-root")}).stdout.decode()
            return said, sorted(os.path.relpath(os.path.join(here, name), tmp)
                                for here, _, names in os.walk(tmp) for name in names)

    def test_a_remove_keeps_the_release_helper_and_the_settings_of_the_apps_that_are_there(self):
        """Each /usr/local/sbin/<app>-deploy is a link to the release helper, which reads the app's settings: a remove
        that took both left every app of app-new with no deploy and no rollback."""
        self.assertEqual(self.remove_files([]), ("", []))
        said, left = self.remove_files(["shop", "blog"])
        self.assertEqual(left, ["etc/apps/blog.json", "etc/apps/shop.json", "lib/app-release"])
        self.assertEqual(said, "kept: the release helper and the settings of blog shop, whose deploys go on\n")

    def test_a_second_install_keeps_the_release_file_only_with_the_parts_that_it_names(self):
        """ops-root's help says which release self-update gave the host, and the door sends no update to a host that
        names the door's own release. A second install wrote its own ops-root and kept the file."""
        with open("host/install.sh") as f:
            text = f.read()
        first = ('for f in ops-read inventory app-release; do cmp -s "$HERE/$f" "$LIB/$f" || rm -f "$ETC/release"; '
                 'done\n')
        last = '[ "$LEVEL" = read ] || cmp -s "$HERE/ops-root" "$SBIN" || rm -f "$ETC/release"\n'
        self.assertIn(first + last, text)
        self.assertLess(text.index(first), text.index('install -m 0755 -o root -g root "$HERE/ops-read"'))

        def kept(level="fix", **bundle):
            with tempfile.TemporaryDirectory() as tmp:
                here, lib, etc = (os.path.join(tmp, name) for name in ("here", "lib", "etc"))
                for folder in (here, lib, etc):
                    os.mkdir(folder)
                for folder, sbin in ((here, f"{here}/ops-root"), (lib, f"{tmp}/sbin")):
                    for path in [f"{folder}/{n}" for n in ("ops-read", "inventory", "app-release")] + [sbin]:
                        with open(path, "w") as f:
                            f.write(bundle.get(os.path.basename(path), "") if folder == here else "")
                for name in bundle.get("gone", ()):
                    os.remove(f"{tmp}/sbin" if name == "ops-root" else f"{lib}/{name}")
                open(f"{etc}/release", "w").close()
                subprocess.run(["bash", "-c", "set -euo pipefail\n" + first + last], check=True, capture_output=True,
                               env={"PATH": os.environ["PATH"], "HERE": here, "LIB": lib, "ETC": etc, "LEVEL": level,
                                    "SBIN": f"{tmp}/sbin"})
                return os.path.exists(f"{etc}/release")
        self.assertTrue(kept())                             # the same parts again: the file is still true
        self.assertFalse(kept(**{"ops-root": "another\n"}))
        self.assertFalse(kept(**{"app-release": "another\n"}))
        self.assertFalse(kept(gone=["ops-root"]))           # from Read up to Fix: a new copy of ops-root
        self.assertTrue(kept(level="read", gone=["ops-root"]))

    def test_door_sh_has_no_release_timer(self):
        with open("door.sh") as f:
            text = f.read()
        self.assertNotIn("OnCalendar", text)
        self.assertIn("door.py update", text)
        self.assertIn("unattended-upgrades", text)


if __name__ == "__main__":
    unittest.main()


class AppShape(HostCase):
    """A fix host with the release helper, whose programs are stubs that record what they were asked."""

    def setUp(self):
        super().setUp()
        os.makedirs(self.tmp + "/var/www", exist_ok=True)
        os.makedirs(self.tmp + "/etc/systemd/system", exist_ok=True)
        self.put(ROOT.RELEASE_HELPER, "#!/usr/bin/python3\n", 0o755)
        self.argv, self.listening, self.failing, self.loaded = [], "", None, set()

        def run(argv, stdin=None, timeout=900, env=None):
            self.argv.append(argv)
            if argv[0] == "ss":
                return 0, self.listening
            if self.failing and self.failing in argv:
                return 1, f"{self.failing} failed"
            if argv[0] == "systemctl" and "--property=LoadState" in argv:
                return 0, "loaded\n" if argv[-1] in self.loaded else "not-found\n"
            return 0, ""
        patches = [patch.object(ROOT, "run", run), patch.object(ROOT, "account_exists", lambda name: False),
                   patch.object(ROOT, "mode", lambda: "fix")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


class NewApp(AppShape):
    """New-projects plan N4: app-new makes the product's one app shape, refuses a name or a port that is taken, takes
    back all that it made when a step fails, and writes only on a fix host; app-check reads the shape back."""

    def test_its_arguments(self):
        for args in (["Bad", "8080", "/health"], ["1app", "8080", "/health"], ["a" * 25, "8080", "/health"],
                     ["shop", "80", "/health"], ["shop", "70000", "/health"], ["shop", "8080", "health"],
                     ["shop", "8080", "/a/../b"], ["shop", "8080"]):
            with self.subTest(args=args), self.assertRaises(ROOT.Refused):
                ROOT.check_args("app-new", args)
        self.assertEqual(ROOT.check_args("app-new", ["shop", "8080", "/api/health"]), ["shop", "8080", "/api/health"])

    def test_app_new_makes_the_whole_shape(self):
        said = self.call("app-new", "shop", "8080", "/api/health")
        self.assertIn("in place, on port 8080", said)
        users = [a for a in self.argv if a[0] == "useradd"]
        self.assertEqual([a[-1] for a in users], ["shop-app", "shop-deploy"])
        self.assertIn("/usr/sbin/nologin", users[0])
        self.assertEqual(users[1][users[1].index("--shell") + 1], "/bin/bash")
        self.assertEqual([a for a in self.argv if a[0] == "passwd"],
                         [["passwd", "--lock", "shop-app"], ["passwd", "--lock", "shop-deploy"]])
        for folder in ("", "/releases", "/artifacts", "/artifacts/incoming", "/shared"):
            self.assertEqual(os.stat(self.tmp + "/var/www/shop" + folder).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(self.tmp + "/var/www/shop/shared/.env").st_mode & 0o777, 0o600)
        self.assertEqual(self.get("/var/www/shop/shared/.env"), "")
        self.assertEqual(os.stat(self.tmp + "/var/www/shop/release-blocklist").st_mode & 0o777, 0o644)
        self.assertEqual(json.loads(self.get("/etc/ops-root/apps/shop.json")),
                         {"app": "shop", "port": 8080, "health": "/api/health"})
        self.assertEqual(os.readlink(self.tmp + "/usr/local/sbin/shop-deploy"), ROOT.RELEASE_HELPER)
        self.assertEqual(self.get("/etc/sudoers.d/95-app-shop"),
                         "shop-deploy ALL=(root) NOPASSWD: /usr/local/sbin/shop-deploy deploy *\n")
        self.assertIn(["visudo", "-cf", self.tmp + "/etc/sudoers.d/95-app-shop"], self.argv)
        with self.assertRaisesRegex(ROOT.Refused, "exists already"):
            self.call("app-new", "shop", "8081", "/api/health")

    def test_app_new_refuses_a_taken_name_port_or_a_host_without_its_helper(self):
        with patch.object(ROOT, "account_exists", lambda name: name == "nginx"):
            with self.assertRaisesRegex(ROOT.Refused, "nginx exists already"):
                self.call("app-new", "nginx", "8080", "/health")
        self.listening = "LISTEN 0 511 127.0.0.1:8080 0.0.0.0:*\n"
        with self.assertRaisesRegex(ROOT.Refused, "listens on port 8080"):
            self.call("app-new", "shop", "8080", "/health")
        self.listening = ""
        os.makedirs(self.tmp + "/etc/ops-root/apps", exist_ok=True)
        self.put("/etc/ops-root/apps/blog.json", json.dumps({"app": "blog", "port": 8090, "health": "/"}))
        with self.assertRaisesRegex(ROOT.Refused, "another app has it"):
            self.call("app-new", "shop", "8090", "/health")
        os.remove(self.tmp + ROOT.RELEASE_HELPER)
        with self.assertRaisesRegex(ROOT.Refused, "release helper is not on this host"):
            self.call("app-new", "shop", "8091", "/health")
        with patch.object(ROOT, "mode", lambda: "rule-only"):
            with self.assertRaisesRegex(ROOT.Refused, "rule-only: no form of a new app"):
                self.call("app-new", "shop", "8091", "/health")

    def test_app_new_refuses_a_name_that_systemd_or_the_system_has(self):
        """nginx has no user and no unit in /etc/systemd/system on Ubuntu: its unit in /usr/lib and its /etc/nginx
        refuse it. A folder that a unit's StateDirectory or CacheDirectory would give the app refuses its name too."""
        self.loaded = {"nginx.service", "cron.service"}
        with self.assertRaisesRegex(ROOT.Refused, r"/etc/nginx, /var/log/nginx, nginx.service exists already"):
            self.call("app-new", "nginx", "8080", "/health")
        with self.assertRaisesRegex(ROOT.Refused, r"^cron.service exists already"):
            self.call("app-new", "cron", "8080", "/health")
        os.makedirs(self.tmp + "/var/lib/vendor")
        with self.assertRaisesRegex(ROOT.Refused, r"^/var/lib/vendor exists already"):
            self.call("app-new", "vendor", "8080", "/health")

    def test_app_new_that_stops_half_way_leaves_nothing(self):
        self.failing = "visudo"
        with self.assertRaisesRegex(ROOT.Failed, "took back what it made"):
            self.call("app-new", "shop", "8080", "/api/health")
        for path in ("/var/www/shop", "/usr/local/sbin/shop-deploy", "/etc/sudoers.d/95-app-shop",
                     "/etc/ops-root/apps/shop.json"):
            self.assertFalse(os.path.lexists(self.tmp + path), path)
        self.assertEqual([a for a in self.argv if a[0] == "userdel"],
                         [["userdel", "--remove", "shop-deploy"], ["userdel", "--remove", "shop-app"]])

    def test_app_check_reads_the_shape_back(self):
        self.call("app-new", "shop", "8080", "/api/health")
        users = {"shop-app": "/usr/sbin/nologin", "shop-deploy": "/bin/bash"}
        record = __import__("collections").namedtuple("pw", "pw_shell")

        def getpwnam(name):
            if name not in users:
                raise KeyError(name)
            return record(users[name])

        def run(argv, stdin=None, timeout=900, env=None):
            if argv[:2] == ["passwd", "--status"]:
                return 0, f"{argv[2]} L 2026-11-06 0 99999 7 -1\n"
            if "is-active" in argv:
                return 3, "inactive\n"
            return 0, ""
        with patch.object(ROOT.pwd, "getpwnam", getpwnam), patch.object(ROOT, "run", run):
            got = json.loads(self.call("app-check", "shop"))
        self.assertEqual(got["shop-app"], "ok")
        self.assertEqual(got["shop-deploy"], "ok")
        self.assertEqual(got["/var/www/shop/shared/.env"], "ok")
        self.assertEqual(got["/usr/local/sbin/shop-deploy"], "ok")
        self.assertEqual(got["/etc/sudoers.d/95-app-shop"], "ok")
        self.assertEqual((got["service"], got["runner"]), ("inactive", "none"))
        os.chmod(self.tmp + "/var/www/shop/shared/.env", 0o644)
        with patch.object(ROOT.pwd, "getpwnam", getpwnam), patch.object(ROOT, "run", run):
            got = json.loads(self.call("app-check", "shop"))
        self.assertEqual(got["/var/www/shop/shared/.env"], "mode 644, owner " + str(os.getuid()))


UNIT = """[Unit]
Description=shop
After=network.target postgresql.service
Wants=network-online.target
ConditionPathExists=/var/www/shop/current

[Service]
Type=simple
User=shop-app
Group=shop-app
WorkingDirectory=/var/www/shop/current
EnvironmentFile=/var/www/shop/shared/.env
EnvironmentFile=-/var/www/shop/current/.release.env
Environment=NODE_ENV=production
Environment=PORT=8080 "HOSTNAME=127.0.0.1"
ExecStart=/usr/bin/node /var/www/shop/current/server.js
Restart=on-failure
RestartSec=2
UMask=0027
CacheDirectory=shop/next
CacheDirectoryMode=0750
BindPaths=/var/cache/shop/next:/var/www/shop/current/.next/cache
# the sandbox
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/shop/data
RestrictSUIDSGID=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
"""


OLDER_UNIT = """[Unit]
Description=shop-api

[Service]
Type=simple
User=shopapi
Group=shopweb
WorkingDirectory=/var/www/shop-api-nonroot/current
EnvironmentFile=-/var/www/shop-api-nonroot/shared/.env
ExecStart=/usr/bin/node server.js

[Install]
WantedBy=multi-user.target
"""
LEASED = unittest.skipUnless(hasattr(fcntl, "F_SETLEASE"), "a lease on a file is Linux's own")


class AppUnitAndSettings(AppShape):
    """New-projects plan N4: unit-new installs the app's unit only after code read each line of it, and env-new and
    env-add add one setting with the door's value, which no answer shows. The unit runs as the app's own user, with no
    new privileges and the app's own settings file, and nothing in it runs with privileges, pulls in a unit that is
    not the app's or the network's, or gives the app a folder that is not its own."""

    def setUp(self):
        super().setUp()
        self.call("app-new", "shop", "8080", "/api/health")
        self.uid = os.getuid()
        record = __import__("collections").namedtuple("pw", "pw_uid pw_gid pw_shell")

        def getpwnam(name):
            if name != "shop-app":
                raise KeyError(name)
            return record(self.uid, os.getgid(), "/usr/sbin/nologin")
        p = patch.object(ROOT.pwd, "getpwnam", getpwnam)
        p.start()
        self.addCleanup(p.stop)
        self.argv.clear()

    def unit(self, text=UNIT):
        data = text.encode()
        return self.call("unit-new", "shop", data=data, sha256=hashlib.sha256(data).hexdigest())

    def test_unit_new_installs_and_enables_the_unit(self):
        self.assertEqual(self.unit(), "shop.service is installed and enabled: the app's first release starts it")
        self.assertEqual(self.get("/etc/systemd/system/shop.service"), UNIT)
        self.assertEqual(os.stat(self.tmp + "/etc/systemd/system/shop.service").st_mode & 0o777, 0o644)
        self.assertEqual([a[3:] for a in self.argv if a[0] == "systemctl" and "show" not in a],
                         [["daemon-reload"], ["enable", "shop.service"]])
        with self.assertRaisesRegex(ROOT.Refused, "exists already: unit-new installs a new unit only"):
            self.unit()

    def test_unit_new_refuses_what_code_reads_in_the_unit(self):
        user, prefix, release = "runs as shop-app", "no prefix that gives it privileges", "runs the release under"
        files, pulls = "reads /var/www/shop/shared/.env", "is not a setting that an app's unit has"
        cases = {
            "another user": ("User=shop-app", "User=root", user),
            "a second user line": ("Group=shop-app", "Group=shop-app\nUser=", user),
            "another group": ("Group=shop-app", "Group=docker", user),
            "no NoNewPrivileges": ("NoNewPrivileges=true", "NoNewPrivileges=false", "NoNewPrivileges=true"),
            "a command with privileges": ("ExecStart=/usr/bin/node", "ExecStart=+/usr/bin/node", prefix),
            "a first command with privileges": ("Restart=on-failure", "ExecStartPre=!/bin/sh -c id\nRestart=no",
                                                prefix),
            "two commands on one line": ("Restart=on-failure", "ExecStartPre=/bin/true ; /bin/id\nRestart=no", prefix),
            "a release of another folder": ("/var/www/shop/current/server.js", "/srv/other/server.js", release),
            "a way out of current": ("/var/www/shop/current/server.js", "/var/www/shop/current/../../blog/x.js",
                                     release),
            "two ExecStart": ("Restart=on-failure", "ExecStart=/usr/bin/node /var/www/shop/current/b.js",
                              "one ExecStart"),
            "another app's settings": ("EnvironmentFile=-/var/www/shop/current/.release.env",
                                       "EnvironmentFile=/var/www/blog/shared/.env", files),
            "no settings file": ("EnvironmentFile=/var/www/shop/shared/.env\n", "", files),
            "another port": ("PORT=8080", "PORT=9090", "PORT is 8080"),
            "a public address": ('"HOSTNAME=127.0.0.1"', "HOSTNAME=0.0.0.0", "HOSTNAME is a loopback address"),
            "an alias over a unit": ("WantedBy=multi-user.target", "WantedBy=multi-user.target\nAlias=ssh.service",
                                     "Alias " + pulls),
            "a reboot when it fails": ("Description=shop", "Description=shop\nOnFailure=reboot.target",
                                       "OnFailure " + pulls),
            "a unit that it pulls in": ("Wants=network-online.target", "Wants=systemd-reboot.service",
                                        "pulls in systemd-reboot.service"),
            "a folder of the system": ("CacheDirectory=shop/next", "StateDirectory=dpkg", "StateDirectory is shop"),
            "a bind of another folder": ("BindPaths=/var/cache/shop/next:", "BindPaths=/root/notes:",
                                         "binds folders of the app only"),
            "a capability": ("UMask=0027", "UMask=0027\nAmbientCapabilities=CAP_NET_BIND_SERVICE",
                             "AmbientCapabilities " + pulls),
            "a section of another kind": ("[Install]", "[Socket]\nListenStream=80\n[Install]", "sections [Unit]"),
            "a line that goes on": ("Restart=on-failure", "Restart=on-failure \\\nUser=root", "goes on to the next"),
            "output into a file of root's": ("UMask=0027", "UMask=0027\nStandardOutput=file:/etc/passwd",
                                             "StandardOutput is one of journal"),
            "a control character": ("Description=shop", "Description=shop\x1b[2J", "no control character"),
            "no install line": ("WantedBy=multi-user.target", "", "wanted by multi-user.target"),
            "a key before any section": ("[Unit]", "User=root\n[Unit]", "is not a setting of a section"),
            "an install line and an empty one": ("WantedBy=multi-user.target", "WantedBy=multi-user.target\nWantedBy=",
                                                 "wanted by multi-user.target"),
            "an empty install line and one": ("WantedBy=multi-user.target", "WantedBy=\nWantedBy=multi-user.target",
                                              "wanted by multi-user.target"),
        }
        for why, (old, new, words) in cases.items():
            with self.subTest(why):
                self.assertIn(old, UNIT)
                with self.assertRaises(ROOT.Refused) as refused:
                    self.unit(UNIT.replace(old, new, 1))
                self.assertIn(words, str(refused.exception))
        self.assertFalse(os.path.lexists(self.tmp + "/etc/systemd/system/shop.service"))

    def problem(self, old, new):
        self.assertIn(old, UNIT)
        return ROOT.unit_problem("shop", UNIT.replace(old, new, 1), 8080) or "taken"

    def test_unit_new_refuses_a_blank_that_systemd_does_not_take(self):
        for blank in ("\u00a0", "\u2003", "\u0085"):
            for setting in ("User=shop-app", "NoNewPrivileges=true"):
                with self.subTest(blank=ascii(blank), setting=setting):
                    number = UNIT[:UNIT.index(setting)].count("\n") + 1
                    self.assertIn(f"line {number} has the blank U+{ord(blank):04X}",
                                  self.problem(setting, blank + setting))
        with self.assertRaisesRegex(ROOT.Refused, "has the blank U\\+00A0"):
            self.unit(UNIT.replace("User=", "\u00a0User=", 1))
        self.assertFalse(os.path.lexists(self.tmp + "/etc/systemd/system/shop.service"))

    def test_the_unit_s_blanks_are_systemd_s_for_every_character(self):
        """Every character that Python's strip or split takes as a blank, but for the space, the tab and the line end, is
        refused at each place of a line where the check would take it away."""
        blanks = [c for c in map(chr, range(sys.maxunicode + 1)) if len(f"a{c}b".split()) > 1 or not c.strip()]
        self.assertLessEqual({" ", "\t", "\n", "\r", "\u00a0", "\u2003", "\u0085"}, set(blanks))
        taken = {f"U+{ord(c):04X}" for c in blanks if c not in " \t\n"
                 for old in ("[Service]", "User=shop-app", "NoNewPrivileges=true", "Wants=network-online.target",
                             "# the sandbox")
                 for new in (c + old, old + c, old.replace("=", c + "="), old.replace("=", "=" + c))
                 if new != old and self.problem(old, new) == "taken"}
        self.assertEqual(sorted(taken), [])

    def test_a_control_character_is_refused_before_a_setting(self):
        for c in [chr(n) for n in range(32) if chr(n) not in "\t\n"] + ["\x7f"]:
            for setting in ("User=shop-app", "NoNewPrivileges=true"):
                with self.subTest(c=ascii(c), setting=setting):
                    self.assertIn("no control character", self.problem(setting, c + setting))

    def test_spaces_tabs_and_letters_of_every_language_stay_in_a_unit(self):
        for old, new in (("User=shop-app", " \tUser \t= \tshop-app\t "), ("[Service]", "\t[Service] "),
                         ("NoNewPrivileges=true", "\tNoNewPrivileges = true "), ("# the sandbox", " \t; caf\u00e9"),
                         ("Description=shop", "Description=caf\u00e9 \u2013 \u6f22\u5b57 \u20ac")):
            with self.subTest(new=ascii(new)):
                self.assertEqual(self.problem(old, new), "taken")

    def test_a_condition_of_the_unit_names_its_path_with_no_percent_sign(self):
        line, current = "ConditionPathExists=/var/www/shop/current\n", "/var/www/shop/current"
        for key in ("ConditionPathExists", "ConditionPathIsDirectory"):
            for value in (f"{current}/%z", f"{current}/%%", f"{current}/%n", "/etc/%H", "%E/shop", f"!{current}/%z"):
                for text in (f"{key}={value}\n", line + f"{key}={value}\n", f"{key}={value}\n" + line):
                    with self.subTest(text=text):
                        self.assertEqual(self.problem(line, text), f"{key} names a path with no % in it")

    def test_a_path_that_is_too_long_for_systemd_is_no_wait_and_no_folder_of_the_app(self):
        "A part of a path has at most 255 bytes, and a path at most 4,095 (systemd-analyze verify, 255)."
        line, current = "ConditionPathExists=/var/www/shop/current\n", "/var/www/shop/current"
        full = current + "/" + "/".join(["a" * 250] * 16)
        full += "/" + "a" * (4095 - len(full) - 1)
        self.assertEqual(len(full), 4095)
        for path, taken in ((f"{current}/{'a' * 255}", True), (f"{current}/{'a' * 256}", False),
                            (f"{current}/{'a' * 256}/b", False), (full, True), (full + "a", False)):
            for key, old, said in (("ConditionPathExists", line, "to [Unit]"),
                                   ("ConditionPathIsDirectory", line, "to [Unit]"),
                                   ("WorkingDirectory", f"WorkingDirectory={current}\n", "WorkingDirectory is ")):
                for sign in ("", "-") if key == "WorkingDirectory" else ("",):
                    with self.subTest(key=key, sign=sign, length=len(path), taken=taken):
                        self.assertIn("taken" if taken else said, self.problem(old, f"{key}={sign}{path}\n"))
        for key in ROOT.UNIT_DIRS:
            for size, said in ((255, "taken"), (256, "with a plain name")):
                with self.subTest(key=key, size=size):
                    self.assertIn(said, self.folders(key, "shop/" + "a" * size))
        for key in ROOT.UNIT_BINDS:
            for value in ("/var/lib/shop/{}:/run/shop/x", "/var/lib/shop/x:/run/shop/{}", "/var/lib/shop/{}"):
                for size, said in ((255, "taken"), (256, "with a plain name")):
                    with self.subTest(key=key, value=value, size=size):
                        self.assertIn(said, self.bind(more=f"{key}={value.format('a' * size)}\n"))

    def test_the_working_directory_has_a_plain_name(self):
        line, current = "WorkingDirectory=/var/www/shop/current\n", "/var/www/shop/current"
        for value in (f"{current}/%z", f"-{current}/%z", f"{current}/%%", f"{current}/%n", f"--{current}", "~", "-",
                      "/", "/var/www/shop", "/var/www/shop/shared", f"{current}2", f"{current}/../shared"):
            with self.subTest(value=value):
                self.assertIn("WorkingDirectory is /var/www/shop/current or a folder in it",
                              self.problem(line, f"WorkingDirectory={value}\n"))
        for value in (current, f"-{current}", f"{current}/apps/web", f"-{current}/packages/@shop/web_2.0+a"):
            with self.subTest(value=value):
                self.assertEqual(self.problem(line, f"WorkingDirectory={value}\n"), "taken")

    def test_an_environment_line_has_no_percent_sign_and_no_backslash(self):
        line, env = 'Environment=PORT=8080 "HOSTNAME=127.0.0.1"', "/var/www/shop/shared/.env"
        for value in ("HO%iST=0.0.0.0", "HO%%ST=1", "H\\x4fST=0.0.0.0", "POR\\T=9090", "NAME=100%", "NAME=a\\nb",
                      '"NAME=a\\"b"', "'NAME=a%zb'", "NAME=%h/data"):
            with self.subTest(value=value):
                self.assertEqual(self.problem(line, f"{line}\nEnvironment={value}"),
                                 f"an Environment line has no % and no backslash: such a value is a setting in {env}")
        for value in ("NAME=a", '"NAME=a b"', "NAME='a b' OTHER=c", "NAME=https://shop.example/a?b=c&d#e", ""):
            with self.subTest(value=value):
                self.assertEqual(self.problem(line, f"{line}\nEnvironment={value}"), "taken")

    def folders(self, key, *values):
        """What the check says about these values of one of the four folder settings, each on a line of its own, in a
        unit that binds nothing."""
        cache = UNIT[UNIT.index("CacheDirectory="):UNIT.index("# the sandbox")]
        return self.problem(cache, "".join(f"{key}={v}\n" for v in values))

    def test_a_folder_of_the_unit_has_a_plain_name(self):
        for key in ("StateDirectory", "CacheDirectory", "LogsDirectory", "RuntimeDirectory"):
            for value in ("shop/x:shop-x", "shop/x:shop/y", "shop/x:../y", "shop/x:y/z:ro", "shop/%u", "shop/%%",
                          "shop/x\\x2ey", "shop/a\"b\"", "shop/'x'", "shop/caf\u00e9", "shop/x,y",
                          "shop/ok shop/x:y"):
                with self.subTest(key=key, value=ascii(value)):
                    self.assertIn(f"{key} is shop or a folder in it, with a plain name", self.folders(key, value))
        with self.assertRaisesRegex(ROOT.Refused, "RuntimeDirectory is shop or a folder in it, with a plain name"):
            self.unit(UNIT.replace("UMask=0027", "UMask=0027\nRuntimeDirectory=shop/x:y", 1))
        self.assertFalse(os.path.lexists(self.tmp + "/etc/systemd/system/shop.service"))

    def test_no_folder_of_a_setting_lies_in_another_one(self):
        for key in ("StateDirectory", "CacheDirectory", "LogsDirectory", "RuntimeDirectory"):
            for values in (["shop shop/x"], ["shop/x shop"], ["shop", "shop/x"], ["shop/x", "shop"],
                           ["shop", "", "shop/x"], ["shop/x/y/z shop/w shop/x"]):
                with self.subTest(key=key, values=values):
                    self.assertRegex(self.folders(key, *values), f"^{key} names shop/x.* that holds it")
        with self.assertRaisesRegex(ROOT.Refused, "CacheDirectory names shop/next and the folder shop that holds it"):
            self.unit(UNIT.replace("UMask=0027", "UMask=0027\nCacheDirectory=shop", 1))
        self.assertFalse(os.path.lexists(self.tmp + "/etc/systemd/system/shop.service"))

    def test_a_folder_outside_the_app_s_own_is_refused(self):
        for value in ("blog", "shop-x", "/shop", "../shop", "shop/..", "shop/../x", "shop/./x", "shop/.", "shop//x",
                      "shop/", "shop:x", "shop/x blog", "\"shop\""):
            with self.subTest(value=value):
                self.assertIn("StateDirectory is shop or a folder in it", self.folders("StateDirectory", value))

    def test_plain_folders_side_by_side_stay_in_a_unit(self):
        for key in ("StateDirectory", "CacheDirectory", "LogsDirectory", "RuntimeDirectory"):
            for values in (["shop"], ["shop/next"], ["shop/x shop/x2 shop/x.d"], ["shop/a", "shop/b"], [""],
                           ["shop/A_b-c.9/.cache"]):
                with self.subTest(key=key, values=values):
                    self.assertEqual(self.folders(key, *values), "taken")
        self.assertEqual(self.problem("UMask=0027", "UMask=0027\nStateDirectory=shop\nRuntimeDirectory=shop"), "taken")

    def way(self, key, value):
        "unit-new of the app's unit with one more setting; the unit is taken away again when it was installed."
        said = self.unit(UNIT.replace("UMask=0027", f"UMask=0027\n{key}={value}", 1))
        os.remove(self.tmp + "/etc/systemd/system/shop.service")
        return said

    def theirs(self, path):
        "While this holds, the folder at the path is another account's, as one of the app's own is for root."
        lstat = os.lstat

        def said(name, **more):
            held = lstat(name, **more)
            return os.stat_result((*held[:4], held.st_uid + 1, *held[5:])) if name == self.tmp + path else held
        return patch.object(ROOT.os, "lstat", said)

    def test_unit_new_refuses_a_link_in_the_middle_of_the_way(self):
        os.makedirs(self.tmp + "/var/lib/shop")
        os.makedirs(self.tmp + "/srv/other/y")
        os.symlink(self.tmp + "/srv/other", self.tmp + "/var/lib/shop/x")
        for value in ("shop/x/y", "shop/x/new", "shop/x/new/z", "shop/ok shop/x/y"):
            with self.subTest(value=value), self.assertRaisesRegex(
                    ROOT.Refused,
                    "/var/lib/shop/x is a link or not root's alone, so StateDirectory names no path in it"):
                self.way("StateDirectory", value)
        self.assertFalse(os.path.lexists(self.tmp + "/etc/systemd/system/shop.service"))

    def test_unit_new_refuses_a_middle_folder_that_is_the_app_s(self):
        for key, top in ROOT.UNIT_DIRS.items():
            if key == "CacheDirectory":
                continue                    # the unit of these tests has one of its own, shop/next
            os.makedirs(self.tmp + f"{top}/shop")
            for value in ("shop/x", "shop/x/y"):
                said = f"{top}/shop is a link or not root's alone, so {key} names no path in it"
                with self.subTest(key=key, value=value), self.theirs(f"{top}/shop"), \
                        self.assertRaisesRegex(ROOT.Refused, said):
                    self.way(key, value)
        os.chmod(self.tmp + "/var/lib/shop", 0o775)         # root's, and another account of its group writes in it
        with self.assertRaisesRegex(ROOT.Refused, "/var/lib/shop is a link or not root's alone"):
            self.way("StateDirectory", "shop/x")

    def test_unit_new_refuses_a_link_in_place_of_the_folder_itself(self):
        os.makedirs(self.tmp + "/var/lib", exist_ok=True)
        os.makedirs(self.tmp + "/srv/other")
        os.symlink(self.tmp + "/srv/other", self.tmp + "/var/lib/shop")
        with self.assertRaisesRegex(ROOT.Refused, "/var/lib/shop of StateDirectory exists and is not shop-app's own"):
            self.way("StateDirectory", "shop")
        os.remove(self.tmp + "/var/lib/shop")
        os.makedirs(self.tmp + "/var/lib/shop")
        with self.theirs("/var/lib/shop"), self.assertRaisesRegex(
                ROOT.Refused, "/var/lib/shop of StateDirectory exists and is not shop-app's own"):
            self.way("StateDirectory", "shop")
        self.assertIn("is installed", self.way("StateDirectory", "shop"))       # a real folder, and the app's
        os.symlink("nowhere", self.tmp + "/var/lib/shop/x")
        with self.assertRaisesRegex(ROOT.Refused, "/var/lib/shop/x of StateDirectory exists and is not shop-app's own"):
            self.way("StateDirectory", "shop/x")

    def test_a_middle_folder_that_is_missing_is_no_problem(self):
        for value in ("shop/x", "shop/x/y/z"):
            with self.subTest(value=value):
                self.assertIn("is installed", self.way("StateDirectory", value))
        os.makedirs(self.tmp + "/var/lib/shop")
        self.assertIn("is installed", self.way("StateDirectory", "shop/x/y/z"))

    def test_a_folder_in_a_root_owned_folder_of_the_app_is_taken(self):
        os.makedirs(self.tmp + "/var/lib/shop/x")
        for value in ("shop/x", "shop/y", "shop/x shop/y", "shop/x/z"):
            with self.subTest(value=value):
                self.assertIn("is installed", self.way("StateDirectory", value))

    def test_no_second_unit_names_a_folder_of_the_same_app(self):
        "One app has one unit from unit-new, also before its first start, and no unit names another app's folder."
        self.unit(UNIT.replace("UMask=0027", "UMask=0027\nStateDirectory=shop", 1))
        self.assertFalse(os.path.lexists(self.tmp + "/var/lib/shop"))       # installed, and never started
        with self.assertRaisesRegex(ROOT.Refused, "exists already: unit-new installs a new unit only"):
            self.way("StateDirectory", "shop/x")
        for name in ("blog", "shop-x", "sho"):
            with self.subTest(name=name):
                text = UNIT.replace("shop", name).replace("UMask=0027", "UMask=0027\nStateDirectory=shop/x", 1)
                self.assertIn(f"StateDirectory is {name} or a folder in it", ROOT.unit_problem(name, text, 8080))
        with self.assertRaisesRegex(ROOT.Refused, "an app's name starts with a letter"):
            ROOT.check_args("unit-new", ["shop/x"])

    def bind(self, *values, more=""):
        "What the check says about these values of BindPaths, in a unit whose cache folder is shop/next."
        return self.problem("BindPaths=/var/cache/shop/next:/var/www/shop/current/.next/cache\n",
                            more + "".join(f"BindPaths={v}\n" for v in values))

    def test_a_bind_has_plain_names(self):
        for value in ("/var/lib/shop/%u", "/var/lib/shop/%%", "\"/var/lib/shop/x\"", "/var/lib/shop/'x'",
                      "/var/lib/shop/x\\x2ey", "/var/lib/shop/x:/var/www/shop/current/%i",
                      "/var/lib/shop/x:/var/www/shop/current/\"x\"", "/var/lib/shop/x,y", "/var/lib/shop/caf\u00e9",
                      "/var/lib/shop/x:/run/shop/x:\"rbind\"", "--/var/lib/shop/x", "/var/lib/shop/x:",
                      "/var/lib/shop/ok /var/lib/shop/%u"):
            with self.subTest(value=ascii(value)):
                self.assertIn("BindPaths binds folders of the app only, with a plain name", self.bind(value))

    def test_a_bind_has_no_option_but_rbind_or_norbind(self):
        for key in ROOT.UNIT_BINDS:
            for value in ("/var/lib/shop/x:/run/shop/x:ro", "/var/lib/shop/x:/run/shop/x:",
                          "/var/lib/shop/x:/run/shop/x: /var/lib/shop/y:/run/shop/y",
                          "/var/lib/shop/y /var/lib/shop/x:/run/shop/x:rw", "-/var/lib/shop/x:/run/shop/x:RBIND",
                          "/var/lib/shop/x:/run/shop/x:/run/shop/y"):
                with self.subTest(key=key, value=value):
                    self.assertEqual(self.bind(more=f"{key}={value}\n"),
                                     f"{key} is <source>:<target>, with no option after them but rbind or norbind: "
                                     "BindReadOnlyPaths makes a bind that is read only")
            for value in ("/var/lib/shop/x:/run/shop/x:rbind", "-/var/lib/shop/x:/run/shop/x:norbind /var/lib/shop/y"):
                with self.subTest(key=key, value=value):
                    self.assertEqual(self.bind(more=f"{key}={value}\n"), "taken")

    def test_a_bind_names_no_path_that_the_releases_and_settings_keep(self):
        tree = "/var/www/shop"
        for path in ("artifacts", "artifacts/incoming", "artifacts/incoming/x", "release-blocklist",
                     "security-blocked-releases.tsv", "shared/.env", "shared/.ops-root-a1b2c3d4", ".ops-root-a1b2c3d4"):
            for value in (f"{tree}/{path}:/run/shop/x", f"-/var/lib/shop/x:{tree}/{path}:rbind", f"{tree}/{path}"):
                for key in ROOT.UNIT_BINDS:
                    with self.subTest(value=value, key=key):
                        self.assertEqual(self.bind(more=f"{key}={value}\n"),
                                         f"{key} names {tree}/{path}, which the app's releases and settings keep: name a "
                                         f"folder of its own, like {tree}/shared/files")
        for path in ("shared", "shared/files", "shared/.env.d", "shared/.envrc", "shared/artifacts",
                     "shared/release-blocklist", "shared/uploads/.env", "artifacts2", "data"):
            with self.subTest(path=path):
                self.assertEqual(self.bind(f"{tree}/{path}:/run/shop/x"), "taken")

    def test_a_bind_names_no_path_in_a_folder_that_the_unit_gives_to_the_app(self):
        for value, holder in (("/var/cache/shop/next/x", "/var/cache/shop/next"),
                              ("-/var/cache/shop/next/x/y:/run/shop/x", "/var/cache/shop/next"),
                              ("/var/www/shop/shared:/var/cache/shop/next/x", "/var/cache/shop/next"),
                              ("/var/lib/shop/x", "/var/lib/shop"),
                              ("/var/lib/shop /var/lib/shop/x:/run/shop/x", "/var/lib/shop")):
            for key in ("BindPaths", "BindReadOnlyPaths"):
                with self.subTest(value=value, key=key):
                    said = self.bind(more=f"StateDirectory=shop\n{key}={value}\n")
                    self.assertRegex(said, f"^{key} names /.*, a path in {holder}, which is the app's own")
        self.assertIn("BindPaths names /var/cache/shop/next, a path in /var/cache/shop, which is the app's own",
                      self.problem("CacheDirectory=shop/next", "CacheDirectory=shop"))

    def test_a_bind_s_way_is_root_s(self):
        os.makedirs(self.tmp + "/var/lib/shop")
        os.makedirs(self.tmp + "/srv/other/y")
        os.symlink(self.tmp + "/srv/other", self.tmp + "/var/lib/shop/x")
        for value in ("/var/lib/shop/x/y", "/var/lib/shop/x/y:/run/shop/y", "/var/www/shop/shared:/var/lib/shop/x/new"):
            for key in ("BindPaths", "BindReadOnlyPaths"):
                with self.subTest(value=value, key=key), self.assertRaisesRegex(
                        ROOT.Refused, f"/var/lib/shop/x is a link or not root's alone, so {key} names no path in it"):
                    self.way(key, value)
        for value in ("/var/www/shop/shared:/var/lib/shop/x", "/var/lib/shop/x:/run/shop/x"):
            for key in ("BindPaths", "BindReadOnlyPaths"):          # the link as the target, and as the source
                with self.subTest(value=value, key=key), self.assertRaisesRegex(
                        ROOT.Refused, f"/var/lib/shop/x of {key} is a link: name the folder itself"):
                    self.way(key, value)
        with self.theirs("/var/lib/shop"), self.assertRaisesRegex(
                ROOT.Refused, "/var/lib/shop is a link or not root's alone, so BindPaths names no path in it"):
            self.way("BindPaths", "/var/lib/shop/z:/run/shop/z")
        way = "-/var/lib/shop/z:/run/shop/z"             # a source that may be missing goes the same way
        self.assertIn("is installed", self.way("BindPaths", way))
        with self.theirs("/var/lib/shop"), self.assertRaisesRegex(
                ROOT.Refused, "/var/lib/shop is a link or not root's alone, so BindPaths names no path in it"):
            self.way("BindPaths", way)

    def test_no_bind_lies_in_the_target_of_another(self):
        release, next_cache = "/var/www/shop/current/public", "/var/cache/shop/next"
        cases = [("/var/lib/shop/a:/run/shop/x", "/var/lib/shop/b:/run/shop/x/y"),
                 (f"/var/lib/shop/uploads:{release}/files", f"/var/lib/shop/avatars:{release}/files/avatars"),
                 (f"-{next_cache}:{release}/files:rbind", f"-/var/lib/shop/a:{release}/files/a/b/c:norbind"),
                 ("/var/www/shop/shared", "/var/lib/shop/a:/var/www/shop/shared/a"),        # a bind onto itself
                 (f"{next_cache}:/var/www/shop", f"/var/lib/shop/a:{release}")]
        for outer, inner in cases:
            target, path = [v.removeprefix("-").split(":")[:2][-1] for v in (outer, inner)]
            said = (f"{path}, a path in {target}, which a bind fills: put the two side by side, like {target}/a and "
                    f"{target}/b")
            for one, two in [(a, b) for a in ROOT.UNIT_BINDS for b in ROOT.UNIT_BINDS]:
                for text in (f"{one}={outer}\n{two}={inner}\n", f"{two}={inner}\n{one}={outer}\n"):
                    with self.subTest(text=text):
                        self.assertEqual(self.bind(more=text), f"{two} names {said}")
            with self.subTest(outer=outer, lines="one"):
                self.assertEqual(self.bind(f"{outer} {inner}"), f"BindPaths names {said}")

    def test_no_folder_of_the_unit_lies_in_the_target_of_a_bind(self):
        for key, top in ROOT.UNIT_DIRS.items():
            if key == "CacheDirectory":
                continue                    # the unit of these tests has one of its own, shop/next
            for bind in ROOT.UNIT_BINDS:
                with self.subTest(key=key, bind=bind):
                    self.assertEqual(
                        self.bind(more=f"{key}=shop/x\n{bind}=/var/cache/shop/next:{top}/shop\n"),
                        f"{key} names {top}/shop/x, a path in {top}/shop, which a bind fills: put the two side by side, "
                        f"like {top}/shop/a and {top}/shop/b")

    def test_targets_side_by_side_stay_in_a_unit(self):
        files = "/var/www/shop/current/public/files"
        for value in (f"/var/lib/shop/uploads:{files}/a /var/lib/shop/avatars:{files}/b",
                      f"/var/lib/shop/uploads:{files} /var/lib/shop/avatars:{files}-avatars",
                      "/var/lib/shop/a:/run/shop/x /var/lib/shop/a/b:/run/shop/y",       # one source in another
                      "/var/cache/shop/next:/var/lib/shop/a /var/www/shop/shared/releases:/run/shop/previous",
                      "/var/lib/shop/a:/run/shop/x /var/lib/shop/b:/run/shop/x"):       # one target, named twice
            with self.subTest(value=value):
                self.assertEqual(self.bind(value), "taken")
                self.assertEqual(self.bind(value, more="LogsDirectory=shop/x\nRuntimeDirectory=shop/z\n"), "taken")

    def test_a_bind_names_a_release_by_current(self):
        for path in ("releases", "releases/one/public", "previous", "previous/public", "current.new", "previous.new"):
            for value in (f"/var/www/shop/{path}:/run/shop/x", f"/var/lib/shop/x:/var/www/shop/{path}"):
                for key in ROOT.UNIT_BINDS:
                    with self.subTest(value=value, key=key):
                        self.assertEqual(self.bind(more=f"{key}={value}\n"),
                                         f"{key} names /var/www/shop/{path}: name the release that runs, by "
                                         "/var/www/shop/current")

    def test_a_bind_in_a_folder_of_the_app_s_own_says_what_to_write(self):
        said, wanted = {}, {}
        for key, top in ROOT.UNIT_DIRS.items():
            for held, path in (("shop", "shop/next"), ("shop", "shop/a/b-c.9"), ("shop/x", "shop/x/y")):
                for bind in (f"{top}/{path}:/var/www/shop/shared/x", f"/var/www/shop/shared:{top}/{path}"):
                    case = f"{key}={held} BindPaths={bind}"
                    text = UNIT.replace("CacheDirectory=shop/next\n", f"{key}={held}\n").replace(
                        "BindPaths=/var/cache/shop/next:/var/www/shop/current/.next/cache\n", f"BindPaths={bind}\n")
                    said[case] = ROOT.unit_problem("shop", text, 8080)
                    wanted[case] = (f"BindPaths names {top}/{path}, a path in {top}/{held}, which is the app's own: "
                                    f"write {key}={path} instead of {key}={held}")
                    text = text.replace(f"{key}={held}\n", f"{key}={path}\n")
                    self.assertIsNone(ROOT.unit_problem("shop", text, 8080))
        self.assertEqual(said, wanted)

    def test_binds_in_one_folder_of_the_app_s_own_get_one_line_for_all(self):
        "The line that the check says to write is one that the check takes, for all paths of the unit's binds."
        cache, shared = "/var/cache/shop", "/var/www/shop/shared"
        cases = (       # the folder lines, the binds, and the line to write, or the path that holds another one
            (["shop"], f"{cache}/b:/run/shop/b {cache}/a:/run/shop/a", "shop/a shop/b"),
            (["shop"], f"{cache}/a:/run/shop/a {shared}:{cache}/b/c", "shop/a shop/b/c"),
            (["shop/x shop/y"], f"{cache}/x/1 {cache}/y/2", "shop/x/1 shop/y/2"),
            (["shop/x", "shop/y"], f"{cache}/y/2", "shop/x shop/y/2"),
            (["shop/x", "shop/x"], f"{cache}/x/1", "shop/x/1"),
            (["shop"], f"{cache}:/run/shop/b {cache}/a:/run/shop/a", "shop/a"),
            (["shop"], f"{cache} {cache}/a/b:/run/shop/a", cache),
            (["shop"], f"{cache}/a:/run/shop/a {cache}/a:/run/shop/b", "shop/a"),
            (["shop"], f"{cache}/a:/run/shop/a {cache}/a/b:/run/shop/b", f"{cache}/a"),
            (["shop"], f"{cache}/a/b:/run/shop/b {cache}/a.x:/run/shop/c {cache}/a:/run/shop/a", f"{cache}/a"))
        text = UNIT.replace("BindPaths=/var/cache/shop/next:/var/www/shop/current/.next/cache\n", "")
        for lines, binds, line in cases:
            old = "".join(f"CacheDirectory={v}\n" for v in lines)
            for key in ROOT.UNIT_BINDS:
                with self.subTest(lines=lines, binds=binds, key=key):
                    unit = text.replace("CacheDirectory=shop/next\n", f"{old}{key}={binds}\n")
                    said = ROOT.unit_problem("shop", unit, 8080)
                    if line.startswith(cache):
                        self.assertEqual(said, f"{key} names {cache}/a/b, a path in {cache}, which is the app's own, and "
                                               f"in {line}, which the unit binds: put the two side by side")
                        continue
                    words = " ".join(dict.fromkeys(" ".join(lines).split()))
                    self.assertTrue(said.endswith(f"write CacheDirectory={line} instead of CacheDirectory={words}"), said)
                    self.assertIsNone(ROOT.unit_problem("shop", unit.replace(old, f"CacheDirectory={line}\n"), 8080))

    def test_a_bind_into_the_release_waits_for_the_first_one(self):
        """unit-new enables the unit before the first release, and a bind makes its target where that is missing: a
        host that starts in between would hold a folder named `current`, and app-release puts its link there."""
        current = "/var/www/shop/current"
        line = f"ConditionPathExists={current}\n"
        wanted = f"BindPaths names {current}/.next/cache: add ConditionPathExists={current} to [Unit], after the " \
                 "last empty Condition line if it has one, so that the app starts only after its first release"
        cases = {"": wanted, "ConditionPathExists=/var/www/shop/shared\n": wanted,
                 line + "ConditionPathExists=\n": wanted,
                 f"ConditionPathExists=!{current}\n": wanted, f"ConditionPathExists=|{current}\n": wanted,
                 f"ConditionPathExists={current}.new\n": wanted, f"AssertPathExists={current}\n": wanted,
                 "ConditionPathExists=\n" + line + "ConditionPathExists=/var/www/shop/shared\n": "taken",
                 # one list holds every condition, and an empty one of any kind ends it (systemd-analyze condition, 255)
                 line + "ConditionPathIsDirectory=\n": wanted, line + "ConditionPathIsDirectory= \t\n": wanted,
                 "ConditionPathIsDirectory=\n" + line: "taken", line + "AssertPathExists=\n": "taken",
                 line + "ConditionPathIsDirectory=/var/www/shop/shared\n": "taken",
                 "ConditionPathIsDirectory=/var/www/shop/shared\n" + line: "taken",
                 line + "ConditionPathIsDirectory=/var/www/shop/shared\nConditionPathIsDirectory=\n": wanted,
                 line + "ConditionPathIsDirectory=\n" + line: "taken",
                 f"ConditionPathIsDirectory={current}\n": "taken",
                 f"ConditionPathExists={current}/server.js\n": "taken"}
        wrong = {text: said for text in cases if (said := self.problem(line, text)) != cases[text]}
        self.assertEqual(wrong, {})
        text = UNIT.replace(line, "")
        for value, said in ((f"/var/cache/shop/next:{current}", "to [Unit]"), (f"{current}/public", "to [Unit]"),
                            (f"{current}/public:/run/shop/public", "taken"),
                            ("/var/cache/shop/next:/run/shop/x", "taken")):
            for key in ROOT.UNIT_BINDS:
                more = text.replace(f"BindPaths=/var/cache/shop/next:{current}/.next/cache", f"{key}={value}")
                self.assertIn(said, ROOT.unit_problem("shop", more, 8080) or "taken", f"{key}={value}")

    def test_binds_of_whole_folders_and_of_the_release_stay_in_a_unit(self):
        for values in (["/var/cache/shop/next:/var/www/shop/current/.next/cache"], ["/var/cache/shop/next"],
                       ["-/var/cache/shop/next:/var/www/shop/current/.next/cache:rbind"], [""],
                       ["/var/lib/shop/x:/run/shop/x:norbind /var/www/shop/shared"],
                       ["/var/cache/shop/next2:/run/shop/A_b-c.9"]):
            with self.subTest(values=values):
                self.assertEqual(self.bind(*values), "taken")
        # a unit that comes again after a release: `current` is a link of root's own
        os.makedirs(self.tmp + "/var/www/shop/releases/one/.next/cache")
        os.symlink("releases/one", self.tmp + "/var/www/shop/current")
        os.makedirs(self.tmp + "/var/cache/shop/next")
        self.assertIn("is installed", self.unit())

    def test_unit_new_refuses_without_the_app_its_bytes_or_a_free_name(self):
        with self.assertRaisesRegex(ROOT.Refused, "blog is no app of this host"):
            self.call("unit-new", "blog", data=UNIT.encode(), sha256=hashlib.sha256(UNIT.encode()).hexdigest())
        with self.assertRaisesRegex(ROOT.Refused, "sha256"):
            self.call("unit-new", "shop", data=UNIT.encode(), sha256="0" * 64)
        self.loaded = {"shop.service"}
        with self.assertRaisesRegex(ROOT.Refused, "^shop.service exists already"):
            self.unit()
        self.loaded = set()
        os.makedirs(self.tmp + "/var/cache/shop/next")
        self.uid = os.getuid() + 1
        with self.assertRaisesRegex(ROOT.Refused, "/var/cache/shop/next of CacheDirectory exists and is not shop-app"):
            self.unit()
        self.uid = os.getuid()
        with patch.object(ROOT, "mode", lambda: "rule-only"), self.assertRaisesRegex(ROOT.Refused, "rule-only"):
            self.unit()

    def test_a_unit_that_systemd_does_not_take_is_taken_back(self):
        self.failing = "enable"
        with self.assertRaisesRegex(ROOT.Failed, "took the unit back"):
            self.unit()
        self.assertFalse(os.path.lexists(self.tmp + "/etc/systemd/system/shop.service"))
        self.assertEqual([a[3:] for a in self.argv if a[0] == "systemctl" and "show" not in a],
                         [["daemon-reload"], ["enable", "shop.service"], ["daemon-reload"]])

    def test_env_new_adds_one_setting_with_the_door_s_value(self):
        said = self.call("env-new", "shop", "SESSION_SECRET", "random", data=b"q83v+/9z==")
        self.assertEqual(said, "SESSION_SECRET is in shop's settings, from 32 random bytes of the door: the app reads "
                               "it when it next starts")
        self.assertNotIn("q83v", said)
        said = self.call("env-new", "shop", "STRIPE_SECRET_KEY", "key", data='sk_a b"c$d\\e`'.encode())
        self.assertIn("the key that the door holds for app:shop:STRIPE_SECRET_KEY", said)
        self.assertEqual(self.get("/var/www/shop/shared/.env"),
                         'SESSION_SECRET=q83v+/9z==\nSTRIPE_SECRET_KEY="sk_a b\\"c\\$d\\\\e\\`"\n')
        self.assertEqual(os.stat(self.tmp + "/var/www/shop/shared/.env").st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(ROOT.Refused, "SESSION_SECRET is in shop's settings already"):
            self.call("env-new", "shop", "SESSION_SECRET", "random", data=b"other")

    def test_env_new_refuses_names_values_and_a_release(self):
        for args in (["shop", "PORT", "random"], ["shop", "NODE_OPTIONS", "key"], ["shop", "LD_PRELOAD", "random"],
                     ["shop", "lower", "random"], ["shop", "KEY", "typed"], ["shop", "KEY"], ["Shop", "KEY", "key"]):
            with self.subTest(args=args), self.assertRaises(ROOT.Refused):
                ROOT.check_args("env-new", args)
        for data in (None, b"", b"two\nlines", b"tab\there", b"\xff\xfe", b"x" * 4097):
            with self.subTest(data=data), self.assertRaisesRegex(ROOT.Refused, "value"):
                self.call("env-new", "shop", "API_KEY", "random", data=data)
        with self.assertRaisesRegex(ROOT.Refused, "blog is no app of this host"):
            self.call("env-new", "blog", "API_KEY", "random", data=b"v")
        os.symlink("releases/one", self.tmp + "/var/www/shop/current")
        with self.assertRaisesRegex(ROOT.Refused, "shop has a release: env-add adds a setting now"):
            self.call("env-new", "shop", "API_KEY", "random", data=b"v")
        self.assertIn("API_KEY is in shop's settings", self.call("env-add", "shop", "API_KEY", "random", data=b"v"))
        for op in ("env-new", "env-add"):
            with self.subTest(op=op), patch.object(ROOT, "mode", lambda: "rule-only"), \
                    self.assertRaisesRegex(ROOT.Refused, "rule-only"):
                self.call(op, "shop", "OTHER_KEY", "random", data=b"v")
        os.chmod(self.tmp + "/var/www/shop/shared/.env", 0o644)
        with self.assertRaisesRegex(ROOT.Refused, "not root's file of mode 0600"):
            self.call("env-add", "shop", "THIRD_KEY", "random", data=b"v")

    # An older app: no record, and one settings file under /var/www/<app>-nonroot that root's service files name. A
    # /var/www/<app> from before that folder can be there too. The file is 0640 and of the app's own user and group, in
    # a folder that this user writes. The tests do not run as root, so self.owners gives a file another owner in each
    # stat. The lease is the kernel's.
    SHARED = "/var/www/shop-api-nonroot/shared"
    OLDER = SHARED + "/.env"
    KEY, SECRET = "WEB_TURNSTILE_SECRET_KEY", b"0x4AAA-example-secret"
    BEFORE = "# the API's own\nNODE_ENV=production\nBILLING_OPS_TOKEN=tok-of-before\nDB_URL='pg://one'"
    AFTER = BEFORE + "\nWEB_TURNSTILE_SECRET_KEY=0x4AAA-example-secret\n"
    UNKNOWN = "shop-api is no app of this host: app-new makes it first"
    LOOK = "The line, or a part of it, can stand at the end of the file: look there before you call env-add again"

    def older(self, app="shop-api", units=("shop-api.service", "shop-api-job@.service"), text=OLDER_UNIT):
        """An older app as its host has it, with these service files; the one with "@" is a template."""
        if not hasattr(self, "owners"):
            self.owners = {}

            def seen(real):
                def look(*args, **kwargs):
                    st = real(*args, **kwargs)
                    own = self.owners.get((st.st_dev, st.st_ino))
                    fields = {name: getattr(st, name) for name in dir(st) if name.startswith("st_")}
                    return types.SimpleNamespace(**dict(fields, st_uid=own[0], st_gid=own[1])) if own else st
                return look

            user, group = (__import__("collections").namedtuple("of", names) for names in ("pw_name pw_uid pw_gid",
                                                                                           "gr_name gr_gid"))
            users = {"root": user("root", os.geteuid(), 5009), "shopapi": user("shopapi", 5001, 5009),
                     "other": user("other", 5003, 5009)}
            groups = {"shopweb": group("shopweb", 5002), "others": group("others", 5004)}
            self.users = users
            self.addCleanup(signal.signal, signal.SIGIO, signal.signal(signal.SIGIO, signal.SIG_DFL) or signal.SIG_DFL)
            for p in (patch.object(os, "fstat", seen(os.fstat)), patch.object(os, "stat", seen(os.stat)),
                      patch.object(os, "lstat", seen(os.lstat)), patch.object(ROOT, "LEASE_WAIT", 0.01),
                      patch.object(ROOT.pwd, "getpwnam", users.__getitem__),
                      patch.object(ROOT.pwd, "getpwuid", {u.pw_uid: u for u in users.values()}.__getitem__),
                      patch.object(ROOT.grp, "getgrnam", groups.__getitem__),
                      patch.object(ROOT.grp, "getgrgid", {g.gr_gid: g for g in groups.values()}.__getitem__)):
                p.start()
                self.addCleanup(p.stop)
        shared = f"/var/www/{app}-nonroot/shared"
        os.makedirs(self.tmp + shared)
        self.put(shared + "/.env", self.BEFORE, 0o640)
        self.own(shared, 5001, 5002)
        self.own(shared + "/.env", 5001, 5002)
        for folder in ("/var/www", os.path.dirname(shared)):
            os.chmod(self.tmp + folder, 0o755)
        for unit in units:
            self.put("/etc/systemd/system/" + unit, text.replace("shop-api", app))

    def own(self, path, uid, gid):
        st = os.lstat(self.tmp + path)
        self.owners[st.st_dev, st.st_ino] = uid, gid

    def fresh(self, *args, **kwargs):
        "The older app from its beginning, for the next case of a table."
        top = self.tmp + "/var/www/shop-api-nonroot"
        if os.path.islink(top):
            os.remove(top)
        for folder in (top, top + ".real"):
            shutil.rmtree(folder, True)
        shutil.rmtree(self.tmp + "/etc/systemd/system")
        os.mkdir(self.tmp + "/etc/systemd/system")
        if os.path.exists(self.tmp + "/etc/second"):
            os.remove(self.tmp + "/etc/second")
        self.owners.clear()                 # a new file can have the inode number of one that went
        self.older(*args, **kwargs)

    def add(self, *args, op="env-add"):
        return self.call(op, *(args or ("shop-api", self.KEY, "key")), data=self.SECRET)

    def whole(self, text=None):
        """The file has these bytes, those of before when none are given, nothing else is in its folder, and SIGIO is as
        it was."""
        with open(self.tmp + self.OLDER, "rb") as f:
            self.assertEqual(f.read().decode(), self.BEFORE if text is None else text)
        self.assertEqual(os.listdir(self.tmp + self.SHARED), [".env"])
        self.assertEqual(signal.getsignal(signal.SIGIO), signal.SIG_DFL)

    def at(self, name, act):
        """While this runs, `act` runs one time, at the entry of the next call of this function of os: what another
        program does in that moment. "lease" is the first look at the lease, "stat" the look at the name in the folder
        that the walk opened, "last" the moment after that look, and "end" the one after the look at the whole path."""
        of, what = (ROOT.fcntl, "fcntl") if name == "lease" else (os, "stat" if name in ("last", "end") else name)
        real, left = getattr(of, what), [act]

        def called(*args, **kwargs):
            now = left and (of is os or args[1] == fcntl.F_GETLEASE) and (
                what != "stat" or (args[0] == self.tmp + self.OLDER if name == "end" else "dir_fd" in kwargs))
            if now and name not in ("last", "end"):
                left.pop()()
            got = real(*args, **kwargs)
            if now and name in ("last", "end"):
                left.pop()()
            return got
        return patch.object(of, what, called)

    def add_and_first(self, change):
        "env-add, with this change by another program between root's open of the file and the lease on it."
        real, left = fcntl.fcntl, [change]

        def lease(fd, what, *arg):
            if left:
                left.pop()()
            return real(fd, what, *arg)
        with patch.object(ROOT.fcntl, "fcntl", lease):
            return self.add()

    def fails(self, why, kept="", add=None):
        """env-add fails with these words, and says that what it wrote is cut off again, or why nothing was cut."""
        with self.assertRaises(ROOT.Failed) as failed:
            (add or self.add)()
        self.assertEqual(str(failed.exception), f"the setting was not added to {self.OLDER}: {why}. " + (
            f"Nothing was cut from the file ({kept}). {self.LOOK}" if kept else
            "What was written is cut off again, and you can call env-add again"))

    @LEASED
    def test_env_add_gives_an_older_app_a_turnstile_secret_and_keeps_owner_group_and_mode(self):
        """The usual case is 0640 of the app's own user and group: the app's own check of its file and its jobs, which
        run as that user, refuse root's 0600. The file stays the same one: root writes the line at its end, one time and
        under the lease, and gives it no other owner, mode or name."""
        self.older()
        path, did = self.tmp + self.OLDER, []
        before, write, fsync = os.lstat(path), os.write, os.fsync

        def leased(fd):
            return (fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK,
                    signal.getsignal(signal.SIGIO) not in (signal.SIG_IGN, signal.SIG_DFL),
                    bool(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_APPEND))
        never = [patch.object(os, name, side_effect=AssertionError(name)) for name in (
            "rename", "replace", "link", "unlink", "remove", "fchown", "chown", "fchmod", "chmod", "ftruncate")]
        with patch.object(os, "write", lambda fd, data: did.append(("write", data, *leased(fd))) or write(fd, data)), \
                patch.object(os, "fsync", lambda fd: did.append(("fsync", *leased(fd))) or fsync(fd)), \
                contextlib.ExitStack() as patches:
            for p in never:
                patches.enter_context(p)
            said = self.add()
        self.assertEqual(said, "WEB_TURNSTILE_SECRET_KEY is in shop-api's settings, from the key that the door holds for "
                               "app:shop-api:WEB_TURNSTILE_SECRET_KEY: the app reads it when it next starts")
        self.whole(self.AFTER)
        self.assertEqual(did, [("write", self.AFTER[len(self.BEFORE):].encode(), True, True, True),
                               ("fsync", True, True, True)])
        after = os.lstat(path)
        for field in ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink"):
            self.assertEqual(getattr(after, field), getattr(before, field), field)
        with open(path, "a"):       # the lease is given back: an open for writing does not wait
            pass
        for mode, uid in ((0o600, 5001), (0o640, os.geteuid()), (0o600, os.geteuid()), (0o750, 5001)):
            with self.subTest(mode=oct(mode), uid=uid):
                self.fresh()
                os.chmod(self.tmp + self.OLDER, mode)
                self.own(self.OLDER, uid, 5002)
                self.add()
                self.whole(self.AFTER)
                st = os.lstat(self.tmp + self.OLDER)
                self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (uid, 5002, mode))

    def test_an_older_app_takes_only_a_turnstile_secret_of_the_owner_s(self):
        self.older()
        os.chmod(self.tmp + self.OLDER, 0o644)      # the name is refused before the file is read
        for name, source in (("BILLING_OPS_TOKEN", "key"), ("OTHER_TOKEN", "key"), ("TURNSTILE_SECRET_KEY", "key"),
                             ("WEB_TURNSTILE_SECRET_KEY_2", "key"), ("WEB_TURNSTILE_SITE_KEY", "key"),
                             (self.KEY, "random"), ("SESSION_SECRET", "random")):
            with self.subTest(name=name, source=source), self.assertRaises(ROOT.Refused) as refused:
                self.add("shop-api", name, source)
            self.assertEqual(str(refused.exception),
                             "shop-api is an older app, which app-new did not make: env-add gives it only a setting "
                             "whose name ends in _TURNSTILE_SECRET_KEY, and only from key, the key that the door "
                             f"holds for app:shop-api:{name}")
        os.chmod(self.tmp + self.OLDER, 0o640)
        for name, source in (("SESSION_SECRET", "random"), (self.KEY, "random"), (self.KEY, "key")):
            with self.subTest(env_new=name, source=source), self.assertRaises(ROOT.Refused) as refused:
                self.add("shop-api", name, source, op="env-new")
            self.assertEqual(str(refused.exception), self.UNKNOWN)
        for data in (None, b"", b"two\nlines", b"\xff\xfe", b"x" * 4097):
            with self.subTest(data=data), self.assertRaisesRegex(ROOT.Refused, "value"):
                self.call("env-add", "shop-api", self.KEY, "key", data=data)
        with patch.object(ROOT, "mode", lambda: "rule-only"), self.assertRaisesRegex(ROOT.Refused, "rule-only"):
            self.add()
        self.whole()

    @LEASED
    def test_an_older_app_s_setting_that_is_there_already_is_refused(self):
        self.older()
        for line in (f"{self.KEY}=old", f"  {self.KEY} = old", f"{self.KEY}=", f"# one\r{self.KEY}=old",
                     f"A=1\r\t{self.KEY}\t=old\rB=2"):     # systemd ends a line at a CR alone too
            with self.subTest(line=line):
                self.put(self.OLDER, self.BEFORE + "\n" + line + "\n", 0o640)
                self.assertEqual(json.loads(self.call("app-check", "shop-api"))["turnstile"], [self.KEY])
                with self.assertRaisesRegex(ROOT.Refused, f"^{self.KEY} is in shop-api's settings already"):
                    self.add()
                self.whole(self.BEFORE + "\n" + line + "\n")
        self.put(self.OLDER, f"# {self.KEY}=old\n", 0o640)
        self.own(self.OLDER, 5001, 5002)
        self.add()
        self.whole(f"# {self.KEY}=old\n{self.KEY}={self.SECRET.decode()}\n")

    @LEASED
    def test_an_app_with_a_record_is_never_led_to_a_nonroot_file(self):
        self.older()
        self.older("shop", units=["shop-old.service"])
        app_new = os.lstat(self.tmp + "/var/www/shop/shared/.env")
        with patch.object(ROOT, "FileLease", side_effect=AssertionError("a lease")), \
                patch.object(ROOT, "older_write", side_effect=AssertionError("a write in place")), \
                open(self.tmp + "/var/www/shop/shared/.env"):       # app-new's app: its own file, any name and source,
            self.add("shop", self.KEY, "key")                       # and a new file by a rename, all as before
            self.add("shop", "SESSION_SECRET", "random")
            now = os.lstat(self.tmp + "/var/www/shop/shared/.env")
        self.assertEqual((now.st_ino != app_new.st_ino, stat.S_IMODE(now.st_mode)), (True, 0o600))
        self.assertEqual(self.get("/var/www/shop/shared/.env"),
                         "".join(f"{name}={self.SECRET.decode()}\n" for name in (self.KEY, "SESSION_SECRET")))
        self.assertEqual(self.get("/var/www/shop-nonroot/shared/.env"), self.BEFORE)
        record = "/etc/ops-root/apps/shop-api.json"
        unread = "/var/www/shop-api/shared/.env cannot be read here: app-new makes it"
        for old_folder in (False, True):            # a /var/www/<app> beside the record changes nothing
            if old_folder:
                os.mkdir(self.tmp + "/var/www/shop-api")
            for why, path, words in (("a record", record, unread), ("a half-written record", record, unread),
                                     ("an empty record", record, unread), ("a link to nothing", record, self.UNKNOWN),
                                     ("a folder", record, self.UNKNOWN),
                                     ("the record of an app that has the -nonroot folder",
                                      "/etc/ops-root/apps/shop-api-nonroot.json", self.UNKNOWN)):
                with self.subTest(why, old_folder=old_folder):
                    if why == "a folder":
                        os.mkdir(self.tmp + path)
                    elif why == "a link to nothing":
                        os.symlink("nowhere", self.tmp + path)
                    else:
                        self.put(path, {"a half-written record": '{"app": "sho', "an empty record": ""}.get(why, "{}"))
                    with self.assertRaises(ROOT.Refused) as refused:
                        self.add()
                    self.assertEqual(str(refused.exception), words)
                    self.assertNotIn("-nonroot", self.call("app-check", "shop-api"))
                    self.whole()
                    (os.rmdir if why == "a folder" else os.remove)(self.tmp + path)
        self.add()
        self.whole(self.AFTER)

    @LEASED
    def test_an_older_app_can_have_a_folder_from_before_its_nonroot_folder(self):
        """The record alone says that app-new made an app. What an older app left in /var/www/<app> does not count,
        and env-add neither reads nor writes it."""
        old = self.tmp + "/var/www/shop-api"

        def folder():
            os.makedirs(old + "/shared")
            self.put("/var/www/shop-api/shared/.env", "OLD=1\n", 0o600)

        def its_unit():                             # a service file from before, which still names the old file
            folder()
            self.put("/etc/systemd/system/shop-api-old.service", OLDER_UNIT.replace("-nonroot", ""))
        for why, make in (("an old folder", folder), ("an old service file too", its_unit),
                          ("an empty folder", lambda: os.mkdir(old)), ("a link", lambda: os.symlink("nowhere", old)),
                          ("a link to the -nonroot folder", lambda: os.symlink("shop-api-nonroot", old)),
                          ("a file", lambda: self.put("/var/www/shop-api", "x"))):
            with self.subTest(why):
                self.older() if not hasattr(self, "owners") else self.fresh()
                make()
                before = json.loads(self.call("app-check", "shop-api"))
                self.assertEqual((before["file"], before["env-add"], before["units"]),
                                 (self.OLDER, "ok", ["shop-api-job@.service", "shop-api.service"]))
                self.add()
                self.whole(self.AFTER)
                if why in ("an old folder", "an old service file too"):
                    self.assertEqual(self.get("/var/www/shop-api/shared/.env"), "OLD=1\n")
                with self.assertRaisesRegex(ROOT.Refused, "only a setting whose name ends in _TURNSTILE_SECRET_KEY"):
                    self.add("shop-api", "BILLING_OPS_TOKEN", "key")
                self.assertRaises(ROOT.Refused, self.add, "shop-api", "API_TURNSTILE_SECRET_KEY", "key", op="env-new")
                self.whole(self.AFTER)
                (shutil.rmtree if os.path.isdir(old) and not os.path.islink(old) else os.remove)(old)
        os.mkdir(old)                               # the folder alone, with no service file that names the -nonroot one
        for unit in os.listdir(self.tmp + "/etc/systemd/system"):
            os.remove(self.tmp + "/etc/systemd/system/" + unit)
        with self.assertRaises(ROOT.Refused) as refused:
            self.add()
        self.assertEqual(str(refused.exception), self.UNKNOWN)

    @LEASED
    def test_an_app_of_app_new_without_its_record_is_not_led_to_an_older_app_of_its_name(self):
        """An older "blog" whose service file has another name does not stop app-new: it makes a new "blog" beside it.
        When app-new is killed before it writes the record, or the record is lost, the new app's own user keeps env-add
        out of the older app's file."""
        class Killed(BaseException):
            "What app-new cannot catch, so that it takes nothing back."
        self.older("blog", units=["blog-old.service"])
        env, run = "/var/www/blog-nonroot/shared/.env", ROOT.run

        def useradd(argv, *args, **kwargs):
            if argv[0] == "useradd":
                self.users[argv[-1]] = self.users["other"]
            return run(argv, *args, **kwargs)
        for why, step in (("killed after its first user", "checked"), ("killed after its first folder", "own_root"),
                          ("killed before the record", "replace"), ("a lost record", "")):
            with self.subTest(why):
                with patch.object(ROOT, "run", useradd):
                    if step:
                        with patch.object(ROOT, step, side_effect=Killed), self.assertRaises(Killed):
                            self.call("app-new", "blog", "8090", "/health")
                    else:
                        self.call("app-new", "blog", "8090", "/health")
                        os.remove(self.tmp + "/etc/ops-root/apps/blog.json")
                self.assertIn("blog-app", self.users)
                with self.assertRaises(ROOT.Refused) as refused:
                    self.add("blog", self.KEY, "key")
                self.assertEqual(str(refused.exception), "blog is no app of this host: app-new makes it first")
                self.assertNotIn("-nonroot", self.call("app-check", "blog"))
                self.assertEqual(self.get(env), self.BEFORE)
            for user in ("blog-app", "blog-deploy"):
                self.users.pop(user, None)
            shutil.rmtree(self.tmp + "/var/www/blog", ignore_errors=True)
            self.put(env, self.BEFORE, 0o640)
            self.own(env, 5001, 5002)
        self.add("blog", self.KEY, "key")           # with no new "blog" on the host, the older one takes its secret
        self.assertEqual(self.get(env), self.AFTER)

    @LEASED
    def test_an_app_of_app_new_that_lost_its_record_reaches_no_file(self):
        """Its service names /var/www/<app>/shared/.env, which is no older app's file. When its own name ends in
        -nonroot, that file is root's alone and not of its service's group, so the app before the "-nonroot" does not
        reach it either."""
        self.older()
        made = OLDER_UNIT.replace("shop-api-nonroot", "shop").replace("shopapi", "other").replace("shopweb", "others")
        self.put("/etc/systemd/system/shop.service", made)
        record = self.tmp + "/etc/ops-root/apps/shop.json"
        self.add("shop", "SESSION_SECRET", "random")
        kept = self.get("/var/www/shop/shared/.env")
        os.remove(record)
        for nonroot in (False, True):               # and with a -nonroot folder that no service file names
            if nonroot:
                self.older("shop", units=[])
            with self.subTest(nonroot=nonroot), self.assertRaises(ROOT.Refused) as refused:
                self.add("shop", self.KEY, "key")
            self.assertEqual(str(refused.exception), "shop is no app of this host: app-new makes it first")
            self.assertEqual(self.get("/var/www/shop/shared/.env"), kept)
        self.assertEqual(self.get("/var/www/shop-nonroot/shared/.env"), self.BEFORE)
        self.older("blog", units=["blog-nonroot.service"])      # app-new made "blog-nonroot", and its record is lost
        blog = "/var/www/blog-nonroot/shared/.env"
        os.chmod(self.tmp + blog, 0o600)
        self.own(blog, os.geteuid(), os.getegid())
        for old_folder in (False, True):
            if old_folder:
                os.mkdir(self.tmp + "/var/www/blog")
            with self.subTest(old_folder=old_folder), \
                    self.assertRaisesRegex(ROOT.Refused, f"^{blog} is not of the user, or root, and the group that "):
                self.add("blog", self.KEY, "key")
        self.assertEqual(self.get(blog), self.BEFORE)
        self.whole()

    @LEASED
    def test_the_name_of_one_older_app_never_reaches_the_file_of_another(self):
        self.older()
        self.older("blog-api", units=["blog-api.service"])
        blog = "/var/www/blog-api-nonroot/shared/.env"
        self.add("blog-api", self.KEY, "key")
        self.assertEqual(self.get(blog), self.AFTER)
        self.whole()
        os.remove(self.tmp + "/etc/systemd/system/blog-api.service")        # now only shop-api's file is named
        with self.assertRaisesRegex(ROOT.Refused, "^blog-api is no app of this host: app-new makes it first$"):
            self.add("blog-api", "API_TURNSTILE_SECRET_KEY", "key")
        for name in ("shop", "shop-ap", "shop-api-nonroot", "api"):
            with self.subTest(name=name):
                self.call("env-add", name, "API_TURNSTILE_SECRET_KEY", "key", data=b"v") if name == "shop" else \
                    self.assertRaisesRegex(ROOT.Refused, f"^{name} is no app of this host", self.add, name, self.KEY,
                                           "key")
        for name in ("../shop-api", "shop-api/", "Shop-api", "/var/www/shop-api", ""):
            with self.subTest(name=name), self.assertRaisesRegex(ROOT.Refused, "an app's name starts with a letter"):
                self.add(name, self.KEY, "key")
        self.assertEqual(self.get(blog), self.AFTER)
        self.whole()

    @LEASED
    def test_only_root_s_service_file_that_names_exactly_this_file_makes_an_older_app(self):
        line = "EnvironmentFile=-/var/www/shop-api-nonroot/shared/.env"
        folder, unit = self.tmp + "/etc/systemd/system", "shop-api.service"
        texts = {
            "another file": line.replace(".env", ".env.old"),
            "a way around": line.replace("shared/", "shared/../shared/"),
            "a pattern": line.replace(".env", ".e*"), "a comment": "#" + line, "another setting": line.replace(
                "EnvironmentFile", "ReadOnlyPaths"),
            "a list that a later line empties": line + "\nEnvironmentFile=",
            "another section": "[X-Other]\n" + line + "\n[Service]",
            "a part of the line before it": "Environment=A=1 \\\n" + line,
            "a part of it, after two backslashes that are one": "Environment=A=1\\\\\\\n" + line,
            "a list that a line after a CR alone empties": line + "\nEnvironment=A=1\rEnvironmentFile=",
            "a part of it, after an LF and a CR that are one end": "Environment=A=1 \\\n\r" + line}
        for blank in ("\u00a0", "\u2003", "\v", "\x1f"):       # str.strip() takes these away, and systemd keeps them
            texts.update({f"{blank!r} after the file": line + blank,
                          f"{blank!r} before it": line.replace("=", "=" + blank),
                          f"{blank!r} after the word": line.replace("=", blank + "="),
                          f"{blank!r} before the line": blank + line,
                          f"{blank!r} after the section": f"[Service]{blank}\n{line}\n[Service]"})
        self.older()
        for why, new in texts.items():
            with self.subTest(why):
                self.fresh(units=[unit], text=OLDER_UNIT.replace(line, new))
                self.assertRaisesRegex(ROOT.Refused, f"^{self.UNKNOWN}$", self.add)
                self.whole()

        def link():
            os.rename(f"{folder}/{unit}", self.tmp + "/etc/shop-api.service")
            os.symlink(self.tmp + "/etc/shop-api.service", f"{folder}/{unit}")
        for why, change in {
                "no unit": lambda: os.remove(f"{folder}/{unit}"),
                "its group writes the unit": lambda: os.chmod(f"{folder}/{unit}", 0o664),
                "all write the unit": lambda: os.chmod(f"{folder}/{unit}", 0o646),
                "the unit is another user's": lambda: self.own("/etc/systemd/system/" + unit, 5001, 5002),
                "a link": link,
                "a drop-in alone": lambda: (os.mkdir(f"{folder}/{unit}.d"),
                                            os.rename(f"{folder}/{unit}", f"{folder}/{unit}.d/one.conf")),
                "a copy that systemd does not read": lambda: os.rename(f"{folder}/{unit}", f"{folder}/{unit}.bak"),
        }.items():
            with self.subTest(why):
                self.fresh(units=[unit])
                change()
                self.assertRaisesRegex(ROOT.Refused, f"^{self.UNKNOWN}$", self.add)
                self.assertNotIn("-nonroot", self.call("app-check", "shop-api"))
                self.whole()
        for why, units, text in (
                ("a template alone", ["shop-api-job@.service"], OLDER_UNIT),
                ("no leading -", [unit], OLDER_UNIT.replace("=-/", "=/")),
                ("a second file beside it", [unit], OLDER_UNIT.replace(line, line + "\nEnvironmentFile=/etc/one")),
                ("a line that goes on", [unit], OLDER_UNIT.replace("=-/", "= \\\n# more\n  -/")),
                ("lines that end in CR and LF", [unit],
                 OLDER_UNIT.replace("=-/", "= \\\n -/").replace("\n", "\r\n")),
                ("a line after a comment and a CR alone", [unit], OLDER_UNIT.replace(line, "# one\r" + line)),
                ("a comment that a blank of another kind does not begin", [unit],
                 OLDER_UNIT.replace(line, "\u00a0# no comment \\\n\n" + line)),
                ("a line before it that ends in two backslashes", [unit],
                 OLDER_UNIT.replace(line, "Environment=A=1\\\\\n" + line)),
                ("a line before it that ends in a backslash and a space", [unit],
                 OLDER_UNIT.replace(line, "Environment=A=1\\ \n" + line))):
            with self.subTest(why):
                self.fresh(units=units, text=text)
                self.add()
                self.whole(self.AFTER)

    @LEASED
    def test_the_units_of_an_older_app_agree_on_its_user_and_group(self):
        self.older()
        extra = "/etc/systemd/system/shop-api-more@.service"
        for why, old, new, words in (
                ("another user", "User=shopapi", "User=other", "do not run as one user and group"),
                ("another group", "Group=shopweb", "Group=others", "do not run as one user and group"),
                ("no user", "User=shopapi\n", "", "do not run as one user and group"),
                ("no group", "Group=shopweb\n", "", "do not run as one user and group"),
                ("a user that is not here", "User=shopapi", "User=gone", "a user or a group that this host does not"),
                ("a user with a blank that systemd keeps", "User=shopapi", "User=shopapi\u00a0",
                 "a user or a group that this host does not"),
                ("a group that is not here", "Group=shopweb", "Group=gone", "a user or a group that this host does")):
            with self.subTest(why):
                self.put(extra, OLDER_UNIT.replace(old, new))
                with self.assertRaisesRegex(ROOT.Refused, words):
                    self.add()
                self.assertRegex(json.loads(self.call("app-check", "shop-api"))["env-add"], words)
                self.whole()
        self.put(extra, OLDER_UNIT.replace("Type=simple", "User=other\nUser="))      # the last line of a name wins
        self.add()
        self.whole(self.AFTER)

    @LEASED
    def test_env_add_and_app_check_refuse_an_older_app_s_file_that_others_can_reach(self):
        """One table for both: app-check gives, before any key is saved, the reason that env-add would give."""
        self.older()
        shared, env, top = self.tmp + self.SHARED, self.tmp + self.OLDER, "/var/www/shop-api-nonroot"

        def link(path):
            os.rename(path, path + ".real")
            os.symlink(path + ".real", path)

        def fifo():
            os.remove(env)
            os.mkfifo(env, 0o640)
            self.own(self.OLDER, 5001, 5002)

        def folder():
            os.remove(env)
            os.mkdir(env, 0o750)
            self.own(self.OLDER, 5001, 5002)

        def text(data):
            with open(env, "wb") as f:
                f.write(data)

        def all_apps(uid, gid, mode):
            os.chmod(self.tmp + "/var/www", mode)
            self.own("/var/www", uid, gid)

        def there():
            data = None
            if os.path.isfile(env):
                with open(env, "rb") as f:
                    data = f.read()
            return sorted(os.listdir(shared)), data
        rights, no_link = "others have a right on it, or its group writes it", "does not open with no link followed"
        owner, last = "is not of the user, or root, and the group that shop-api-job@.service", "ends in an open quote"
        above, comment = "/var/www is not a folder that only root writes", "has a comment that ends in a backslash"
        cases = [(f"mode {mode:o}", lambda mode=mode: os.chmod(env, mode), rights)
                 for mode in (0o644, 0o604, 0o642, 0o641, 0o660, 0o620, 0o666, 0o4640)]
        cases += [
            ("a link", lambda: link(env), no_link), ("its folder is a link", lambda: link(shared), no_link),
            ("the app's folder is a link", lambda: link(self.tmp + top), no_link),
            ("no file", lambda: os.remove(env), no_link),
            ("a pipe", fifo, "is not a regular file"), ("a folder", folder, "is not a regular file"),
            ("a hard link", lambda: os.link(env, self.tmp + "/etc/second"), "a hard link"),
            ("another owner", lambda: self.own(self.OLDER, 5003, 5002), owner),
            ("another group", lambda: self.own(self.OLDER, 5001, 5004), owner),
            ("root's file of another group", lambda: self.own(self.OLDER, os.geteuid(), 5004), owner),
            ("the app's folder is its user's", lambda: self.own(top, 5001, 5002), "a folder that only root writes"),
            ("a group writes the app's folder", lambda: os.chmod(self.tmp + top, 0o775), "that only root writes"),
            ("all write the app's folder", lambda: os.chmod(self.tmp + top, 0o757), "that only root writes"),
            ("the folder of all apps is its user's", lambda: all_apps(5001, os.getegid(), 0o755), above),
            ("another group writes the folder of all apps", lambda: all_apps(os.geteuid(), 5002, 0o775), above),
            ("all write the folder of all apps", lambda: all_apps(os.geteuid(), os.getegid(), 0o757), above),
            ("too large", lambda: text(b"A=" + b"x" * ROOT.OLDER_MAX), "is larger than 256 KiB"),
            ("no text", lambda: text(b"A=\xff\xfe\n"), "is not UTF-8 text"),
            ("a zero byte", lambda: text(b"A=1\0\n"), "is not UTF-8 text"),
            ("a comment that older systemd reads on, over an open quote", lambda: text(b'# old \\\nA="x\n'), comment),
            ("a comment that older systemd reads on, over a setting", lambda: text(b"; old \\\nB=2\n"), comment),
            ("a comment that older systemd reads on, at the end", lambda: text(b"B=2\n# old \\\n"), comment),
            ("an open quote", lambda: text(b"A='one\nB=2\n"), last),
            ("an open double quote", lambda: text(b'A="one\\"\n'), last),
            ("a line that goes on", lambda: text(b"A=one\\\n"), last),
            ("a line that goes on after two backslashes", lambda: text(b"A=one\\\\\\\n"), last)]
        for why, change, words in cases:
            with self.subTest(why):
                self.fresh()
                self.assertEqual(json.loads(self.call("app-check", "shop-api"))["env-add"], "ok")
                change()
                before = there()
                with self.assertRaises(ROOT.Refused) as refused:
                    self.add()
                self.assertIn(words, str(refused.exception))
                self.assertEqual(json.loads(self.call("app-check", "shop-api"))["env-add"], str(refused.exception))
                self.assertEqual(there(), before)
                if os.path.islink(self.tmp + top):
                    os.remove(self.tmp + top)
                    shutil.rmtree(self.tmp + top + ".real")
        self.fresh()
        for text_there in ("", "A=1", "A='one'\n", 'A="a\\"b"\n', "A='one\\'\n", "# don't\n", "A=it's\n", "A=a\\\\\n",
                           "# two \\\\\nB=2\n", "# a blank \\ \nB=2\n", "# one \\\n# two\nB=2\n"):
            with self.subTest(taken=text_there):
                self.fresh()
                self.put(self.OLDER, text_there, 0o640)
                self.add()
                start = text_there + ("\n" if text_there and text_there[-1] != "\n" else "")
                self.whole(f"{start}{self.KEY}={self.SECRET.decode()}\n")

    @LEASED
    def test_a_settings_file_in_etc_is_none_that_env_add_knows(self):
        self.older(units=[])
        os.mkdir(self.tmp + "/etc/shop-api")
        self.put("/etc/shop-api/app.env", self.BEFORE, 0o640)
        self.put("/etc/systemd/system/shop-api.service",
                 OLDER_UNIT.replace("-/var/www/shop-api-nonroot/shared/.env", "/etc/shop-api/app.env"))
        self.assertRaisesRegex(ROOT.Refused, f"^{self.UNKNOWN}$", self.add)
        self.assertNotIn("app.env", self.call("app-check", "shop-api"))
        self.assertEqual(self.get("/etc/shop-api/app.env"), self.BEFORE)
        self.whole()

    def key_file(self, path):
        "A file of root's with one key, and the words of a call that gives the key a new value there."
        os.makedirs(os.path.dirname(self.tmp + path), exist_ok=True)
        self.put(path, self.BEFORE, 0o600)
        return "place", path, "BILLING_OPS_TOKEN", hashlib.sha256(b"tok-of-before").hexdigest()

    def test_place_goes_through_no_folder_that_a_box_writes(self):
        """A link there, as the file's own name or as a folder above it, also behind another link: root would put a copy
        of the file where the box reads it, or a program could change the link while root works."""
        self.older()
        (_, there, name, old), spare = self.key_file("/etc/vector/b2.env"), ROOT.BACKUPS
        for made, asked in (({f"{spare}/x": there}, f"{spare}/x"),
                            ({f"{spare}/d": "/etc/vector"}, f"{spare}/d/b2.env"),
                            ({"/srv/shop": f"{spare}/d", f"{spare}/d": "/etc/vector"}, "/srv/shop/b2.env"),
                            ({"/srv/shop": f"..{spare}/up", f"{spare}/up": "../../../etc"}, "/srv/shop/vector/b2.env"),
                            ({}, f"{spare}/x"), ({}, "/etc/ufw/x.rules"), ({}, "/var/log/nginx/x")):
            with self.subTest(asked=asked, made=made):
                for folder in (spare, "/srv"):
                    shutil.rmtree(self.tmp + folder, True)
                    os.makedirs(self.tmp + folder)
                for link, to in made.items():
                    os.symlink(self.tmp + to if to.startswith("/") else to, self.tmp + link)
                if made:
                    self.assertTrue(os.path.samefile(self.tmp + asked, self.tmp + there))
                self.assertRaisesRegex(ROOT.Refused, "goes through a folder that exec writes: no key is placed there",
                                       self.call, "place", asked, name, old, data=b"tok-new")
                self.assertEqual(sorted(os.listdir(self.tmp + spare)),
                                 sorted(os.path.basename(link) for link in made if link.startswith(spare)))
                self.assertEqual(self.get(there), self.BEFORE)

    def test_place_goes_only_through_folders_that_root_alone_writes(self):
        """The file's folder and each one above it, by its own name and behind a link, as env-add asks it of an older
        app's own folder. The file itself can be another user's."""
        self.older()
        there, folders = "/srv/shop/shared/b2.env", ("/", "/srv", "/srv/shop", "/srv/shop/shared")
        _, _, name, old = self.key_file(there)
        os.symlink(self.tmp + "/srv/shop", self.tmp + "/srv/own")
        given = []

        def gives(_, uid, gid):
            given.append((uid, gid))
        with patch.object(os, "fchown", gives), patch.object(os, "chown", gives):
            for folder in folders:
                os.chmod(self.tmp + folder, 0o755)
            for folder, (uid, mode), asked in itertools.product(
                    folders, ((5001, 0o755), (os.geteuid(), 0o775), (os.geteuid(), 0o757), (os.geteuid(), 0o1777)),
                    (there, "/srv/own/shared/b2.env", "/srv/own.env")):
                with self.subTest(folder=folder, uid=uid, mode=oct(mode), asked=asked), patch.dict(self.owners):
                    given.clear()
                    self.put(there, self.BEFORE, 0o600)
                    self.own(there, 5001, 5002)
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(self.tmp + "/srv/own.env")
                    os.symlink(self.tmp + there, self.tmp + "/srv/own.env")
                    os.chmod(self.tmp + folder, mode)
                    self.own(folder, uid, 5002)
                    try:
                        self.assertRaisesRegex(ROOT.Refused, f"^{folder} on the way to {asked} is not a folder that "
                                               "only root writes: no key is placed there$",
                                               self.call, "place", asked, name, old, data=b"tok-new")
                    finally:
                        os.chmod(self.tmp + folder, 0o755)
                    self.assertEqual((self.get(there), os.listdir(self.tmp + "/srv/shop/shared"), given),
                                     (self.BEFORE, ["b2.env"], []))
            given.clear()
            self.put(there, self.BEFORE, 0o600)
            self.own(there, 5001, 5002)
            for link, to in (("loop", "loop"), ("slash", "shop/shared/b2.env/"),
                             ("behind", "shop/shared/b2.env/../b2.env")):
                os.symlink(to, f"{self.tmp}/srv/{link}")
            for asked, said in (("/srv/loop/b2.env", "goes through a folder that exec writes"),
                                ("/srv/slash", "cannot be read here"), ("/srv/behind", "cannot be read here"),
                                ("/srv/none/b2.env", "cannot be read here"), (there + ".old", "cannot be read here")):
                with self.subTest(asked):
                    self.assertRaisesRegex(ROOT.Refused, said, self.call, "place", asked, name, old, data=b"tok-new")
                    self.assertEqual((self.get(there), given), (self.BEFORE, []))
            self.call("place", "/srv/own/shared/b2.env", name, old, data=b"tok-new")
        self.assertEqual((self.get(there), given), (self.BEFORE.replace("tok-of-before", "tok-new"), [(5001, 5002)]))

    def test_place_works_on_the_path_that_it_looked_at(self):
        """Each step takes the path that the look at the way gave, with no link in it: a link is read once. So a file
        that is a link stays one, and the file behind it has the new value."""
        self.older()
        there, other, rest = "/srv/shop/shared/b2.env", "/srv/other/b2.env", "OF_THE_OTHER=1\n" + self.BEFORE
        _, _, name, old = self.key_file(there)
        self.key_file(other)
        self.put(other, rest, 0o644)
        os.symlink("other", self.tmp + "/srv/own")
        os.symlink("shop/shared/b2.env", self.tmp + "/srv/own.env")
        real = os.readlink
        with patch.object(os, "readlink", lambda path, **more: "shop/shared" if path == self.tmp + "/srv/own"
                          else real(path, **more)):
            for asked in ("/srv/own/b2.env", "/srv/own.env"):
                with self.subTest(asked):
                    self.put(there, self.BEFORE, 0o640)
                    self.assertEqual(self.call("place", asked, name, old, data=b"tok-new"),
                                     f"{name} in {asked} has its new value")
                    self.assertEqual([(self.get(p), os.stat(self.tmp + p).st_mode & 0o7777) for p in (there, other)],
                                     [(self.BEFORE.replace("tok-of-before", "tok-new"), 0o640), (rest, 0o644)])
        self.assertTrue(os.path.islink(self.tmp + "/srv/own.env"))
        self.assertEqual([os.listdir(self.tmp + os.path.dirname(p)) for p in (there, other)], [["b2.env"]] * 2)

    def test_place_works_in_the_folder_that_it_opened(self):
        """The folder opens by its own name with no link followed, and the file is read, made and put in its place
        there, by descriptors. Another folder that has the name by then gets nothing."""
        self.older()
        for step, refused in (("_open_dir_nofollow", True), ("look_writes", False)):
            there, away, other = (f"/srv/{step}/{name}" for name in ("shared", "away", "other"))
            real, words = getattr(ROOT, step), self.key_file(there + "/b2.env")
            os.makedirs(self.tmp + other)

            def turned(*args):
                os.rename(self.tmp + there, self.tmp + away)
                os.symlink("other", self.tmp + there)
                return real(*args)
            with self.subTest(step), patch.object(ROOT, step, turned):
                if refused:
                    self.assertRaisesRegex(ROOT.Refused, "cannot be read here", self.call, *words, data=b"tok-new")
                else:
                    self.assertIn("has its new value", self.call(*words, data=b"tok-new"))
                self.assertEqual(self.get(away + "/b2.env"),
                                 self.BEFORE if refused else self.BEFORE.replace("tok-of-before", "tok-new"))
                self.assertEqual([os.listdir(self.tmp + p) for p in (away, other)], [["b2.env"], []])

    def test_place_asks_what_is_protected_when_its_turn_comes(self):
        "One write at a time runs on a host: the file's name can lead elsewhere after the wait."
        self.older()
        there, kept = "/srv/shop/b2.env", "/etc/ssh/b2.env"
        words = self.key_file(there)
        self.key_file(kept)
        real = ROOT.lock_file

        def turned(*args):
            os.remove(self.tmp + there)
            os.symlink(self.tmp + kept, self.tmp + there)
            return real(*args)
        with patch.object(ROOT, "lock_file", turned):
            self.assertRaisesRegex(ROOT.Refused, f"^{there} leads to a protected file: no key is placed there$",
                                   self.call, *words, data=b"tok-new")
        self.assertEqual((self.get(kept), os.listdir(self.tmp + "/etc/ssh")), (self.BEFORE, ["b2.env"]))

    def test_place_refuses_a_pipe_and_does_not_wait_for_it(self):
        self.older()
        words = self.key_file("/srv/shop/b2.env")
        os.remove(self.tmp + "/srv/shop/b2.env")
        os.mkfifo(self.tmp + "/srv/shop/b2.env")

        def late(*_):
            raise AssertionError("root waits for the pipe")
        self.addCleanup(signal.signal, signal.SIGALRM, signal.signal(signal.SIGALRM, late))
        self.addCleanup(signal.alarm, 0)
        signal.alarm(20)
        self.assertRaisesRegex(ROOT.Refused, "is no plain file", self.call, *words, data=b"tok-new")

    def test_place_writes_where_keys_stand_today(self):
        "Also through a link that no box can make. A refusal of log-ship's own file would end each new host's log sync."
        self.older()
        os.makedirs(self.tmp + "/srv", exist_ok=True)
        os.symlink(self.tmp + "/etc/vector", self.tmp + "/srv/own")
        for path in (ROOT.LOG_SHIP_ENV, "/etc/credstore/ops-log-ship.env", "/etc/default/vector", "/etc/vector/b2.env",
                     "/etc/devops-backup/b2-creds.env", "/etc/log-store/reader.env", "/srv/own/b2.env"):
            with self.subTest(path):
                self.assertEqual(self.call(*self.key_file(path), data=b"tok-new"),
                                 f"BILLING_OPS_TOKEN in {path} has its new value")
                self.assertEqual(self.get(path), self.BEFORE.replace("tok-of-before", "tok-new"))
        self.assertTrue(os.path.islink(self.tmp + "/srv/own"))

    @LEASED
    def test_the_folder_of_all_apps_that_root_s_own_group_writes_is_taken(self):
        """A host can have /var/www as 0775 root:root. The app's own folder stays strict."""
        for mode, group in ((0o775, os.getegid()), (0o755, 5002)):
            with self.subTest(mode=oct(mode), group=group):
                (self.fresh if hasattr(self, "owners") else self.older)()
                os.chmod(self.tmp + "/var/www", mode)
                self.own("/var/www", os.geteuid(), group)
                self.assertEqual(json.loads(self.call("app-check", "shop-api"))["env-add"], "ok")
                self.add()
                self.whole(self.AFTER)
        self.fresh()
        os.chmod(self.tmp + "/var/www/shop-api-nonroot", 0o775)
        self.own("/var/www/shop-api-nonroot", os.geteuid(), os.getegid())
        self.assertRaisesRegex(ROOT.Refused, "^/var/www/shop-api-nonroot is not a folder that only root", self.add)
        self.whole()

    @LEASED
    def test_a_disk_error_while_an_older_app_s_file_is_read_is_a_plain_refusal(self):
        self.older()
        real = open

        class Broken(io.FileIO):
            def read(self, *_):
                raise OSError(errno.EIO, "Input/output error")
        with patch.object(ROOT, "open", lambda file, *args, **kwargs: (
                Broken if isinstance(file, int) else real)(file, *args, **kwargs), create=True):
            with self.assertRaises(ROOT.Refused) as refused:
                self.add()
            got = json.loads(self.call("app-check", "shop-api"))
        words = f"{self.OLDER} cannot be read: Input/output error"
        self.assertEqual((str(refused.exception), got["env-add"], "turnstile" in got), (words, words, False))
        self.whole()

    @LEASED
    def test_an_older_app_s_file_with_an_access_list_is_refused_and_keeps_it(self):
        """A real list of the kernel: a third user may read the file, and the mode does not show it."""
        self.older()
        path, name = self.tmp + self.OLDER, "system.posix_acl_access"
        nobody, entries = 2 ** 32 - 1, ((1, 6, None), (2, 4, 5003), (4, 4, None), (16, 4, None), (32, 0, None))
        rights = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, may, nobody if who is None else who)
                                                 for tag, may, who in entries)
        try:
            os.setxattr(path, name, rights)
        except OSError as e:
            if os.environ.get("CI"):
                self.fail(f"needs a file system with POSIX ACL in CI: {e}")
            self.skipTest(f"no POSIX ACL here: {e}")
        words = f"{self.OLDER} has an access list beside its mode: others can have a right on it"
        with self.assertRaises(ROOT.Refused) as refused:
            self.add()
        got = json.loads(self.call("app-check", "shop-api"))
        self.assertEqual((str(refused.exception), got["env-add"], got["mode"]), (words, words, "640"))
        self.assertEqual(os.getxattr(path, name), rights)
        self.whole()
        os.removexattr(path, name)
        # The same for the folder of all apps: its mode says "root's group writes", and the list means another user.
        rights = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, may, nobody if who is None else who)
                                                 for tag, may, who in ((1, 7, None), (2, 7, 5003), (4, 5, None),
                                                                       (16, 7, None), (32, 5, None)))
        os.setxattr(self.tmp + "/var/www", name, rights)
        self.own("/var/www", os.geteuid(), os.getegid())
        self.assertEqual(os.stat(self.tmp + "/var/www").st_mode & 0o777, 0o775)
        self.assertRaisesRegex(ROOT.Refused, "^/var/www is not a folder that only root writes$", self.add)
        self.whole()
        os.removexattr(self.tmp + "/var/www", name)
        self.add()
        self.whole(self.AFTER)

    @LEASED
    def test_the_size_of_an_older_app_s_file_counts_with_the_new_line(self):
        self.older()
        line = f"{self.KEY}={self.SECRET.decode()}\n"
        full = "A=" + "x" * (ROOT.OLDER_MAX - len(line) - 3) + "\n"
        self.put(self.OLDER, "B" + full, 0o640)
        self.own(self.OLDER, 5001, 5002)
        self.assertRaisesRegex(ROOT.Refused, f"^{self.OLDER} would be larger than 256 KiB$", self.add)
        self.whole("B" + full)
        self.put(self.OLDER, full, 0o640)
        self.own(self.OLDER, 5001, 5002)
        self.add()
        self.whole(full + line)
        self.assertEqual(json.loads(self.call("app-check", "shop-api"))["env-add"], "ok")

    @LEASED
    def test_env_add_writes_nothing_while_another_program_has_the_older_app_s_file_open(self):
        """The kernel gives no lease then: a few short tries, and then a refusal. No write goes without the lease."""
        self.older()
        env, waits = self.tmp + self.OLDER, []
        with patch.object(ROOT.time, "sleep", waits.append), \
                patch.object(os, "write", side_effect=AssertionError("a write without the lease")):
            for why, flags in (("it reads", os.O_RDONLY), ("it writes", os.O_WRONLY), ("both", os.O_RDWR)):
                with self.subTest(why):
                    fd = os.open(env, flags)
                    try:
                        with self.assertRaisesRegex(ROOT.Refused, f"^{self.OLDER} was not changed: another program has "
                                                                  f"it open. Call env-add again$"):
                            self.add()
                    finally:
                        os.close(fd)
                    self.assertEqual(waits, [ROOT.LEASE_WAIT] * (ROOT.LEASE_TRIES - 1))
                    self.whole()
                    waits.clear()
            real = fcntl.fcntl

            def none(fd, what, *arg):
                if what == fcntl.F_SETLEASE:
                    raise OSError(errno.EINVAL, "Invalid argument")
                return real(fd, what, *arg)
            with patch.object(ROOT.fcntl, "fcntl", none), \
                    self.assertRaisesRegex(ROOT.Refused, "was not changed: the kernel gives no lease on it"):
                self.add()
            self.assertEqual(waits, [])
            self.whole()
        fd = os.open(env, os.O_WRONLY | os.O_APPEND)

        def ends(seconds):              # it saves and closes the file between two tries: env-add reads what it saved
            waits.append(seconds)
            if len(waits) == 2:
                os.write(fd, b"\nMORE=1\n")
                os.close(fd)
        with patch.object(ROOT.time, "sleep", ends):
            self.add()
        self.assertEqual(len(waits), 2)
        self.whole(self.BEFORE + "\nMORE=1\n" + self.AFTER[len(self.BEFORE) + 1:])

    @LEASED
    def test_a_program_that_opens_an_older_app_s_file_during_the_write_waits_for_its_end(self):
        """Another process opens the file at each moment under the lease. The kernel tells the holder with SIGIO, which
        would end this process, and the other one waits. One that reads gets the whole new file. One that writes can
        have read the file before: it saves what it has as soon as the lease is given back, so env-add takes its line
        back and says that the setting was not added, and what the other one saves stays whole."""
        self.older()
        env = self.tmp + self.OLDER
        reads = "import sys\nwith open(sys.argv[1]) as f:\n    sys.stdout.write(f.read())\n"
        saves = "import sys\nwith open(sys.argv[1], 'w') as f:\n    f.write('OLD=1\\n')\n"
        more = "import sys\nwith open(sys.argv[1], 'a+') as f:\n    f.seek(0)\n    sys.stdout.write(f.read())\n" \
               "    f.write('MORE=1\\n')\n"
        full, begun = "No space left on device", "another program began to write it"
        cases = ((reads, None, self.AFTER, self.AFTER), (reads, full, self.BEFORE, self.BEFORE),
                 (saves, begun, "", "OLD=1\n"), (saves, full, "", "OLD=1\n"),
                 (more, begun, self.BEFORE, self.BEFORE + "MORE=1\n"),
                 (more, full, self.BEFORE, self.BEFORE + "MORE=1\n"))
        late = [(code, full if why == full else "another program began to open it", *(
            (self.BEFORE, self.BEFORE) if code == reads else (got, left))) for code, why, got, left in cases]
        for moment in ("write", "fsync", "pread", "stat", "last", "end"):   # after the look at the lease a flag tells
            for code, fails, got, left in late if moment in ("stat", "last", "end") else cases:
                with self.subTest(moment=moment, program=code, fails=fails):
                    self.fresh()
                    program, held, real = [], [], fcntl.fcntl

                    def lease(fd, what, *arg):
                        held.append(fd)
                        return real(fd, what, *arg)

                    def opens():
                        program.append(subprocess.Popen([sys.executable, "-I", "-c", code, env], text=True,
                                                        stdout=subprocess.PIPE))
                        self.addCleanup(program[0].stdout.close)
                        end = time.monotonic() + 60
                        while real(held[-1], fcntl.F_GETLEASE) == fcntl.F_WRLCK and time.monotonic() < end:
                            time.sleep(0.01)            # until its open waits for the lease
                        self.assertEqual((real(held[-1], fcntl.F_GETLEASE), program[0].poll()),
                                         (fcntl.F_RDLCK if code == reads else fcntl.F_UNLCK, None))
                        if fails == full:
                            raise OSError(errno.ENOSPC, full)
                    with patch.object(ROOT.fcntl, "fcntl", lease), self.at(moment, opens):
                        self.fails(fails) if fails else self.add()
                    self.assertEqual((program[0].stdout.read(), program[0].wait(60)), (got, 0))
                    self.whole(left)
        self.fresh()

        def asks():                     # a program that does not wait: it goes on without the file, or asks again
            with self.assertRaises(BlockingIOError):
                os.open(env, os.O_WRONLY | os.O_TRUNC | os.O_NONBLOCK)
        with self.at("fsync", asks):
            self.fails(begun)
        self.whole()

    @LEASED
    def test_the_state_of_a_lease_tells_a_program_that_waits_from_a_lease_that_is_gone(self):
        """F_GETLEASE answers both alike. Only the kernel's table shows the lease of this program on this file."""
        self.older()
        self.put("/etc/second", "")
        fds = [os.open(self.tmp + path, os.O_RDWR) for path in (self.OLDER, "/etc/second")]
        for fd in fds:
            self.addCleanup(os.close, fd)

        def asks(path, flags):
            with self.assertRaises(BlockingIOError):
                os.open(self.tmp + path, flags | os.O_NONBLOCK)
        with self.assertRaisesRegex(ROOT.Failed, f"^the write of {self.OLDER} is not proven: the kernel took the lease "
                                                 f"on it away. {self.LOOK}$"), \
                ROOT.FileLease(fds[0], self.OLDER) as lease:
            self.assertEqual((lease.state(), lease.asked), ("held", False))
            asks(self.OLDER, os.O_RDONLY)
            self.assertEqual((lease.state(), lease.asked), ("held", True))
            asks(self.OLDER, os.O_WRONLY)
            self.assertEqual(lease.state(), "wanted")

            def table():
                yield "1: FLOCK  ADVISORY  WRITE 1 08:01:2 0 EOF\n"
                yield f"2: LEASE  BREAKING  UNLCK {os.getpid()} 08:01:{os.fstat(fds[0]).st_ino} 0 EOF\n"
                self.fail("it read on after its own row")
            with patch.object(ROOT, "open", lambda *_, **__: contextlib.nullcontext(table()), create=True):
                self.assertEqual(lease.state(), "wanted")
            with patch.object(os, "getpid", lambda: 1):         # another program's lease
                self.assertEqual(lease.state(), "gone")
            fcntl.fcntl(fds[0], fcntl.F_SETLEASE, fcntl.F_UNLCK)
            self.assertEqual(lease.state(), "gone")
            fcntl.fcntl(fds[1], fcntl.F_SETLEASE, fcntl.F_WRLCK)
            asks("/etc/second", os.O_WRONLY)                    # a lease on another file
            self.assertEqual((fcntl.fcntl(fds[1], fcntl.F_GETLEASE), lease.state()), (fcntl.F_UNLCK, "gone"))
        self.whole()

    @LEASED
    def test_a_lease_that_the_app_s_own_user_holds_is_a_refusal_and_no_wait(self):
        """A user may take a lease on a file of its own, and then each open waits for up to 45 s. root does not wait."""
        self.older()
        holds = "import fcntl, os, signal, sys\nsignal.signal(signal.SIGIO, signal.SIG_IGN)\n" \
                "fd = os.open(sys.argv[1], os.O_RDWR)\nfcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)\n" \
                "print('held', flush=True)\nsys.stdin.read()\n"
        with subprocess.Popen([sys.executable, "-I", "-c", holds, self.tmp + self.OLDER], text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as program:
            self.assertEqual(program.stdout.readline(), "held\n")
            words = f"{self.OLDER} does not open with no link followed: {os.strerror(errno.EAGAIN)}"
            start = time.monotonic()
            with self.assertRaises(ROOT.Refused) as refused:
                self.add()
            self.assertEqual((str(refused.exception), json.loads(self.call("app-check", "shop-api"))["env-add"]),
                             (words, words))
            self.assertLess(time.monotonic() - start, 20)
            program.stdin.close()
            self.assertEqual(program.wait(60), 0)
        self.whole()
        self.add()
        self.whole(self.AFTER)

    @LEASED
    def test_env_add_writes_nothing_when_the_kernel_takes_a_lease_away_too_soon(self):
        """The limit of env-add is half of lease-break-time, which root can set."""
        self.older()
        real, says = open, [""]

        def opens(path, *args, **kwargs):
            if path != "/proc/sys/fs/lease-break-time":
                return real(path, *args, **kwargs)
            if says[0] is None:
                raise PermissionError(errno.EACCES, "Permission denied")
            return io.StringIO(says[0])
        with patch.object(ROOT, "open", opens, create=True):
            with patch.object(os, "write", side_effect=AssertionError("a write")):
                for says[0], words in (("0\n", "takes a lease away after 0 s here"), ("", "does not say how long"),
                                       ("9\n", "takes a lease away after 9 s here"), (None, "does not say how long")):
                    with self.subTest(says=says[0]):
                        self.assertRaisesRegex(ROOT.Refused, f"^{self.OLDER} was not changed: the kernel {words}",
                                               self.add)
                        self.whole()
            says[0] = "10\n"
            with real(self.tmp + self.OLDER, "r+") as f, ROOT.FileLease(f.fileno(), self.OLDER) as lease:
                self.assertAlmostEqual(lease.until - time.monotonic(), 5, delta=2)
            self.add()
        self.whole(self.AFTER)

    @LEASED
    def test_env_add_and_app_check_refuse_where_a_user_can_give_root_s_file_a_second_name(self):
        """fs.protected_hardlinks, read at run time: only 1 is taken."""
        self.older()
        real, says = open, [""]

        def opens(path, *args, **kwargs):
            if path != "/proc/sys/fs/protected_hardlinks":
                return real(path, *args, **kwargs)
            if says[0] is None:
                raise PermissionError(errno.EACCES, "Permission denied")
            return io.StringIO(says[0])
        unknown = "the kernel does not say what it is"
        with patch.object(ROOT, "open", opens, create=True):
            with patch.object(os, "write", side_effect=AssertionError("a write")):
                for says[0], words in (("0\n", "it is 0"), ("2\n", "it is 2"), ("", unknown), (None, unknown)):
                    with self.subTest(says=says[0]):
                        with self.assertRaises(ROOT.Refused) as refused:
                            self.add()
                        self.assertEqual(str(refused.exception), (
                            f"env-add needs fs.protected_hardlinks at 1 on this host, and {words}: a user could give a "
                            f"file of root's a second name"))
                        got = json.loads(self.call("app-check", "shop-api"))
                        self.assertEqual((got["env-add"], "turnstile" in got), (str(refused.exception), False))
                        self.whole()
            says[0] = "1\n"
            self.assertEqual(json.loads(self.call("app-check", "shop-api"))["env-add"], "ok")
            self.add()
        self.whole(self.AFTER)

    @LEASED
    def test_a_write_that_fails_leaves_the_bytes_of_an_older_app_s_file(self):
        self.older()
        full, write = OSError(errno.ENOSPC, "No space left on device"), os.write
        env, line = self.tmp + self.OLDER, self.AFTER[len(self.BEFORE):]
        inode, said = os.stat(env).st_ino, "No space left on device"

        def writes(count, says, text=line):
            return patch.object(os, "write", lambda fd, data: write(fd, text[:count].encode()) and says)
        short, not_all = "only a part of the line was written", "it does not have the bytes that ops-root wrote"
        length = "it does not have the length that env-add left"
        last = "its last bytes are not the ones that env-add wrote"
        for why, change, words, kept, left in (
                ("no write", patch.object(os, "write", side_effect=full), said, "", ""),
                ("a short write", writes(5, 5), short, "", ""),
                ("fsync", patch.object(os, "fsync", side_effect=[full, None]), said, "", ""),
                ("an error of another kind", patch.object(os, "fsync", side_effect=[ValueError("what"), None]),
                 "ValueError", "", ""),
                ("fewer bytes than it said", writes(9, len(line)), not_all, length, line[:9]),
                ("more bytes than it said", writes(9, 5), short, length, line[:9]),
                ("more bytes than the line", writes(99, len(line), line + "MORE=1\n"), not_all, length,
                 line + "MORE=1\n"),
                ("other bytes", writes(len(line), len(line), line.swapcase()), not_all, last, line.swapcase()),
                ("other bytes, and fewer", writes(5, 5, line.swapcase()), short, last, line.swapcase()[:5]),
                ("no cut", patch.multiple(os, fsync=Mock(side_effect=full), ftruncate=Mock(side_effect=full)),
                 said, said, line)):
            with self.subTest(why):
                with change:
                    self.fails(words, kept)
                self.whole(self.BEFORE + left)
                self.assertEqual(os.stat(env).st_ino, inode)
                self.put(self.OLDER, self.BEFORE, 0o640)
        with patch.object(os, "fsync", side_effect=[full, full]), self.assertRaises(ROOT.Failed) as failed:
            self.add()
        self.assertEqual(str(failed.exception), (
            f"the setting was not added to {self.OLDER}: {said}. What was written is cut off again, but the disk did "
            f"not take that ({said}). {self.LOOK}"))
        self.whole()
        with patch.object(os, "fsync", side_effect=[KeyboardInterrupt, None]) as fsync, \
                self.assertRaises(KeyboardInterrupt):
            self.add()
        self.assertEqual(fsync.call_count, 2)           # the cut goes to the disk too
        self.whole()
        self.add()
        self.whole(self.AFTER)

    @LEASED
    def test_a_lease_that_the_kernel_took_away_gives_no_success_and_cuts_nobody_s_bytes(self):
        """After lease-break-time the kernel takes the lease from its holder, and the program that waited goes on. The
        test gives the lease back in that moment, or sets the clock on: from half of that time on root writes and cuts
        nothing, also while it holds the lease."""
        self.older()
        env, write, fsync, real = self.tmp + self.OLDER, os.write, os.fsync, fcntl.fcntl
        start, short = self.AFTER[:len(self.BEFORE) + 5], "only a part of the line was written"
        gone = "the kernel took the lease on it away"
        with open("/proc/sys/fs/lease-break-time") as f:
            clock, late, half = time.monotonic, [0], int(f.read()) / 2

        def lost(fd):
            real(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)

        def then(name, call, act):
            "This function of os, and after it `act`: the lease is lost, or the time is over."
            def called(fd, *args):
                done = call(fd, *args)
                act(fd)
                return done
            return patch.object(os, name, called)

        def cut_short(fd, data):
            return write(fd, data[:5])
        with patch.object(ROOT.time, "monotonic", lambda: clock() + late[-1]):
            for why, change, words, kept, left in (
                    ("lost after the whole line", then("fsync", fsync, lost), gone, gone, self.AFTER),
                    ("lost after a part", then("write", cut_short, lost), short, gone, start),
                    ("late after a part", then("write", cut_short, lambda fd: late.append(half)), short,
                     "it took too long", start),
                    ("late and lost", then("write", cut_short, lambda fd: late.append(half) or lost(fd)), short, gone,
                     start)):
                with self.subTest(why):
                    self.fresh()
                    with change:
                        self.fails(words, kept)
                    self.whole(left)
                    late[:] = [0]
            self.fresh()
            with then("fsync", fsync, lambda fd: late.append(half)):    # late, but the line is in, and the lease held
                self.add()
            self.whole(self.AFTER)
            late[:] = [0]

            def lease(fd, what, *arg):
                late.append(half if arg == (fcntl.F_WRLCK,) else late[-1])
                return real(fd, what, *arg)
            self.fresh()
            with patch.object(ROOT.fcntl, "fcntl", lease), \
                    patch.object(os, "write", side_effect=AssertionError("a write without the lease")), \
                    self.assertRaisesRegex(ROOT.Refused, "was not changed: the checks took too long"):
                self.add()
            self.whole()
        fds, look = [], os.pread
        with then("pread", look, fds.append), self.at("stat", lambda: lost(fds[0])), self.assertRaisesRegex(
                ROOT.Failed, f"^the write of {self.OLDER} is not proven: {gone}. {self.LOOK}$"):
            self.add()                                  # after the look at the lease, before it is given back
        self.whole(self.AFTER)

        def asks(flags):
            with self.assertRaises(BlockingIOError):
                os.open(env, flags | os.O_NONBLOCK)
        for moment in ("stat", "last", "end"):          # a program comes during the last looks, and the time is over
            with self.subTest(moment=moment):
                self.fresh()
                late[:] = [0]
                with patch.object(ROOT.time, "monotonic", lambda: clock() + late[-1]), \
                        self.at(moment, lambda: late.append(half) or asks(os.O_RDONLY)):
                    self.fails("another program began to open it", "it took too long")
                self.whole(self.AFTER)
                self.assertRaisesRegex(ROOT.Refused, "is in shop-api's settings already", self.add)

        class Broken(io.StringIO):
            def __next__(self):
                raise OSError(errno.EIO, "Input/output error")
        for table, words in ((PermissionError(errno.EACCES, "Permission denied"), "Permission denied"),
                             ([Broken(), Broken()], "Input/output error")):
            with self.subTest(table=words):             # the kernel's table of locks does not open, or cannot be read
                self.fresh()
                opens = Mock(side_effect=table)
                with patch.object(ROOT, "open", lambda path, *args, **kwargs: (
                        opens if path == "/proc/locks" else open)(path, *args, **kwargs), create=True), \
                        self.at("fsync", lambda: asks(os.O_WRONLY)):
                    self.fails(words, words)
                self.assertEqual(opens.call_count, 2)   # for the look, and before the cut
                self.whole(self.AFTER)
        for mode, text, left in (("a", "MORE=1\n", start + "MORE=1\n"), ("w", "NEW=1\n", "NEW=1\n"),
                                 ("w", self.BEFORE[:6], self.BEFORE[:6]), ("w", start, start)):
            with self.subTest(mode=mode, text=text):
                self.fresh()

                def saves(fd):
                    lost(fd)
                    with open(env, mode) as f:
                        f.write(text)
                with then("write", cut_short, saves):
                    self.fails(short, gone)
                self.whole(left)

    @LEASED
    def test_another_program_or_the_app_s_own_user_changes_names_while_root_writes(self):
        """The folder is the app's own, so its user can put another file, a link or another folder under each name at
        any moment, and no lease stops a rename. What another program saved stays whole, root's line is in no other file
        and is taken back from this one, and env-add says that the setting was not added."""
        env, shared = self.tmp + self.OLDER, self.tmp + self.SHARED
        elsewhere, second = self.tmp + "/etc/elsewhere", self.tmp + "/etc/second"
        top, other_top = os.path.dirname(shared), self.tmp + "/etc/elsewhere-app"
        for folder in ("/etc/elsewhere", "/etc/elsewhere-app/shared"):
            os.makedirs(self.tmp + folder)
            self.put(folder + "/.env", "ROOT=1\n", 0o600)
        self.older()
        rename = os.rename

        def saves():
            os.link(env, second)                                # to read the old file afterwards
            with open(env + ".new", "w") as f:
                f.write("SAVED=1\n")
            rename(env + ".new", env)

        def link():
            rename(env, second)
            os.symlink(elsewhere + "/.env", env)

        def link_to_it():
            rename(env, second)
            os.symlink(second, env)

        def folder(path=shared, to=elsewhere):          # the file in the old folder keeps its one name
            rename(path, path + ".real")
            os.symlink(to, path)

        def other_folder(path=shared):
            rename(path, path + ".real")
            os.makedirs(shared)
            with open(env, "w") as f:
                f.write("SAVED=1\n")

        def app_folder():
            folder(top, other_top)

        def other_app_folder():
            other_folder(top)

        def folder_and_name():
            second_name()
            folder()

        def other_folder_and_name():
            second_name()
            other_folder()

        def no_file():
            rename(env, second)

        def second_name():
            os.link(env, second)
        another = "another program put another file in its place"
        two = "it has another name on this host now (a hard link)"
        no_folder, there, there_too = "Not a directory", self.SHARED + ".real/.env", "/etc/second"
        # "lease", "stat" and "last": between the last looks, up to the very last one. A folder that only root can
        # rename is replaced too. In the look at the name, which is in the folder that was opened before, nothing shows
        # that but a second name: only the look at the whole path does.
        for moment in ("write", "fsync", "pread", "lease", "stat", "last"):
            for change, words, left, old in (
                    (saves, another, "SAVED=1\n", there_too), (link, another, None, there_too),
                    (link_to_it, another, None, there_too),
                    (no_file, "No such file or directory", None, there_too),
                    (second_name, two, self.BEFORE, there_too),
                    (other_folder, another, "SAVED=1\n", there), (folder, no_folder, None, there),
                    (other_folder_and_name, another, "SAVED=1\n", there_too),
                    (folder_and_name, no_folder, None, there_too),
                    (other_app_folder, another, "SAVED=1\n", "/var/www/shop-api-nonroot.real/shared/.env"),
                    (app_folder, no_folder, None, "/var/www/shop-api-nonroot.real/shared/.env")):
                if moment == "stat" and change in (folder_and_name, other_folder_and_name):
                    words = two
                elif moment in ("stat", "last") and words == no_folder:
                    words = another
                with self.subTest(moment=moment, change=change.__name__):
                    self.fresh()
                    with self.at(moment, change):
                        self.fails(words)
                    self.assertEqual(self.get(old), self.BEFORE)
                    if left:
                        self.whole(left)
                    for path in (elsewhere, other_top + "/shared"):
                        with open(path + "/.env") as f:
                            self.assertEqual((f.read(), os.listdir(path)), ("ROOT=1\n", [".env"]))
        # Two names of before, and one of them is away only while env-add counts the names: the second one, or the
        # settings file's own, which is linked again before the last look.
        for away, back, moments in ((second, second_name, ("write", "fsync", "pread", "lease", "stat", "last")),
                                    (env, lambda: os.link(second, env), ("write", "fsync", "pread", "lease", "stat"))):
            for moment in moments:
                with self.subTest(moment=moment, away=os.path.basename(away)):
                    self.fresh()
                    second_name()
                    with self.at(moment, back):
                        self.fails(two, add=lambda: self.add_and_first(lambda: os.remove(away)))
                    self.whole()
                    self.assertEqual(self.get("/etc/second"), self.BEFORE)

    @LEASED
    def test_root_checks_and_reads_an_older_app_s_file_only_under_the_lease(self):
        """What another program did between root's open and the lease is seen: its line is kept, and a file that it gave
        a second name or another mode is refused."""
        env, second, add = self.tmp + self.OLDER, self.tmp + "/etc/second", self.add_and_first
        self.older()

        def more():
            with open(env, "a") as f:
                f.write("\nMORE=1\n")
        add(more)
        self.whole(self.BEFORE + "\nMORE=1\n" + self.AFTER[len(self.BEFORE) + 1:])
        for change, words in ((lambda: os.link(env, second), "a hard link"),
                              (lambda: os.chmod(env, 0o644), "others have a right on it")):
            with self.subTest(words):
                self.fresh()
                self.assertRaisesRegex(ROOT.Refused, words, add, change)
                self.whole()

    @LEASED
    def test_app_check_of_an_older_app_gives_its_file_and_its_turnstile_names_only(self):
        self.older()
        got = json.loads(self.call("app-check", "shop-api"))
        self.assertEqual(got, {"app": "older: app-new did not make it", "file": self.OLDER, "owner": "shopapi",
                               "group": "shopweb", "mode": "640", "env-add": "ok", "turnstile": [],
                               "units": ["shop-api-job@.service", "shop-api.service"]})
        said = []

        def check(text, names):
            with open(self.tmp + self.OLDER, "w") as f:
                f.write(text)
            said.append(self.call("app-check", "shop-api"))
            self.assertEqual(json.loads(said[-1]).get("turnstile"), names)
        self.add()
        check(self.get(self.OLDER), [self.KEY])
        check(self.BEFORE, [])                              # the line went later: app-check shows it
        check(self.AFTER + "  API_TURNSTILE_SECRET_KEY = 'val-1'\n" + "\n".join((
            "# GONE_TURNSTILE_SECRET_KEY=val-2", "WEB_TURNSTILE_SITE_KEY=val-3", "OLD_TURNSTILE_SECRET_KEY_2=val-4",
            "Say this_TURNSTILE_SECRET_KEY=val-5", "small_TURNSTILE_SECRET_KEY=val-6", "NOTE=\"first",
            "PART_TURNSTILE_SECRET_KEY=val-7\"", "MORE=one \\", "NEXT_TURNSTILE_SECRET_KEY=val-8",
            "X" * 80 + "_TURNSTILE_SECRET_KEY=val-9", "NO_TURNSTILE_SECRET_KEY", "")),
            ["API_TURNSTILE_SECRET_KEY", self.KEY])
        check(self.AFTER + "OPEN='one\n", None)             # where env-add would refuse, no name
        self.own(self.OLDER, 5077, 5078)                    # an owner with no name
        os.chmod(self.tmp + self.OLDER, 0o666)
        check(self.AFTER, None)
        self.assertEqual([json.loads(said[-1])[k] for k in ("owner", "group", "mode")], ["5077", "5078", "666"])
        for word in ("NODE_ENV", "production", "BILLING", "tok-of", "DB_URL", "pg://", "0x4AAA", "val-", "GONE", "SITE",
                     "OLD_", "Say this", "small", "NOTE", "first", "PART", "MORE", "NEXT", "XXX", "NO_T", "OPEN"):
            self.assertNotIn(word, "".join(said))

    @LEASED
    def test_an_older_app_s_secret_is_in_no_answer_exception_or_log(self):
        """The whole program, as the door calls it: what it prints, what it logs and each exception under it."""
        self.older()
        said, raised, real = [], [], ROOT.call

        def call(req, data):
            try:
                return real(req, data)
            except Exception as e:
                raised.extend(__import__("traceback").format_exception(type(e), e, e.__traceback__))
                raise

        def run(name=self.KEY, source="key"):
            req = base64.b64encode(json.dumps({"v": 1, "op": "env-add", "args": ["shop-api", name, source]}).encode())
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out), \
                    patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(self.SECRET))), \
                    patch.object(ROOT, "call", call), patch("syslog.syslog", lambda *a: said.append(str(a))):
                status = ROOT.main(["ops-root", req.decode()])
            said.append(out.getvalue())
            return status
        self.assertEqual([run("BILLING_OPS_TOKEN"), run(source="random")], [3, 3])
        os.chmod(self.tmp + self.OLDER, 0o644)
        self.assertEqual(run(), 3)
        os.chmod(self.tmp + self.OLDER, 0o640)
        full = OSError(errno.ENOSPC, "No space left on device")
        for name in ("write", "fsync"):
            with patch.object(os, name, side_effect=[full, None]):
                self.assertEqual(run(), 1)
        with patch.multiple(os, fsync=Mock(side_effect=full), ftruncate=Mock(side_effect=full)):
            self.assertEqual(run(), 1)
        self.whole(self.AFTER)
        self.put(self.OLDER, self.BEFORE, 0o640)
        with open(self.tmp + self.OLDER):
            self.assertEqual(run(), 3)
        self.assertEqual([run(), run()], [0, 3])        # it is there now, and a second time it is refused
        self.whole(self.AFTER)
        self.assertEqual((len(said), "No space left" in "".join(raised)), (9, True))
        for text in said + raised + [json.dumps(self.argv)]:
            self.assertNotIn(self.SECRET.decode(), text)
            self.assertNotIn("tok-of-before", text)


class AppRunner(AppShape):
    """New-projects plan N6: runner-new makes the app's runner as its deploy user from the door's stdin: root checks the
    archive's SHA-256, the deploy user unpacks root's stream and registers with the token in its environment only,
    root writes the unit, and a step that fails after the registration takes it back with the remove token."""
    TOKEN, REMOVE = "AAAAREGISTRATIONTOKEN0001", "BBBBREMOVETOKEN000000002"
    ARCHIVE = b"the runner's archive"

    def setUp(self):
        super().setUp()
        self.call("app-new", "shop", "8080", "/api/health")
        os.makedirs(self.tmp + "/home/shop-deploy")
        record = __import__("collections").namedtuple("pw", "pw_uid pw_gid pw_shell")
        self.ran, self.icu = [], "libicuuc.so.74 (libc6,AArch64) => /lib/libicuuc.so.74\n"

        def run(argv, stdin=None, timeout=900, env=None):
            self.ran.append((argv, env, stdin))
            if argv[0] == "ldconfig":
                return 0, self.icu
            if self.failing and self.failing in argv:
                return 1, f"{self.failing} failed, said {self.TOKEN}"
            if argv[4:7] == ["mkdir", "-m", "750"]:
                os.mkdir(self.tmp + argv[7], 0o750)
            if argv[4:7] == ["rm", "-rf", "--"]:
                shutil.rmtree(self.tmp + argv[7])
            if argv[:4] == ["runuser", "-u", "shop-deploy", "--"] and argv[4] == "tar":
                os.makedirs(self.tmp + "/home/shop-deploy/actions-runner/bin", exist_ok=True)
            return 0, ""

        def fetch(url, path, limit):
            self.fetched = url
            with open(path, "wb") as f:
                f.write(self.ARCHIVE)
            return hashlib.sha256(self.ARCHIVE).hexdigest()
        for p in (patch.object(ROOT, "run", run), patch.object(ROOT, "fetch", fetch),
                  patch.object(ROOT, "machine", lambda: "aarch64"),
                  patch.object(ROOT.pwd, "getpwnam", lambda name: record(os.getuid(), os.getgid(), "/bin/bash"))):
            p.start()
            self.addCleanup(p.stop)

    def given(self, **more):
        sums = {"x64": "1" * 64, "arm64": hashlib.sha256(self.ARCHIVE).hexdigest()}
        return json.dumps(dict({"token": self.TOKEN, "remove": self.REMOVE, "url": "https://github.com/one-org/shop",
                                "name": "web-1-shop", "version": "2.329.0", "sha256": sums}, **more)).encode()

    def runner(self, data=None):
        return self.call("runner-new", "shop", data=self.given() if data is None else data)

    def users(self):
        return [(argv[4:], env) for argv, env, _ in self.ran if argv[:4] == ["runuser", "-u", "shop-deploy", "--"]]

    def test_runner_new_makes_the_runner_as_its_deploy_user(self):
        with patch.object(os, "chmod", wraps=os.chmod) as chmod:
            said = self.runner()
        self.assertEqual(said, "web-1-shop runs as shop-deploy (actions.runner.one-org-shop.web-1-shop.service), with "
                               "the labels self-hosted, linux, arm64 and shop")
        self.assertEqual(self.fetched, "https://github.com/actions/runner/releases/download/v2.329.0/"
                                       "actions-runner-linux-arm64-2.329.0.tar.gz")
        folder = "/home/shop-deploy/actions-runner"
        made, *steps = self.users()
        self.assertEqual(made, (["mkdir", "-m", "750", folder], None))  # the user's own folder, by the user alone
        self.assertFalse([c for c in chmod.call_args_list if str(c.args[0]).startswith(self.tmp + "/home/")])
        self.assertEqual(steps[0][0], ["tar", "-xzf", "-", "-C", folder, "--no-same-owner"])
        tar = next(stdin for argv, env, stdin in self.ran if argv[4:5] == ["tar"])
        self.assertTrue(hasattr(tar, "fileno"))                         # root's own stream, never a path of the user's
        self.assertEqual(steps[1], ([f"{folder}/config.sh", "--unattended", "--url", "https://github.com/one-org/shop",
                                     "--name", "web-1-shop", "--labels", "shop", "--work", "_work"],
                                    {"ACTIONS_RUNNER_INPUT_TOKEN": self.TOKEN}))
        self.assertFalse([argv for argv, _, _ in self.ran if any(self.TOKEN in a or self.REMOVE in a for a in argv)])
        unit = self.get("/etc/systemd/system/actions.runner.one-org-shop.web-1-shop.service")
        self.assertIn(f"ExecStart={folder}/runsvc.sh\nUser=shop-deploy\nWorkingDirectory={folder}\n", unit)
        self.assertNotIn("NoNewPrivileges", unit)                       # the deploy job's sudo needs it off
        self.assertIn((["systemctl", "--no-pager", "--no-ask-password", "enable", "--now",
                        "actions.runner.one-org-shop.web-1-shop.service"], None, None), self.ran)
        self.assertEqual(os.stat(self.tmp + folder).st_mode & 0o777, 0o750)
        for here, _, names in os.walk(self.tmp):
            for name in (n for n in names if not os.path.islink(os.path.join(here, n))):
                with open(os.path.join(here, name), "rb") as f:
                    self.assertNotIn(self.TOKEN.encode(), f.read(), os.path.join(here, name))
        with self.assertRaisesRegex(ROOT.Refused, "exists already: runner-new makes the app's one runner"):
            self.runner()

    def test_a_runner_that_stops_after_its_registration_takes_it_back(self):
        self.failing = "enable"
        with self.assertRaisesRegex(ROOT.Failed, "took back what it made") as failed:
            self.runner()
        self.assertNotIn(self.TOKEN, str(failed.exception))
        folder = "/home/shop-deploy/actions-runner"
        self.assertEqual(self.users()[-2:], [([f"{folder}/config.sh", "remove"], {
            "ACTIONS_RUNNER_INPUT_TOKEN": self.REMOVE}), (["rm", "-rf", "--", folder], None)])      # as the user alone
        self.assertFalse(os.path.lexists(self.tmp + folder))
        unit = "/etc/systemd/system/actions.runner.one-org-shop.web-1-shop.service"
        self.assertFalse(os.path.lexists(self.tmp + unit))
        self.failing, self.ran = None, []
        self.assertIn("web-1-shop runs as shop-deploy", self.runner())         # the retry runs

    def test_runner_new_takes_back_no_folder_that_it_did_not_make(self):
        folder = self.tmp + "/home/shop-deploy/actions-runner"
        with patch.object(ROOT, "fetch", lambda *_: [os.makedirs(folder + "/kept"),
                                                     hashlib.sha256(self.ARCHIVE).hexdigest()][1]):
            self.failing = "mkdir"
            with self.assertRaisesRegex(ROOT.Failed, "took back what it made"):
                self.runner()
        self.assertEqual(os.listdir(folder), ["kept"])

    def test_runner_new_refuses_a_wrong_archive_its_input_and_a_host_without_icu(self):
        sums = {"x64": "1" * 64, "arm64": "2" * 64}
        with self.assertRaisesRegex(ROOT.Refused, "does not have the SHA-256 that GitHub publishes"):
            self.runner(self.given(sha256=sums))
        self.assertFalse(os.path.lexists(self.tmp + "/home/shop-deploy/actions-runner"))
        self.assertFalse(self.users())
        for data in (b"", b"{}", self.given(token="lower-case"), self.given(url="https://evil.example/x"),
                     self.given(name="web.1"), self.given(extra=1)):
            with self.subTest(data=data), self.assertRaisesRegex(ROOT.Refused, "stdin"):
                self.runner(data)
        self.icu = ""
        with self.assertRaisesRegex(ROOT.Refused, "needs ICU"):
            self.runner()
        with patch.object(ROOT, "mode", lambda: "rule-only"), self.assertRaisesRegex(ROOT.Refused, "rule-only"):
            self.runner()
        with self.assertRaisesRegex(ROOT.Refused, "blog is no app of this host"):
            self.call("runner-new", "blog", data=self.given())


VHOST = """server {
    listen 127.0.0.1:8081;
    listen [::1]:8081;
    server_name shop.example.com www.shop.example.com;
    access_log /var/log/nginx/shop.access.log;
    include /etc/nginx/snippets/security-headers.conf;

    location /assets/ {
        alias /var/www/shop/current/public/assets/;
    }
    location / {
        include /etc/nginx/proxy_params;
        proxy_pass http://127.0.0.1:8080;   # the app's own port
    }
}
"""


class AppVhost(AppShape):
    """New-projects plan N7: vhost-new installs the app's vhost on a loopback port of its own once code has read it;
    nginx -t must pass with no new warning; the folders' immutable bit goes back as it was, and a step that fails
    leaves nginx as it was."""

    def setUp(self):
        super().setUp()
        self.call("app-new", "shop", "8080", "/api/health")
        for folder in ("/etc/nginx/sites-available", "/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        self.ran, self.nginx, self.sticky = [], [(0, "syntax is ok")], {"/etc/nginx/sites-enabled"}

        def run(argv, stdin=None, timeout=900, env=None):
            self.ran.append(argv)
            if argv[0] == "ss":
                return 0, self.listening
            if argv[0] == "lsattr":
                held = argv[-1][len(self.tmp):] in self.sticky
                return 0, ("----i---------e------- " if held else "--------------e------- ") + argv[-1]
            if argv[0] == "chattr":
                (self.sticky.add if argv[1] == "+i" else self.sticky.discard)(argv[2][len(self.tmp):])
                return 0, ""
            if argv[0] == "nginx":
                return self.nginx.pop(0) if len(self.nginx) > 1 else self.nginx[0]
            if self.failing and self.failing in argv:
                return 1, f"{self.failing} failed"
            return 0, ""
        p = patch.object(ROOT, "run", run)
        p.start()
        self.addCleanup(p.stop)

    def vhost(self, text=VHOST):
        data = text.encode()
        return self.call("vhost-new", "shop", data=data, sha256=hashlib.sha256(data).hexdigest())

    def test_vhost_new_installs_links_and_reloads(self):
        said = self.vhost()
        self.assertIn("serves shop.example.com, www.shop.example.com on 127.0.0.1:8081 and [::1]:8081", said)
        self.assertEqual(self.get("/etc/nginx/sites-available/shop"), VHOST)
        self.assertEqual(os.readlink(self.tmp + "/etc/nginx/sites-enabled/shop"), "/etc/nginx/sites-available/shop")
        self.assertEqual(json.loads(self.get("/etc/ops-root/apps/shop.json"))["vhost_port"], 8081)
        self.assertIn(["systemctl", "--no-pager", "--no-ask-password", "reload", "nginx"], self.ran)
        chattr = [a[1:] for a in self.ran if a[0] == "chattr"]
        self.assertEqual(chattr, [["-i", self.tmp + "/etc/nginx/sites-enabled"],
                                  ["+i", self.tmp + "/etc/nginx/sites-enabled"]])
        self.assertEqual(self.sticky, {"/etc/nginx/sites-enabled"})
        with self.assertRaisesRegex(ROOT.Refused, "has a vhost already"):
            self.vhost()
        self.assertIn(8081, ROOT.ports_taken())

    def test_vhost_new_refuses_what_code_reads_in_the_vhost(self):
        cases = {
            "port 80": ("127.0.0.1:8081;\n    listen [::1]:8081", "127.0.0.1:80;\n    listen [::1]:80", "never 80"),
            "a public address": ("listen [::1]:8081;", "listen 0.0.0.0:8081;", "listens only on 127.0.0.1"),
            "every address": ("listen [::1]:8081;", "listen 8081;", "listens only on 127.0.0.1"),
            "a second port": ("listen [::1]:8081;", "listen [::1]:8082;", "one port of its own"),
            "the app's own port": ("127.0.0.1:8081;\n    listen [::1]:8081", "127.0.0.1:8080;\n    listen [::1]:8080",
                                   "never 80, 443 or the app's own port"),
            "a listen with more": ("listen [::1]:8081;", "listen [::1]:8081 default_server;", "with nothing more"),
            "another service": ("proxy_pass http://127.0.0.1:8080;", "proxy_pass http://127.0.0.1:2375;",
                                "only to the app's own port"),
            "a target in a variable": ("proxy_pass http://127.0.0.1:8080;", "proxy_pass http://$host:8080;",
                                       "with no variable"),
            "files of the system": ("alias /var/www/shop/current/public/assets/;", "alias /etc/;",
                                    "serves files from /var/www/shop only"),
            "files of another app": ("alias /var/www/shop/current/public/assets/;",
                                     "alias /var/www/shop/../blog/shared/;", "serves files from /var/www/shop only"),
            "an include of the app's own": ("include /etc/nginx/snippets/security-headers.conf;",
                                            "include /var/www/shop/current/nginx.conf;", "include takes nginx's own"),
            "a log where root writes": ("access_log /var/log/nginx/shop.access.log;", "access_log /etc/cron.d/x;",
                                        "writes to /var/log/nginx only"),
            "a backend of another kind": ("proxy_pass http://127.0.0.1:8080;", "fastcgi_pass unix:/run/php.sock;",
                                          "fastcgi_pass is not a directive"),
            "a block beside the server": ("server {", "upstream evil { server 127.0.0.1:22; }\nserver {",
                                          "server blocks only"),
            "a file that root opens": ("access_log /var/log/nginx/shop.access.log;",
                                       "ssl_certificate_key /etc/shadow;", "opens as root"),
            "no hostname": ("server_name shop.example.com www.shop.example.com;", "server_name _;",
                            "server_name names the app's hostnames"),
            "a block that does not close": ("    }\n}\n", "    }\n", "does not parse"),
            # CEX-29: nginx unquotes directive names, so quoted directive names must never bypass vhost_problem
            "quoted proxy_pass": ("proxy_pass http://127.0.0.1:8080;",
                                  'proxy_pass http://127.0.0.1:8080;\n        "proxy_pass" http://169.254.169.254/;',
                                  "does not parse"),
            "single-quoted alias": ("alias /var/www/shop/current/public/assets/;",
                                    "'alias' /etc/;", "does not parse"),
            "quoted ssl_certificate_key": ("access_log /var/log/nginx/shop.access.log;",
                                           '"ssl_certificate_key" /etc/shadow;', "does not parse"),
            "mid-token double-quote smuggling": (
                "proxy_pass http://127.0.0.1:8080;",
                'proxy_pass http://127.0.0.1:8080;\n        add_header X-A a";\n'
                '        proxy_pass http://169.254.169.254/;\n        add_header X-B b";',
                "does not parse"),
            "mid-token single-quote smuggling": (
                "proxy_pass http://127.0.0.1:8080;",
                "proxy_pass http://127.0.0.1:8080;\n        add_header X-A a';\n"
                "        alias /etc/;\n        add_header X-B b';",
                "does not parse"),
            "escaped-quote smuggling": (
                "proxy_pass http://127.0.0.1:8080;",
                'proxy_pass http://127.0.0.1:8080;\n        add_header X-A \\";\n'
                '        alias /etc/;\n        add_header X-B a";',
                "does not parse"),
            "unclosed quote": ("access_log /var/log/nginx/shop.access.log;",
                               'add_header X-A "unclosed;', "does not parse"),
        }
        for why, (old, new, words) in cases.items():
            with self.subTest(why):
                self.assertIn(old, VHOST)
                with self.assertRaises(ROOT.Refused) as refused:
                    self.vhost(VHOST.replace(old, new, 1))
                self.assertIn(words, str(refused.exception))
        self.assertFalse(os.path.lexists(self.tmp + "/etc/nginx/sites-available/shop"))
        self.assertFalse([a for a in self.ran if a[0] == "chattr"])

    def test_each_server_block_has_its_own_listen_on_both_loopback_addresses(self):
        """T-18414: nginx listens on every address for a server block with no listen of its own, whatever the block
        beside it says. So the listens count for the block that holds them, and never for the file."""
        both = "    listen 127.0.0.1:8081;\n    listen [::1]:8081;\n"
        self.assertIn(both, VHOST)
        name = "    server_name old.example.com;\n"

        def beside(inside, head="server {"):
            return f"{head}\n{inside}{name}    return 301 https://shop.example.com$request_uri;\n}}\n"
        own = "each server block has its own listen on 127.0.0.1:<port> and on [::1]:<port>"
        shape = "with no argument and in no other block"
        for why, text, words in (
                ("the second has none", VHOST + beside(""), own),
                ("the first has none", beside("") + VHOST, own),
                ("the second of three has none", VHOST + beside("") + beside(both), own),
                ("the second has 127.0.0.1 only", VHOST + beside("    listen 127.0.0.1:8081;\n"), own),
                ("the second has [::1] only", VHOST + beside("    listen [::1]:8081;\n"), own),
                ("the only one has 127.0.0.1 only", VHOST.replace("    listen [::1]:8081;\n", ""), own),
                ("the only one has [::1] only", VHOST.replace("    listen 127.0.0.1:8081;\n", ""), own),
                ("one address twice", VHOST.replace("[::1]:8081", "127.0.0.1:8081"), own),
                ("a listen of a block inside", VHOST + beside(f"    types {{\n{both}    }}\n"), own),
                ("no block at all", VHOST + "server;\n", own),
                ("an argument", VHOST.replace("server {", "server shop {", 1), shape),
                ("an argument on the second", VHOST + beside(both, "server default {"), shape),
                ("a server in a server", VHOST.replace("    location / {", beside(both) + "    location / {"), shape),
                ("a server in a location", VHOST.replace("        include /etc/nginx/proxy_params;",
                                                         beside(both)), shape)):
            with self.subTest(why):
                self.assertNotEqual(text, VHOST)
                self.assertIn(words, ROOT.vhost_problem("shop", text, 8080)[0] or "it is accepted")
        with self.assertRaisesRegex(ROOT.Refused, "each server block has its own listen"):
            self.vhost(VHOST + beside(""))
        self.assertFalse(os.path.lexists(self.tmp + "/etc/nginx/sites-available/shop"))
        said = self.vhost(VHOST + beside(both) + beside(both).replace("old.", "older."))     # each block has both
        self.assertIn("serves shop.example.com, www.shop.example.com, old.example.com, older.example.com on "
                      "127.0.0.1:8081 and [::1]:8081", said)

    def test_a_brace_after_a_dollar_does_not_make_a_listen_that_nginx_does_not_read(self):
        """nginx reads ${ as the start of a variable, inside the word: the words after it are arguments of the same
        directive, so a listen there is none. A reader that opens a block at that brace would count it."""
        hidden = ("    gzip_types ${}listen 127.0.0.1:8081;\n    gzip_types ${}listen [::1]:8081;\n"
                  "    server_name old.example.com;\n")
        for text in (f"server {{\n{hidden}}}\n", "a ${}b c;", "a b${}c d;", "a ${ b; }"):
            with self.subTest(text):
                self.assertIsNone(ROOT.nginx_directives(text))
        with self.assertRaisesRegex(ROOT.Refused, "does not parse"):
            self.vhost(VHOST + f"server {{\n{hidden}}}\n")
        # An escaped dollar, a quoted variable and a dollar before a space are as before
        self.assertEqual(ROOT.nginx_directives('location ~ /a\\${ b "${c}d"; }\nlocation ~ \\.js$ { e $f; }'),
                         [("location", ["~", "/a\\$"], ()), ("b", ["${c}d"], ("location",)),
                          ("location", ["~", "\\.js$"], ()), ("e", ["$f"], ("location",))])

    def test_vhost_new_refuses_a_taken_port_or_name(self):
        self.listening = "LISTEN 0 511 127.0.0.1:8081 0.0.0.0:*\n"
        with self.assertRaisesRegex(ROOT.Refused, "something listens on port 8081"):
            self.vhost()
        self.listening = ""
        self.put("/etc/nginx/sites-enabled/blog", "server {\n listen 80;\n server_name WWW.shop.example.com;\n"
                 " location ~ /\\. { deny all; }\n location ~* \\.(js|css)$ { expires 7d; }\n}\n")
        with self.assertRaisesRegex(ROOT.Refused, "another vhost serves www.shop.example.com already"):
            self.vhost()
        with patch.object(ROOT, "mode", lambda: "rule-only"), self.assertRaisesRegex(ROOT.Refused, "rule-only"):
            self.vhost()

    def test_a_vhost_that_nginx_refuses_leaves_nginx_and_the_bit_as_they_were(self):
        for why, answers, words in (
                ("nginx -t fails", [(0, "ok"), (1, "nginx: [emerg] unknown directive")], "did not pass"),
                ("a new warning", [(0, "ok"), (0, 'nginx: [warn] conflicting server name "x"')], "no new warning")):
            with self.subTest(why):
                self.nginx = answers
                with self.assertRaisesRegex(ROOT.Refused, words):
                    self.vhost()
                self.assertFalse(os.path.lexists(self.tmp + "/etc/nginx/sites-available/shop"))
                self.assertFalse(os.path.lexists(self.tmp + "/etc/nginx/sites-enabled/shop"))
                self.assertNotIn("vhost_port", json.loads(self.get("/etc/ops-root/apps/shop.json")))
                self.assertEqual(self.sticky, {"/etc/nginx/sites-enabled"})
        self.nginx = [(0, 'nginx: [warn] an old warning'), (0, 'nginx: [warn] an old warning')]
        self.failing = "reload"
        with self.assertRaisesRegex(ROOT.Failed, "took the vhost back"):
            self.vhost()
        self.assertFalse(os.path.lexists(self.tmp + "/etc/nginx/sites-enabled/shop"))
        self.assertNotIn("vhost_port", json.loads(self.get("/etc/ops-root/apps/shop.json")))
        self.assertEqual(self.sticky, {"/etc/nginx/sites-enabled"})
        self.failing, self.nginx = None, [(0, 'nginx: [warn] an old warning')]
        self.assertIn("serves shop.example.com", self.vhost())        # an old warning is not this vhost's


class HubUserManager:
    """The systemd of the hub's user, as a stand-in for hub_systemctl: it reads the unit's file at a daemon-reload, and
    a restart gives a process that runs by the text that it read then. As the real one does (measured on systemd 255), a
    reload moves Type at once, and WatchdogUSec only with the next process."""

    def __init__(self, path):
        self.path, self.asked, self.pid, self.began = path, [], 1200, 50.0
        self.state, self.answers, self.reads, self.takes = "active", True, True, True
        self.starts, self.load = lambda text: True, "loaded"        # does the hub come up with this text
        self.drop_ins, self.fragment, self.at_reload = None, path, lambda: None
        self.trouble = lambda word: None        # an answer of its own to a question, in place of the right one
        self.hides = ()                         # the names that its right answer leaves out
        self.loaded = self.process = self.disk()

    def by_itself(self):
        "The hub ended, and systemd started it again by itself (Restart=always)."
        self.process, self.pid = self.loaded, self.pid + 1

    def disk(self):
        with contextlib.suppress(OSError), open(self.path, encoding="utf-8") as f:
            return f.read()
        return None

    def held(self):
        if self.drop_ins is not None:
            return self.drop_ins
        folder = self.path + ".d"
        return [os.path.join(folder, one) for one in sorted(os.listdir(folder))] if os.path.isdir(folder) else []

    def __call__(self, *words):
        if not self.reads:
            return 1, "Failed to connect to bus"
        self.asked.append(words[0])
        own = self.trouble(words[0])
        if own:
            if words[0] == "show":
                self.asked.pop()
            return own
        if words[0] == "daemon-reload":
            self.at_reload()
            if self.takes:
                self.loaded = self.disk()
            return (0, "") if self.takes else (1, "no")
        if words[0] == "restart":
            assert words == ("restart", "--no-block", "fleet-hub.service"), words
            self.process, self.pid = self.loaded, self.pid + 1
            self.answers = self.starts(self.loaded)
            self.state = "active" if self.answers else "activating"
            return 0, ""
        assert words[0] == "show" and words[2] == "fleet-hub.service", words
        self.asked.pop()
        loaded, process = self.loaded or "", self.process or ""
        rows = {"Type": "notify" if "\nType=notify\n" in loaded else "simple",
                "NotifyAccess": "main" if "\nNotifyAccess=main\n" in loaded else "none",
                "WatchdogUSec": "1min 30s" if "\nWatchdogSec=90\n" in process else "0", "WatchdogTimestamp": "",
                "NRestarts": "0", "MainPID": str(self.pid), "ActiveState": self.state,
                "ActiveEnterTimestamp": "Wed 2026-12-23 00:24:24 UTC",
                "NeedDaemonReload": "no" if self.loaded == self.disk() else "yes", "FragmentPath": self.fragment,
                "DropInPaths": " ".join(self.held()), "LoadState": self.load,
                "ExecMainStartTimestampMonotonic": str(int(self.began * 1e6))}
        assert words[1] == "--property=" + ",".join(rows), words[1]
        return 0, "".join(f"{name}={value}\n" for name, value in rows.items() if name not in self.hides)


class HubUnitForm(HostCase):
    """The form hub-unit show|now|before: the unit of the hub's own service, on a hub whose unit has a drop-in file. The
    hub's user, its systemd and the clock are stand-ins; the unit, its folder and the code that makes its text (this
    folder's lifecycle.py) are files. HubUnitLive runs the whole way against a real systemd."""
    PORT = 8765
    SECRET = "VALUE-9f31c7"                     # the value of each setting here: no answer and no line may hold it
    SETTING = "FOUNDERIZER_CONTROL_SIGN_SOCKET"
    GOOD = f"# the hub's signer\n[Service]\nEnvironment={SETTING}=/run/{SECRET}/ask.sock\n"

    def setUp(self):
        super().setUp()
        self.home = self.tmp + "/home/hub-user"
        self.unit = self.home + "/.config/systemd/user/fleet-hub.service"
        self.drop_in = self.unit + ".d/10-control-signer.conf"
        self.part = self.home + "/.fleet/pilot.db.restore.part"
        self.RUNS = self.part + " is there: a restore of the hub's records runs, or was cut before its end"
        self.GATE = self.RUNS + ". A person decides"        # the restart's own look
        os.makedirs(os.path.dirname(self.drop_in))
        os.mkdir(self.home + "/.fleet")
        os.mkdir(self.tmp + "/passing")
        self.kit = os.path.dirname(os.path.realpath(lifecycle.__file__))
        self.release = lifecycle.hub_unit(self.kit, "/usr/bin/python3", self.home)
        self.earlier = lifecycle.hub_units_before(self.kit, "/usr/bin/python3", self.home)
        self.write(self.unit, self.earlier[2])
        self.write(self.drop_in, self.GOOD)
        self.manager = HubUserManager(self.unit)
        self.clock, self.systemctl = 1000.0, ROOT.hub_systemctl
        self.booted = time.time() - self.clock      # the clock of the files goes with the one of the processes

        def sleep(seconds):
            self.clock += seconds
        fake = types.SimpleNamespace(monotonic=lambda: self.clock, sleep=sleep, strftime=time.strftime,
                                     gmtime=time.gmtime, time=lambda: self.booted + self.clock)
        for patcher in (patch.object(ROOT, "hub_systemctl", lambda *words: self.manager(*words)),
                        patch.object(ROOT, "hub_answers", lambda port: port == self.PORT and self.manager.answers),
                        patch.object(ROOT, "time", fake),
                        patch.object(ROOT.tempfile, "gettempdir", lambda: self.tmp + "/passing"),
                        patch.object(ROOT.os, "geteuid", lambda uid=os.geteuid() or 1003: uid),
                        patch.dict(os.environ, {"HOME": self.home})):
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def write(path, text):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def tree(self):
        "{path: (its lstat's mode, its bytes or its link's words)} of the home of the hub's user."
        found = {}
        for folder, dirs, files in os.walk(self.home):
            for path in (os.path.join(folder, name) for name in dirs + files):
                bits = os.lstat(path).st_mode
                body = os.readlink(path) if stat.S_ISLNK(bits) else None
                if stat.S_ISREG(bits):
                    with open(path, "rb") as f:
                        body = f.read()
                found[path] = (bits, body)
        return found

    def run_as_the_hub(self, word):
        "(exit status, lines) of the part that the hub's user runs. No line of any run holds a setting's value."
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = ROOT.main(["ops-root", "--hub-unit", word, str(self.PORT)])
        self.assertNotIn(self.SECRET, out.getvalue())
        lines = out.getvalue().splitlines()
        if word != "show" and status != 3:
            self.assertRegex(lines[0], rf"^\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d hub-unit {word} begins$")
        return status, lines

    def stops(self, word, why):
        "A stop: the reason is the last word, and no file changed and systemd was asked for nothing but its state."
        before = self.tree()
        status, lines = self.run_as_the_hub(word)
        self.assertEqual((status, self.manager.asked), (3, []), lines)
        self.assertRegex(lines[-1], rf"^[0-9: -]{{19}} refused: .*{why}.*\. Nothing changed$")
        self.assertEqual(self.tree(), before)

    def no_answer(self, word, times, after=0):
        "systemd gives no answer to so many questions of this word, from its reload number after on."
        manager, left = self.manager, [times]

        def trouble(asked):
            if asked == word and left[0] and manager.asked.count("daemon-reload") >= after:
                left[0] -= 1
                return 1, "Failed to connect to bus"
        manager.trouble = trouble

    def fresh(self, text=None):
        "A hub that runs by this text of its unit; with none, by the text of before the watchdog."
        self.write(self.unit, text or self.earlier[2])
        self.write(self.drop_in, self.GOOD)
        self.manager = HubUserManager(self.unit)

    def restore_begins(self):
        "The hub's process of this moment starts to write the records of a restore."
        path = self.home + "/.fleet/pilot.db.restore.part"
        self.write(path, "")
        os.utime(path, (self.booted + self.clock + 0.5,) * 2)

    def full_disk(self, after):
        "From the first question of this word on, no file can be made beside the unit."
        manager, mkstemp = self.manager, tempfile.mkstemp

        def made(*args, **more):
            if after in manager.asked:
                raise OSError(errno.ENOSPC, "No space left on device")
            return mkstemp(*args, **more)
        return patch.object(ROOT.tempfile, "mkstemp", made)

    def ends(self, word, asked, text, pid, last):
        "A run that fails: what it asked of systemd, the text and the process that it leaves, and its whole last line."
        status, lines = self.run_as_the_hub(word)
        manager = self.manager
        self.assertEqual((status, manager.asked, manager.pid), (1, asked, pid), lines)
        self.assertEqual(lines[-1][20:], "failed: " + last)
        self.assertEqual((manager.disk() == text, manager.loaded == text), (True, True), lines)
        self.assertEqual([one for one in os.listdir(os.path.dirname(self.unit)) if one[0] == "."], [])

    # -- the door and the host

    def test_the_door_gives_it_to_a_rule_only_server_as_a_rule_that_writes(self):
        f = ROOT.FORMS["hub-unit"]
        self.assertEqual((f["kind"], f["write"], f["window"], f["reboot"]), ("rule", True, None, False))

        def decide(level, *args):
            return door_targets.decide(
                {"agents": {"ops-one": {"business": "shop", "servers": {"web-1": level}}},
                 "hosts": {"web-1": {"business": "fleet", "mode": "rule-only", "kind": "fleet"}}},
                "ops-one", "web-1", "hub-unit", list(args))
        for word in ("show", "now", "before"):
            d = decide("fix", word)
            self.assertEqual((d.kind, d.write, d.form, d.args), ("rule", True, "hub-unit", [word]))
            self.assertEqual(decide("read", word).kind, "refused")
        for args in ((), ("show", "now"), ("status",)):         # the door's own table says no: no host is asked
            self.assertEqual(decide("fix", *args).kind, "refused")
        with self.assertRaisesRegex(ROOT.Refused, "hub-unit takes nothing on stdin"):
            self.call("hub-unit", "show", data=b"x")

    def test_it_takes_one_word_and_no_other(self):
        for args in ([], ["show", "now"], ["now", "now"], ["now", ""], [""], ["NOW"], ["now "], ["back"], ["--now"],
                     ["fleet-hub.service"], ["../now"]):
            with self.subTest(args=args), self.assertRaisesRegex(ROOT.Refused, "hub-unit takes one word"):
                ROOT.check_args("hub-unit", args)
        for word in ("show", "now", "before"):
            self.assertEqual(ROOT.check_args("hub-unit", [word]), [word])

    def on_the_hub(self, conf=None, uid=4321):
        "This host has the file of the hub's server, and pwd knows the hub's user."
        os.makedirs(self.tmp + "/etc/founderizer-ports", exist_ok=True)
        os.chmod(self.tmp + "/etc/founderizer-ports", 0o755)
        self.put("/etc/founderizer-ports/ports.json",
                 json.dumps({"hub": "hub-user", "hub_port": self.PORT} if conf is None else conf))
        os.chown(self.tmp + "/etc/founderizer-ports", ROOT.os.geteuid(), -1)
        os.chown(self.tmp + "/etc/founderizer-ports/ports.json", ROOT.os.geteuid(), -1)

        def getpwnam(name):
            if name != "hub-user":
                raise KeyError(name)
            return types.SimpleNamespace(pw_name=name, pw_uid=uid, pw_dir="/home/hub-user")
        patcher = patch.object(ROOT.pwd, "getpwnam", getpwnam)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_host_but_the_hubs_refuses_it_and_starts_nothing(self):
        def refused(why):
            before = self.tree()
            for word in ("show", "now", "before"):
                with patch.object(ROOT, "run", side_effect=AssertionError("a program started")), \
                        self.assertRaisesRegex(ROOT.Refused, f"{why}.*so this host is not taken as the hub's server "
                                                             "and nothing changed"):
                    self.call("hub-unit", word)
            self.assertEqual(self.tree(), before)
        refused("/etc/founderizer-ports is not on this host")
        self.on_the_hub()
        os.chmod(self.tmp + "/etc/founderizer-ports", 0o775)        # its group could change the file
        refused("not root's alone")
        os.chmod(self.tmp + "/etc/founderizer-ports", 0o755)
        os.chmod(self.tmp + "/etc/founderizer-ports/ports.json", 0o666)
        refused("not root's alone")
        os.rename(self.tmp + "/etc/founderizer-ports/ports.json", self.tmp + "/etc/real.json")
        refused("ports.json is not on this host")
        os.symlink(self.tmp + "/etc/real.json", self.tmp + "/etc/founderizer-ports/ports.json")
        refused("is a link")
        os.remove(self.tmp + "/etc/founderizer-ports/ports.json")
        for conf in ({}, [], {"hub": "nobody-here"}, {"hub": 7}, {"hub": "../hub-user"}, {"hub": None},
                     {"hub": "hub-user", "hub_port": "8765"}, {"hub": "hub-user", "hub_port": 80},
                     {"hub": "hub-user", "hub_port": True}):
            with self.subTest(conf=conf):
                self.on_the_hub(conf)
                refused("names no user and port of a hub here")
        self.put("/etc/founderizer-ports/ports.json", "no json")
        refused("names no user and port of a hub here")
        self.on_the_hub(uid=0)
        refused("names no user and port of a hub here")

    def root_side(self, word, going=(), lines=(), status=0, out="", later=None):
        """(the answer or the error, the programs that root started) of the form's root side: systemd's answers about
        the run's state in going (then inactive), and the lines that the journal has of runs; later: from its second
        read on."""
        started, states, reads = [], list(going), []

        def run(argv, stdin=None, timeout=900, env=None, *, tail=0):
            if argv[0] == "journalctl":
                self.assertIn("_SYSTEMD_UNIT=ops-root-hub-unit.service", argv)
                reads.append(argv)
                return 0, "".join(f"{line}\n" for line in (lines if later is None or len(reads) == 1 else later))
            started.append(argv)
            return status, out

        def systemctl(*words, timeout=900):
            self.assertEqual(words, ("show", "--property=ActiveState", "ops-root-hub-unit.service"))
            state = states.pop(0) if states else "inactive"
            return (0, f"ActiveState={state}\n") if state else (1, "no answer")
        with patch.object(ROOT, "run", run), patch.object(ROOT, "systemctl", systemctl):
            try:
                return self.call("hub-unit", word), started
            except (ROOT.Refused, ROOT.Failed) as e:
                return e, started
            finally:
                self.assertEqual(states, [], "the form ended before its run did")

    ENV = ["HOME=/home/hub-user", "XDG_RUNTIME_DIR=/run/user/4321", "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "TZ=UTC"]
    PROGRAM = ["/usr/bin/python3", "-IS", "/usr/local/sbin/ops-root", "--hub-unit"]
    BEGINS = "2026-12-28 01:30:00 hub-unit now begins"

    def test_root_starts_the_work_as_the_hubs_user_and_in_a_run_of_its_own(self):
        """now and before are a service of the system's own that the caller does not hold (--no-block): it goes on when
        the caller's connection ends. Root starts this file, and no code and no file of the hub's user."""
        self.on_the_hub()
        done = "2026-12-28 01:30:09 done: the hub runs with this release's text"
        said, started = self.root_side("now", ["inactive", "activating", "activating", "active", "inactive"],
                                       ["2026-12-27 01:00:00 hub-unit now begins", "2026-12-27 01:00:01 failed: old",
                                        self.BEGINS, "2026-12-28 01:30:01 the unit has this release's text", done])
        self.assertEqual(started, [[
            "systemd-run", "--no-block", "--quiet", "--collect", "--unit", "ops-root-hub-unit.service", "--uid",
            "hub-user", "--property=Type=oneshot", "--property=TimeoutStartSec=900", "--property=NoNewPrivileges=yes",
            *("--setenv=" + one for one in self.ENV), "--", *self.PROGRAM, "now", "8765"]])
        self.assertEqual(said, f"{self.BEGINS}\n2026-12-28 01:30:01 the unit has this release's text\n{done}")
        said, started = self.root_side("show", out="Type=simple\nits text: earlier 3\n", lines=[self.BEGINS, done])
        self.assertEqual(started, [["runuser", "-u", "hub-user", "--", "env", "-i", *self.ENV, *self.PROGRAM, "show",
                                    "8765"]])
        self.assertEqual(said, "Type=simple\nits text: earlier 3\nno run of now or before goes on\nthe newest run in "
                               f"the journal:\n{self.BEGINS}\n{done}")

    def test_root_touches_nothing_in_the_home_of_the_hubs_user(self):
        "Bug that this prevents: a link in that home, which its user can make, leads root to another file."
        self.on_the_hub()
        seen, real = [], {name: getattr(os, name) for name in ("open", "lstat", "stat", "listdir", "scandir",
                                                               "readlink")}

        def watch(name):
            def called(*args, **more):
                seen.append(str(args[0] if args else "."))
                return real[name](*args, **more)
            return called
        real_open = open

        def opened(path, *args, **more):
            seen.append(str(path))
            return real_open(path, *args, **more)
        patches = [patch.object(ROOT.os, name, watch(name)) for name in real]
        patches.append(patch("builtins.open", opened))
        for one in patches:
            one.start()
        try:
            for word in ("show", "now", "before"):
                self.root_side(word, lines=[self.BEGINS, "2026-12-28 01:30:09 done: x"])
        finally:
            for one in patches:
                one.stop()
        self.assertTrue([path for path in seen if path.endswith("/ports.json")])    # the watch sees root's reads
        self.assertEqual([path for path in seen if "hub-user" in path or "fleet-hub" in path], [])

    def test_the_runs_last_word_is_the_answer(self):
        self.on_the_hub()
        for last, kind, why in (("refused: a copy of the hub's records runs. Nothing changed", ROOT.Refused,
                                 "^a copy of the hub's records runs. Nothing changed$"),
                                ("failed: the way back is done", ROOT.Failed, "failed: the way back is done$"),
                                ("the unit has this release's text", ROOT.Failed, "the run gave no last word")):
            with self.subTest(last=last):
                said, _ = self.root_side("now", ["inactive", "active"], [self.BEGINS, f"2026-12-28 01:30:09 {last}"])
                self.assertIs(type(said), kind)
                self.assertRegex(str(said), why)
        said, _ = self.root_side("before")                      # systemd could not even start it: no line at all
        self.assertRegex(str(said), "the run gave no last word")
        self.assertIs(type(said), ROOT.Failed)
        said, _ = self.root_side("now", status=1, out="Failed to start transient service unit")
        self.assertEqual((type(said), str(said)), (ROOT.Failed, "Failed to start transient service unit"))

    def test_one_run_at_a_time_and_show_reads_the_run_whose_caller_is_gone(self):
        self.on_the_hub()
        for state in ("active", "activating", "deactivating", None):        # None: systemd did not say
            for word in ("now", "before"):
                with self.subTest(state=state, word=word):
                    said, started = self.root_side(word, [state])
                    self.assertEqual((type(said), started), (ROOT.Refused, []))
                    self.assertIn("a run of hub-unit goes on here, so this one did nothing", str(said))
        said, _ = self.root_side("show", ["activating"], [self.BEGINS])
        self.assertTrue(said.endswith(f"a run of now or before goes on\nthe newest run in the journal:\n"
                                      f"{self.BEGINS}"), said)
        back = "2026-12-28 01:32:09 failed: the hub did not start with this release's text. The way back is done"
        said, _ = self.root_side("show", lines=[self.BEGINS, back])
        self.assertTrue(said.endswith(f"{self.BEGINS}\n{back}"), said)

    def test_show_says_when_the_newest_run_was_cut(self):
        """Bug that this prevents: a run that ended with no last word (its time, a kill, a reboot) looked like one that
        has said all. A line that the journal takes a moment after the run's end is no such run."""
        self.on_the_hub()
        cut = "\nthat run ended with no last word (done, refused or failed): something cut it, and the unit can have " \
              "either text. The rows above give the state now"
        lines = [self.BEGINS, "2026-12-28 01:30:01 the unit has this release's text"]
        said, _ = self.root_side("show", lines=lines)
        self.assertTrue(said.endswith(lines[-1] + cut), said)
        said, _ = self.root_side("show", ["active"], lines)             # it goes on: its last word comes yet
        self.assertTrue(said.endswith(lines[-1]), said)
        done = "2026-12-28 01:30:09 done: the hub runs with this release's text"
        for last in (done, "2026-12-28 01:30:09 refused: x", "2026-12-28 01:30:09 failed: x"):
            said, _ = self.root_side("show", lines=[*lines, last])
            self.assertTrue(said.endswith(last), said)
        said, _ = self.root_side("show", lines=lines, later=[*lines, done])
        self.assertTrue(said.endswith(done), said)
        self.assertTrue(self.root_side("show")[0].endswith("no run is in the journal"))
        self.assertIn("show waits while now or before runs", ROOT.FORMS["hub-unit"]["help"])

    def test_the_part_of_the_hubs_user_never_runs_as_root(self):
        before = self.tree()
        for uid, words in ((0, ["now", "8765"]), (0, ["show", "8765"]), (1003, ["back", "8765"]), (1003, ["now"]),
                           (1003, ["now", "8765", "x"]), (1003, ["now", "x"]), (1003, [])):
            out = io.StringIO()
            with self.subTest(uid=uid, words=words), patch.object(ROOT.os, "geteuid", lambda uid=uid: uid), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(ROOT.main(["ops-root", "--hub-unit", *words]), 3)
            self.assertIn("never root's", out.getvalue())
        self.assertEqual((self.tree(), self.manager.asked), (before, []))

    # -- show

    def test_show_gives_the_state_and_the_names_of_the_settings(self):
        before = self.tree()
        status, lines = self.run_as_the_hub("show")
        self.assertEqual((status, self.manager.asked, self.tree()), (0, [], before))
        digest = hashlib.sha256(self.earlier[2].encode()).hexdigest()
        self.assertEqual(lines, [
            "Type=simple", "NotifyAccess=none", "WatchdogUSec=0", "WatchdogTimestamp=", "NRestarts=0", "MainPID=1200",
            "ActiveState=active", "ActiveEnterTimestamp=Wed 2026-12-23 00:24:24 UTC", "NeedDaemonReload=no",
            f"FragmentPath={self.unit}", f"DropInPaths={self.drop_in}", f"the file {self.unit}: SHA-256 {digest}",
            "its text: earlier 3", f"the drop-in {self.drop_in}: [Service], Environment {self.SETTING}",
            "GET /health: answers", "what a restart would cut: nothing"])
        for text, which in ((self.release, "release"), (self.earlier[0], "earlier 1"), (self.earlier[1], "earlier 2"),
                            (self.release + f"Environment=A={self.SECRET}\n", "unknown")):
            self.write(self.unit, text)
            self.assertIn(f"its text: {which}", self.run_as_the_hub("show")[1])

    def test_show_says_what_it_finds_where_now_would_stop(self):
        self.write(self.unit + ".d/20-more.conf", f"[Service]\nNice=5\nEnvironment=B={self.SECRET}\n")
        elsewhere = self.home + "/elsewhere.conf"
        self.write(elsewhere, f"[Service]\nMemoryMax={self.SECRET}\n")
        self.manager.drop_ins = [self.drop_in, elsewhere, "/usr/lib/systemd/user/service.d/10-any.conf"]
        os.symlink("/etc/hostname", self.unit + ".d/30-link.conf")
        self.manager.answers = False
        lines = self.run_as_the_hub("show")[1]
        self.assertIn(f"the drop-in {self.unit}.d/20-more.conf: [Service], Nice, Environment B", lines)
        self.assertIn(f"the drop-in {elsewhere}: [Service], MemoryMax", lines)
        self.assertIn(f"a drop-in: {self.unit}.d/30-link.conf is a link, or no plain file with a text of at most 64 "
                      "KiB", lines)
        self.assertFalse([line for line in lines if "10-any.conf:" in line])
        self.assertIn("GET /health: does not answer", lines)
        self.manager.reads = False
        self.assertEqual(self.run_as_the_hub("show")[1][0], "systemd of the hub's user does not answer")

    def test_a_drop_ins_values_are_never_named(self):
        s = self.SECRET
        for text, names in (
                (f'[Service]\nEnvironment="A={s} {s}" B={s}\nEnvironment=C={s}\\\n  D={s}\n',
                 ["[Service]", "Environment A", "Environment B", "Environment C", "Environment D"]),
                (f"[Service]\nEnvironment={s}\nEnvironment='A={s}\nEnvironmentFile=/run/{s}\n",
                 ["[Service]", *["Environment (a name that cannot be read)"] * 2, "EnvironmentFile"]),
                (f"# {s}\n; {s}\n  # {s}\n[{s}]\n{s}\n{s}=1\n=\n", ["(a line that is no setting)"] * 4),
                (f"[Service]\n# {s} \\\nEnvironment=A={s}\n", ["[Service]", "Environment A"]),
                (f"[Service]\r\n# {s}\rNice={s}\r\nEnvironment=A={s} \\\r\n B={s}\0MemoryMax={s}\n",
                 ["[Service]", "Nice", "Environment A", "Environment B", "MemoryMax"]), ("", [])):
            with self.subTest(text=text):
                self.assertEqual(ROOT.hub_settings(text), names)
                self.assertNotIn(s, str(ROOT.hub_settings(text)))

    # -- now: the stops

    def test_now_stops_at_a_text_that_no_release_wrote(self):
        for text in (self.earlier[2] + "Nice=5\n", self.earlier[2].replace("Type=simple", "Type=exec"),
                     self.release.replace(self.home, "/home/other"), self.release * 9):
            self.write(self.unit, text)
            self.stops("now", "has a text that no release wrote|gives no text to compare with")
        code = self.tmp + "/code"
        os.mkdir(code)
        for body in (None, f"raise RuntimeError({self.SECRET!r})\n", f"import {self.SECRET.replace('-', '_')}\n",
                     "hub_unit = None\n"):
            if body:
                self.write(code + "/lifecycle.py", body)
            self.write(self.unit, self.earlier[2].replace(self.kit, code))
            self.stops("now", "gives no text to compare with")
        self.write(self.unit, "")
        self.stops("now", "gives no text to compare with")
        os.remove(self.unit)
        self.stops("now", "is a link, or no plain file with a text")

    def test_now_stops_at_a_link_and_at_another_file(self):
        os.rename(self.unit, self.home + "/real")
        os.symlink(self.home + "/real", self.unit)
        self.stops("now", "fleet-hub.service is a link, or no plain file with a text")
        self.stops("before", "fleet-hub.service is a link, or no plain file with a text")
        os.remove(self.unit)
        os.rename(self.home + "/real", self.unit)
        self.manager.fragment = "/run/user/4321/systemd/transient/fleet-hub.service"
        self.stops("now", "systemd reads the hub's unit from another file")
        self.manager.fragment = ""                                  # systemd knows no such unit
        self.stops("before", "systemd reads the hub's unit from another file")
        self.manager.fragment = self.unit
        os.rename(self.unit + ".d", self.home + "/folder")
        os.symlink(self.home + "/folder", self.unit + ".d")
        self.stops("now", "fleet-hub.service.d is a link, or no folder")
        self.stops("before", "fleet-hub.service.d is a link, or no folder")
        os.remove(self.unit + ".d")
        os.rename(self.home + "/folder", self.unit + ".d")
        os.rename(self.drop_in, self.home + "/conf")
        os.symlink(self.home + "/conf", self.drop_in)
        self.stops("now", "10-control-signer.conf is a link, or no plain file with a text")

    def test_now_stops_at_a_second_drop_in_and_at_none(self):
        second = self.unit + ".d/20-more.conf"
        self.write(second, "[Service]\nNice=5\n")
        self.stops("now", "10-control-signer.conf is not the only drop-in file")
        self.manager.drop_ins = [self.drop_in]                      # systemd has not read the second one yet
        self.stops("now", "10-control-signer.conf is not the only drop-in file")
        os.remove(second)
        self.manager.drop_ins = [self.drop_in, "/etc/systemd/user/fleet-hub.service.d/90-other.conf"]
        self.stops("now", "10-control-signer.conf is not the only drop-in file")
        self.manager.drop_ins = None
        os.rename(self.drop_in, self.unit + ".d/11-control-signer.conf")
        self.stops("now", "10-control-signer.conf is not the only drop-in file")
        os.remove(self.unit + ".d/11-control-signer.conf")
        for word in ("now", "before"):                              # such a hub writes its unit itself
            self.stops(word, "has no drop-in file: such a hub writes its unit itself, at its start")
        self.write(self.drop_in, self.GOOD)
        self.manager.drop_ins = [self.drop_in, "/usr/lib/systemd/user/service.d/10-any.conf"]   # of a system package
        self.assertEqual(self.run_as_the_hub("now")[0], 0)

    def test_now_stops_at_another_setting(self):
        name, value = self.SETTING, f"/run/{self.SECRET}/ask.sock"
        for body in (f"[Service]\nEnvironment=FOUNDERIZER_OTHER={value}\n", f"[Service]\nEnvironment={name}2={value}\n",
                     f"[Service]\nEnvironment={name}={value} B={value}\n",
                     f"[Service]\nEnvironment={name}={value}\nEnvironment=B={value}\n",
                     f"[Service]\nEnvironment={name}={value}\nEnvironment={name}={value}\n",
                     f"[Service]\nEnvironment={name}={value}\nWatchdogSec=0\n",
                     f"[Service]\nEnvironment={name}={value}\\\n B={value}\n",
                     f"[Service]\n[Unit]\nEnvironment={name}={value}\n", f"[Unit]\nEnvironment={name}={value}\n",
                     f"Environment={name}={value}\n", f"[Service]\nEnvironment={name}=\n",
                     f"[Service]\nEnvironmentFile=/run/{self.SECRET}\n", "[Service]\n", ""):
            with self.subTest(body=body):
                self.write(self.drop_in, body)
                self.stops("now", f"10-control-signer.conf sets something else than {name} alone")
        for body in (f'[Service]\nEnvironment="{name}={value}"\n', f"\n; x\n[Service]\n\nEnvironment = {name}={value}"):
            with self.subTest(body=body):
                self.write(self.unit, self.earlier[2])
                self.write(self.drop_in, body)
                self.manager = HubUserManager(self.unit)
                self.assertEqual(self.run_as_the_hub("now")[0], 0)

    def test_now_stops_while_a_release_a_copy_or_a_restore_runs(self):
        """A folder counts from the start of the hub's own process on: an older one is what a stopped hub left, and one
        of another user, or a file or a link with such a name, is no work of the hub."""
        born = time.time() - self.clock + self.manager.began
        for folder, name, why in ((self.home + "/.fleet", "founderizer-copy-ab12", "a copy of the hub's records runs"),
                                  (self.tmp + "/passing", "founderizer-release-ab12", "a release of the hub runs"),
                                  (self.tmp + "/passing", "founderizer-bundle-ab12", "a release of the hub runs")):
            path = os.path.join(folder, name)
            os.mkdir(path)
            os.chown(path, ROOT.os.geteuid(), -1)
            self.stops("now", why)
            self.write(self.unit, self.release)         # which before would change
            self.manager = HubUserManager(self.unit)
            self.stops("before", why)
            self.write(self.unit, self.earlier[2])
            self.manager = HubUserManager(self.unit)
            os.utime(path, (born - 60, born - 60))
            self.assertEqual(ROOT.hub_busy(ROOT.hub_shown()), [])
            os.utime(path, (born + 60, born + 60))
            self.assertEqual(ROOT.hub_busy(ROOT.hub_shown()), [why])
            with patch.object(ROOT.os, "geteuid", lambda: 77):
                self.assertEqual(ROOT.hub_busy(ROOT.hub_shown()), [])
            os.rmdir(path)
            os.symlink("/", path)
            self.assertEqual(ROOT.hub_busy(ROOT.hub_shown()), [])
            os.remove(path)
        for name, why in (("pilot.db.restore", "a restore of the hub's records waits for the hub's next start"),
                          ("pilot.db.restore.part", re.escape(self.RUNS))):
            self.write(f"{self.home}/.fleet/{name}", "")
            self.stops("now", why)
            os.remove(f"{self.home}/.fleet/{name}")
        os.rename(self.home + "/.fleet", self.home + "/.gone")
        self.stops("now", "so a copy or a release would not be seen")

    def test_a_file_is_compared_by_its_bytes_and_as_a_whole(self):
        """Bugs that this prevents: a unit with other line ends passed as the release's text, a drop-in's setting behind
        a lone carriage return or a zero byte, each of which ends a line for systemd, was a comment to now, and of a
        file above the limit only the first part was read."""
        self.write(self.unit, self.earlier[2].replace("\n", "\r\n"))
        self.stops("now", "has a text that no release wrote|gives no text to compare with")
        self.write(self.unit, self.earlier[2].replace("[Install]\n", "[Install]\r\n"))
        for word in ("now", "before"):
            self.stops(word, "has a text that no release wrote")
        with open(self.unit, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        lines = self.run_as_the_hub("show")[1]
        self.assertIn(f"the file {self.unit}: SHA-256 {digest}", lines)
        self.assertIn("its text: unknown", lines)
        self.write(self.unit, self.earlier[2])
        for body in (f"{self.GOOD}# x\rNice=5\n", f"{self.GOOD}; x\0Nice=5\n",
                     self.GOOD.replace(".sock", ".so\0Nice=5"), self.GOOD.replace(".sock", ".so\rNice=5")):
            self.write(self.drop_in, body)
            self.stops("now", "10-control-signer.conf sets something else than")
        limit = 64 * 1024
        self.write(self.drop_in, f"{self.GOOD}#{'x' * limit}\nNice=5\n")
        self.stops("now", "10-control-signer.conf is a link, or no plain file with a text of at most 64 KiB")
        self.write(self.drop_in, self.GOOD + "#" * (limit - len(self.GOOD)))        # the last size that is read
        self.assertEqual(self.run_as_the_hub("now")[0], 0)

    def test_now_stops_when_the_hub_or_its_systemd_does_not_answer(self):
        self.manager.answers = False
        self.stops("now", "the hub does not answer GET /health")
        self.manager.answers, self.manager.reads = True, False
        self.stops("now", "systemd of the hub's user does not answer")
        self.stops("before", "systemd of the hub's user does not answer")

    # -- now: the start, and the way back

    def test_now_writes_the_releases_text_and_restarts_the_hub_once(self):
        os.chmod(self.unit, 0o640)
        for at, text in enumerate(self.earlier):
            with self.subTest(earlier=at + 1):
                self.write(self.unit, text)
                self.manager, before = HubUserManager(self.unit), self.tree()
                status, lines = self.run_as_the_hub("now")
                self.assertEqual((status, self.manager.asked), (0, ["daemon-reload", "restart"]), lines)
                self.assertEqual(self.tree(), {**before, self.unit: (stat.S_IFREG | 0o640, self.release.encode())})
                self.assertRegex(lines[-1], "^[0-9: -]{19} done: the hub runs with this release's text$")
                for row in ("Type=notify", "NotifyAccess=main", "WatchdogUSec=1min 30s", "MainPID=1201",
                            "NeedDaemonReload=no", "its text: release"):
                    self.assertIn(row, [line[20:] for line in lines])

    def test_a_second_now_says_so_and_restarts_nothing(self):
        self.run_as_the_hub("now")
        self.manager.asked.clear()
        held, before = os.lstat(self.unit), self.tree()
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked, self.tree()), (0, [], before))
        self.assertEqual(os.lstat(self.unit).st_ino, held.st_ino)
        self.assertRegex(lines[-1], "done: the hub runs with this release's text already: nothing changed and "
                                    "nothing restarted$")
        self.manager.answers = False                    # the text is there, and no hub that works: that is not "done"
        self.stops("now", "the hub does not answer GET /health")

    def test_a_text_that_no_process_runs_by_yet_is_not_already_there(self):
        """The unit has the release's text and systemd read it, but the hub's process is from before: its watchdog is
        off (WatchdogUSec=0), so now restarts it. The same when systemd did not read the file yet."""
        for loads in (True, False):
            with self.subTest(loads=loads):
                self.write(self.unit, self.earlier[2])
                self.manager = HubUserManager(self.unit)
                self.write(self.unit, self.release)
                if loads:
                    self.manager.loaded = self.release
                status, lines = self.run_as_the_hub("now")
                self.assertEqual((status, self.manager.asked), (0, ["daemon-reload", "restart"]), lines)
                self.assertIn("WatchdogUSec=1min 30s", [line[20:] for line in lines])

    def test_a_hub_that_does_not_start_in_time_gets_its_earlier_text_back(self):
        self.manager.starts = lambda text: text != self.release
        before, begun = self.tree(), self.clock
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked), (1, ["daemon-reload", "restart"] * 2), lines)
        self.assertEqual(self.tree(), before)               # which was the text of before the watchdog
        self.assertTrue(120 <= self.clock - begun < 130, self.clock - begun)
        said = [line[20:] for line in lines]
        self.assertIn("the hub did not answer as a new process within 120 seconds: the way back begins", said)
        self.assertEqual(said[-1], "failed: the hub did not answer as a new process within 120 seconds. The way back "
                                   "is done: it runs with the text of before the watchdog")
        for row in ("WatchdogUSec=0", "MainPID=1202", "its text: earlier 3", "GET /health: answers"):
            self.assertIn(row, said)

    def test_an_old_process_that_still_answers_is_no_start(self):
        "A restart that systemd takes and does not do: the hub answers, but as the process of before."
        manager = self.manager

        def deaf(*words):
            if words[0] == "restart":
                manager.asked.append("restart")
                return 0, ""
            return manager(*words)
        with patch.object(ROOT, "hub_systemctl", deaf):
            status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, manager.asked), (1, ["daemon-reload", "restart"] * 2))
        self.assertRegex(lines[-1], "the way back failed too: the hub did not answer as a new process within 120 "
                                    "seconds. The hub needs a person now$")
        self.fresh()
        manager = self.manager

        def begins(word):                       # the process of before is the one of the last look, not of the first
            if word == "show" and manager.asked == ["daemon-reload", word] and manager.pid == 1200:
                manager.by_itself()
            return (0, "") if word == "restart" and manager.pid == 1201 and manager.asked.count(word) == 1 else None
        manager.trouble = begins
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, manager.asked, manager.pid), (1, ["daemon-reload", "restart"] * 2, 1202), lines)
        self.assertRegex(lines[-1], "The way back is done: it runs with the text of before the watchdog$")

    def test_a_process_that_does_not_stay_is_no_start(self):
        "An answer counts only of a process that systemd names, and that is still there and active after it."
        def none(asks):
            self.manager.pid = 0

        def another(asks):
            self.manager.pid += asks

        def stops(asks):
            self.manager.state = "deactivating" if asks else "active"
        for change in (none, another, stops):
            with self.subTest(change=change.__name__):
                self.fresh()

                def starts(text, change=change):
                    if text == self.release:
                        change(False)
                    return True

                def answers(port, change=change):
                    if self.manager.process == self.release:
                        change(True)
                    return True
                self.manager.starts = starts
                with patch.object(ROOT, "hub_answers", answers):
                    status, lines = self.run_as_the_hub("now")
                self.assertEqual((status, self.manager.asked, self.manager.process),
                                 (1, ["daemon-reload", "restart"] * 2, self.earlier[2]), lines)
                self.assertRegex(lines[-1], "The way back is done: it runs with the text of before the watchdog$")

    def test_a_way_back_that_fails_too_says_that_a_person_is_needed(self):
        self.manager.starts, begun = lambda text: False, self.clock
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked), (1, ["daemon-reload", "restart"] * 2))
        self.assertTrue(240 <= self.clock - begun < 260, self.clock - begun)
        self.assertRegex(lines[-1], "^[0-9: -]{19} failed: the hub did not answer as a new process within 120 seconds, "
                                    "and the way back failed too: .* The hub needs a person now$")
        self.assertEqual(self.manager.disk(), self.earlier[2])

    def test_a_look_that_breaks_does_not_stop_the_way_back(self):
        "Bug that this prevents: an error in the wait for the hub ended the run with the new text and no hub."
        asked = []

        def answers(port):
            if self.manager.pid == 1201:
                asked.append(port)
                raise MemoryError(self.SECRET)
            return self.manager.answers
        with patch.object(ROOT, "hub_answers", answers):
            status, lines = self.run_as_the_hub("now")
        self.assertGreater(len(asked), 50)
        self.assertEqual((status, self.manager.asked), (1, ["daemon-reload", "restart"] * 2))
        self.assertRegex(lines[-1], "The way back is done")

    def test_nothing_restarts_when_systemd_does_not_take_the_text(self):
        """The unit's text goes back, and the hub was never restarted: systemd that does not read its units again, one
        that does not hold the unit as loaded, a drop-in file that came in this moment, and a disk that is full."""
        def second():
            self.write(self.unit + ".d/20-more.conf", "[Service]\nNice=5\n")

        for change, why in ((lambda: setattr(self.manager, "takes", False), "systemd did not read its units again"),
                            (lambda: setattr(self.manager, "load", "bad-setting"), "does not hold .* as loaded"),
                            (lambda: setattr(self.manager, "at_reload", second), "holds another drop-in file")):
            with self.subTest(why=why):
                self.write(self.unit, self.earlier[1])
                self.manager = HubUserManager(self.unit)
                change()
                status, lines = self.run_as_the_hub("now")
                self.assertEqual((status, set(self.manager.asked)), (1, {"daemon-reload"}), lines)
                self.assertRegex(lines[-1], rf"failed: .*{why}.*\. The hub was not restarted\. Its (unit|text)")
                with open(self.unit) as f:
                    self.assertEqual(f.read(), self.earlier[1])
        os.remove(self.unit + ".d/20-more.conf")
        self.manager, before = HubUserManager(self.unit), self.tree()
        with patch.object(ROOT.os, "replace", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, set(self.manager.asked)), (1, {"daemon-reload"}))
        self.assertRegex(lines[-1], r"could not be written \(No space left on device\)\. The hub was not restarted\. "
                                    "Its unit has its text of before$")
        self.assertEqual(self.tree(), before)               # and no half file stays
        self.manager.asked.clear()
        with patch.object(ROOT.tempfile, "mkstemp", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            for word in ("now", "before"):
                self.stops(word, r"no file could be written beside .* \(No space left on device\)")
                self.fresh(self.release)
        # every text is written, and whole, before the first rename, and not the first text alone
        for of, name, full in ((ROOT.tempfile, "mkstemp", 2), (ROOT.tempfile, "mkstemp", 3), (ROOT.os, "fsync", 2)):
            with self.subTest(name=name, full=full):
                self.fresh(self.earlier[1])
                real, made = getattr(of, name), []

                def one_fails(*args, real=real, made=made, full=full, **more):
                    made.append(args)
                    if len(made) == full:
                        raise OSError(errno.ENOSPC, "No space left on device")
                    return real(*args, **more)
                with patch.object(of, name, one_fails):
                    self.stops("now", r"no file could be written beside .* \(No space left on device\)")
                self.assertEqual(len(made), full)

    def test_what_begins_before_the_restart_stops_it(self):
        """Bug that this prevents: now asked what goes on in the hub, wrote, and restarted, and what began in between
        was cut. The drop-in file is read again too: its name alone does not say what it sets."""
        def changed():
            self.write(self.drop_in, f"[Service]\nEnvironment=OTHER={self.SECRET}\n")

        def linked():
            os.rename(self.drop_in, self.home + "/elsewhere")
            os.symlink(self.home + "/elsewhere", self.drop_in)

        def folder(path):
            def made():
                os.makedirs(path, exist_ok=True)
                os.chown(path, ROOT.os.geteuid(), -1)
            return made
        for begins, why in ((folder(self.home + "/.fleet/founderizer-copy-ab12"), "a copy of the hub's records runs"),
                            (folder(self.tmp + "/passing/founderizer-bundle-ab12"), "a release of the hub runs"),
                            (folder(self.home + "/.fleet/pilot.db.restore.part"),
                             "a restore of the hub's records runs"),
                            (changed, "10-control-signer.conf has another text now"),
                            (linked, "systemd holds another drop-in file|is a link")):
            with self.subTest(why=why):
                self.fresh()
                held = self.tree()
                self.manager.at_reload = lambda begins=begins: self.manager.asked == ["daemon-reload"] and begins()
                status, lines = self.run_as_the_hub("now")
                for path in (self.home + "/.fleet/founderizer-copy-ab12", self.tmp + "/passing/founderizer-bundle-ab12",
                             self.home + "/.fleet/pilot.db.restore.part"):
                    with contextlib.suppress(FileNotFoundError):
                        os.rmdir(path)
                self.assertEqual((status, self.manager.asked, self.manager.pid), (1, ["daemon-reload"] * 2, 1200),
                                 lines)
                self.assertRegex(lines[-1], f"failed: .*({why}).*\\. The hub was not restarted\\. Its unit has its "
                                            "text of before$")
                self.assertEqual(self.tree()[self.unit], held[self.unit])
                if os.path.islink(self.drop_in):
                    os.remove(self.drop_in)
        self.fresh()
        busy, asked = ROOT.hub_busy, []

        def breaks(shown):
            asked.append(shown)
            if len(asked) == 2:
                raise ValueError(self.SECRET)
            return busy(shown)
        with patch.object(ROOT, "hub_busy", breaks):
            status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked), (1, ["daemon-reload"] * 2), lines)
        self.assertRegex(lines[-1], "ValueError in the last look before the restart. The hub was not restarted")

    OTHER = "At the last look the hub was another process than before (MainPID 1201, active). Its unit has "

    def test_a_restore_that_begins_later_is_not_cut(self):
        """Bug that this prevents: the looks before a restart did not hold on each way to it, so a restore that began
        after the last of them was cut. The restart itself looks now. And the unit keeps the text by which the hub's
        process runs: under the text of before, systemd ends a process that has the watchdog."""
        def changed():
            self.write(self.drop_in, f"[Service]\nEnvironment=OTHER={self.SECRET}\n")

        for begins, why in ((self.restore_begins, self.RUNS),
                            (changed, "10-control-signer.conf has another text now")):
            with self.subTest("now, and systemd starts the hub again by itself with the new text", why=why):
                self.fresh()

                def again(word, manager=self.manager, begins=begins):
                    if word == "show" and manager.asked == ["daemon-reload", word] and manager.pid == 1200:
                        manager.by_itself()
                        begins()
                self.manager.trouble = again
                self.ends("now", ["daemon-reload"] * 2, self.release, 1201,
                          f"{why}. {self.OTHER}this release's text, by which it runs")
            with contextlib.suppress(FileNotFoundError):
                os.remove(self.home + "/.fleet/pilot.db.restore.part")

        def copy():
            os.makedirs(self.home + "/.fleet/founderizer-copy-ab12", exist_ok=True)
            os.chown(self.home + "/.fleet/founderizer-copy-ab12", ROOT.os.geteuid(), -1)
        for answers, begins, why in ((True, self.restore_begins, self.RUNS), (False, self.restore_begins, self.GATE),
                                     (True, copy, "a copy of the hub's records runs")):
            with self.subTest("before, during its reload", answers=answers, why=why):
                self.fresh(self.release)
                self.manager.answers, self.manager.at_reload = answers, begins
                with self.full_disk(after="daemon-reload"):
                    self.ends("before", ["daemon-reload"] * 2, self.release, 1200,
                              f"{why}. The hub was not restarted. Its unit has this release's text")
            with contextlib.suppress(FileNotFoundError):
                os.remove(self.home + "/.fleet/pilot.db.restore.part")

    def test_a_way_back_does_not_cut_a_restore(self):
        """The new hub is silent and a restore runs in it, from before the way back or from one of its tries on. A disk
        that is full by then changes nothing: the release's text has a second spare."""
        for tries in (1, 2, 5):
            with self.subTest(tries=tries):
                self.fresh()
                manager = self.manager

                def refuses(word, manager=manager, tries=tries):
                    if word == "daemon-reload" and manager.asked.count(word) == 1 + tries:
                        self.restore_begins()
                    return (1, "") if word == "restart" and manager.asked.count(word) > 1 else None
                manager.trouble = refuses
                with patch.object(ROOT, "hub_answers", lambda port, manager=manager: manager.pid == 1200), \
                        self.full_disk(after="restart"):
                    self.ends("now", ["daemon-reload", "restart"] * tries + ["daemon-reload"] * 2, self.release, 1201,
                              f"{self.GATE}. {self.OTHER}this release's text, by which it runs")
            os.remove(self.home + "/.fleet/pilot.db.restore.part")

    def test_a_restores_file_of_any_age_stops_the_way_back_of_an_active_hub_alone(self):
        """A file from before the hub's process stops it too: a hub removes such a file before it says that it is ready,
        so beside an active one it is there only when that failed, and the watchdog ends a hub that hangs. With no
        active process there is no restore to cut, and the hub would stay down."""
        part, hidden = self.home + "/.fleet/pilot.db.restore.part", ("ExecMainStartTimestampMonotonic",)
        for state, hides in (("active", ()), ("activating", ()), ("active", hidden)):
            with self.subTest(state=state, hides=hides):
                self.fresh()
                manager = self.manager

                def cut(word, manager=manager, state=state, hides=hides):
                    if word == "restart" and manager.asked.count(word) == 1:
                        self.restore_begins()
                        manager.began = self.clock + (1 if state == "active" else 0)
                        if hides:
                            os.utime(part, (self.booted - 60,) * 2)
                    if word == "show" and manager.pid == 1201:
                        manager.state = state
                manager.hides, manager.trouble = hides, cut
                with patch.object(ROOT, "hub_answers", lambda port, manager=manager: manager.pid != 1201):
                    if state == "active":
                        self.ends("now", ["daemon-reload", "restart"] + ["daemon-reload"] * 2, self.release, 1201,
                                  f"{self.GATE}. {self.OTHER}this release's text, by which it runs")
                    else:
                        self.ends("now", ["daemon-reload", "restart"] * 2, self.earlier[2], 1202, "the hub did not "
                                  "answer as a new process within 120 seconds. The way back is done: it runs with the "
                                  "text of before the watchdog")
            os.remove(part)

    def test_an_error_of_the_disk_is_no_sign_that_no_restore_runs(self):
        """Bug that this prevents: each look for a restore's file took an error of the disk for "no file", so now
        changed the unit, and a way back restarted a hub that wrote the records of a restore."""
        lstat, broken = os.lstat, []

        def looked(path, *args, **more):
            if broken and path == self.part:
                raise OSError(errno.EIO, "Input/output error", path)
            return lstat(path, *args, **more)
        why = self.part + " could not be looked at (Input/output error), so a restore would not be seen"
        for word, text in (("now", None), ("before", self.release)):        # the first look, of a hub that answers
            self.fresh(text)
            self.restore_begins()
            held = self.tree()
            with self.subTest(word), patch.object(ROOT.os, "lstat", looked):
                broken.append(True)
                status, lines = self.run_as_the_hub(word)
                broken.clear()
                self.assertEqual((status, self.manager.asked), (3, []), lines)
                self.assertEqual(lines[-1][20:], f"refused: {why}. Nothing changed")
                self.assertEqual(self.tree(), held)
        with self.subTest("the way back of now"), patch.object(ROOT.os, "lstat", looked):
            os.remove(self.part)
            self.fresh()
            manager = self.manager

            def cut(word):
                if word == "restart":
                    manager.began = self.clock
                    self.restore_begins()
                    broken.append(True)
            manager.trouble = cut
            with patch.object(ROOT, "hub_answers", lambda port: manager.pid == 1200):
                self.ends("now", ["daemon-reload", "restart"] + ["daemon-reload"] * 2, self.release, 1201,
                          f"{why}. A person decides. {self.OTHER}this release's text, by which it runs")
        with self.subTest("before, of a silent hub"), patch.object(ROOT.os, "lstat", looked):
            self.fresh(self.release)
            self.manager.answers = False
            self.ends("before", ["daemon-reload"] * 2, self.release, 1200, f"{why}. A person decides. The hub was not "
                      "restarted. Its unit has this release's text")

    def test_a_clock_that_was_set_hides_no_restore(self):
        """Bug that this prevents: after the server's clock was set forward, the file of a restore that ran looked older
        than the hub's process, as what a cut restore left, and the way back cut the restore."""
        manager = self.manager

        def cut(word):
            if word == "restart":
                manager.began = self.clock
                self.restore_begins()
                self.booted += 180
        manager.trouble = cut
        with patch.object(ROOT, "hub_answers", lambda port: manager.pid == 1200):
            self.ends("now", ["daemon-reload", "restart"] + ["daemon-reload"] * 2, self.release, 1201,
                      f"{self.GATE}. {self.OTHER}this release's text, by which it runs")

    def test_a_restore_can_begin_at_every_question_of_a_run(self):
        """The rule of the tests above for each moment: a restore begins at the first question that a run asks of
        systemd, then at the second, and so on. Once its file is there, no restart is asked for, and the run ends with
        the same process and with a text of its kind."""
        part = self.home + "/.fleet/pilot.db.restore.part"

        def one_run(word, silent, late, again, moment):
            """The number of questions. silent: the hub does not answer with the release's text. late: the restarts
            whose call ends with 124. again: the question at which systemd starts the hub again by itself."""
            self.fresh(self.release if word == "before" else None)
            manager, asked, begun = self.manager, [], []

            def started(_text=None):            # a start removes such a file, as the hub's own does
                manager.began = self.clock
                with contextlib.suppress(FileNotFoundError):
                    os.remove(part)
                return True

            def trouble(question):
                self.clock += 1
                asked.append(question)
                if question == "restart":
                    self.assertFalse(os.path.lexists(part), "a restart was asked for while a restore ran")
                if len(asked) == again:
                    manager.by_itself()
                    started()
                if len(asked) == moment:
                    self.restore_begins()
                    begun.append(manager.pid)
                if question == "restart" and asked.count(question) in late:
                    return 124, ""
            manager.starts, manager.trouble = started, trouble
            with patch.object(ROOT, "hub_answers", lambda port: not silent or manager.process != self.release), \
                    patch.object(ROOT, "HUB_WAIT", 4), patch.object(ROOT, "hub_show", lambda port: []):
                _status, lines = self.run_as_the_hub(word)      # the rows of show come after the last restart
            if os.path.lexists(part):
                self.assertEqual([manager.pid], begun, lines)
                self.assertEqual("\nWatchdogSec=" in manager.loaded, "\nWatchdogSec=" in manager.process, lines)
                os.remove(part)
            return len(asked)
        for way in (("now", False, (), 0), ("now", True, (), 0), ("now", True, (2, 3), 0), ("now", True, (1,), 5),
                    ("now", False, (), 3), ("now", True, (), 3), ("now", False, (1,), 3), ("before", False, (), 0),
                    ("before", False, range(1, 6), 0), ("before", True, (), 0), ("before", True, (1, 2), 0),
                    ("before", True, (1, 2), 4)):
            questions = one_run(*way, None)     # with no restore
            self.assertGreater(questions, 5)
            for moment in range(1, questions + 1):
                with self.subTest(way=way, moment=moment):
                    one_run(*way, moment)

    def test_the_text_that_stays_is_that_of_the_last_process(self):
        "The hub's process can change once more while its text goes back, or end."
        def changed(then, at=1):
            def reload():
                self.write(self.drop_in, f"[Service]\nEnvironment=OTHER={self.SECRET}\n")
                if self.manager.asked.count("daemon-reload") == at:
                    then()
            return reload
        why = "10-control-signer.conf has another text now. "
        self.manager.at_reload = changed(self.manager.by_itself, at=2)
        self.ends("now", ["daemon-reload"] * 3, self.release, 1201,
                  f"{why}{self.OTHER}this release's text, by which it runs")
        self.fresh(self.earlier[1])
        self.manager.at_reload = changed(lambda: setattr(self.manager, "state", "failed"))
        self.ends("now", ["daemon-reload"] * 2, self.earlier[1], 1200, why + "At the last look the hub was another "
                  "process than before (MainPID 1200, failed). Its unit has its text of before")
        self.fresh()                            # the release's text was there, and the process is from before it
        self.write(self.unit, self.release)
        self.manager.at_reload = changed(lambda: None)
        self.ends("now", ["daemon-reload"] * 2, self.earlier[2], 1200, why + "The hub was not restarted. Its unit has "
                  "the text of before the watchdog, by which it runs")
        self.fresh(self.release)                # the text of before was there, and the process is from after it
        self.write(self.unit, self.earlier[2])
        self.manager.at_reload = self.restore_begins
        self.ends("before", ["daemon-reload"] * 2, self.release, 1200, self.RUNS + ". The hub was not restarted. Its "
                  "unit has this release's text, by which it runs")

    def test_a_restart_whose_call_ran_out_of_time_can_still_come(self):
        """Bug that this prevents: "systemd did not take the restart. The hub was not restarted", and then it came. And
        "the hub did not start", of a hub that had started with the new text."""
        late = "systemd did not answer the restart in time (status 124), so it is not known whether it comes"

        def slow(times, comes=None):
            "So many calls run out of time; the first restart comes at this question, which is the reload's or show's."
            manager = self.manager

            def trouble(word):
                if manager.pid == 1200 and (word, manager.asked.count("daemon-reload")) == (comes, 2):
                    manager.by_itself()
                return (124, "") if word == "restart" and manager.asked.count(word) <= times else None
            manager.trouble = trouble
        asked = ["daemon-reload", "restart", "daemon-reload"]
        slow(1)
        self.ends("now", asked, self.earlier[2], 1200, f"{late}. At the last look the hub was the process of before "
                                                       "(MainPID 1200, active). Its unit has its text of before")
        self.fresh()
        slow(1, "show")
        self.ends("now", asked, self.earlier[2], 1201, f"{late}. {self.OTHER}its text of before")
        came = "the restart came, though systemd did not answer it in time (status 124)"
        self.fresh()
        slow(1, "daemon-reload")
        self.ends("now", [*asked, "daemon-reload", "restart"], self.earlier[2], 1202,
                  f"{came}. The way back is done: it runs with the text of before the watchdog")
        self.fresh()
        slow(6, "daemon-reload")
        self.ends("now", asked + ["daemon-reload", "restart"] * 5, self.earlier[2], 1201,
                  f"{came}, and the way back failed too: {late}. The hub needs a person now")
        for answers, asked, text, last in (
                (True, ["daemon-reload"], self.release, "At the last look the hub was the process of before (MainPID "
                                                        "1200, active). Its unit has this release's text"),
                (False, [], self.earlier[2], "The hub needs a person now")):
            with self.subTest(answers=answers):
                self.fresh(self.release)
                self.manager.answers = answers
                slow(5)
                self.ends("before", ["daemon-reload", "restart"] * 5 + asked, text, 1200, f"{late}. {last}")

    def test_a_restart_that_systemd_refuses_puts_the_text_back(self):
        self.no_answer("restart", 1)
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked), (1, ["daemon-reload", "restart", "daemon-reload"]), lines)
        self.assertEqual((self.manager.disk(), self.manager.loaded, self.manager.pid), (self.earlier[2],) * 2 + (1200,))
        self.assertRegex(lines[-1], r"failed: systemd did not take the restart \(status 1\)\. The hub was not "
                                    r"restarted\. Its unit has its text of before$")

    def test_a_hub_that_started_again_by_itself_is_no_start(self):
        """Bug that this prevents: the restart's status was not read, and a hub that systemd had started again by itself
        since the first look counted as the new process: "done", with the old text in the hub."""
        self.no_answer("restart", 1)
        self.manager.at_reload = lambda: self.manager.asked == ["daemon-reload"] and self.manager.by_itself()
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked), (1, ["daemon-reload", "restart", "daemon-reload"]), lines)
        self.assertRegex(lines[-1], r"\(status 1\)\. At the last look the hub was another process than before "
                                    r"\(MainPID 1201, active\)\. Its unit has its text of before$")

    def test_a_restart_that_was_done_though_its_call_failed_goes_back(self):
        self.manager.trouble = lambda word: self.manager.asked == ["daemon-reload", "restart"] and word == "restart" \
            and (self.manager.by_itself() or (124, ""))
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked, self.manager.process),
                         (1, ["daemon-reload", "restart", "daemon-reload", "daemon-reload", "restart"],
                          self.earlier[2]), lines)
        self.assertRegex(lines[-1], "The way back is done: it runs with the text of before the watchdog$")

    def test_no_answer_about_the_process_of_before_is_no_restart(self):
        """Bug that this prevents: a lost answer counted as "no process", so the process of before was a new one, and a
        restart that systemd had refused was "done"."""
        self.no_answer("show", 1, after=1)
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked, self.manager.disk()),
                         (1, ["daemon-reload"] * 2, self.earlier[2]), lines)
        self.assertRegex(lines[-1], r"as loaded\. The hub was not restarted\. Its unit has its text of before$")
        self.fresh()                            # an answer that leaves out the process alone is none either
        self.manager.at_reload = lambda: setattr(
            self.manager, "hides", ("MainPID",) if self.manager.asked == ["daemon-reload"] else ())
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.asked, self.manager.disk()),
                         (1, ["daemon-reload"] * 2, self.earlier[2]), lines)
        self.assertRegex(lines[-1], r"as loaded\. The hub was not restarted\. Its unit has its text of before$")
        for lost in (1, 2):                     # the first or the second look after a reload
            with self.subTest(lost=lost):
                self.fresh(self.release)
                shows = []

                def trouble(word, lost=lost, shows=shows):
                    if word == "show" and "daemon-reload" in self.manager.asked:
                        shows.append(word)
                    return (1, "") if word == "restart" or word == "show" and len(shows) == lost else None
                self.manager.trouble = trouble
                status, lines = self.run_as_the_hub("before")
                self.assertEqual((status, self.manager.pid, self.manager.asked.count("restart")), (1, 1200, 4), lines)
                self.assertRegex(lines[-1], r"failed: systemd did not take the restart \(status 1\)\. The hub was not "
                                            r"restarted\. Its unit has this release's text$")
                self.assertEqual((self.manager.disk(), self.manager.loaded), (self.release,) * 2)

    def test_a_new_process_that_does_not_run_by_the_text_is_no_start(self):
        "A process that began before systemd read the new text: it answers, and its watchdog is not the text's."
        manager = self.manager

        def early(word):
            if word == "restart":
                manager.pid += 1                # by_itself, but with the text of its own begin
                return 0, ""
        manager.trouble = early
        status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, manager.asked), (1, ["daemon-reload", "restart"] * 2), lines)
        self.assertRegex(lines[-1], "The way back is done: it runs with the text of before the watchdog$")

    def test_the_way_back_is_tried_until_systemd_takes_it(self):
        """Bug that this prevents: one question that systemd did not answer, or a disk that was full by then, ended the
        way back and left the hub down."""
        for word in ("daemon-reload", "show", "restart"):
            for times in (1, 4, 5):
                with self.subTest(word=word, times=times):
                    self.fresh(self.earlier[0])
                    self.manager.starts = lambda text: text != self.release
                    self.no_answer(word, times, after=2)
                    begun = self.clock
                    status, lines = self.run_as_the_hub("now")
                    self.assertEqual(self.clock - begun, 120 + 5 * min(times, 4))       # a pause before each try
                    said = [line[20:] for line in lines]
                    self.assertEqual((status, self.manager.disk()), (1, self.earlier[2]), lines)
                    self.assertEqual(len([one for one in said if one.endswith("the next try comes in 5 seconds")]),
                                     min(times, 4))
                    self.assertEqual(self.manager.asked.count("daemon-reload"), 1 + min(times + 1, 5))
                    if times < 5:
                        self.assertRegex(said[-1], "The way back is done: it runs with the text of before the "
                                                   "watchdog$")
                        self.assertIn("GET /health: answers", said)
                    else:
                        self.assertRegex(said[-1], "the way back failed too: systemd (did|does) .*The hub needs a "
                                                   "person now$")
                    self.assertEqual([one for one in os.listdir(os.path.dirname(self.unit)) if one[0] == "."], [])
        self.fresh(self.earlier[0])
        self.manager.starts = lambda text: text != self.release
        with self.full_disk(after="restart"):
            status, lines = self.run_as_the_hub("now")
        self.assertEqual((status, self.manager.disk()), (1, self.earlier[2]), lines)
        self.assertRegex(lines[-1], "The way back is done: it runs with the text of before the watchdog$")

    def test_the_text_of_before_is_put_back_until_systemd_has_it(self):
        for times in (4, 5):
            with self.subTest(times=times):
                self.fresh(self.earlier[1])
                self.no_answer("daemon-reload", times, after=2)
                self.manager.at_reload = lambda: self.write(self.unit + ".d/20-more.conf", "[Service]\nNice=5\n")
                with self.full_disk(after="daemon-reload"):
                    status, lines = self.run_as_the_hub("now")
                self.assertEqual((status, self.manager.disk(), set(self.manager.asked), self.manager.pid),
                                 (1, self.earlier[1], {"daemon-reload"}, 1200), lines)
                self.assertRegex(lines[-1], r"The hub was not restarted\. " + (
                    "Its unit has its text of before$" if times < 5 else "Its text of before is not back in force: "
                    r"systemd did not read its units again\. The hub needs a person now$"))
                os.remove(self.unit + ".d/20-more.conf")

    def test_every_wait_of_a_run_fits_in_the_runs_own_time(self):
        """Bug that this prevents: systemd ends the run at its TimeoutStartSec, in the middle of the way back. Here each
        question to systemd and each look at the hub takes all the time that it may, and most of them fail."""
        def slow(argv, stdin=None, timeout=900, env=None, *, tail=0):
            self.clock += timeout
            return self.manager(*argv[4:])

        def answers_slowly(port):
            self.clock += ROOT.HUB_LOOK
            return self.manager.answers

        def scenario(word, taken, texts=0, stays=0, answers=False, begins=0):
            """The restarts that are refused before one is taken, the looks at the text that is put back, and those at
            the text that stays after a stop: of a restore that begins at this reload, or of a hub that answers."""
            self.fresh(self.release if word == "before" else None)
            self.manager.starts, self.manager.answers = lambda text: False, word == "now" or answers
            manager, lost, left = self.manager, [], []

            def trouble(asked):
                reloads, restarts = manager.asked.count("daemon-reload"), manager.asked.count("restart")
                if asked == "daemon-reload" and reloads == begins:
                    self.restore_begins()
                if asked == "restart" and restarts <= taken:
                    if restarts == 1 and texts:         # the call failed, and the restart was done
                        manager.by_itself()
                        manager.answers = False
                    return 124, ""
                if asked == "show" and texts and 2 <= reloads and len(lost) < texts:
                    lost.append(asked)
                    return 124, ""
                if asked == "show" and stays and reloads > (begins or taken) and len(left) < stays:
                    left.append(asked)
                    return 124, ""
            manager.trouble, begun = trouble, self.clock
            with patch.object(ROOT, "hub_systemctl", self.systemctl), patch.object(ROOT, "run", slow), \
                    patch.object(ROOT, "hub_answers", answers_slowly):
                status, lines = self.run_as_the_hub(word)
            self.assertEqual((status, len(lost), len(left)), (1, texts, stays), lines)
            self.assertRegex(lines[-1], r"\. Its unit has this release's text(, by which it runs)?$" if stays else
                             "the hub did not answer as a new process within 120 seconds. The hub needs a person now$")
            with contextlib.suppress(FileNotFoundError):
                os.remove(self.home + "/.fleet/pilot.db.restore.part")
            return self.clock - begun
        times = [scenario("now", 5, 4), scenario("now", 5, 4, stays=4, begins=11), scenario("before", 4),
                 scenario("before", 4, stays=4, begins=5), scenario("before", 5, stays=4, answers=True)]
        self.assertTrue(all(700 < one < 900 - 30 for one in times[:2]), times)
        self.assertTrue(all(500 < one < 900 - 30 for one in times[2:]), times)

    def test_the_runs_last_word_comes_whatever_breaks(self):
        for broken in ("hub_checked", "hub_put", "hub_show"):
            with self.subTest(broken=broken), patch.object(ROOT, broken, side_effect=ValueError(self.SECRET)):
                self.write(self.unit, self.earlier[2])
                self.manager = HubUserManager(self.unit)
                status, lines = self.run_as_the_hub("now")
                self.assertEqual(status, 0 if broken == "hub_show" else 1)
                self.assertRegex(lines[-1], {"hub_show": "done: the hub runs", "hub_checked": "failed: ValueError in "
                                             "hub-unit now$", "hub_put": "failed: ValueError in a step of hub-unit"}
                                 [broken])

    # -- before

    def test_before_goes_back_to_the_text_of_before_the_watchdog(self):
        self.write(self.unit, self.release)
        self.manager, before = HubUserManager(self.unit), self.tree()
        status, lines = self.run_as_the_hub("before")
        self.assertEqual((status, self.manager.asked), (0, ["daemon-reload", "restart"]), lines)
        self.assertEqual(self.tree(), {**before, self.unit: (before[self.unit][0], self.earlier[2].encode())})
        self.assertIn("WatchdogUSec=0", [line[20:] for line in lines])
        self.assertRegex(lines[-1], "done: the hub runs with the text of before the watchdog$")
        self.manager.asked.clear()
        status, lines = self.run_as_the_hub("before")
        self.assertEqual((status, self.manager.asked), (0, []))
        self.assertRegex(lines[-1], "already: nothing changed and nothing restarted$")

    def test_before_helps_a_hub_that_does_not_answer(self):
        """It is the way out of a hub in trouble: no answer of the hub, and what a drop-in sets, do not stop it. What
        the restart cuts is in the run's lines. It has no second way back."""
        for name, what in (("", ""), (self.home + "/.fleet/founderizer-copy-ab12", "a copy of the hub's records runs"),
                           (self.tmp + "/passing/founderizer-release-ab12", "a release of the hub runs"),
                           (self.home + "/.fleet/pilot.db.restore", "a restore of the hub's records waits for the "
                                                                    "hub's next start, which takes it")):
            with self.subTest(what=what):
                self.fresh(self.release)
                self.write(self.drop_in, f"[Service]\nEnvironment=OTHER={self.SECRET}\n")
                if name:
                    os.mkdir(name)
                    os.chown(name, ROOT.os.geteuid(), -1)
                self.manager.answers, begun = False, self.clock
                status, lines = self.run_as_the_hub("before")
                self.assertEqual((status, self.manager.asked), (0, ["daemon-reload", "restart"]), lines)
                self.assertTrue(30 <= self.clock - begun < 40, self.clock - begun)
                self.assertEqual([line[20:] for line in lines if "does not answer" in line],
                                 ["the hub does not answer, so the restart does not wait for this: " + what]
                                 * bool(name))
                if name:
                    os.rmdir(name)
        self.fresh()                                    # its text is in force already, in a hub that hangs
        self.manager.answers = False
        status, lines = self.run_as_the_hub("before")
        self.assertEqual((status, self.manager.asked), (0, ["daemon-reload", "restart"]), lines)
        self.manager.answers, self.manager.state = False, "failed"      # its text is there, and no hub
        self.manager.starts, begun = lambda text: False, self.clock
        self.manager.asked.clear()
        status, lines = self.run_as_the_hub("before")
        self.assertEqual((status, self.manager.asked), (1, ["daemon-reload", "restart"]))
        self.assertTrue(150 <= self.clock - begun < 170)
        self.assertRegex(lines[-1], "failed: the hub did not answer as a new process within 120 seconds. The hub "
                                    "needs a person now$")

    def test_before_waits_for_a_hub_that_is_only_slow_to_answer(self):
        "Bug that this prevents: one look without an answer, in a hub that made a copy, and the restart cut the copy."
        self.fresh(self.release)
        os.mkdir(self.home + "/.fleet/founderizer-copy-ab12")
        until = self.clock + 25
        with patch.object(ROOT, "hub_answers", lambda port: self.clock >= until):
            self.stops("before", "a copy of the hub's records runs")

    def test_before_leaves_a_half_restore_in_a_silent_hub_to_a_person(self):
        """The hub's next start removes such a file and takes the records of before, while the restore's configuration
        can be in already. With the file gone it goes on."""
        self.fresh(self.release)
        self.manager.answers = False
        self.write(self.home + "/.fleet/pilot.db.restore.part", "")
        self.stops("before", "a restore of its records was going on. A person decides: hub-unit before goes on when "
                             ".*/pilot.db.restore.part is gone")
        os.remove(self.home + "/.fleet/pilot.db.restore.part")
        self.assertEqual(self.run_as_the_hub("before")[0], 0)

    # -- what the reads stand on

    def test_the_names_are_those_of_the_hubs_own_code(self):
        import hub
        import ports
        self.assertEqual((ROOT.HUB_PORTS, ROOT.HUB_UNIT), (ports.CONF, lifecycle.HUB_UNIT))
        self.assertEqual(ROOT.HUB_SETTING, hub.CONTROL_SIGN_SOCKET_VAR)
        self.assertEqual("/".join(ROOT.HUB_RECORDS), hub.DB_DEFAULT)
        self.assertEqual((hub.COPY_PART, hub.RESTORE_SUFFIX), ("founderizer-copy-", ".restore"))
        with open(releases.__file__, encoding="utf-8") as f:
            self.assertEqual(re.findall(r'mkdtemp\(prefix="(founderizer-[^"]+)"', f.read()),
                             ["founderizer-bundle-", "founderizer-release-"])
        self.assertIn("\nWatchdogSec=", self.release)
        self.assertNotIn("\nWatchdogSec=", self.earlier[2])


class HubHealth(HostCase):
    "hub-unit's question to the hub: a real port, found in the kernel's list by its owner, as the hub's user reads it."

    def answers(self, status=200, body=b'{"ok": true, "agents": ["ada"]}', uid=None, listed=True, drip=0.0):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(status if self.path == "/health" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                with contextlib.suppress(OSError):
                    for at in range(0, len(body), 1 if drip else 4096):
                        self.wfile.write(body[at:at + (1 if drip else 4096)])
                        time.sleep(drip)

            def log_message(self, *_words):
                pass
        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            port = server.server_address[1]
            os.makedirs(self.tmp + "/proc/net", exist_ok=True)
            here = f"{struct.unpack('=I', socket.inet_aton('127.0.0.1'))[0]:08X}:{port:04X}"
            self.put("/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   "
                                      "uid  timeout inode\n" + "".join(
                f"   {at}: {here} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 {owner:5} 0 9 1\n"
                for at, (state, owner) in enumerate([("01", os.geteuid()), ("0A" if listed else "01",
                                                                            os.geteuid() if uid is None else uid)])))
            try:
                return ROOT.hub_answers(port)
            finally:
                server.shutdown()

    def test_only_a_hub_of_this_user_that_says_ok_answers(self):
        self.assertIs(self.answers(), True)
        self.assertIs(self.answers(listed=False), False)            # a connection is no listener
        self.assertIs(self.answers(uid=os.geteuid() + 1), False)    # another user's program on the port
        self.assertIs(self.answers(status=503), False)
        for body in (b'{"ok": false}', b'{"ok": 1}', b"{}", b"[]", b"ok", b""):
            with self.subTest(body=body):
                self.assertIs(self.answers(body=body), False)

    def test_one_look_has_one_limit_for_the_whole_answer(self):
        """Bug that this prevents: each read of the answer had its own seconds, so a hub that gives a byte at a time
        held a run, and its way back, as long as it liked."""
        body = b'{"ok": true, "agents": ["ada"]}'
        with patch.object(ROOT, "HUB_LOOK", 1, create=True):
            self.assertIs(self.answers(body=body, drip=0.1), False)
        with patch.object(ROOT, "HUB_LOOK", 30, create=True):
            self.assertIs(self.answers(body=body, drip=0.01), True)
        self.assertEqual(ROOT.HUB_LOOK, 10)

    def test_an_address_for_every_network_is_asked_on_this_host(self):
        os.makedirs(self.tmp + "/proc/net")
        me, rest = os.geteuid(), "00000000:0000 0A 00000000:00000000 00:00000000 00000000"
        order = "=I"
        six = "".join(f"{one[0]:08X}" for one in struct.iter_unpack(order, socket.inet_pton(socket.AF_INET6,
                                                                                           "fd00::5")))
        four = f"{struct.unpack(order, socket.inet_aton('192.0.2.7'))[0]:08X}"
        self.put("/proc/net/tcp", f"head\n 0: 00000000:223D {rest} {me} 0 1\n 1: {four}:223D {rest} {me} 0 2\n"
                                  f" 2: {four}:223E {rest} {me} 0 3\n")
        self.assertEqual(ROOT.hub_listens(8765), ["127.0.0.1", "192.0.2.7"])        # and a host with no IPv6
        self.put("/proc/net/tcp6", f"head\n 0: {'0' * 32}:223D {rest} {me} 0 4\n 1: {six}:223D {rest} {me} 0 5\n")
        self.assertEqual(ROOT.hub_listens(8765), ["127.0.0.1", "192.0.2.7", "::1", "fd00::5"])


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and shutil.which("systemd-run") and
                     os.environ.get("FLEET_HUB_UNIT_TEST") == "1",
                     "some minutes with a real systemd of the test's own: a Linux whose user, not root, has a systemd "
                     "(FLEET_HUB_UNIT_TEST=1)")
class HubUnitLive(unittest.TestCase):
    """hub-unit from its call to its last word against a real systemd: a stand-in hub (it serves /health, and tells
    systemd that it is ready and that it lives, as the hub does) in a user's systemd of the test's own, whose home and
    runtime folder are the test's. Root's two programs of the form (runuser, systemd-run --uid) run here as this user;
    everything after them is as on the hub's server. It takes some minutes, so it runs only when it is asked for:
    FLEET_HUB_UNIT_TEST=1 python3 -B -m unittest test_host_parts.HubUnitLive"""
    WAIT = 12                   # HUB_WAIT of the program under test, so that the ways back take seconds
    SECRET = "VALUE-9f31c7"
    HUB = '''import http.server, json, os, socket, sys, threading, time
folder = os.path.dirname(os.path.abspath(__file__))
with open(folder + "/mode") as f:
    mode = f.read().strip()
with open(folder + "/starts", "a") as f:
    f.write(f"{os.getpid()} {bool(os.environ.get('FOUNDERIZER_CONTROL_SIGN_SOCKET'))}\\n")
notify = os.environ.get("NOTIFY_SOCKET")
if mode == "dead" or mode == "deaf" and notify:
    time.sleep(1 if mode == "dead" else 3600)
    sys.exit(1)


class Hub(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *words):
        pass


def tell(word):
    if notify:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(word, "\\0" + notify[1:] if notify.startswith("@") else notify)


def live():
    while True:
        tell(b"WATCHDOG=1")
        time.sleep(1)


server = http.server.ThreadingHTTPServer(("127.0.0.1", int(open(folder + "/port").read())), Hub)
tell(b"READY=1")
threading.Thread(target=live, daemon=True).start()
server.serve_forever()
'''

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="hub-unit-live-"))
        self.addCleanup(self.clean)
        self.home, self.kit = self.base + "/home", self.base + "/kit"
        self.unit = self.home + "/.config/systemd/user/fleet-hub.service"
        for folder in (self.unit + ".d", self.home + "/.fleet", self.kit, self.base + "/tmp"):
            os.makedirs(folder)
        os.mkdir(self.base + "/run", 0o700)
        here = os.path.dirname(os.path.realpath(lifecycle.__file__))
        for name in os.listdir(here):       # the code's top folder, as a release has it, with a stand-in for the hub
            if name.endswith(".py") and not name.startswith("test_"):
                shutil.copy(os.path.join(here, name), self.kit)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.earlier = lifecycle.hub_units_before(self.kit, "/usr/bin/python3", self.home)[2]
        self.release = lifecycle.hub_unit(self.kit, "/usr/bin/python3", self.home)
        with open(door_targets.OPS_ROOT.__file__, encoding="utf-8") as f:
            program = f.read()
        self.assertEqual(program.count("\nHUB_WAIT = 120 "), 1)
        program = program.replace("\nHUB_WAIT = 120 ", f"\nHUB_WAIT = {self.WAIT} ")
        for path, text in ((self.kit + "/hub.py", self.HUB), (self.kit + "/mode", ""),
                           (self.kit + "/port", str(self.port)), (self.unit, self.earlier),
                           (self.unit + ".d/10-control-signer.conf",
                            f"[Service]\nEnvironment=FOUNDERIZER_CONTROL_SIGN_SOCKET=/run/{self.SECRET}\n"),
                           (self.base + "/ops-root", program)):
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        manager = f"hub-unit-live-{os.getpid()}"
        made = subprocess.run(["systemd-run", "--user", "--collect", "--quiet", f"--unit={manager}",
                               "--property=Delegate=yes", "--property=Type=notify", "--property=RuntimeMaxSec=900",
                               f"--setenv=HOME={self.home}", f"--setenv=XDG_RUNTIME_DIR={self.base}/run",
                               "/usr/lib/systemd/systemd", "--user", "--unit=basic.target"],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if made.returncode:
            self.skipTest(f"this user has no systemd that starts another one: {made.stderr.strip()[-300:]}")
        self.addCleanup(subprocess.run, ["systemctl", "--user", "stop", manager], timeout=60, capture_output=True)
        started = self.nested("start", "fleet-hub.service")
        self.assertEqual(started.returncode, 0, started.stderr)
        self.until(lambda: self.nested("show", "--property=ActiveState", "fleet-hub.service").stdout.strip()
                   == "ActiveState=active" and self.starts())

    def clean(self):
        with contextlib.suppress(OSError):      # systemd's own closed folder, which rmtree cannot read
            os.chmod(self.base + "/run/systemd/inaccessible/dir", 0o700)
        shutil.rmtree(self.base)

    def nested(self, *words):
        return subprocess.run(["systemctl", "--user", "--no-pager", *words], stdin=subprocess.DEVNULL, text=True,
                              capture_output=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin", "HOME": self.home, "XDG_RUNTIME_DIR": self.base + "/run"})

    def until(self, there, seconds=30):
        until = time.monotonic() + seconds
        while not there():
            self.assertLess(time.monotonic(), until, "it did not come in time")
            time.sleep(0.2)

    def starts(self):
        "The stand-in hub's processes so far, each with whether it had the drop-in's setting."
        with contextlib.suppress(OSError), open(self.kit + "/starts") as f:
            return f.read().splitlines()
        return []

    def mode(self, word):
        with open(self.kit + "/mode", "w") as f:
            f.write(word)

    @staticmethod
    def call(base, port, word):
        """The form's answer to one call, its root side run as this user: runuser's program as it is, and systemd-run
        and its journal at this user's own systemd. Every other word of the form's calls is untouched."""
        def user(words):
            words = [f"--setenv=XDG_RUNTIME_DIR={base}/run" if one.startswith("--setenv=XDG_RUNTIME_DIR=") else
                     f"XDG_RUNTIME_DIR={base}/run" if one.startswith("XDG_RUNTIME_DIR=") else one for one in words]
            return [f"{base}/ops-root" if one == "/usr/local/sbin/ops-root" else one for one in words]

        def run(argv, stdin=None, timeout=900, env=None, *, tail=0):
            if argv[0] == "runuser":
                argv = user(argv[4:])
                argv.insert(2, f"TMPDIR={base}/tmp")
            elif argv[0] == "systemd-run":
                at = argv.index("--uid")
                argv = user(["systemd-run", "--user", f"--setenv=TMPDIR={base}/tmp", *argv[1:at], *argv[at + 2:]])
            elif argv[0] == "journalctl":
                argv = [one.replace("_SYSTEMD_UNIT=", "_SYSTEMD_USER_UNIT=") for one in argv]
            r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=timeout)
            return r.returncode, r.stdout
        held = types.SimpleNamespace(pw_name="hub-user", pw_uid=4321, pw_dir=base + "/home")
        with patch.object(ROOT, "run", run), patch.object(ROOT, "hub_here", lambda: (held, port)), \
                patch.object(ROOT, "systemctl", lambda *words, timeout=900: run(["systemctl", "--user", *words])):
            try:
                return "done", ROOT.do_hub_unit({"args": [word]}, None)
            except (ROOT.Refused, ROOT.Failed) as e:
                return type(e).__name__, str(e)

    def form(self, word):
        kind, said = self.call(self.base, self.port, word)
        self.assertNotIn(self.SECRET, said)
        return kind, said

    def row(self, said, name):
        return re.findall(rf"^(?:\d[0-9: -]{{18}} )?{name}=(.*)$", said, re.M)[0]

    def text(self):
        with open(self.unit, encoding="utf-8") as f:
            return f.read()

    def test_show_now_now_again_and_before(self):
        kind, said = self.form("show")
        self.assertEqual((kind, self.row(said, "Type"), self.row(said, "WatchdogUSec")), ("done", "simple", "0"), said)
        self.assertIn("\nits text: earlier 3\n", said)
        self.assertIn(": [Service], Environment FOUNDERIZER_CONTROL_SIGN_SOCKET\nGET /health: answers\nwhat a restart "
                      "would cut: nothing\n", said)
        first = self.row(said, "MainPID")
        kind, said = self.form("now")
        self.assertEqual((kind, self.text()), ("done", self.release), said)
        self.assertRegex(said, "done: the hub runs with this release's text$")
        self.assertEqual([self.row(said, name) for name in ("Type", "NotifyAccess", "WatchdogUSec", "ActiveState",
                                                            "NeedDaemonReload", "NRestarts")],
                         ["notify", "main", "1min 30s", "active", "no", "0"])
        second = self.row(said, "MainPID")
        self.assertNotEqual(first, second)
        time.sleep(2.5)
        kind, later = self.form("show")
        self.assertNotEqual(self.row(later, "WatchdogTimestamp"), self.row(said, "WatchdogTimestamp"))  # it lives
        kind, said = self.form("now")
        self.assertEqual((kind, self.row(said, "MainPID")), ("done", second), said)
        self.assertRegex(said, "already: nothing changed and nothing restarted$")
        kind, said = self.form("before")
        self.assertEqual((kind, self.text()), ("done", self.earlier), said)
        self.assertEqual([self.row(said, name) for name in ("Type", "WatchdogUSec", "ActiveState")],
                         ["simple", "0", "active"])
        self.assertNotIn(self.row(said, "MainPID"), (first, second))
        self.assertEqual([one.split()[1] for one in self.starts()], ["True"] * 3)   # the drop-in still holds

    def test_a_hub_that_does_not_start_goes_back_by_itself_and_a_dead_one_asks_for_a_person(self):
        self.mode("deaf")                       # it never says that it is ready, which only the new text asks for
        kind, said = self.form("now")
        self.assertEqual((kind, self.text()), ("Failed", self.earlier), said)
        self.assertRegex(said, "The way back is done: it runs with the text of before the watchdog$")
        self.assertEqual([self.row(said, name) for name in ("Type", "WatchdogUSec", "ActiveState")],
                         ["simple", "0", "active"])
        self.mode("dead")                       # it ends at each start
        kind, said = self.form("now")
        self.assertEqual((kind, self.text()), ("Failed", self.earlier), said)
        self.assertRegex(said, "the way back failed too: .* The hub needs a person now$")
        self.mode("")
        kind, said = self.form("before")
        self.assertEqual(kind, "done", said)

    def test_the_way_back_goes_on_when_the_caller_is_killed(self):
        self.mode("deaf")
        caller = subprocess.Popen([sys.executable, "-B", "-c", "import sys, test_host_parts as t; t.HubUnitLive.call("
                                   "sys.argv[1], int(sys.argv[2]), 'now')", self.base, str(self.port)],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.until(lambda: self.text() == self.release and len(self.starts()) == 2)
        finally:
            caller.kill()
            caller.wait()
        kind, said = self.form("show")
        self.assertIn("\na run of now or before goes on\nthe newest run in the journal:\n", said)
        self.assertRegex(self.form("before")[1], "a run of hub-unit goes on here, so this one did nothing")
        self.until(lambda: "no run of now or before goes on" in self.form("show")[1], 60)
        kind, said = self.form("show")
        self.assertRegex(said, f"failed: the hub did not answer as a new process within {self.WAIT} seconds. The way "
                               "back is done: it runs with the text of before the watchdog$")
        self.assertEqual((kind, self.text(), self.row(said, "WatchdogUSec")), ("done", self.earlier, "0"))

    def test_a_frozen_hub_gets_its_way_back(self):
        "A process that systemd calls active and that takes a connection, and that never answers one."
        self.assertEqual(self.form("now")[0], "done")
        frozen = self.row(self.form("show")[1], "MainPID")
        os.kill(int(frozen), signal.SIGSTOP)
        kind, said = self.form("now")
        self.assertEqual((kind, said), ("Refused", "the hub does not answer GET /health. Nothing changed"))
        kind, said = self.form("before")
        self.assertEqual((kind, self.text()), ("done", self.earlier), said)
        self.assertNotEqual(self.row(said, "MainPID"), frozen)
        self.assertEqual([one for one in os.listdir(os.path.dirname(self.unit)) if one.startswith(".")], [])


class LogShip(HostCase):
    """The locked log store, G-6 step 7: log-ship installs Vector at one pinned release, whose archive root checks
    against the pinned SHA-256 before anything of it is unpacked or run; writes its settings to ship the journal to
    the bucket through Backblaze's S3 API under <host>/, with the health check off; writes the unit, enables, starts
    and restarts it; and makes the root-only file of the writer key with empty lines, where key-place puts the key
    that key-mint-writer made, with the old value sha256(""). A second run never empties a key that is there."""
    EMPTY = hashlib.sha256(b"").hexdigest()
    BINARY = b"\x7fELF the shipper"
    LIB = "/usr/local/lib/ops-log-ship"
    ENV = "/etc/credstore/ops-log-ship.env"
    UNIT = "/etc/systemd/system/ops-log-ship.service"
    FILES = (f"{LIB}/vector.yaml", f"{LIB}/known-lines.vrl", UNIT)
    GOOD = "/var/lib/ops-root/log-ship.json"
    BACK = "The files of the last good run are back, and the shipper runs with them"
    UNSURE = "The way back is not verified: "
    # settings that name the filter, and whose store takes the journal past it
    PAST = ('transforms:\n  known_lines:\n    type: remap\n    inputs: ["journal"]\n'
            f'    file: "{LIB}/known-lines.vrl"\nsinks:\n  store:\n    inputs: ["journal"]\n')
    OPEN = 'sources:\n  journal:\n    type: journald\nsinks:\n  store:\n    inputs: ["journal"]\n'

    def setUp(self):
        super().setUp()
        self.pinned = (ROOT.LOG_SHIP_VERSION, dict(ROOT.LOG_SHIP_SHA256), ROOT.LOG_SHIP_RELEASES)
        self.ran, self.fetched, self.failing = [], [], None
        self.archive = self.tar({"./vector-x86_64-unknown-linux-musl/bin/vector": self.BINARY,
                                 "./vector-x86_64-unknown-linux-musl/config/vector.yaml": b"sources: {}\n"})

        def run(argv, stdin=None, timeout=900, env=None, **_):
            self.ran.append(argv)
            if self.failing and self.failing in argv:
                return 1, f"{self.failing} failed"
            return 0, ""

        def fetch(url, path, limit):
            self.fetched.append((url, limit))
            with open(path, "wb") as f:
                f.write(self.archive)
            return hashlib.sha256(self.archive).hexdigest()
        for p in (patch.object(ROOT, "run", run), patch.object(ROOT, "fetch", fetch),
                  patch.object(ROOT, "machine", lambda: "x86_64"), patch.object(ROOT, "mode", lambda: "fix"),
                  patch.object(ROOT, "LOG_SHIP_SHA256", {"x86_64": hashlib.sha256(self.archive).hexdigest(),
                                                         "aarch64": "1" * 64})):
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def tar(members):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as t:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o755
                t.addfile(info, io.BytesIO(data))
        return out.getvalue()

    def ship(self, *args):
        return self.call("log-ship", *(args or ("web-1", "logs-bucket-1", "us-west-004")))

    def systemctl(self):
        return [argv[3:] for argv in self.ran if argv[:3] == ["systemctl", "--no-pager", "--no-ask-password"]]

    def test_the_pinned_release_is_vector_0_63_0_with_its_published_sums(self):
        """Read from vector-0.63.0-SHA256SUMS of Vector's own GitHub release v0.63.0 (published 30 November 2026),
        and checked against both downloaded archives on 19 December 2026."""
        self.assertEqual(self.pinned, ("0.63.0", {
            "x86_64": "f69d412daca83eb4bd7bf561c92202b2ddf29123a8766412866a3d3a9a11f2cf",
            "aarch64": "aec0855c07d594639ffb658640e4ae0efe2fec3dbb9a402c495887f4eab0bd76"},
            "https://github.com/vectordotdev/vector/releases/download"))

    def test_log_ship_installs_the_shipper_its_settings_its_unit_and_an_empty_key_file(self):
        said = self.ship()
        self.assertIn("web-1/", said)
        self.assertEqual(self.fetched, [("https://github.com/vectordotdev/vector/releases/download/v0.63.0/"
                                         "vector-0.63.0-x86_64-unknown-linux-musl.tar.gz", ROOT.LOG_SHIP_MAX)])
        binary, conf = f"{self.LIB}/vector-0.63.0", f"{self.LIB}/vector.yaml"
        with open(self.tmp + binary, "rb") as f:
            self.assertEqual(f.read(), self.BINARY)
        self.assertEqual(os.stat(self.tmp + binary).st_mode & 0o7777, 0o755)
        self.assertEqual(sorted(os.listdir(self.tmp + self.LIB)), ["known-lines.vrl", "vector-0.63.0", "vector.yaml"])
        self.assertEqual(os.listdir(self.tmp + "/var/lib/ops-root"), ["log-ship.json"])          # no archive left
        settings = self.get(conf)
        for line in ('type: journald\n    since_now: true\n    extra_args: ["--boot=all", "--merge"]\n', 'type: aws_s3',
                     'endpoint: "https://s3.us-west-004.backblazeb2.com"',
                     'region: "us-west-004"', 'bucket: "logs-bucket-1"', 'key_prefix: "web-1/%Y/%m/%d/"',
                     'healthcheck:\n      enabled: false', '\n    retry_strategy: {type: all}\n',
                     'data_dir: "/var/lib/ops-log-ship"'):
            self.assertIn(line, settings)
        unit = self.get(self.UNIT)
        for line in (f"EnvironmentFile={self.ENV}", "DynamicUser=yes", "SupplementaryGroups=systemd-journal",
                     f"ExecStartPre={binary} validate --no-environment {conf}",
                     f"ExecStart={binary} --config {conf}", "StateDirectory=ops-log-ship", "NoNewPrivileges=yes",
                     "ProtectSystem=strict", "Restart=always", "WantedBy=multi-user.target"):
            self.assertIn(line + "\n", unit)
        self.assertNotIn("User=", unit.replace("DynamicUser=", ""))          # never root, never an account of the host
        self.assertEqual(self.get(self.ENV), "AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\n")
        self.assertEqual(os.stat(self.tmp + self.ENV).st_mode & 0o7777, 0o600)
        self.assertEqual(os.stat(self.tmp + "/etc/credstore").st_mode & 0o7777, 0o700)
        self.assertEqual(self.systemctl(), [["daemon-reload"], ["enable", "ops-log-ship.service"],
                                            ["restart", "ops-log-ship.service"]])
        self.assertFalse([argv for argv in self.ran if binary in " ".join(argv)])     # root never runs the shipper
        # where each file is: no file install writes the shipper, its settings or its unit, and no box reads the key;
        # key-place's place takes the key's file
        for path in (binary, conf, self.UNIT):
            self.assertTrue(ROOT.protected(path) or ROOT.root_runs(path), path)
        self.assertTrue(ROOT.hidden(self.ENV))
        self.assertEqual(ROOT.check_place([self.ENV, "AWS_ACCESS_KEY_ID", self.EMPTY]),
                         [self.ENV, "AWS_ACCESS_KEY_ID", self.EMPTY])

    def test_each_file_is_whole_on_the_disk_before_it_takes_its_place(self):
        """After a power cut the disk can have a rename and not the bytes of the file, which is then empty: an empty
        filter is a program that lets each line leave, and an empty shipper never starts and is never fetched again.
        Bug: a file takes its place before its bytes are on the disk."""
        on_disk, placed, sync, move = {}, {}, os.fsync, os.replace

        def fsync(fd):
            sync(fd)
            on_disk[os.fstat(fd).st_ino] = os.fstat(fd).st_size

        def replace(temp, path):
            at = os.stat(temp)
            placed[path[len(self.tmp):]] = (on_disk.get(at.st_ino), at.st_size)
            move(temp, path)
        with patch.object(ROOT.os, "fsync", fsync), patch.object(ROOT.os, "replace", replace):
            self.ship()
        self.assertEqual(sorted(placed), sorted([f"{self.LIB}/vector-0.63.0", *self.FILES, self.ENV, self.GOOD]))
        for path, (safe, size) in placed.items():
            with self.subTest(path=path):
                self.assertGreater(size, 0)
                self.assertEqual(safe, size)

    def test_key_place_fills_the_empty_lines_and_a_second_run_keeps_the_key(self):
        self.ship()
        for name, value in (("AWS_ACCESS_KEY_ID", b"0042a1b2c3d4e5f60000000009"),
                            ("AWS_SECRET_ACCESS_KEY", b"K004abcdefghijklmnopqrstuvwxyz0")):
            self.assertEqual(self.call("place", self.ENV, name, self.EMPTY, data=value),
                             f"{name} in {self.ENV} has its new value")
        placed = self.get(self.ENV)
        self.assertEqual(placed, "AWS_ACCESS_KEY_ID=0042a1b2c3d4e5f60000000009\n"
                                 "AWS_SECRET_ACCESS_KEY=K004abcdefghijklmnopqrstuvwxyz0\n")
        self.ran, self.fetched = [], []
        self.assertIn("kept", self.ship())
        self.assertEqual(self.get(self.ENV), placed)
        self.assertEqual(os.stat(self.tmp + self.ENV).st_mode & 0o7777, 0o600)
        self.assertEqual(self.fetched, [])                                  # the pinned shipper is there already
        self.assertEqual(self.systemctl()[-1], ["restart", "ops-log-ship.service"])

    def test_an_archive_without_the_pinned_sum_installs_and_runs_nothing(self):
        self.archive = self.tar({"./vector-x86_64-unknown-linux-musl/bin/vector": b"another program"})
        with self.assertRaisesRegex(ROOT.Refused, "does not have the SHA-256 that Vector publishes with it"):
            self.ship()
        for path in (f"{self.LIB}/vector-0.63.0", f"{self.LIB}/vector.yaml", self.UNIT, self.ENV):
            self.assertFalse(os.path.lexists(self.tmp + path), path)
        self.assertEqual(self.systemctl(), [])
        self.assertFalse([n for n in os.listdir(self.tmp + "/var/lib/ops-root") if "log-ship" in n])

    def test_an_archive_without_the_shipper_installs_nothing(self):
        self.archive = self.tar({"./vector-x86_64-unknown-linux-musl/bin/other": self.BINARY})
        with patch.object(ROOT, "LOG_SHIP_SHA256", {"x86_64": hashlib.sha256(self.archive).hexdigest()}), \
                self.assertRaisesRegex(ROOT.Failed, "has no vector-x86_64-unknown-linux-musl/bin/vector"):
            self.ship()
        self.assertFalse(os.path.lexists(self.tmp + f"{self.LIB}/vector-0.63.0"))
        self.assertEqual(self.systemctl(), [])

    def test_a_key_file_that_is_not_root_s_own_is_refused_and_left(self):
        os.makedirs(self.tmp + "/etc/credstore")
        self.put("/etc/nginx/other.env", "AWS_ACCESS_KEY_ID=\n")
        os.symlink(self.tmp + "/etc/nginx/other.env", self.tmp + self.ENV)
        with self.assertRaisesRegex(ROOT.Refused, f"{self.ENV} is a link, or is not root's own file"):
            self.ship()
        self.assertTrue(os.path.islink(self.tmp + self.ENV))
        os.remove(self.tmp + self.ENV)
        self.put(self.ENV, "AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\n", 0o644)
        with self.assertRaisesRegex(ROOT.Refused, f"{self.ENV} is there and is no plain file of mode 0600"):
            self.ship()
        self.assertEqual(os.stat(self.tmp + self.ENV).st_mode & 0o7777, 0o644)
        self.assertEqual(self.systemctl(), [])

    def test_log_ship_refuses_a_machine_of_the_fleet_a_rule_only_host_and_wrong_words(self):
        self.put("/etc/ops-root/fleet", "")
        with self.assertRaisesRegex(ROOT.Refused, "this host is a machine of the fleet, where agents run and their "
                                                  "keys are: log-ship ships no log here"):
            self.ship()
        os.remove(self.tmp + "/etc/ops-root/fleet")
        with patch.object(ROOT, "mode", lambda: "rule-only"), \
                self.assertRaisesRegex(ROOT.Refused, "this host is rule-only"):
            self.ship()
        with patch.object(ROOT, "machine", lambda: "riscv64"), self.assertRaisesRegex(ROOT.Refused, "riscv64"):
            self.ship()
        for args in (("web-1", "logs-bucket-1"), ("web-1", "logs-bucket-1", "us-west-004", "x"),
                     ("web-1/..", "logs-bucket-1", "us-west-004"), ("-web", "logs-bucket-1", "us-west-004"),
                     ("web-1", "logs\"bucket", "us-west-004"), ("web-1", "lb", "us-west-004"),
                     ("web-1", "logs-bucket-1", "us-west-004.evil.example"), ("web-1", "logs-bucket-1", "evil/x"),
                     ("Web-1", "logs-bucket-1", "us-west-004"), ("web-1%", "logs-bucket-1", "us-west-004")):
            with self.subTest(args=args), self.assertRaises(ROOT.Refused):
                self.ship(*args)
        with self.assertRaisesRegex(ROOT.Refused, "log-ship takes nothing on stdin"):
            self.call("log-ship", "web-1", "logs-bucket-1", "us-west-004", data=b"x")
        self.assertEqual((self.fetched, self.systemctl()), ([], []))
        self.assertFalse(os.path.lexists(self.tmp + self.ENV))

    def test_only_the_two_filter_steps_feed_the_store(self):
        """The journal reaches the store only through the filter of known lines (B-283). test_log_filter.py
        runs it in Vector itself. Bugs: the store takes the journal, or an entry that the filter dropped is lost."""
        self.ship()
        conf, filter_file = self.get(f"{self.LIB}/vector.yaml"), f"{self.LIB}/known-lines.vrl"
        self.assertEqual(self.get(filter_file).encode(), ROOT.log_filter())
        steps = conf[conf.index("transforms:"):conf.index("sinks:")]
        step = f'    type: remap\n    inputs: ["%s"]\n    file: "{filter_file}"\n' \
               "    drop_on_error: true\n    drop_on_abort: true\n"
        self.assertEqual(steps, "transforms:\n  known_lines:\n" + step % "journal" + "    reroute_dropped: true\n"
                                "  withheld:\n" + step % "known_lines.dropped")
        self.assertEqual(re.findall("inputs: .*", conf[conf.index("sinks:"):]), ['inputs: ["known_lines", "withheld"]'])
        self.assertEqual(self.unit_lines("Environment"), ["LOG_SHIP_HOST=web-1"])
        self.assertEqual(os.stat(self.tmp + filter_file).st_mode & 0o7777, 0o644)
        self.assertTrue(ROOT.protected(filter_file) or ROOT.root_runs(filter_file))

    def test_log_filter_prints_the_same_file_and_its_sum_and_writes_nothing(self):
        """A host that runs its own Vector takes the filter from here: one file, one SHA-256 for both uses."""
        before = sorted(os.path.join(at, name) for at, _, names in os.walk(self.tmp) for name in names)
        said, _, text = self.call("log-filter").partition("\n")
        self.assertEqual(sorted(os.path.join(at, name) for at, _, names in os.walk(self.tmp) for name in names), before)
        self.assertEqual(self.ran, [])
        self.ship()
        placed = self.get(f"{self.LIB}/known-lines.vrl")
        self.assertEqual(text + "\n", placed)                    # main's print ends the last line
        self.assertEqual(said, "sha256 " + hashlib.sha256(placed.encode()).hexdigest())
        with self.assertRaises(ROOT.Refused):
            self.call("log-filter", "x")

    def test_a_call_of_log_filter_still_repairs_the_door_s_own_drop_in(self):
        """The form writes nothing (above), and the program's entry point repairs the door's two drop-ins before every
        form: on a host that lacks one, a call of log-filter writes that one file (and the locks of a write, in /run), has
        systemd read its units once and prints the filter. The next call writes nothing."""
        def files():
            return {os.path.join(at, name)[len(self.tmp):] for at, _, names in os.walk(self.tmp) for name in names
                    if not at.startswith(self.tmp + "/run/ops-root-locks")}
        os.makedirs(self.tmp + "/usr/lib/systemd/system")
        self.put("/usr/lib/systemd/system/ssh.service", "[Service]\nRuntimeDirectory=sshd\n")
        before = files()
        req = base64.b64encode(json.dumps({"v": 1, "op": "log-filter", "args": []}).encode()).decode()
        for call in ("first", "next"):
            with self.subTest(call=call), contextlib.redirect_stdout(io.StringIO()) as out, patch("sys.stdin", None):
                self.assertEqual(ROOT.main(["ops-root", req]), 0)
                self.assertEqual(out.getvalue().partition("\n")[2].encode(), ROOT.log_filter())
                self.assertEqual(files() - before, {ROOT.SSHD_FOLDER_KEEP})
                self.assertEqual(self.systemctl(), [["daemon-reload"]])

    def test_a_failed_start_puts_the_last_filtered_files_back(self):
        """The last good configuration stays when the new one does not start. Bug: the new files stay."""
        good = self.a_good_run()
        self.with_systemd(restart=1)
        self.ran = []
        with self.assertRaisesRegex(ROOT.Failed, f"(?s)did not start: restart failed.*{self.BACK}"):
            self.ship()
        self.assertEqual(self.on_disk(), good)
        self.assertEqual([argv[0] for argv in self.systemctl()], ["daemon-reload", "enable", "restart", "daemon-reload",
                                                                 "restart"])

    def on_disk(self):
        return [self.get(path) if os.path.lexists(self.tmp + path) else None for path in self.FILES]

    def with_systemd(self, **fails):
        """Stands in for the host's systemd, by what it does with files: the unit counts as it was at the last reload
        that worked, the settings and the filter as they were at the last start. fails: which calls of a step fail, by
        its word (daemon_reload, enable, restart): the first ones, as a number, or a set, such as {2} for the second.
        Returns what the shipper runs with, first the files that are there now, and None while it does not run."""
        bad = {word.replace("_", "-"): which if isinstance(which, set) else range(1, which + 1)
               for word, which in fails.items()}
        calls = {}
        host = {"unit": self.on_disk()[2], "runs with": self.on_disk()}

        def run(argv, stdin=None, timeout=900, env=None, **_):
            self.ran.append(argv)
            step = argv[3] if argv[0] == "systemctl" else None
            calls[step] = calls.get(step, 0) + 1
            failed = calls[step] in bad.get(step, ())
            if step == "daemon-reload" and not failed:
                host["unit"] = self.on_disk()[2]
            if step == "restart":
                host["runs with"] = None if failed else [*self.on_disk()[:2], host["unit"]]
            return (1, f"{step} failed") if failed else (0, "")
        patcher = patch.object(ROOT, "run", run)
        patcher.start()
        self.addCleanup(patcher.stop)
        return host

    def a_good_run(self):
        """A run whose three files are filtered ones and each differ from those of the next run."""
        self.with_systemd()
        with patch.object(ROOT, "log_filter", lambda: b"the filter of the run before\n"):
            self.ship("web-0", "logs-bucket-0", "us-west-004")
        return self.on_disk()

    def test_a_failed_reload_or_enable_leaves_the_last_filtered_files_on_disk_and_in_use(self):
        """B-492: the files changed before the checked reload and enable, and a failure of either raised before the way
        back, so the new files stayed on disk beside the shipper of the run before, and its next start took them.
        "Every" is a step that fails each time. Bug: a step between the first file and the start raises past the way
        back."""
        for step in ("daemon_reload", "enable", "restart"):
            for times in ("once", "every"):
                if (step, times) == ("restart", "every"):       # nothing runs then: the test above
                    continue
                with self.subTest(step=step, times=times):
                    good = self.a_good_run()
                    host = self.with_systemd(**{step: 1 if times == "once" else 9})
                    with self.assertRaises(ROOT.Failed) as failed:
                        self.ship()
                    self.assertEqual(self.on_disk(), good)
                    self.assertEqual(host["runs with"], good)
                    self.assertIn(f"{step.replace('_', '-')} failed", str(failed.exception))
                    self.assertIn(self.UNSURE if (step, times) == ("daemon_reload", "every") else self.BACK,
                                  str(failed.exception))
        host = self.with_systemd()              # and the next run that works takes the new files
        self.ship()
        self.assertEqual(self.get(self.FILES[1]).encode(), ROOT.log_filter())
        self.assertEqual(host["runs with"], self.on_disk())

    def test_a_write_that_fails_midway_leaves_no_mixed_files(self):
        """A full disk or a look that does not end stops one of the writes: the files before it are new, the ones after
        it old. A run whose record is not kept is no good run either. Bug: the way back covers only systemd's
        steps."""
        whole = ROOT.replace
        for path in (self.FILES[0], self.FILES[2], self.ENV, self.GOOD):        # the filter is the first one: below
            for error in (OSError(28, "No space left on device"), ROOT.Refused("a look runs")):
                with self.subTest(path=path, error=error):
                    good = self.a_good_run()
                    if path == self.ENV:
                        os.remove(self.tmp + self.ENV)
                    host, left = self.with_systemd(), [error]

                    def replace(at, data, bits):
                        if at == path and left:
                            raise left.pop()
                        whole(at, data, bits)
                    with patch.object(ROOT, "replace", replace), self.assertRaisesRegex(
                            ROOT.Failed, f"(?s){re.escape(str(error))}.*{self.BACK}"):
                        self.ship()
                    self.assertEqual(self.on_disk(), good)
                    self.assertEqual(host["runs with"], good)

    def test_a_disk_that_stays_full_from_the_first_write_leaves_the_shipper_running(self):
        """Nothing changed then, on the disk or in systemd, so the way back has nothing to do. Bugs: it writes each file
        again and fails on the same full disk; or it restarts a shipper that runs well."""
        good = self.a_good_run()
        host, self.ran = self.with_systemd(), []

        def replace(at, data, bits):
            raise OSError(28, "No space left on device")
        with patch.object(ROOT, "replace", replace), self.assertRaisesRegex(
                ROOT.Failed, "(?s)No space left on device.*No file changed, and the shipper is as it was$"):
            self.ship()
        self.assertEqual(self.on_disk(), good)
        self.assertEqual(host["runs with"], good)
        self.assertEqual(self.ran, [])

    def test_the_same_run_again_whose_step_fails_is_started_again(self):
        """No file differs then, and systemd was asked all the same: a failed restart leaves no shipper. Bug: the way
        back does nothing because no file changed."""
        for step in ("daemon_reload", "enable", "restart"):
            with self.subTest(step=step):
                self.with_systemd()
                self.ship()
                good, host = self.on_disk(), self.with_systemd(**{step: 1})
                with self.assertRaisesRegex(ROOT.Failed, self.BACK):
                    self.ship()
                self.assertEqual(self.on_disk(), good)
                self.assertEqual(host["runs with"], good)

    def test_a_way_back_that_fails_too_says_so_and_starts_nothing(self):
        """A full disk, or a look that does not end, also stops a write of the way back. Bugs: the answer says that
        files are back which are not; a start takes files of two runs; or the way back's error hides the first one."""
        whole = ROOT.replace
        for error in (OSError(28, "No space left on device"), ROOT.Refused("a look runs")):
            with self.subTest(error=error):
                self.a_good_run()
                self.with_systemd(enable=1)
                self.ran, writes = [], []

                def replace(at, data, bits):
                    writes.append(at)
                    if len(writes) > 3:
                        raise error
                    whole(at, data, bits)
                with patch.object(ROOT, "replace", replace), self.assertRaises(ROOT.Failed) as failed:
                    self.ship()
                said = str(failed.exception)
                self.assertRegex(said, "(?s)enable failed.*files of the last good run are not all back: .*" +
                                       re.escape(str(error)))
                self.assertNotIn("runs with them", said)
                self.assertEqual([argv[0] for argv in self.systemctl()], ["daemon-reload", "enable"])

    def test_a_way_back_whose_reload_fails_starts_nothing_and_says_that_it_is_not_verified(self):
        """Two failures in one run: systemd read the new unit, a later step failed, and then systemd does not read the
        unit that is back. It holds the new unit, and the disk the last good one. Bug: a start takes the unit of one
        run with the settings of another, and the answer says that the shipper runs with the last good files."""
        for step, runs in (("enable", True), ("restart", False)):
            with self.subTest(step=step):
                good = self.a_good_run()
                host, self.ran = self.with_systemd(**{step: 1}, daemon_reload={2}), []
                with self.assertRaises(ROOT.Failed) as failed:
                    self.ship()
                self.assertEqual(self.on_disk(), good)
                self.assertEqual(host["unit"], ROOT.log_ship_unit(ROOT.LOG_SHIP_BINARY, ROOT.LOG_SHIP_CONF,
                                                                  "web-1").decode())
                self.assertNotEqual(host["unit"], good[2])
                self.assertEqual(host["runs with"], good if runs else None)
                self.assertRegex(str(failed.exception), f"(?s){step} failed.*\n{self.UNSURE}")
                self.assertNotIn("runs with them", str(failed.exception))
                self.assertEqual([argv[0] for argv in self.systemctl()][-2:], [step, "daemon-reload"])

    def test_the_way_back_brings_only_files_that_log_ship_made_and_started(self):
        """A file that a hand changed since the last good run never comes back, whatever it says: settings can name the
        filter, in a step or in a comment, while the store takes the journal past it. Bug: the way back takes what was
        on the disk, when a word of it looks right."""
        settings, filter_file, unit = self.FILES
        changed = {"settings with no filter": (settings, self.OPEN),
                   "settings that go past the filter": (settings, self.PAST),
                   "the filter in a comment": (settings, f'# file: "{filter_file}"\n' + self.OPEN),
                   "another filter": (filter_file, '.message = "all of it"\n'),
                   "a filter that is no text": (filter_file, "\udcff"),
                   "another unit": (unit, "[Service]\nExecStart=/usr/bin/other\n"),
                   "no filter": (filter_file, None), "no settings": (settings, None), "no unit": (unit, None)}
        for step in ("daemon_reload", "enable", "restart"):
            for what, (path, text) in changed.items():
                with self.subTest(step=step, what=what):
                    good = self.a_good_run()
                    os.remove(self.tmp + path)
                    if text is not None:
                        with open(self.tmp + path, "wb") as f:
                            f.write(text.encode("utf-8", "surrogateescape"))
                    host = self.with_systemd_after(good, **{step: 1})
                    with self.assertRaisesRegex(ROOT.Failed, self.BACK):
                        self.ship()
                    self.assertEqual(self.on_disk(), good)
                    self.assertEqual(host["runs with"], good)

    def with_systemd_after(self, good, **fails):
        "with_systemd, for a disk that a hand changed after the good run: the shipper runs with that run's files."
        with patch.object(self, "on_disk", lambda: good):
            return self.with_systemd(**fails)

    def test_a_host_that_keeps_no_record_gets_back_only_what_its_release_made(self):
        """A host whose last run is of the release before the record, or lost its record. Its files come back when each
        byte is what log-ship makes for their own host, bucket and region, and else never: the new, filtered files
        stay then. The sums are of the files that the release of #411 wrote. Bugs: no way back at the first run of this
        release; or a word of the settings is enough."""
        settings, filter_file, unit = self.FILES
        now = ("web-1", "logs-bucket-1", "us-west-004")
        of_411 = ROOT.log_ship_settings(*now).decode().replace(
            '    since_now: true\n    extra_args: ["--boot=all", "--merge"]\n', "").replace(
            "    retry_strategy: {type: all}\n", "")
        self.ship()
        self.put(settings, of_411)
        self.assertEqual([hashlib.sha256(text.encode()).hexdigest() for text in self.on_disk()], [
            "22e69f3bce9864234c56f793fb9503461767e0c319791634e7809a140878099c",
            "adfd045fcf4cba0c0c57b719e8b8286f283b8291fbc1099c80fd3484f23253a9",
            "004c19aff2ff64fe92a865cf7727658d0df99ffaf1560bda1687431d1f72e5eb"])
        before = self.on_disk()
        ours = {"of #411": {}, "of this release": {settings: ROOT.log_ship_settings(*now).decode()}}
        changed = {"no filter": {settings: self.OPEN}, "past the filter": {settings: self.PAST},
                   "one more input": {settings: of_411.replace('inputs: ["known_lines", "withheld"]',
                                                               'inputs: ["known_lines", "withheld", "journal"]')},
                   "one more comment": {settings: of_411 + f'# file: "{filter_file}"\n'},
                   "a bucket that is none": {settings: of_411.replace('bucket: "logs-bucket-1"', 'bucket: "b" # "')},
                   "another filter": {filter_file: ROOT.log_filter().decode() + "\n"},
                   "another unit": {unit: before[2] + "User=root\n"},
                   "the unit of another host": {unit: before[2].replace("HOST=web-1", "HOST=web-2")},
                   "filter gone": {filter_file: None}, "settings gone": {settings: None}, "unit gone": {unit: None}}
        for record in (None, "", "{", "[]", "{}", '{"a": "b"}', json.dumps({path: 1 for path in self.FILES}), "\udcff"):
            for what, files in (*ours.items(), *(changed.items() if record in (None, "{}") else ())):
                for step in ("daemon_reload", "enable", "restart"):
                    with self.subTest(record=record, what=what, step=step):
                        for path, text in {**dict(zip(self.FILES, before)), self.GOOD: record, **files}.items():
                            with contextlib.suppress(FileNotFoundError):
                                os.remove(self.tmp + path)
                            if text is not None:
                                with open(self.tmp + path, "wb") as f:
                                    f.write(text.encode("utf-8", "surrogateescape"))
                        found, host = self.on_disk(), self.with_systemd(**{step: 1})
                        with self.assertRaises(ROOT.Failed) as failed:
                            self.ship("web-0", "logs-bucket-0", "eu-central-003")
                        if what in ours:
                            self.assertIn(self.BACK, str(failed.exception))
                            self.assertEqual(self.on_disk(), found)
                            self.assertEqual(host["runs with"], found)
                        else:
                            self.assertNotIn("last good run", str(failed.exception))
                            self.assertEqual([text.encode() for text in self.on_disk()[:2]], [
                                ROOT.log_ship_settings("web-0", "logs-bucket-0", "eu-central-003"), ROOT.log_filter()])

    def test_the_record_of_the_last_good_run_is_root_s_own_and_only_a_good_run_changes_it(self):
        """Bugs: the record is of a run that did not start; it is open to others; or a form that changes files as root
        for an agent takes its path."""
        good = self.a_good_run()
        record = self.get(self.GOOD)
        self.assertEqual(json.loads(record), dict(zip(self.FILES, good)))
        self.assertEqual(os.stat(self.tmp + self.GOOD).st_mode & 0o7777, 0o600)
        self.assertTrue(ROOT.protected(self.GOOD))
        for step in ("daemon_reload", "enable", "restart"):
            self.with_systemd(**{step: 1})
            with self.subTest(step=step), self.assertRaises(ROOT.Failed):
                self.ship()
            self.assertEqual(self.get(self.GOOD), record)
        self.with_systemd()
        self.ship()
        self.assertEqual(json.loads(self.get(self.GOOD)), dict(zip(self.FILES, self.on_disk())))
        self.assertNotEqual(self.get(self.GOOD), record)

    def test_a_run_that_breaks_off_leaves_filtered_files_and_the_next_one_still_goes_back(self):
        """A host that stops, or a killed run, has no way back of its own: files of two runs can stay. Each of them is
        one that log-ship made, the filter first, so what is there sends no line past the filter; and the next run that
        fails goes back to the last good run, not to the mixed files. Bugs: the settings come before their filter; or
        the mixed files count as good."""
        whole = ROOT.replace
        for broken in (self.FILES[1], self.FILES[0], self.FILES[2], self.GOOD):
            for first in (False, True):
                with self.subTest(broken=broken, first=first):
                    good = [None] * 3
                    for path in (*self.FILES, self.GOOD):
                        with contextlib.suppress(FileNotFoundError):
                            os.remove(self.tmp + path)
                    if not first:
                        good = self.a_good_run()
                    self.with_systemd()

                    def replace(at, data, bits):
                        if at == broken:
                            raise KeyboardInterrupt
                        whole(at, data, bits)
                    with patch.object(ROOT, "replace", replace), self.assertRaises(KeyboardInterrupt):
                        self.ship()
                    settings, filter_file, unit = self.on_disk()
                    new = [ROOT.log_ship_settings("web-1", "logs-bucket-1", "us-west-004").decode(),
                           ROOT.log_filter().decode()]
                    self.assertIn(settings, (good[0], new[0]))
                    self.assertIn(filter_file, (good[1], new[1]))
                    self.assertFalse(settings and not filter_file)
                    self.assertFalse(unit and not settings)
                    if not first:
                        self.with_systemd(enable=1)
                        with self.assertRaisesRegex(ROOT.Failed, "last good run are back"):
                            self.ship()
                        self.assertEqual(self.on_disk(), good)

    def everything(self):
        "{path: what it is, whose and its bytes} of each file and folder of the host."
        found = {}
        for at, folders, names in os.walk(self.tmp):
            for name in (*folders, *names):
                path = os.path.join(at, name)
                st = os.lstat(path)
                data = None
                if stat.S_ISREG(st.st_mode):
                    with open(path, "rb") as f:
                        data = f.read()
                found[path[len(self.tmp):]] = (st.st_mode, st.st_uid, st.st_ino, data)
        return {path: held for path, held in found.items() if not path.startswith("/run")}

    def test_a_file_or_folder_that_another_user_can_change_is_refused_before_any_change(self):
        """Root reads the files of the run before and puts them back, and runs what they name. A link leads it to a file
        of another user, and a file or folder that others own or write holds their bytes: a reload that fails then
        installs them as root's own. So nothing is read, downloaded, written or started. Bugs: root follows a link; it
        checks the file and not the folders above it; or only the owner, or only the mode."""
        files = (*self.FILES, f"{self.LIB}/vector-0.63.0", self.GOOD, self.ENV)
        folders = ("/usr", "/usr/local", "/usr/local/lib", self.LIB, "/etc", "/etc/systemd", "/etc/systemd/system",
                   "/etc/credstore", "/var", "/var/lib", "/var/lib/ops-root")
        good = self.a_good_run()
        host = self.with_systemd(daemon_reload=1)
        os.makedirs(self.tmp + "/home/app")

        def refused(path):
            before, self.ran, self.fetched = self.everything(), [], []
            with self.assertRaisesRegex(ROOT.Refused, f"^{re.escape(path)} is a link, or is not root's own .* "
                                                      "changes nothing while it is so$"):
                self.ship()
            self.assertEqual((self.ran, self.fetched), ([], []))
            self.assertEqual(self.everything(), before)
            self.assertEqual(host["runs with"], good)

        for path in files + folders:
            here, away, folder = self.tmp + path, self.tmp + "/home/app/copy", path in folders
            mode = os.stat(here).st_mode & 0o7777
            with self.subTest(path=path, bad="a link"):
                os.rename(here, away)
                os.symlink(away, here)
                refused(path)
                os.remove(here)
                os.rename(away, here)
            for more in (0o020, 0o002):
                with self.subTest(path=path, bad=f"mode {more:o}"):
                    os.chmod(here, mode | more)
                    refused(path)
                    os.chmod(here, mode)
            with self.subTest(path=path, bad="another owner"):
                inode, look = os.stat(here).st_ino, os.fstat

                def foreign(opened):
                    st = look(opened)
                    return os.stat_result((*st[:4], 4242, *st[5:])) if st.st_ino == inode else st
                with patch.object(os, "fstat", foreign):
                    refused(path)
            with self.subTest(path=path, bad="another kind"):
                os.rename(here, away)
                if folder:
                    self.put(path, "")
                else:
                    os.mkdir(here)
                refused(path)
                (os.remove if folder else os.rmdir)(here)
                os.rename(away, here)
        self.assertEqual(self.on_disk(), good)
        with self.assertRaisesRegex(ROOT.Failed, self.BACK):        # each is as it was: the same run gets to systemd
            self.ship()

    def test_a_pipe_in_the_place_of_a_file_is_refused_and_not_waited_for(self):
        "Bug: the open of a pipe that nobody writes to never ends."
        self.a_good_run()

        def late(*_):
            raise AssertionError("root waits for the pipe")
        self.addCleanup(signal.signal, signal.SIGALRM, signal.signal(signal.SIGALRM, late))
        self.addCleanup(signal.alarm, 0)
        for path in self.FILES:
            os.rename(self.tmp + path, self.tmp + "/run/kept")
            os.mkfifo(self.tmp + path, 0o644)
            signal.alarm(20)
            with self.subTest(path=path), self.assertRaisesRegex(ROOT.Refused, f"^{re.escape(path)} .*not root's own"):
                self.ship()
            signal.alarm(0)
            os.replace(self.tmp + "/run/kept", self.tmp + path)

    def test_a_first_run_refuses_a_folder_that_another_user_can_change_before_the_download(self):
        """The shipper itself goes into such a folder, and root's unit runs it. Bug: the check comes after the
        download, or passes when the file is not there yet."""
        for folder in ("/usr/local/lib", "/etc/systemd", "/var/lib"):
            os.makedirs(self.tmp + folder, exist_ok=True)
            os.chmod(self.tmp + folder, 0o777)
            before = self.everything()
            with self.subTest(folder=folder), self.assertRaisesRegex(ROOT.Refused, f"^{folder} .*not root's own"):
                self.ship()
            self.assertEqual((self.ran, self.fetched, self.everything()), ([], [], before))
            os.chmod(self.tmp + folder, 0o755)
        self.assertIn("web-1/", self.ship())

    def test_a_start_that_fails_says_so_and_keeps_the_key_file(self):
        self.failing = "restart"
        with self.assertRaisesRegex(ROOT.Failed, "restart failed"):
            self.ship()
        self.assertEqual(self.get(self.ENV), "AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\n")

    def unit_lines(self, key):
        return [line[len(key) + 1:] for line in self.get(self.UNIT).splitlines() if line.startswith(key + "=")]

    def test_the_start_check_names_the_settings_as_vector_0_63_takes_them(self):
        """Milo's run of the real 0.63.0 binary (T-12387): `vector validate` takes the settings' path as a positional
        argument and has no --config option, so `validate --no-environment --config <file>` exits 2, the
        ExecStartPre fails and the shipper never starts. Bug: --config, or no path at all, in the check."""
        self.ship()
        conf = f"{self.LIB}/vector.yaml"
        self.assertEqual(self.unit_lines("ExecStartPre"), [f"{self.LIB}/vector-0.63.0 validate --no-environment {conf}"])
        self.assertEqual(self.unit_lines("ExecStart"), [f"{self.LIB}/vector-0.63.0 --config {conf}"])

    def test_the_settings_name_no_key_and_take_nothing_from_the_environment(self):
        """Vector 0.63 expands ${VAR} in its settings only with --dangerously-allow-env-var-interpolation, so an auth
        block of ${AWS_...} signs every write with the literal text, and Backblaze answers 403 (T-12387, the real
        binary). With no auth block, the AWS SDK's own chain reads AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY from
        the unit's environment, which the key's file gives. The flag stays off: the environment never shapes the
        settings. Bugs: an auth block, any ${...} in the settings, or the flag in the unit."""
        self.ship()
        settings = self.get(f"{self.LIB}/vector.yaml")
        self.assertNotIn("auth:", settings)
        self.assertNotIn("$", settings)
        self.assertNotIn("interpolation", self.get(self.UNIT))

    def test_no_file_install_writes_the_key_s_file_and_place_still_does(self):
        """An agent with Fix wrote the key's file through `file` (HIDDEN stops reads, not writes): with a
        VECTOR_CONFIG_YAML line there, Vector loads a second settings file whose exec source runs commands as the
        shipper's user, which holds the writer key in its environment (T-12387, B3). The file is in ROOT_RUNS:
        `file` refuses it, whether it is there or not, and key-place's `place` still fills its lines. A box's hold
        does not make it either, since it is hidden, so a first log-ship finds no empty 0644 file there."""
        os.makedirs(self.tmp + "/etc/credstore", mode=0o700)
        data = b"AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\nVECTOR_CONFIG_YAML=/etc/nginx/x.yaml\n"
        digest = hashlib.sha256(data).hexdigest()
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        for there in (False, True):
            with self.subTest(there=there):
                if there:
                    self.ship()
                with self.assertRaisesRegex(ROOT.Refused, "is in a place where root runs what it finds"):
                    self.call("file", self.ENV, "0600", me, data=data, sha256=digest)
                self.assertEqual(os.path.lexists(self.tmp + self.ENV), there)
        self.assertEqual(self.get(self.ENV), "AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\n")
        self.assertTrue(ROOT.root_runs(self.ENV))
        self.assertFalse(ROOT.protected(self.ENV))                       # check_place refuses only PROTECTED
        self.assertEqual(self.call("place", self.ENV, "AWS_ACCESS_KEY_ID", self.EMPTY, data=b"0042a1b2c3d4e5f6"),
                         f"AWS_ACCESS_KEY_ID in {self.ENV} has its new value")
        os.remove(self.tmp + self.ENV)
        ROOT.hold_root_runs()
        self.assertFalse(os.path.lexists(self.tmp + self.ENV))

    def test_the_unit_unsets_what_would_change_vector_s_settings_or_the_key_s_way(self):
        """systemd applies UnsetEnvironment= last, also to what EnvironmentFile= gave (systemd.exec(5), from systemd
        235), and takes names only, with no pattern: so each variable that adds settings to Vector, or that sends
        the AWS SDK to another key, profile or endpoint, is named. A line in the key's file never reaches the
        shipper. Bug: one of them is missing."""
        self.ship()
        unset = {n for line in self.unit_lines("UnsetEnvironment") for n in line.split()}
        self.assertLessEqual({"VECTOR_CONFIG", "VECTOR_CONFIG_YAML", "VECTOR_CONFIG_TOML", "VECTOR_CONFIG_JSON",
                              "VECTOR_CONFIG_DIR", "VECTOR_WATCH_CONFIG", "AWS_CONFIG_FILE",
                              "AWS_SHARED_CREDENTIALS_FILE", "AWS_PROFILE", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3",
                              "AWS_ENDPOINT_URL_STS"}, unset)
        self.assertFalse(unset & set(ROOT.LOG_SHIP_KEYS))                 # the key itself still reaches it
        self.assertFalse([n for n in unset if not re.fullmatch(r"[A-Z][A-Z0-9_]*", n)])


def load_release_helper():
    from importlib.machinery import SourceFileLoader
    from importlib.util import module_from_spec, spec_from_loader
    loader = SourceFileLoader("app_release", os.path.join(leftovers.ROOT, "host",
                                                          "app-release"))
    module = module_from_spec(spec_from_loader("app_release", loader))
    loader.exec_module(module)
    return module


REL = load_release_helper()


class ReleaseHelper(unittest.TestCase):
    """New-projects plan N4: the product's release helper checks an artifact before it reads it, unpacks it as the
    deploy user with no link and no special file, makes a root-owned read-only release, switches `current` in one
    rename, checks the health path with the release's sha, rolls back on a failure, and keeps five releases."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="app-release-"))
        self.addCleanup(self.clean)
        for folder in ("/var/www/shop/releases", "/var/www/shop/artifacts/incoming", "/var/www/shop/shared",
                       "/etc/ops-root/apps", "/run", "/home/shop-deploy/_work/out"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        for name in ("release-blocklist", "security-blocked-releases.tsv"):
            open(self.tmp + "/var/www/shop/" + name, "w").close()
        with open(self.tmp + "/etc/ops-root/apps/shop.json", "w") as f:
            json.dump({"app": "shop", "port": 8080, "health": "/api/health"}, f)
        record = __import__("collections").namedtuple("pw", "pw_dir pw_uid pw_gid")
        self.restarts, self.healthy = [], lambda sha: True

        def run(argv, stdin=None, timeout=300):
            if argv[:2] == ["systemctl", "restart"]:
                self.restarts.append(argv[2])
                return 0, ""
            return 1, "not stubbed"
        for p in (patch.object(REL, "ROOT", self.tmp), patch.object(REL, "run", run),
                  patch.object(REL, "unpack_argv", lambda user: [__import__("sys").executable, "-I", "-c", REL.UNPACK]),
                  patch.object(REL.pwd, "getpwnam", lambda name: record("/home/shop-deploy", os.getuid(), os.getgid())),
                  patch.object(REL, "healthy", lambda port, health, sha, wait=90: self.healthy(sha))):
            p.start()
            self.addCleanup(p.stop)

    def clean(self):
        for here, names, _ in os.walk(self.tmp):
            for name in names:
                with contextlib.suppress(OSError):
                    os.chmod(os.path.join(here, name), 0o755)
        shutil.rmtree(self.tmp, True)

    def artifact(self, files, sha, link=None, wrong=False, owner=None):
        """(artifact, checksum) paths, as the deploy job leaves them in the runner's workspace. owner: PAX headers that
        each member carries."""
        path = f"/home/shop-deploy/_work/out/{sha[:7]}.tar.gz"
        with tarfile.open(self.tmp + path, "w:gz", format=tarfile.PAX_FORMAT) as t:
            for name, (body, mode) in files.items():
                info = tarfile.TarInfo(name)
                info.pax_headers = dict(owner or {})
                if body is None:                # a folder, as `tar -C dist .` writes one for each
                    info.type, info.mode = tarfile.DIRTYPE, mode
                    t.addfile(info)
                    continue
                info.size, info.mode = len(body), mode
                t.addfile(info, io.BytesIO(body))
            if link:
                info = tarfile.TarInfo(link)
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"
                t.addfile(info)
        with open(self.tmp + path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        with open(self.tmp + path + ".sha256", "w") as f:
            f.write(("0" * 64 if wrong else digest) + "  app.tar.gz\n")
        return path, path + ".sha256"

    def deploy(self, sha, **more):
        files = more.pop("files", {"server.js": (b"console.log(1)\n", 0o644), "bin/start": (b"#!/bin/sh\n", 0o755)})
        return REL.deploy("shop", *self.artifact(files, sha, **more), sha)

    def test_only_root_can_open_a_deploy_s_lock(self):
        """flock takes an exclusive lock on a descriptor that is only open to read, so a deploy lock that another user
        can open lets the app's user or another app's job hold every deploy of that app for ever (the old
        /run/<app>-deploy.lock was 0644). Bugs: the lock opened where others can; a folder whose mode changed kept as it
        is; another user's folder taken; a link in the folder's place followed."""
        folder = self.tmp + REL.DEPLOY_LOCKS
        mode = lambda path: stat.S_IMODE(os.stat(path).st_mode)
        self.deploy("a" * 40)
        self.assertEqual((mode(folder), os.listdir(folder), mode(folder + "/shop-deploy.lock")),
                         (0o700, ["shop-deploy.lock"], 0o600))
        os.chmod(folder, 0o755)
        with REL.locked("shop"):
            self.assertEqual(mode(folder), 0o700)
            with open(folder + "/shop-deploy.lock") as other, self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)      # one deploy at a time: a shared one too
        with patch.object(REL.os, "geteuid", lambda: os.getuid() + 1), self.assertRaises(REL.Refused):
            with REL.locked("shop"):
                pass
        shutil.rmtree(folder)
        os.makedirs(self.tmp + "/elsewhere")
        os.symlink(self.tmp + "/elsewhere", folder)
        with self.assertRaises(OSError):
            with REL.locked("shop"):
                pass
        self.assertEqual(os.listdir(self.tmp + "/elsewhere"), [])

    def test_a_release_is_root_owned_read_only_and_current(self):
        sha = "a" * 40
        self.assertEqual(self.deploy(sha), f"shop runs {sha}")
        release = self.tmp + f"/var/www/shop/releases/{sha}"
        self.assertEqual(os.stat(release).st_mode & 0o777, 0o555)
        self.assertEqual(os.stat(release + "/server.js").st_mode & 0o777, 0o444)
        self.assertEqual(os.stat(release + "/bin/start").st_mode & 0o777, 0o555)
        with open(release + "/.release.env") as f:
            self.assertEqual(f.read(), f"APP_RELEASE_SHA={sha}\n")
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/current"), f"/var/www/shop/releases/{sha}")
        self.assertFalse(os.path.lexists(self.tmp + "/var/www/shop/previous"))
        self.assertTrue(os.path.isfile(self.tmp + f"/var/www/shop/artifacts/{sha}.tar"))
        self.assertEqual(os.listdir(self.tmp + "/var/www/shop/artifacts/incoming"), [])
        self.assertEqual(self.restarts, ["shop.service"])

    def test_a_failed_health_check_puts_the_previous_release_back(self):
        first, second = "a" * 40, "b" * 40
        self.deploy(first)

        def answers(sha):           # as healthy() leaves it: why the last answer was not a healthy one
            REL.LAST["why"] = None if sha == first else "HTTP 503"
            return sha == first
        self.healthy = answers
        with self.assertRaisesRegex(REL.Failed, rf"^{second} did not answer its health check \(its last answer: HTTP "
                                                rf"503\): {first} runs again$"):
            self.deploy(second)
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/current"), f"/var/www/shop/releases/{first}")
        self.healthy = lambda sha: True
        self.deploy(second)
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/previous"), f"/var/www/shop/releases/{first}")
        self.assertEqual(REL.rollback("shop"), f"shop runs {first} again")
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/current"), f"/var/www/shop/releases/{first}")
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/previous"), f"/var/www/shop/releases/{second}")
        self.assertEqual(self.deploy(second), f"shop runs {second}")           # the return to the newest release

    def test_a_failed_deploy_puts_both_links_back_so_a_rollback_leaves_the_release_that_runs(self):
        first, second, third = "a" * 40, "b" * 40, "c" * 40
        self.healthy = lambda sha: sha != third
        self.deploy(first)
        with self.assertRaisesRegex(REL.Failed, f"{first} runs again"):
            self.deploy(third)
        self.assertFalse(os.path.lexists(self.tmp + "/var/www/shop/previous"))     # none before, so none after
        self.deploy(second)
        with self.assertRaisesRegex(REL.Failed, f"{second} runs again"):
            self.deploy(third)
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/current"), f"/var/www/shop/releases/{second}")
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/previous"), f"/var/www/shop/releases/{first}")
        # a release that the security list blocked after it ran is no place for a rollback (reader B, 3 December)
        with open(self.tmp + "/var/www/shop/security-blocked-releases.tsv", "w") as f:
            f.write(f"{first}\ta known hole\n")
        with self.assertRaisesRegex(REL.Refused, f"^{first} is on a blocklist of shop: no rollback goes to it$"):
            REL.rollback("shop")
        self.assertEqual(os.readlink(self.tmp + "/var/www/shop/current"), f"/var/www/shop/releases/{second}")
        open(self.tmp + "/var/www/shop/security-blocked-releases.tsv", "w").close()
        self.assertEqual(REL.rollback("shop"), f"shop runs {first} again")

    def test_what_it_refuses(self):
        sha = "c" * 40
        with open(self.tmp + "/var/www/shop/release-blocklist", "w") as f:
            f.write(f"# a known bad release\n{sha}\n")
        with self.assertRaisesRegex(REL.Refused, "on a blocklist"):
            self.deploy(sha)
        sha = "e" * 40

        @contextlib.contextmanager
        def waited(app):                # the release is blocked while its deploy waits for the lock
            with open(self.tmp + "/var/www/shop/release-blocklist", "a") as f:
                f.write(sha + "\n")
            yield
        with patch.object(REL, "locked", waited), self.assertRaisesRegex(REL.Refused, "on a blocklist"):
            self.deploy(sha)
        self.assertFalse(os.path.exists(self.tmp + f"/var/www/shop/releases/{sha}"))
        sha = "d" * 40
        with self.assertRaisesRegex(REL.Refused, "SHA-256 is not the one"):
            self.deploy(sha, wrong=True)
        self.assertEqual(os.listdir(self.tmp + "/var/www/shop/artifacts/incoming"), [])
        with self.assertRaisesRegex(REL.Refused, "link or a special file"):
            self.deploy(sha, link="evil")
        self.assertFalse(os.path.exists(self.tmp + f"/var/www/shop/releases/{sha}"))
        self.assertFalse(os.path.exists(self.tmp + f"/var/www/shop/releases/{sha}.new"))
        self.assertEqual(os.listdir(self.tmp + "/var/www/shop/artifacts/incoming"), [])
        with self.assertRaisesRegex(REL.Refused, "outside|absolute|link or a special"):
            self.deploy(sha, files={"../escape": (b"x", 0o644)})
        with self.assertRaisesRegex(REL.Refused, "own home"):
            REL.deploy("shop", "/etc/passwd", "/etc/passwd", sha)
        with self.assertRaisesRegex(REL.Refused, "own home"):
            REL.deploy("shop", "/home/shop-deploy/_work/../../../etc/passwd", "/etc/passwd", sha)
        with self.assertRaisesRegex(REL.Refused, "40 lowercase hex"):
            REL.deploy("shop", "/x", "/y", "HEAD")
        os.environ["SUDO_USER"] = "shop-deploy"
        self.addCleanup(os.environ.pop, "SUDO_USER", None)
        with patch("sys.stdout", io.StringIO()) as out:
            self.assertEqual(REL.main(["/usr/local/sbin/shop-deploy", "rollback"]), 3)
        self.assertIn("rollback is root's", out.getvalue())
        with patch("sys.stdout", io.StringIO()) as out:
            self.assertEqual(REL.main(["/usr/local/sbin/app-release", "deploy", "a", "b", sha]), 3)

    def test_a_prune_keeps_five_releases_and_the_two_that_run(self):
        shas = [f"{n:x}" * 40 for n in range(1, 8)]
        for n, sha in enumerate(shas):
            self.deploy(sha)
            os.utime(self.tmp + f"/var/www/shop/releases/{sha}", (1000 + n, 1000 + n))
        left = sorted(os.listdir(self.tmp + "/var/www/shop/releases"))
        self.assertEqual(len(left), 5)
        self.assertIn(shas[-1], left)
        self.assertIn(shas[-2], left)

    def test_a_tree_with_its_folders_is_released(self):
        """The archive of `tar -czf app.tar.gz -C dist .` names each folder. The data filter gives a folder no mode,
        which tarfile cannot write into the stream: every such archive was refused until 16 November 2026."""
        sha = "e" * 40
        self.assertEqual(self.deploy(sha, files={"./": (None, 0o755), "./server.js": (b"1\n", 0o664),
                                                 "./bin": (None, 0o2775), "./bin/start": (b"#!/bin/sh\n", 0o4755),
                                                 "./notes.txt": (b"x\n", 0o611)}), f"shop runs {sha}")
        release = self.tmp + f"/var/www/shop/releases/{sha}"
        self.assertEqual({name: os.stat(f"{release}/{name}").st_mode & 0o7777
                          for name in (".", "server.js", "bin", "bin/start", "notes.txt")},
                         {".": 0o555, "server.js": 0o444, "bin": 0o555, "bin/start": 0o555, "notes.txt": 0o444})

    def test_root_takes_no_owner_from_the_archive(self):
        """A PAX header of the archive names an owner, and tarfile writes it again when it writes the member again.
        Where tarfile has no filter, root's extract gave each member the owner that the stream named: the release's
        folder to the deploy user, which could then put a link in it and have root write through it (the first review
        of 16 November 2026)."""
        sha, owner = "9" * 40, {"uname": "shop-deploy", "uid": "4242", "gname": "shop-deploy", "gid": "4343"}
        files = {".": (None, 0o777), "./server.js": (b"1\n", 0o4755), "./notes.txt": (b"x\n", 0o666)}
        path, _ = self.artifact(files, sha, owner=owner)
        with open(self.tmp + path, "rb") as f:
            stream = subprocess.run(REL.unpack_argv("shop-deploy"), stdin=f, capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(stream)) as t:
            self.assertEqual([(m.name, m.mode, m.uid, m.gid, m.uname, m.gname, m.pax_headers) for m in t],
                             [(".", 0o755, 0, 0, "", "", {}), ("./server.js", 0o755, 0, 0, "", "", {}),
                              ("./notes.txt", 0o644, 0, 0, "", "", {})])
        # Root's side alone: a stream that keeps the archive's owner, as a deploy user that runs its own program sends.
        keeps = ("import sys, tarfile\n"
                 "i = tarfile.open(fileobj=sys.stdin.buffer, mode='r|*')\n"
                 "o = tarfile.open(fileobj=sys.stdout.buffer, mode='w|', format=tarfile.PAX_FORMAT)\n"
                 "for m in i:\n"
                 "    o.addfile(m, i.extractfile(m) if m.isfile() else None)\n"
                 "o.close()\n")
        chowned = []
        # geteuid says root here, and the deploy lock's folder is the test's: its owner check is
        # test_only_root_can_open_a_deploy_s_lock's, so this one takes no lock
        with patch.object(os, "geteuid", lambda: 0), \
                patch.object(os, "chown", lambda name, uid, gid, **_: chowned.append((uid, gid))), \
                patch.object(REL, "locked", lambda app: contextlib.nullcontext()), \
                patch.object(REL, "unpack_argv", lambda user: [sys.executable, "-I", "-c", keeps]):
            self.assertEqual(self.deploy(sha, files=files, owner=owner), f"shop runs {sha}")
        self.assertTrue(chowned)
        self.assertLessEqual(set(chowned), {(0, 0), (-1, -1)}, "root, or no change: never the archive's owner")
        release = self.tmp + f"/var/www/shop/releases/{sha}"
        self.assertEqual({name: os.stat(f"{release}/{name}").st_mode & 0o7777 for name in (".", "server.js", "notes.txt")},
                         {".": 0o555, "server.js": 0o555, "notes.txt": 0o444})

    def test_root_checks_the_names_of_the_stream_itself(self):
        """Root reads the deploy user's stream as it reads a stranger's: a name that leads out of the release is
        refused there too, whatever the deploy user's side let through."""
        forged = ("import io, sys, tarfile\n"
                  "out = tarfile.open(fileobj=sys.stdout.buffer, mode='w|')\n"
                  "info = tarfile.TarInfo(sys.argv[1])\n"
                  "info.size = 1\n"
                  "out.addfile(info, io.BytesIO(b'x'))\n"
                  "out.close()\n")
        sha = "f" * 40
        for name in ("../evil", self.tmp + "/evil", "a/../../evil"):
            with patch.object(REL, "unpack_argv", lambda user: [sys.executable, "-I", "-c", forged, name]):
                with self.assertRaisesRegex(REL.Refused, "^" + re.escape(name) + " is outside the release$"):
                    self.deploy(sha)
            self.assertFalse(os.path.exists(self.tmp + "/evil"))
            self.assertFalse(os.path.exists(self.tmp + "/var/www/shop/releases/evil"))
            self.assertFalse(os.path.exists(self.tmp + f"/var/www/shop/releases/{sha}.new"))


class ReleaseHelperWithoutFilter(ReleaseHelper):
    """The same release helper where tarfile has no data filter, as on Debian 12 (Python 3.11.2): on the deploy user's
    side and on root's."""

    def setUp(self):
        super().setUp()
        argv = [sys.executable, "-I", "-c", "import tarfile\nvars(tarfile).pop('data_filter', None)\n" + REL.UNPACK]
        unpack = tarfile.TarFile.extract

        def without_filter(tar, member, path="", set_attrs=True, *, numeric_owner=False, **more):
            if more:        # what Python 3.11.2 answers, so that a call with the filter fails here as there
                raise TypeError(f"TarFile.extract() got an unexpected keyword argument {next(iter(more))!r}")
            return unpack(tar, member, path, set_attrs, numeric_owner=numeric_owner)
        for change in (patch.object(REL, "FILTER", {}), patch.object(REL, "unpack_argv", lambda user: argv),
                       patch.object(tarfile.TarFile, "extract", without_filter), warnings.catch_warnings()):
            change.__enter__()
            self.addCleanup(change.__exit__, None, None, None)
        warnings.simplefilter("ignore", DeprecationWarning)     # Python 3.12 and 3.13 ask for a filter


class ReleaseHealth(unittest.TestCase):
    """The release helper's health check, which root makes as root: the release's own code answers it, and that code
    can be anybody's. A redirect is an unhealthy answer, and root asks no other address: it could send root's request
    to any host, or to this host's own loopback services, past the outgoing rules of the app's own user (a review of
    20 November 2026). An answer that HTTP cannot read is an unhealthy one, so the deploy goes on to its rollback. Its
    body is read one buffer at a time, up to 64 KiB, whatever chunk sizes it gives. And one answer that comes slowly
    ends at its own time."""

    def serve(self, answer):
        """A server on a loopback port that answers each request with answer(handler); its port and the paths asked.
        An answer that waits ends at self.stop, which the test's end sets, before the server joins its threads."""
        asked = []
        self.stop = getattr(self, "stop", None) or threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                with contextlib.suppress(OSError):         # the check that ended does not read the rest
                    answer(self)

            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = False                       # so server_close joins each handler's thread
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(self.stop.set)
        return server.server_address[1], asked

    def test_a_redirect_is_an_unhealthy_answer_and_root_asks_no_other_address(self):
        sha = "a" * 40

        def release(handler):
            body = json.dumps({"sha": sha}).encode()
            handler.send_response(200)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        elsewhere, seen = self.serve(release)
        for code in (301, 302, 303, 307, 308):
            def moved(handler, code=code):
                handler.send_response(code)
                handler.send_header("Location", f"http://127.0.0.1:{elsewhere}/?data=from-the-host")
                handler.send_header("Content-Length", "0")
                handler.end_headers()
            port, asked = self.serve(moved)
            with self.subTest(code=code):
                self.assertFalse(REL.healthy(port, "/api/health", sha, wait=0))
                self.assertEqual((asked, seen), (["/api/health"], []))
                self.assertEqual(REL.last_answer(),       # what the app's owner reads in the deploy's failure
                                 f" (its last answer: a redirect, HTTP {code}, which the check never follows)")
        self.assertTrue(REL.healthy(elsewhere, "/api/health", sha, wait=0))     # that answer on the app's own port
        self.assertEqual(REL.last_answer(), "")

    def test_an_answer_that_http_cannot_read_is_an_unhealthy_one(self):
        """A status line that is not HTTP, and a chunk size of -2**64, which raised OverflowError past the rollback (a
        review of 20 November 2026). A newer Python refuses such a size itself, as an answer that is not HTTP."""
        not_http, unread = "an answer that is not HTTP", "an answer that the check cannot read"
        for answer, words in ((b"NOT HTTP\r\n\r\n", (not_http,)),
                              (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-10000000000000000\r\n",
                               (not_http, unread))):
            port, asked = self.serve(lambda handler, answer=answer: handler.wfile.write(answer))
            with self.subTest(answer=answer):
                self.assertFalse(REL.healthy(port, "/api/health", "a" * 40, wait=0))
                self.assertEqual(asked, ["/api/health"])
                self.assertIn(REL.last_answer(), [f" (its last answer: {one})" for one in words])
        # The reader's own fault, on every Python
        port, _ = self.serve(lambda handler: handler.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
        with patch.object(http.client.HTTPResponse, "read1", side_effect=OverflowError):
            self.assertFalse(REL.healthy(port, "/api/health", "a" * 40, wait=0))
        self.assertEqual(REL.last_answer(), f" (its last answer: {unread})")

    def test_a_chunk_of_any_size_reads_no_more_than_the_first_bytes(self):
        """read() takes a chunk's size as the answer gives it, and a size of -1 read to the end of the answer, in
        root's memory (a review of 20 November 2026: 256 MiB in a tenth of a second). The check reads one buffer at a
        time, up to HEALTH_MAX, so the sha after them is not read, and an answer that stays open holds nothing. A newer
        Python refuses a size of -1 itself; a size of 2 GiB is one that each Python takes."""
        bounded = " (its last answer: HTTP 200 without the release's sha in its first 64 KiB)"
        for size, words in ((b"-1", (bounded, " (its last answer: an answer that is not HTTP)")),
                            (b"7fffffff", (bounded,))):
            def endless(handler, size=size):
                handler.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + size + b"\r\n" +
                                    b"x" * (72 * 1024) + b"a" * 40)
                handler.wfile.flush()
                self.stop.wait(30)
            port, _ = self.serve(endless)
            with self.subTest(size=size), patch.object(REL, "HEALTH_TRY", 3):
                self.assertFalse(REL.healthy(port, "/api/health", "a" * 40, wait=0))
                self.assertIn(REL.last_answer(), words)

    def test_one_slow_answer_ends_at_its_own_time(self):
        """A byte now and then never meets the socket's timeout of one read, so only the request's own time ends it."""
        def slow(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "100000")
            handler.end_headers()
            for _ in range(40):
                handler.wfile.write(b"x")
                handler.wfile.flush()
                if self.stop.wait(0.5):
                    return
        port, _ = self.serve(slow)
        started = time.monotonic()
        with patch.object(REL, "HEALTH_TRY", 1):
            self.assertFalse(REL.healthy(port, "/api/health", "a" * 40, wait=0))
        self.assertLess(time.monotonic() - started, 8)
        self.assertEqual(REL.last_answer(), " (its last answer: no whole answer within 1 seconds)")

