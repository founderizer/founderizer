"""The package manager's own state is a place where root runs what it finds (host/ops-root, ROOT_RUNS). No file
install writes there, and the box of exec and script sees it read-only. Only package-hold changes a hold by name.
The tests use a temporary host and never call this machine's package manager."""

import fcntl
import hashlib
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import door_targets

ROOT = door_targets.OPS_ROOT

# apt's and dpkg's own files, debconf's, ucf's, dpkg's alternatives links, the certificates' hooks and list, OpenSSL's
# settings, and Python's and Perl's own settings and modules.
PACKAGE_STATE = (
    "/etc/apt/sources.list", "/etc/apt/sources.list.d/extra.list", "/etc/apt/sources.list.d/extra.sources",
    "/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/extra.gpg", "/etc/apt/keyrings/extra.gpg",
    "/etc/apt/preferences", "/etc/apt/preferences.d/extra", "/etc/apt/auth.conf", "/etc/apt/auth.conf.d/extra.conf",
    "/etc/apt/apt.conf", "/etc/apt/apt.conf.d/99extra", "/usr/share/keyrings/extra.gpg",
    "/var/lib/apt/lists/extra_Packages", "/var/lib/apt/extended_states",
    "/var/cache/apt/archives/extra_1.0_all.deb", "/var/cache/apt/pkgcache.bin", "/var/cache/apt/srcpkgcache.bin",
    "/var/lib/dpkg/status", "/var/lib/dpkg/info/extra.prerm", "/var/lib/dpkg/info/extra.postinst",
    "/var/lib/dpkg/triggers/File", "/var/lib/dpkg/diversions", "/var/lib/dpkg/alternatives/editor",
    "/var/lib/dpkg/updates/0001", "/etc/dpkg/dpkg.cfg.d/extra", "/etc/debconf.conf",
    "/var/cache/debconf/config.dat", "/etc/needrestart/conf.d/extra.conf", "/etc/ucf.conf", "/var/lib/ucf/hashfile",
    "/var/lib/ucf/registry", "/etc/alternatives/awk", "/etc/alternatives/editor",
    "/etc/ca-certificates/update.d/extra", "/etc/ca-certificates.conf", "/etc/python3/debian_config",
    "/etc/ssl/openssl.cnf", "/etc/perl/sitecustomize.pl", "/etc/perl/Debconf/FrontEnd/Extra.pm")

# apt's Dir::Etc, Dir::State and Dir::Cache defaults (apt-config dump, apt 2.8.4), each made absolute.
APT_DIRS = (
    "/etc/apt/sources.list", "/etc/apt/sources.list.d", "/etc/apt/apt.conf", "/etc/apt/apt.conf.d",
    "/etc/apt/auth.conf", "/etc/apt/auth.conf.d", "/etc/apt/preferences", "/etc/apt/preferences.d",
    "/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d", "/var/lib/apt/lists", "/var/lib/apt/cdroms.list",
    "/var/lib/apt/extended_states", "/var/lib/dpkg/status", "/var/cache/apt/archives",
    "/var/cache/apt/srcpkgcache.bin", "/var/cache/apt/pkgcache.bin")


class PackageState(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-apt-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for folder in ("/etc/ops-root", "/var/lib/ops-root", "/run", "/etc/shop"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        for p in (patch.object(ROOT, "ROOT", self.tmp), patch.object(ROOT, "mode", lambda: "fix")):
            p.start()
            self.addCleanup(p.stop)
        self.me = pwd.getpwuid(os.getuid()).pw_name

    def test_no_file_install_writes_the_package_manager_s_state(self):
        data = b"x\n"
        digest = hashlib.sha256(data).hexdigest()
        for path in PACKAGE_STATE:
            os.makedirs(self.tmp + os.path.dirname(path), exist_ok=True)
            with self.subTest(path=path):
                with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"):
                    ROOT.check_file([path, "0644", "root"])
                with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"):
                    ROOT.do_file({"args": [path, "0644", self.me], "sha256": digest}, data)
                self.assertFalse(os.path.lexists(self.tmp + path))

    def test_nor_through_a_linked_folder(self):
        data = b"x\n"
        digest = hashlib.sha256(data).hexdigest()
        for path in PACKAGE_STATE:
            folder = os.path.dirname(path)
            os.makedirs(self.tmp + folder, exist_ok=True)
            link = "/etc/shop/" + folder.strip("/").replace("/", "-")
            if not os.path.lexists(self.tmp + link):
                os.symlink(self.tmp + folder, self.tmp + link)
            name = link + "/" + os.path.basename(path)
            with self.subTest(path=path):
                with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"):
                    ROOT.do_file({"args": [name, "0644", self.me], "sha256": digest}, data)
                self.assertFalse(os.path.lexists(self.tmp + path))

    def test_the_box_sees_the_package_manager_s_state_read_only(self):
        props = [a for a in ROOT.box("x") if a.startswith("ReadOnlyPaths=")]
        for path in ("/etc/apt", "/var/lib/apt", "/var/cache/apt", "/var/lib/dpkg", "/etc/debconf.conf",
                     "/var/cache/debconf", "/etc/ucf.conf", "/var/lib/ucf", "/etc/alternatives",
                     "/etc/ca-certificates/update.d", "/etc/ca-certificates.conf", "/etc/python3",
                     "/etc/ssl/openssl.cnf", "/etc/perl", "/etc/python3.8", "/etc/python3.20"):
            self.assertIn(f"ReadOnlyPaths=-{path}", props)

    def test_exec_never_runs_dpkg_s_configure(self):
        """dpkg --configure writes dpkg's database, which the box sees read-only: a package comes by install, and a
        half-installed one by the run form, with the owner's yes."""
        for args in (["dpkg", "--configure", "-a"], ["/usr/bin/dpkg", "--configure", "nginx"]):
            with self.subTest(args=args), self.assertRaisesRegex(ROOT.Refused, "half-installed.*run form"):
                ROOT.check_exec(args)
        for args in (["dpkg", "--audit"], ["dpkg", "-l"], ["dpkg", "-L", "nginx"], ["dpkg", "-s", "nginx"],
                     ["dpkg", "-S", "/usr/sbin/nginx"]):
            with self.subTest(args=args):
                ROOT.check_exec(args)

    def test_each_of_apt_s_own_paths_is_a_place_where_root_runs_what_it_finds(self):
        for path in APT_DIRS:
            with self.subTest(path=path):
                self.assertTrue(ROOT.root_runs(path))
                self.assertTrue(ROOT.root_runs(path + "/extra"))

    def test_python_s_own_settings_folders_are_places_where_root_runs_what_it_finds(self):
        """Each /etc/python3.N from 3.8 to 3.20, and each other one that is there when ops-root starts, is in
        ROOT_RUNS: a file install refuses it by its own name and through the link in /usr that Python loads it by."""
        for version in ("3.12", "3.21"):
            os.makedirs(f"{self.tmp}/etc/python{version}")
            os.makedirs(f"{self.tmp}/usr/lib/python{version}")
            os.symlink(f"{self.tmp}/etc/python{version}/sitecustomize.py",
                       f"{self.tmp}/usr/lib/python{version}/sitecustomize.py")
        fixed = {f"/etc/python3.{minor}/" for minor in range(8, 21)}
        self.assertEqual(ROOT.python_etc(self.tmp), tuple(sorted(fixed | {"/etc/python3.21/"})))
        self.assertLessEqual(fixed, set(ROOT.ROOT_RUNS))
        data = b"x\n"
        digest = hashlib.sha256(data).hexdigest()
        with patch.object(ROOT, "ROOT_RUNS", ROOT.ROOT_RUNS + ROOT.python_etc(self.tmp)):
            for version in ("3.12", "3.21"):
                for name in (f"/etc/python{version}/sitecustomize.py", f"/usr/lib/python{version}/sitecustomize.py"):
                    with self.subTest(path=name):
                        with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"):
                            ROOT.check_file([name, "0644", "root"])
                        # through the link, do_file refuses the link itself first
                        with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"
                                                    if name.startswith("/etc/") else "is a link"):
                            ROOT.do_file({"args": [name, "0644", self.me], "sha256": digest}, data)
                        self.assertFalse(os.path.exists(f"{self.tmp}/etc/python{version}/sitecustomize.py"))

    def test_a_box_holds_the_settings_folder_of_a_python_that_has_not_come(self):
        """A Python that the install form brings later keeps a sitecustomize.py that it finds in its folder, so each
        folder of the range that is absent is made before the box, and its file is no file install's."""
        self.hold()
        for version in ("3.8", "3.15", "3.20"):
            folder = f"{self.tmp}/etc/python{version}"
            with self.subTest(version=version):
                self.assertTrue(os.path.isdir(folder) and not os.path.islink(folder))
                with self.assertRaisesRegex(ROOT.Refused, "a place where root runs what it finds"):
                    ROOT.do_file({"args": [f"/etc/python{version}/sitecustomize.py", "0644", self.me],
                                  "sha256": hashlib.sha256(b"x\n").hexdigest()}, b"x\n")
                self.assertEqual(os.listdir(folder), [])
        self.assertTrue(os.path.isdir(self.tmp + "/etc/perl"))

    def hold(self, default=b"Name: config\nDriver: File\nFilename: /var/cache/debconf/config.dat\n"):
        for folder in ("/etc/ca-certificates", "/var/cache", "/usr/share/debconf"):
            os.makedirs(self.tmp + folder, exist_ok=True)
        if default is not None:
            with open(self.tmp + "/usr/share/debconf/debconf.conf", "wb") as f:
                f.write(default)
        ROOT.hold_root_runs()

    def test_a_box_puts_debconf_s_own_default_where_its_settings_are_absent(self):
        """debconf stops at an empty /etc/debconf.conf, and one that is absent the box could write, so the hold makes it
        root's 0644 copy of debconf's own default, the file that debconf reads when there is none."""
        default = b"Name: config\nDriver: File\nFilename: /var/cache/debconf/config.dat\n"
        self.hold(default)
        path = self.tmp + "/etc/debconf.conf"
        st = os.lstat(path)
        self.assertTrue(os.path.isfile(path) and not os.path.islink(path))
        self.assertEqual((st.st_mode & 0o7777, st.st_uid), (0o644, os.geteuid()))
        with open(path, "rb") as f:
            self.assertEqual(f.read(), default)
        self.assertTrue(os.path.isdir(self.tmp + "/var/cache/debconf"))

    def test_a_box_leaves_the_host_s_own_debconf_settings_as_they_are(self):
        with open(self.tmp + "/etc/debconf.conf", "wb") as f:
            f.write(b"the host's own\n")
        self.hold()
        with open(self.tmp + "/etc/debconf.conf", "rb") as f:
            self.assertEqual(f.read(), b"the host's own\n")

    def test_with_no_debconf_settings_and_no_default_the_box_does_not_run(self):
        with self.assertRaisesRegex(ROOT.Refused, "debconf.*the box does not run"):
            self.hold(default=None)
        self.assertFalse(os.path.lexists(self.tmp + "/etc/debconf.conf"))

    def test_a_box_never_makes_the_certificates_list(self):
        """An empty /etc/ca-certificates.conf would trust no certificate at the next update, and it is there wherever
        its package is: the hold leaves an absent one absent, and makes the folder of hooks."""
        self.hold()
        self.assertFalse(os.path.lexists(self.tmp + "/etc/ca-certificates.conf"))
        self.assertTrue(os.path.isdir(self.tmp + "/etc/ca-certificates/update.d"))


class PackageHold(unittest.TestCase):
    CONTAINERS = ("containerd", "containerd.io", "docker.io", "docker-ce", "docker-ce-cli", "runc")
    SERVERS = ("ufw", "prometheus-node-exporter")
    UNITS = ("containerd.service", "docker.service", "docker.socket", "containerd.socket")
    SOCKETS = ("/run/docker.sock", "/run/containerd/containerd.sock")
    ACCESS = {"agents": {"ops-one": {"business": "shop", "servers": {"web-1": "fix", "web-2": "read"}}},
              "hosts": {h: {"business": "fleet", "mode": "rule-only", "kind": "fleet"} for h in ("web-1", "web-2")}}

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-hold-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.put("/etc/ops-root/mode", "rule-only\n")
        self.put("/proc/1/comm", "systemd\n")
        self.held = set()
        self.calls, self.writes, self.answers = [], [], {}
        for p in (patch.object(ROOT, "ROOT", self.tmp), patch.object(ROOT, "run", self.command)):
            p.start()
            self.addCleanup(p.stop)

    def put(self, path, text):
        file = Path(self.tmp + path)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)

    def call(self, *args, data=None):
        return ROOT.call({"v": 1, "op": "package-hold", "args": list(args)}, data)

    def command(self, argv, **kw):
        self.calls.append(argv)
        name = argv[-1]
        if argv == ["dpkg-query", "-W", "-f=${Status}", name]:
            state = "hold" if name in self.held else "install"
            return self.answers.get("dpkg-query", (0, f"{state} ok installed\n"))
        if argv == ["apt-mark", "showhold", name]:
            return self.answers.get("showhold", (0, name + "\n" if name in self.held else ""))
        if argv[:4] == ["systemctl", "--no-pager", "--no-ask-password", "show"]:
            self.assertIn(name, self.UNITS)
            self.assertIn("--property=LoadState,ActiveState,UnitFileState", argv)
            return self.answers.get(name, (0, "LoadState=not-found\nActiveState=inactive\n"))
        action = argv[1]
        self.assertIn(action, ("hold", "unhold"))
        self.assertEqual(argv, ["apt-mark", action, "-o", "DPkg::Lock::Timeout=600", name])
        self.writes.append((action, name))
        if action in self.answers:
            return self.answers[action]
        if action == "hold":
            self.held.add(name)
        else:
            self.held.remove(name)
        return 0, ""

    def test_the_door_and_a_rule_only_host_allow_each_hold_and_its_undo_at_fix(self):
        self.put(ROOT.FLEET_FILE, "")
        self.assertEqual(ROOT.mode(), "rule-only")
        self.assertIn("package-hold", ROOT.call({"op": "help", "args": []}))
        for name in self.CONTAINERS + self.SERVERS:
            for action in ("hold", "unhold"):
                with self.subTest(name=name, action=action):
                    args = [action, name]
                    d = door_targets.decide(self.ACCESS, "ops-one", "web-1", "package-hold", args)
                    self.assertEqual((d.kind, d.write, d.form, d.args), ("rule", True, "package-hold", args))
                    read = door_targets.decide(self.ACCESS, "ops-one", "web-2", "package-hold", args)
                    self.assertEqual(read.kind, "refused")
                    self.assertIn(name, self.call(*args))
                    self.assertEqual(self.held, {name} if action == "hold" else set())
        self.assertEqual(self.writes, [(a, n) for n in self.CONTAINERS + self.SERVERS for a in ("hold", "unhold")])

    def test_only_one_exact_package_and_action_and_no_stdin(self):
        self.assertEqual(set(ROOT.HOLD_PACKAGES), set(self.CONTAINERS + self.SERVERS))
        bad = ([], ["hold"], ["hold", "ufw", "runc"], ["hold", "ufw", "--simulate"], ["auto", "ufw"],
               ["HOLD", "ufw"], ["ufw", "hold"], ["", "ufw"], ["unhold", "apt"], ["hold", "docker"],
               ["hold", "docker-ce*"], ["hold", "docker.io:amd64"], ["hold", "ufw=1"], ["hold", "-o"],
               ["hold", "runc "], ["hold", "ufw;id"], ["hold", "containerd\ndocker.io"])
        for args in bad:
            with self.subTest(args=args):
                d = door_targets.decide(self.ACCESS, "ops-one", "web-1", "package-hold", args)
                self.assertEqual(d.kind, "refused")
                with self.assertRaises(ROOT.Refused):
                    self.call(*args)
        with self.assertRaisesRegex(ROOT.Refused, "takes nothing on stdin"):
            self.call("hold", "ufw", data=b"x")
        self.assertEqual(self.calls, [])

    def test_only_an_installed_package_can_change(self):
        for result in ((1, "no packages found"), (0, "deinstall ok config-files"), (0, "install ok half-installed"),
                       (0, "install reinstreq installed"), (0, "")):
            self.answers["dpkg-query"] = result
            for name in ("ufw", "docker-ce"):
                with self.subTest(result=result, name=name), self.assertRaisesRegex(ROOT.Refused, "not installed"):
                    self.call("hold", name)
        self.assertEqual({cmd[0] for cmd in self.calls}, {"dpkg-query"})

    def test_no_change_if_already_held_or_not_held(self):
        for name in self.CONTAINERS + self.SERVERS:
            with self.subTest(name=name):
                with self.assertRaisesRegex(ROOT.Refused, "not held"):
                    self.call("unhold", name)
                self.held.add(name)
                with self.assertRaisesRegex(ROOT.Refused, "already held"):
                    self.call("hold", name)
        self.assertEqual(self.writes, [])

    def test_a_failed_or_unclear_showhold_is_never_an_empty_list(self):
        for result in ((100, ""), (0, "docker-ce-cli\n"), (0, "W: cannot read the cache\n")):
            self.answers["showhold"] = result
            with self.subTest(result=result), self.assertRaisesRegex(ROOT.Failed, "showhold"):
                self.call("hold", "docker-ce")
        self.assertEqual(self.writes, [])

    def test_a_busy_package_manager_or_an_unchanged_hold_is_a_failure(self):
        self.answers["hold"] = (100, "dpkg lock is busy")
        with self.assertRaisesRegex(ROOT.Failed, "dpkg lock is busy"):
            self.call("hold", "ufw")
        self.answers["hold"] = (0, "")
        with self.assertRaisesRegex(ROOT.Failed, "ufw"):
            self.call("hold", "ufw")
        self.assertEqual(self.writes, [("hold", "ufw")] * 2)

    def test_the_host_and_look_locks_cover_the_checks_and_the_write(self):
        def locked(argv, **kw):
            for path in (ROOT.LOCK_FILE, ROOT.LOOK_LOCK):
                with ROOT.lock_file(path) as lock, self.assertRaises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return self.command(argv, **kw)

        with patch.object(ROOT, "run", locked):
            self.call("hold", "ufw")
        self.assertEqual(self.writes, [("hold", "ufw")])

    def test_active_or_enabled_units_stop_both_actions_for_every_container_package(self):
        for unit in self.UNITS:
            for active, enabled in (("active", "disabled"), ("activating", "disabled"), ("inactive", "enabled"),
                                    ("inactive", "enabled-runtime")):
                self.answers = {unit: (0, f"LoadState=loaded\nActiveState={active}\nUnitFileState={enabled}\n")}
                for name in self.CONTAINERS:
                    for action in ("hold", "unhold"):
                        self.held = {name} if action == "unhold" else set()
                        with self.subTest(unit=unit, state=(active, enabled), name=name, action=action), \
                                self.assertRaisesRegex(ROOT.Refused, unit):
                            self.call(action, name)
        self.assertEqual(self.writes, [])

    def test_a_disabled_unit_is_safe_but_an_unknown_state_is_not(self):
        self.answers["docker.service"] = (0, "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n")
        self.call("hold", "runc")
        for result in ((1, "no bus"), (0, ""), (0, "LoadState=loaded\nActiveState=inactive\n")):
            self.answers["docker.service"] = result
            with self.subTest(result=result), self.assertRaisesRegex(ROOT.Refused, "docker.service"):
                self.call("unhold", "runc")
        self.assertEqual(self.writes, [("hold", "runc")])

    def test_a_daemon_outside_systemd_stops_the_change(self):
        for name in ("containerd", "dockerd"):
            self.put("/proc/42/comm", name + "\n")
            with self.subTest(name=name), self.assertRaisesRegex(ROOT.Refused, name):
                self.call("hold", "docker-ce-cli")
        self.assertEqual(self.writes, [])

    def test_no_change_when_proc_or_a_process_name_cannot_be_read(self):
        with patch.object(ROOT.os, "listdir", side_effect=PermissionError), \
                self.assertRaisesRegex(ROOT.Refused, "/proc"):
            self.call("hold", "containerd")
        os.mkdir(self.tmp + "/proc/42")     # PID 1 is readable, but this process has no readable name
        with self.assertRaisesRegex(ROOT.Refused, "/proc"):
            self.call("hold", "docker-ce")
        os.rmdir(self.tmp + "/proc/42")
        for remove, path in ((os.remove, "/proc/1/comm"), (os.rmdir, "/proc/1"), (os.rmdir, "/proc")):
            remove(self.tmp + path)
            with self.subTest(path=path), self.assertRaisesRegex(ROOT.Refused, "/proc"):
                self.call("hold", "containerd.io")
        self.assertEqual(self.writes, [])

    def test_a_process_that_ended_during_the_scan_does_not_block_the_change(self):
        listdir = os.listdir
        self.put("/proc/42/comm", "worker\n")

        def listing(path):
            names = listdir(path)
            if path == self.tmp + "/proc" and "42" in names:
                shutil.rmtree(self.tmp + "/proc/42")
            return names

        with patch.object(ROOT.os, "listdir", listing):
            self.call("hold", "containerd")
        self.assertEqual(self.writes, [("hold", "containerd")])

    def test_each_socket_stops_the_change_and_the_refusal_names_its_path(self):
        for path in self.SOCKETS:
            self.put(path, "")
            with self.subTest(path=path), self.assertRaises(ROOT.Refused) as refused:
                self.call("hold", "docker.io")
            self.assertIn(path, str(refused.exception))
            os.remove(self.tmp + path)
        self.assertEqual(self.writes, [])

    def test_running_server_packages_need_no_runtime_checks_even_on_a_container_host(self):
        for path in self.SOCKETS:
            self.put(path, "")
        for pid, proc in enumerate(("ufw", "prometheus-node", "dockerd", "containerd"), 2):
            self.put(f"/proc/{pid}/comm", proc + "\n")
        with patch.object(ROOT, "P", wraps=ROOT.P) as paths:
            for name in self.SERVERS:
                self.call("hold", name)
                self.call("unhold", name)
        for (path,), _ in paths.call_args_list:
            self.assertNotIn(path, self.SOCKETS)
            self.assertFalse(path.startswith("/proc"))
        self.assertEqual(self.writes, [(a, n) for n in self.SERVERS for a in ("hold", "unhold")])
        self.assertFalse(any(cmd[0] == "systemctl" for cmd in self.calls))


class AptHost(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="ops-root-update-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        root = patch.object(ROOT, "ROOT", self.tmp)
        root.start()
        self.addCleanup(root.stop)

    def update(self, *args, data=None):
        return ROOT.call({"v": 1, "op": "apt-update", "args": list(args)}, data)


class AptUpdate(AptHost):
    def test_no_arguments_or_stdin_reach_the_command(self):
        hook = "APT::Update::Post-Invoke=example"
        with patch.object(ROOT, "run") as run:
            for args in (["-o"], [hook], ["-o", hook], ["--help"], ["update"], ["one", "two"], [""]):
                with self.subTest(args=args), self.assertRaisesRegex(ROOT.Refused, "apt-update takes no arguments"):
                    self.update(*args)
            with self.assertRaisesRegex(ROOT.Refused, "apt-update takes nothing on stdin"):
                self.update(data=b"x")
            run.assert_not_called()

    def test_fixed_command_under_the_host_lock(self):
        for key in ("kind", "write", "window", "reboot"):
            self.assertEqual(ROOT.FORMS["apt-update"][key], ROOT.FORMS["apt-clean"][key])
        self.assertEqual(ROOT.mode(), "rule-only")

        def locked(argv, **kw):
            with ROOT.lock_file(ROOT.LOCK_FILE) as lock, self.assertRaises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.assertEqual(argv, ["apt-get", "-o", "APT::Update::Error-Mode=any", "-o", "Acquire::Retries=0",
                                    "update"])
            self.assertEqual(kw["timeout"], 300)
            self.assertEqual(kw["env"]["DEBIAN_FRONTEND"], "noninteractive")
            self.assertEqual(kw["stdin"], subprocess.DEVNULL)
            self.assertEqual(kw["stderr"], subprocess.STDOUT)
            return subprocess.CompletedProcess(argv, 0, b"Reading package lists...\n")

        with patch.object(subprocess, "run", side_effect=locked) as command:
            self.assertEqual(self.update(), "package lists refreshed")
            command.assert_called_once()

    def test_failed_fetch_is_a_failure(self):
        error = "E: Failed to fetch https://packages.example.invalid/InRelease"
        with patch.object(ROOT, "run", return_value=(100, error + "\n")), self.assertRaises(ROOT.Failed) as failed:
            self.update()
        self.assertEqual(str(failed.exception), error)


class RunOutOfTime(AptHost):
    def test_real_child_returns_only_the_timeout_sentence(self):
        argv = [sys.executable, "-IS", "-c", "import time; print('partial', flush=True); time.sleep(10)"]
        self.assertEqual(ROOT.run(argv, timeout=1),
                         (124, f"{os.path.basename(sys.executable)} took longer than 1 seconds"))

    def test_exec_and_apt_clean_discard_partial_output(self):
        Path(self.tmp, "etc/ops-root").mkdir(parents=True)
        Path(self.tmp, "etc/ops-root/mode").write_text("fix\n")
        Path(self.tmp, "etc/debconf.conf").write_text("Name: config\n")
        # exec's box ends within BOX_SECONDS (540), before the countdown that its form armed, and its caller 30 s later
        for op, args, program, seconds in (("exec", ["ls"], "systemd-run", 570),
                                           ("apt-clean", [], "apt-get", 900)):
            timeout = subprocess.TimeoutExpired(program, seconds, output=b"partial\n")
            with self.subTest(op=op), patch.object(subprocess, "run", side_effect=timeout), \
                    patch.object(ROOT, "checked", wraps=ROOT.checked) as checked:
                with self.assertRaises(ROOT.Failed) as failed:
                    ROOT.call({"v": 1, "op": op, "args": args})
                sentence = f"{program} took longer than {seconds} seconds"
                self.assertEqual(checked.call_args.args[0], (124, sentence))
                self.assertEqual(str(failed.exception), sentence)

    def test_apt_update_keeps_the_tail_and_the_timeout_sentence_last(self):
        partial = b"first line\n" + b"\xc3\xa9" * 2000 + b"\nGet: 1\nErr: 2 \xff\n"
        timeout = subprocess.TimeoutExpired("apt-get", 300, output=partial)
        with patch.object(subprocess, "run", side_effect=timeout), \
                patch.object(ROOT, "checked", wraps=ROOT.checked) as checked:
            with self.assertRaises(ROOT.Failed) as failed:
                self.update()
        answer = str(failed.exception)
        self.assertEqual(checked.call_args.args[0], (124, answer))
        self.assertEqual(len(answer), 1500)      # characters, including the timeout sentence
        self.assertNotIn("first line", answer)
        self.assertTrue(answer.endswith("Get: 1\nErr: 2 \ufffd\napt-get took longer than 300 seconds"))
        self.assertNotIn("and was stopped", answer)


if __name__ == "__main__":
    unittest.main()
