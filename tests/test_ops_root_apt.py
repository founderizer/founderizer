"""The package manager's own state is a place where root runs what it finds (host/ops-root, ROOT_RUNS). No file
install writes there, and the box of exec and script sees it read-only. Hermetic: the paths are a fixed list here,
never read from the host's apt."""

import hashlib
import os
import pwd
import shutil
import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()
