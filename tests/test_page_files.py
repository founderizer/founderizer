"""Agent artifacts stage 1, piece 1 step A: helper feature page_files, fleet.collect_page (refuses a symlink anywhere
in the path), Helper.send_page, and /pages/ in .gitignore so verify.py never warns on an agent's artifacts."""
import base64
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fleet
import lifecycle
import page_names
from leftovers import scratch_home


def setUpModule():
    scratch_home()


def write(root, files):
    for rel, data in files.items():
        full = Path(root) / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(data if isinstance(data, bytes) else data.encode())


class PageFiles(unittest.TestCase):
    """fleet.collect_page and Helper.send_page (helper feature page_files)."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-pages-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.kit = self.root / "kit"
        self.kit.mkdir()

    def test_feature_and_gitignore_are_published(self):
        """page_files tells the hub. The published .gitignore keeps an agent's artifacts (pages/<name>/ at the top of
        the checkout) out of git's status, so `fleet.py verify` gives no "changed file" warning on the owner's
        checklist for them, and no other folder: a bare `pages/` (0d789c0566) also hid each new screen of the Windows
        app (app/windows/Founderizer.Windows/Pages/) on a Mac, whose git ignores case, so a builder's commit could
        leave out a new page and break the Windows build (the release area's read, 3 December 2026)."""
        self.assertIn("page_files", lifecycle.FEATURES)
        repo = self.root / "repo"
        repo.mkdir()
        shutil.copy(Path(fleet.__file__).resolve().parent / ".gitignore", repo / ".gitignore")
        subprocess.run(["git", "init", "-q", "--template="], cwd=repo, check=True)     # no template's info/exclude

        def ignored(path):
            return subprocess.run(["git", "-c", "core.ignorecase=true", "-c", "core.excludesFile=/dev/null",
                                   "check-ignore", "-q", "--no-index", path],
                                  cwd=repo).returncode == 0
        self.assertEqual([ignored(path) for path in ("pages/tracker/index.html",
                                                     "app/windows/Founderizer.Windows/Pages/NewPage.xaml",
                                                     "app/pages/a.txt")], [True, False, False])

    def test_collects_valid_files_in_order_and_nothing_else(self):
        write(self.kit, {
            "pages/tracker/index.html": "<h1>Tracker</h1>",
            "pages/tracker/page.json": '{"lists": {}}',
            "pages/tracker/sub/app.js": "console.log(1);",
            "pages/tracker/assets/a_b-1.png": b"\x89PNG\r\n\x1a\n",
            "pages/other/index.html": "other",
            "RULES.md": "outside",
        })
        files, err = fleet.collect_page(str(self.kit), "tracker")
        self.assertIsNone(err)
        self.assertEqual([f["path"] for f in files],
                         ["assets/a_b-1.png", "index.html", "page.json", "sub/app.js"])
        self.assertEqual(base64.b64decode(files[0]["data"]), b"\x89PNG\r\n\x1a\n")

    def test_symlink_anywhere_in_path_refuses_whole_version(self):
        """A symlink at kit, pages/, pages/<name>, a subfolder, or any file, or a hard link, must refuse the whole
        version."""
        outside = self.root / "secret.html"
        outside.write_text("secret", encoding="utf-8")
        outside_dir = self.root / "outside-dir"
        outside_dir.mkdir()
        (outside_dir / "index.html").write_text("secret", encoding="utf-8")

        # 1. Symlinked file inside pages/<name>
        write(self.kit, {"pages/p1/index.html": "ok"})
        os.symlink(str(outside), str(self.kit / "pages/p1/leak.html"))
        files, err = fleet.collect_page(str(self.kit), "p1")
        self.assertEqual(files, [])
        self.assertIn("symbolic link", err)

        # 1b. A hard link: a second name of a file outside pages/<name>, which the helper may read where the session
        # cannot (the Vault area's NIT 11), also refuses the whole version
        write(self.kit, {"pages/ph/index.html": "ok"})
        os.link(str(outside), str(self.kit / "pages/ph/leak.html"))
        files, err = fleet.collect_page(str(self.kit), "ph")
        self.assertEqual(files, [])
        self.assertIn("leak.html is a hard link", err)

        # 2. Symlinked subfolder inside pages/<name>
        write(self.kit, {"pages/p2/index.html": "ok"})
        os.symlink(str(outside_dir), str(self.kit / "pages/p2/sub"))
        files, err = fleet.collect_page(str(self.kit), "p2")
        self.assertEqual(files, [])
        self.assertIn("symbolic link", err)

        # 3. Symlinked pages/<name>
        os.symlink(str(outside_dir), str(self.kit / "pages/p3"))
        files, err = fleet.collect_page(str(self.kit), "p3")
        self.assertEqual(files, [])
        self.assertIn("symbolic link", err)

        # 4. Symlinked pages/ ancestor
        kit2 = self.root / "kit2"
        kit2.mkdir()
        real_pages = self.root / "real-pages"
        write(real_pages, {"p4/index.html": "ok"})
        os.symlink(str(real_pages), str(kit2 / "pages"))
        files, err = fleet.collect_page(str(kit2), "p4")
        self.assertEqual(files, [])
        self.assertIn("symbolic link", err)

        # 5. Symlinked kit itself (with and without trailing slash)
        kit_link = self.root / "kit-link"
        os.symlink(str(self.kit), str(kit_link))
        for arg in (str(kit_link), str(kit_link) + os.sep):
            files, err = fleet.collect_page(arg, "p1")
            self.assertEqual(files, [])
            self.assertIn("symbolic link", err)

    def test_invalid_names_extensions_depth_and_limits_refuse_whole_version(self):
        cases = [
            ("dot-file", {"pages/a/index.html": "ok", "pages/a/.hidden.html": "x"}),
            ("upper-ext", {"pages/b/index.HTML": "x"}),
            ("bad-ext", {"pages/c/index.html": "ok", "pages/c/run.py": "x"}),
            ("agents-md", {"pages/d/index.html": "ok", "pages/d/AGENTS.md": "x"}),
            ("too-deep", {"pages/e/1/2/3/4/5/6/a.txt": "x"}),
            ("too-long", {"pages/f/" + ("a" * 197) + ".txt": "x"}),
        ]
        # Door's ruling (3 December 2026): a file or a folder from which a tool that a session runs in the folder takes
        # code or commands, or an AI runtime's instructions, in any case and at any depth, with an extension that
        # passes. The bug: the rule loses a group, and a session's npm, node or AI runtime in the folder runs or reads
        # as its rules what another session's version put there.
        named = [
            ("package-json", {"pages/g/index.html": "ok", "pages/g/package.json": "{}"}),
            ("node-modules", {"pages/h/index.html": "ok", "pages/h/node_modules/left-pad/index.js": "x"}),
            ("tool-config", {"pages/i/index.html": "ok", "pages/i/sub/Vite.Config.js": "x"}),
            ("opencode-json", {"pages/j/index.html": "ok", "pages/j/assets/OpenCode.json": "{}"}),
            ("instruction-folder", {"pages/k/index.html": "ok", "pages/k/Claude.MD/index.html": "x"}),
            # Door's second ruling: a runtime's settings, a deploy's server code by its name and by its place, a test
            # runner's config; and a last dot, which Windows drops, and a Windows device name
            ("runtime-settings", {"pages/l/index.html": "ok", "pages/l/sub/Crush.json": "{}"}),
            ("deploy-name", {"pages/m/index.html": "ok", "pages/m/a/_Worker.js": "x"}),
            ("deploy-place", {"pages/n/index.html": "ok", "pages/n/Functions/a/b.js": "x"}),
            ("test-runner", {"pages/o/index.html": "ok", "pages/o/karma.conf.js": "x"}),
            ("last-dot", {"pages/p/index.html": "ok", "pages/p/gulpfile.js./index.js": "x"}),
            ("device", {"pages/q/index.html": "ok", "pages/q/assets/NUL.txt": "x"}),
        ]
        for label, tree in cases + named:
            write(self.kit, tree)
            name = next(iter(tree)).split("/")[1]
            files, err = fleet.collect_page(str(self.kit), name)
            self.assertEqual(files, [], label)
            self.assertIsNotNone(err, label)
            if label in ("node-modules", "instruction-folder", "last-dot"):     # no folder's name: it can start a key
                self.assertEqual(err, f"a folder in pages/{name}: {fleet.PAGE_BAD_FOLDER}", label)
            elif (label, tree) in named or label in ("upper-ext", "bad-ext"):
                self.assertIn(fleet.PAGE_BAD_NAME, err, label)
        # The refusal of an extension names the ones that pages/ keeps, and their case, so that an agent can rename a
        # .jpeg or a .PNG: the follow at each task start removes such a file with no word (lifecycle._prune_pages).
        # The bug: page_names gets or loses an extension and the words still name the old list.
        said = re.search(r"one of the extensions (.+?), in lower case", fleet.PAGE_BAD_NAME)[1]
        self.assertEqual(set(re.findall(r"\w+", said)) - {"or"}, page_names.EXTENSIONS)
        self.assertEqual(lifecycle.PAGE_EXTENSIONS, page_names.EXTENSIONS)     # what _prune_pages keeps

        # Invalid page folder name
        self.assertEqual(fleet.collect_page(str(self.kit), "../escape")[0], [])
        self.assertIsNotNone(fleet.collect_page(str(self.kit), "Bad_Name")[1])

        # File count limit
        write(self.kit, {f"pages/many/f{i}.txt": "x" for i in range(fleet.PAGE_FILES + 1)})
        files, err = fleet.collect_page(str(self.kit), "many")
        self.assertEqual(files, [])
        self.assertIn(f"more than {fleet.PAGE_FILES}", err)

        # Single file size limit (monkeypatched small so test stays fast)
        write(self.kit, {"pages/big/a.txt": b"x" * 20})
        with patch.object(fleet, "PAGE_FILE_MAX", 10):
            files, err = fleet.collect_page(str(self.kit), "big")
            self.assertEqual(files, [])
            self.assertIsNotNone(err)

    def test_send_page_posts_files_or_error_and_retries_on_5xx(self):
        write(self.kit, {"pages/board/index.html": "<p>hi</p>"})
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent = "ada"
        helper.say = lambda *_a, **_k: None
        seen = []

        def fake_http(method, path, data=None, timeout=40):
            seen.append((method, path, data))
            return 200, {"taken": True}

        with patch.object(fleet, "KIT", str(self.kit)), patch.object(fleet, "http", side_effect=fake_http):
            helper.send_page({"page": "board", "token": "tok-1"})
            self.assertEqual(seen[-1][0], "POST")
            self.assertEqual(seen[-1][1], "/helper/pages/ada")
            self.assertEqual(seen[-1][2]["page"], "board")
            self.assertEqual(seen[-1][2]["token"], "tok-1")
            self.assertEqual([f["path"] for f in seen[-1][2]["files"]], ["index.html"])
            self.assertNotIn("error", seen[-1][2])

            # Missing page posts error so the waiting hub tool gets a refusal rather than timing out
            helper.send_page({"page": "missing", "token": "tok-2"})
            self.assertEqual(seen[-1][2]["files"], [])
            self.assertIn("does not exist", seen[-1][2]["error"])

        with patch.object(fleet, "KIT", str(self.kit)), \
                patch.object(fleet, "http", return_value=(503, {"error": "busy"})):
            with self.assertRaises(fleet.Refused):
                helper.send_page({"page": "board", "token": "tok-3"})

        self.assertEqual(helper._async_event_window({"kind": "page_files", "extra": {"page": "board"}}), "page:board")


if __name__ == "__main__":
    unittest.main()
