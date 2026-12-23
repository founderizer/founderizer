"""ops-root billing-ops for a unit that starts its node through `/usr/bin/env NAME=value ...` and a link to a shared
node (a chat app's unit), beside a unit with a bundled node (a shop app's) on the same host: each starts and
is refused on its own, and the bundled unit's call is the same as before. A temporary host folder and a stubbed spawn:
nothing here reaches a network or a real host."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from door_targets import OPS_ROOT as ROOT

SH_TOKEN, CH_TOKEN = "a" * 40, "h" * 40
SH_NODE = "/opt/shop-api/runtime/node-v24.24.0-linux-x64/bin/node"
CH_LINK = "/opt/nodejs/node-v24/bin/node"
CH_NODE = "/opt/nodejs/node-v24.11.1-linux-x64/bin/node"
SH_CALL = {"unit": "shop-api.service", "project": "shop-api", "environment": "production", "port": 3100}
CH_CALL = {"unit": "chat-api.service", "project": "chat", "environment": "test", "port": 4000}
CH_START = f"/usr/bin/env NODE_ENV=production PORT=4000 {CH_LINK} dist/server.js"
SCRIPT = "scripts/ops/billingOpsCall.mjs"


def status(call):
    return json.dumps({"project": call["project"], "environment": call["environment"], "account": "5d2f67e0"},
                      separators=(",", ":"))


class SharedNodeHost(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.app("var/www/shop-api", "shared/.env", SH_TOKEN)
        self.app("srv/chat", "shared/api.env", CH_TOKEN)
        (self.root / "srv/chat/shared/app.env").write_text("BILLING_OPS_TOKEN=\nOTHER=1\n")
        self.ac_unit = self.unit("shop-api.service", "shop", "/var/www/shop-api/current",
                                 ["/var/www/shop-api/shared/.env"], SH_NODE + " dist/index.js")
        self.ai_unit = self.unit("chat-api.service", "chat", "/srv/chat/current",
                                 ["/srv/chat/shared/app.env", "-/srv/chat/shared/api.env"], CH_START)
        for node in (SH_NODE, CH_NODE):
            (self.root / node.lstrip("/")).parent.mkdir(parents=True)
            (self.root / node.lstrip("/")).write_text("")
        (self.root / "opt/nodejs/node-v24").symlink_to("node-v24.11.1-linux-x64")   # relative: the test's root
        for folder, dirs, files in os.walk(self.root / "opt"):     # as root installs them, whatever this umask is
            for name in dirs + files:
                (Path(folder) / name).chmod(0o755)
        (self.root / "opt").chmod(0o755)
        self.calls = []
        for p in (patch.object(ROOT, "ROOT", str(self.root)), patch.object(ROOT, "billing_spawn", self.spawn)):
            p.start()
            self.addCleanup(p.stop)

    def app(self, tree, env, token):
        release = self.root / tree / "releases/r1"
        (release / "scripts/ops").mkdir(parents=True)
        (release / SCRIPT).write_text("// stub\n")
        (self.root / tree / "current").symlink_to("releases/r1")
        (self.root / tree / "shared").mkdir()
        (self.root / tree / env).write_text(f"DB=x\nBILLING_OPS_TOKEN={token}\n")

    def unit(self, name, user, folder, files, start):
        path = self.root / "etc/systemd/system" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        self.write(path, user, folder, files, start)
        return (path, user, folder, files)

    @staticmethod
    def write(path, user, folder, files, start):
        lines = ["[Service]", f"User={user}", f"WorkingDirectory={folder}"]
        lines += [f"EnvironmentFile={f}" for f in files] + [f"ExecStart={start}"]
        path.write_text("\n".join(lines) + "\n")
        path.chmod(0o644)

    def restart_with(self, unit, start):
        self.write(*unit, start)

    def spawn(self, argv, env, cwd, timeout):
        self.calls.append((argv, env, cwd))
        return 0, '{"ok":true,"state":"paid"}\n'

    def call(self, call):
        return ROOT.call({"v": 1, "op": "billing-ops", "args": ["status", status(call)], "call": call})

    def runs(self, call):
        before = len(self.calls)
        self.assertIn('"state":"paid"', self.call(call))
        self.assertEqual(len(self.calls), before + 1)
        return self.calls[-1]

    def refused(self, call, words):
        before = len(self.calls)
        with self.assertRaises(ROOT.Refused) as e:
            self.call(call)
        self.assertIn(words, str(e.exception))
        self.assertEqual(len(self.calls), before)

    def test_the_shared_node_unit_starts_through_env_and_the_shared_node(self):
        argv, env, cwd = self.runs(CH_CALL)
        self.assertEqual(argv[-4:], [CH_NODE, SCRIPT, "status", status(CH_CALL)])   # the link's target, not the link
        self.assertEqual(argv[argv.index("--uid") + 1], "chat")
        self.assertIn("IPAddressDeny=any", argv)
        self.assertIn("IPAddressAllow=127.0.0.1/32", argv)
        self.assertEqual(env, {"BILLING_OPS_TOKEN": CH_TOKEN, "PORT": "4000"})      # no NODE_ENV, no unit's PORT
        self.assertEqual(cwd, str(self.root / "srv/chat/releases/r1"))
        self.assertNotIn("/usr/bin/env", argv)

    def test_shop_s_call_is_unchanged(self):
        argv, env, cwd = self.runs(SH_CALL)
        self.assertEqual(argv, ["/usr/bin/systemd-run", "--scope", "--quiet", "--collect", "--uid", "shop",
                                "--gid", "shop", "--property", "IPAddressDeny=any", "--property",
                                "IPAddressAllow=127.0.0.1/32", "--", SH_NODE, SCRIPT, "status", status(SH_CALL)])
        self.assertEqual(env, {"BILLING_OPS_TOKEN": SH_TOKEN, "PORT": "3100"})
        self.assertEqual(cwd, str(self.root / "var/www/shop-api/releases/r1"))

    def test_the_chat_unit_refused_leaves_the_shop_running(self):
        node = lambda: self.root / CH_NODE.lstrip("/")      # noqa: E731 (each pass has its own root)
        for spoil, words in (
                (lambda: node().chmod(0o775), "not a node that only root writes"),
                (lambda: node().parent.chmod(0o777), "not a node that only root writes"),
                (lambda: (self.root / "srv/chat/shared/api.env").write_text("X=1\n"), "no BILLING_OPS_TOKEN"),
                (lambda: self.restart_with(self.ai_unit, f"/usr/bin/env -S {CH_LINK} x"), "no bundled node"),
                (lambda: (self.root / "srv/chat/current").unlink(), "has no scripts/ops/billingOpsCall.mjs")):
            with self.subTest(words=words):
                self.setUp()
                spoil()
                self.refused(CH_CALL, words)
                self.runs(SH_CALL)

    def test_the_shop_unit_refused_leaves_the_chat_running(self):
        for spoil, words in (
                (lambda: (self.root / "var/www/shop-api/shared/.env").write_text("X=1\n"), "no BILLING_OPS"),
                (lambda: (self.root / SH_NODE.lstrip("/")).unlink(), "is not on this host"),
                (lambda: self.ac_unit[0].chmod(0o666), "only root writes")):
            with self.subTest(words=words):
                self.setUp()
                spoil()
                self.refused(SH_CALL, words)
                self.runs(CH_CALL)

    def test_the_env_wrapper_takes_only_name_value_words(self):
        for start in (f"/usr/bin/env -i {CH_LINK} x", f"/usr/bin/env -u PATH {CH_LINK}", f"/usr/bin/env -- {CH_LINK}",
                      f"/usr/bin/env node {CH_LINK}", f"/usr/bin/env X=1 /bin/sh -c {CH_LINK}", "/usr/bin/env X=1",
                      "/usr/bin/env", f"/bin/env X=1 {CH_LINK}", f"/usr/local/bin/env X=1 {CH_LINK}",
                      f"/usr/bin/env 1X=1 {CH_LINK}", f"/usr/bin/env X=1 node dist/server.js"):
            with self.subTest(start=start):
                self.restart_with(self.ai_unit, start)
                self.refused(CH_CALL, "no bundled node runtime")
        for start in (f"{CH_LINK} dist/server.js", f"/usr/bin/env {CH_LINK}", f"-/usr/bin/env A_1=x B= {CH_LINK} y"):
            with self.subTest(start=start):
                self.restart_with(self.ai_unit, start)
                self.assertEqual(self.runs(CH_CALL)[0][-4], CH_NODE)

    def test_a_link_leads_only_to_a_node_release_under_opt(self):
        link = self.root / "opt/nodejs/node-v24"
        elsewhere = self.root / "usr/local/node-v24.11.1-linux-x64/bin/node"
        elsewhere.parent.mkdir(parents=True)
        elsewhere.write_text("")
        sh = self.root / "opt/nodejs/sh-v1/bin"
        sh.mkdir(parents=True)
        (sh / "sh").write_text("")
        for target in ("../../usr/local/node-v24.11.1-linux-x64", "sh-v1", "missing-v1"):
            with self.subTest(target=target):
                link.unlink()
                link.symlink_to(target)
                self.refused(CH_CALL, "no bundled node runtime")

    def test_the_target_must_be_a_plain_file(self):
        node = self.root / CH_NODE.lstrip("/")
        node.unlink()
        node.mkdir()
        self.refused(CH_CALL, "not a node that only root writes")

    def test_a_later_change_of_the_link_does_not_change_what_ran(self):
        self.assertEqual(self.runs(CH_CALL)[0][-4], CH_NODE)
        new = self.root / "opt/nodejs/node-v24.12.0-linux-x64/bin/node"
        new.parent.mkdir(parents=True)
        new.write_text("")
        for path in (new, new.parent, new.parent.parent):
            path.chmod(0o755)
        link = self.root / "opt/nodejs/node-v24"
        link.unlink()
        link.symlink_to("node-v24.12.0-linux-x64")
        self.assertEqual(self.runs(CH_CALL)[0][-4], "/opt/nodejs/node-v24.12.0-linux-x64/bin/node")

    def test_a_direct_shared_node_path_is_taken_too(self):
        self.restart_with(self.ai_unit, f"/usr/bin/env NODE_ENV=test {CH_NODE} dist/server.js")
        self.assertEqual(self.runs(CH_CALL)[0][-4], CH_NODE)
        self.restart_with(self.ai_unit, "/opt/nodejs/./node-v24.11.1-linux-x64/bin/node x")
        self.refused(CH_CALL, "no bundled node runtime")

    def test_no_new_form_and_no_new_action(self):
        self.assertEqual(sorted(ROOT.BILLING_ACTIONS), ["notice-prepare", "notice-send", "status"])
        self.assertFalse(ROOT.BILLING_NOTICES)
        self.assertEqual([k for k in ROOT.CHECKS if "billing" in k], ["billing-ops"])


if __name__ == "__main__":
    unittest.main()
