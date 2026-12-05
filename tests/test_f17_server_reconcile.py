"""The local SSH timer and Door grants while every owner client is closed."""
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import door
import door_targets
import hubsetup


class SSHBaseline(unittest.TestCase):
    def test_only_a_previously_managed_server_restores_a_damaged_ssh_config(self):
        ops = door_targets.OPS_ROOT
        with tempfile.TemporaryDirectory() as root, patch.object(ops, "ROOT", root), \
                patch.object(ops, "systemctl", return_value=(0, "")):
            path = Path(root + ops.SSH_BASELINE)
            keep = Path(root + ops.SSH_KEEP)
            path.parent.mkdir(parents=True)
            Path(root, "etc/systemd/system").mkdir(parents=True)
            Path(root, "run").mkdir()
            path.write_text("PasswordAuthentication yes\n")
            ops.install_ssh_timer(root_key_login=True)
            self.assertFalse(keep.exists())
            path.unlink()
            ops.install_ssh_timer()
            self.assertFalse(keep.exists())
            ops.install_ssh_timer(root_key_login=True)
            self.assertEqual((keep / "baseline").read_text(), hubsetup.SSHD_TEXT)
            (keep / "baseline").unlink()
            damaged = hubsetup.SSHD_TEXT.splitlines()[0] + "\nBrokenOption\n"
            path.write_text(damaged)
            ops.install_ssh_timer()
            self.assertEqual((keep / "baseline").read_text(), hubsetup.SSHD_TEXT)
            service = Path(root, "etc/systemd/system", ops.SSH_UNIT + ".service").read_text()
            # A repair that fails never stops the machine's maintenance after it.
            self.assertIn(f"ExecStart=-/bin/sh {ops.SSH_KEEP}/repair\nExecStart=/usr/bin/python3 -I "
                          f"{ops.SSH_KEEP}/machine.py\n", service)
            self.assertTrue(Path(root, "etc/systemd/system", ops.SSH_UNIT + ".timer").is_file())
            commands = Path(root, "commands")
            commands.mkdir()
            for name, body in {"ssh-keygen": 'test -f "$KEY"',
                               "sshd": 'grep -q "^PasswordAuthentication no$" "$CONFIG" || exit 1\n'
                                       'test "$1" != -T || cat "$SETTINGS"',
                               "systemctl": 'test "$1" != try-reload-or-restart || touch "$RELOADED"'}.items():
                command = commands / name
                command.write_text("#!/bin/sh\n" + body + "\n")
                command.chmod(0o755)
            script = (keep / "repair").read_text().replace(ops.SSH_BASELINE, str(path)).replace(ops.SSH_KEEP, str(keep))
            script = script.replace("/run/sshd", root + "/run/sshd").replace("PATH=/usr", f"PATH={commands}:/usr")
            env = dict(os.environ, CONFIG=str(path), KEY=root + "/key", SETTINGS=root + "/settings",
                       RELOADED=root + "/reloaded")
            settings = ("permitrootlogin prohibit-password\npubkeyauthentication yes\npasswordauthentication no\n"
                        "kbdinteractiveauthentication no\nx11forwarding no\n")
            Path(env["SETTINGS"]).write_text(settings)
            subprocess.run(["sh", "-c", script], env=env, check=True)
            self.assertEqual(path.read_text(), damaged, "the owner has no key for root")
            Path(env["KEY"]).touch()
            Path(env["SETTINGS"]).write_text(settings.replace("prohibit-password", "no"))
            self.assertNotEqual(subprocess.run(["sh", "-c", script], env=env).returncode, 0)
            self.assertEqual(path.read_text(), damaged, "the candidate refused the owner's root key")
            self.assertFalse(Path(env["RELOADED"]).exists())
            Path(env["SETTINGS"]).write_text(settings)
            subprocess.run(["sh", "-c", script], env=env, check=True)
            self.assertTrue(Path(env["RELOADED"]).exists())
            self.assertEqual(path.read_text(), hubsetup.SSHD_TEXT)

    def test_roots_maintenance_runs_no_code_of_a_first_floor_that_no_key_signed(self):
        """A new fleet's install writes the first floor with a mark beside it (hubsetup.first_floor). Root's timer must
        wait for a signed release, also where that file holds an older one (/etc/ops-root/release)."""
        with tempfile.TemporaryDirectory() as root:
            text = door_targets.OPS_ROOT.MACHINE_REPAIR.replace('Path("/', f'Path("{root}/')
            text = text.replace("return info", "return True or info")           # no root owns this test's files
            for name, held in (("usr/local/lib/fleet-vault/release-floor", "a"),
                               ("usr/local/lib/fleet-vault/release-floor.first", "a"), ("etc/ops-root/release", "b")):
                Path(root, name).parent.mkdir(parents=True, exist_ok=True)
                Path(root, name).write_text(held * 40 + "\n")
            text = text.replace("if release is not None:", "print(release.name)\nsys.exit()\nif True:")
            run = lambda: subprocess.check_output([sys.executable, "-c", text], text=True)
            self.assertEqual(run(), "release\n")
            Path(root, "usr/local/lib/fleet-vault/release-floor").write_text("c" * 40 + "\n")       # a signed one
            self.assertEqual(run(), "release-floor\n")

    def test_a_hub_repairs_only_system_npm_and_missing_packages(self):
        with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
            Path(root, "etc").mkdir()
            home = Path(root, "home/fleet")
            home.mkdir(parents=True)
            private = home / ".npmrc"
            private.write_text("cache=./private-cache\n")
            npm = hubsetup.harden_npm
            stack.enter_context(patch.object(hubsetup, "harden_npm",
                side_effect=lambda user, check, _, account: npm(user, check, root, account)))
            account = stack.enter_context(patch.object(hubsetup.pwd, "getpwnam"))
            for part in ("tailscale", "swap", "memory", "panic", "watchdog"):
                stack.enter_context(patch.object(hubsetup, "harden_" + part))
            stack.enter_context(patch.object(hubsetup, "say"))
            stack.enter_context(patch.object(hubsetup.shutil, "which", return_value="/usr/bin/apt-get"))
            vault = stack.enter_context(patch.object(hubsetup, "maintain_central_vault", return_value=None))
            installed, transactions = set(), []

            def packages(command, timeout=120):
                if command.startswith("dpkg-query "):
                    package = command.split()[-1]
                    return (0, "install ok installed", "") if package in installed else (1, "", "")
                given = command.split("--no-remove ")[1].split()
                transactions.append(given)
                installed.update(given)
                return 0, "", ""

            stack.enter_context(patch.object(hubsetup, "_shell", side_effect=packages))
            hubsetup.maintain_machine(hub=False)
            vault.assert_not_called()
            hubsetup.maintain_machine(hub=True)
            hubsetup.maintain_machine(hub=True)
            self.assertEqual(transactions, [["libatomic1"]], "the hub keeps no package of a copy of its own")
            self.assertEqual(vault.call_count, 2, "the hub's machine brings its central vault up to date")
            self.assertEqual(Path(root, "etc/npmrc").read_text(), "min-release-age=7\n")
            self.assertEqual(private.read_text(), "cache=./private-cache\n")
            account.assert_not_called()


class CentralVaultRelease(unittest.TestCase):
    """The central vault takes the hub's signed release from root's timer, with every Mac of the owner's closed. A bug
    here: a release that changes vault.py leaves the vault on the old program until a Mac opens (round 1 of R22)."""

    def test_a_week_of_timer_runs_updates_the_vault_once_per_release_with_no_mac_open(self):
        with tempfile.TemporaryDirectory() as root:
            kit, lib, conf = Path(root, "kit"), Path(root, "lib"), Path(root, "vault.json")
            (kit / ".git").mkdir(parents=True)
            lib.mkdir()
            (kit / "vault.py").write_bytes(b"release 1")
            (lib / "vault.py").write_bytes(b"release 1")
            conf.write_text(json.dumps({"central": True, "hub_uid": os.getuid(), "owner_keys": ["first", "second"]}))
            user = __import__("pwd").getpwuid(os.getuid()).pw_name
            released = {"at": 3 * 86400, "bytes": b"release 2"}
            clock, calls = {"now": 0}, []

            def run(argv):
                calls.append((clock["now"], argv[3:]))
                self.assertEqual(argv[:3], ["/usr/bin/python3", "-I", str(kit / "hubsetup.py")])
                if argv[3] == "kit-clone" and clock["now"] >= released["at"]:
                    (kit / "vault.py").write_bytes(released["bytes"])      # the clone took the signed release
                if argv[3] == "central-vault":
                    (lib / "vault.py").write_bytes((kit / "vault.py").read_bytes())
                return 0, '{"ok": true}'

            def timer(days):
                said = []
                while clock["now"] < days * 86400:
                    said.append(hubsetup.maintain_central_vault(run=run, kit=str(kit), conf=str(conf),
                                                                installed=str(lib / "vault.py"), owned=lambda _: True))
                    clock["now"] += 15 * 60
                return said

            said = timer(8)
            updates = [(at, args) for at, args in calls if args[0] == "central-vault"]
            self.assertEqual(updates, [(3 * 86400, ["central-vault", "--owner-key", "first", "--keep-owner",
                                                    "--hub-user", user])])
            self.assertEqual(said.count("the central vault runs the program of the hub's release"), 1)
            self.assertEqual((lib / "vault.py").read_bytes(), b"release 2")
            self.assertEqual(len([1 for _, args in calls if args[0] == "kit-clone"]), 8 * 96)
            calls.clear()
            released.update(at=0, bytes=b"release 3")
            tried = []

            def refused(argv):
                tried.append(argv[3])
                return (1, "fetch refused") if argv[3] == "kit-clone" else (0, "")

            self.assertIn("did not take the hub's release", hubsetup.maintain_central_vault(
                run=refused, kit=str(kit), conf=str(conf), installed=str(lib / "vault.py"), owned=lambda _: True))
            self.assertEqual(tried, ["kit-clone"])
            self.assertEqual((lib / "vault.py").read_bytes(), b"release 2", "a clone that did not move installs nothing")
            self.assertIn("not root's alone", hubsetup.maintain_central_vault(
                run=run, kit=str(kit), conf=str(conf), installed=str(lib / "vault.py"), owned=lambda _: False))
            self.assertEqual(calls, [], "root runs no program from a clone that another user can change")
            conf.unlink()
            self.assertIsNone(hubsetup.maintain_central_vault(run=run, kit=str(kit), conf=str(conf),
                                                              installed=str(lib / "vault.py"), owned=lambda _: True))
            self.assertEqual(calls, [], "a machine with no central vault runs nothing")


    def test_root_s_clone_moves_for_one_run_at_a_time(self):
        """kit-clone holds its own lock while it moves root's clone, so root's timer and a Mac's root step never move it
        at once. A bug here: of two clones at once one fails, and the vault's update stops with it (round 2 of R22)."""
        args, runs = hubsetup.argparse.Namespace(hub_user="fleet", source=None, first=False), []

        def clone(**_):
            runs.append(1)
            if len(runs) == 1:
                with self.assertRaises(hubsetup.Stop) as second:
                    hubsetup.cmd_kit_clone(args)
                self.assertIn("timer", str(second.exception))
        with tempfile.TemporaryDirectory() as root, \
                patch.object(hubsetup.platform, "system", return_value="Linux"), \
                patch.object(hubsetup.os, "geteuid", return_value=0), \
                patch.object(hubsetup, "KIT_CLONE_LOCK", os.path.join(root, "kit-clone.lock")), \
                patch.object(hubsetup, "kit_clone", side_effect=clone):
            hubsetup.cmd_kit_clone(args)
            self.assertEqual(runs, [1], "the second run stopped at the lock and moved nothing")
            hubsetup.cmd_kit_clone(args)
            self.assertEqual(runs, [1, 1], "the lock ends with its run")


class DoorPolicy(unittest.TestCase):
    def test_only_an_enrolled_host_and_a_pinned_operator_can_gain_access(self):
        box, web = "100.64.0.2", "100.64.0.3"
        base = {"hub": {"address": "100.64.0.1"}, "hosts": {"box": {"business": "fleet", "address": box, "host_key": "pinned-box"},
                          "web": {"business": "shop", "address": web, "host_key": "pinned-web", "mode": "fix"}},
                "agents": {"worker": {"address": box, "business": "shop", "servers": {}}}}
        def node(name, address, tag):
            return {"DNSName": name + ".example.", "TailscaleIPs": [address], "Tags": ["tag:" + tag]}
        nodes = {"box": node("box", box, "operator-shop"), "web": node("web", web, "business-shop"),
                 "new": node("new", "100.64.0.4", "business-shop")}
        status = {"BackendState": "Running", "Peer": nodes}
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, FLEET_DOOR_ROOT=root):
            policy = {"holds": {}, "servers": {"worker": {}}, "credentials": {}, "repos": {}}
            service = door.Door(http=lambda *args: (200, policy))
            service.manage_peers = True
            with patch.object(service, "configured_access", return_value=base) as file, \
                    patch.object(door, "run_program", side_effect=lambda *a, **k: (0, json.dumps(status))), \
                    patch.object(service, "ssh", return_value=(0, '"fleet-worker"')) as ssh:
                door.reconcile_peers(service)
                self.assertEqual(service.access()["agents"]["worker"]["servers"], {"web": "fix"})
                ssh.assert_called_once_with(base["hosts"]["box"], {"v": 1, "op": "operator-user", "args": []}, None)
                self.assertNotIn("new", service.access()["hosts"])
                self.assertEqual(base["agents"]["worker"]["servers"], {}, "root's file is the enrollment record")
                # A box that answers with no JSON is unread and gains nothing, and every other box keeps its access
                # (round 2 of R22: one such box ended the round, and 300 s later every business's access).
                farm = "100.64.0.6"
                base["hosts"]["barn"] = {"business": "fleet", "address": farm, "host_key": "pinned-barn"}
                base["agents"]["grower"] = {"address": farm, "business": "farm", "servers": {}}
                nodes["barn"] = node("barn", farm, "operator-farm")
                ssh.side_effect = lambda host, *rest: (0, "{not json" if host["address"] == farm else '"fleet-worker"')
                door.reconcile_peers(service)
                self.assertEqual(service.access()["agents"]["worker"]["servers"], {"web": "fix"})
                self.assertFalse(service.access()["agents"].get("grower", {}).get("servers"))
                # A new policy counts at once, with the last round's peers. A bug here: the door knew no business
                # operator until the round of the new policy ended, up to 140 s later (December 2026).
                during = []
                ssh.side_effect = lambda *_: during.append(service.access()) or (0, '"fleet-worker"')
                policy["holds"] = {"web": "parts"}
                door.reconcile_peers(service)
                self.assertEqual((during[0]["agents"]["worker"].get("address"), list(during[0]["hosts"])),
                                 (box, ["box", "barn"]))
                self.assertEqual(service.access()["agents"]["worker"]["servers"], {})
                policy["holds"] = {}
                door.reconcile_peers(service)
                # So does a new access file, and so does a restart: a caller to whom the file gives servers stays. One
                # whose servers the file took away waits for the next round, and none gains a server before it.
                again = door.Door(http=lambda *args: (200, policy))
                again.manage_peers = True
                for given, address, servers in (({"web": "read"}, box, {"web": "read"}), ({}, None, {}),
                                                ({"box": "read"}, box, {"box": "read"})):
                    worker = dict(base["agents"]["worker"], servers=given, providers=[])
                    file.return_value = dict(base, agents=dict(base["agents"], worker=worker))
                    with patch.object(again, "configured_access", return_value=file.return_value):
                        for one in (service, again):
                            seen = one.access()["agents"]["worker"]
                            self.assertEqual((seen.get("address"), seen["servers"]), (address, servers), given)
                read, words = service.peer_read, service.peer_policy        # nor one on a box that no round read, or
                for unread in ((read[0], {}, *read[2:]), words), (read, {}):        # with no policy of this hub
                    service.peer_read, service.peer_policy = unread
                    self.assertNotIn("address", service.access()["agents"]["worker"])
                file.return_value = base
                policy["servers"] = {"worker": {"web": None}}
                door.reconcile_peers(service)
                self.assertEqual(service.access()["agents"]["worker"]["servers"], {}, "a revoked grant stays ended")
                policy["servers"] = {"worker": {}}
                nodes["other"] = node("other", "100.64.0.5", "operator-shop")
                door.reconcile_peers(service)
                self.assertNotIn("address", service.access()["agents"]["worker"])

    def test_an_operator_box_whose_os_user_is_not_fleet_name_keeps_its_caller(self):
        """An agent renamed since its install keeps the OS user of its first name. A bug here: the door dropped the
        address of every operator box whose user was not fleet-<name>, and the door knew none of them (R22); or the
        user that root's file names for the agent gained no business host, so a new server reached a renamed operator
        only at the owner's Mac's next door round; or the hub's user alone gained one."""
        box, web = "100.64.0.2", "100.64.0.3"
        base = {"hub": {"address": "100.64.0.1"},
                "hosts": {"box": {"business": "fleet", "address": box, "host_key": "pinned-box", "mode": "rule-only"},
                          "web": {"business": "shop", "address": web, "host_key": "pinned-web", "mode": "fix"}},
                "agents": {"ops": {"address": box, "business": "shop", "servers": {"web": "fix"}}}}
        peers = [("box", box, {"tag:operator-shop"}), ("web", web, {"tag:business-shop"})]
        policy = {"hub": base["hub"], "holds": {}, "servers": {"ops": {"web": "fix"}}, "repos": {},
                  "credentials": {}, "users": {"ops": "fleet-shop-devops"}}
        view = door.peer_access(base, peers, {box: "fleet-shop-devops"}, policy)
        self.assertEqual(view["agents"]["ops"].get("address"), box)
        self.assertEqual(view["agents"]["ops"]["servers"], {"web": "fix"})
        view = door.peer_access(base, peers, {box: "fleet-someone-else"}, policy)
        self.assertNotIn("address", view["agents"]["ops"], "another OS user on the box still ends the caller")
        # The hub's user keeps the caller and root's servers, and never gains a business host (a hub cannot widen).
        policy["servers"] = {"ops": {}}
        base["agents"]["ops"]["servers"] = {}
        view = door.peer_access(base, peers, {box: "fleet-shop-devops"}, policy)
        self.assertEqual((view["agents"]["ops"].get("address"), view["agents"]["ops"]["servers"]), (box, {}))
        view = door.peer_access(base, peers, {box: "fleet-ops"}, policy)
        self.assertEqual(view["agents"]["ops"]["servers"], {"web": "fix"}, "fleet-<name> still widens as before")
        # Root's file names the box's OS user (the entry's "user", which the owner's Mac read there): it widens as
        # fleet-<name> does, with no user from the hub; another user on the box still ends the caller and its servers.
        del policy["users"]
        base["agents"]["ops"]["user"] = "fleet-shop-devops"
        view = door.peer_access(base, peers, {box: "fleet-shop-devops"}, policy)
        self.assertEqual((view["agents"]["ops"].get("address"), view["agents"]["ops"]["servers"]),
                         (box, {"web": "fix"}))
        base["agents"]["ops"]["servers"] = {"web": "fix"}
        view = door.peer_access(base, peers, {box: "fleet-stranger"}, policy)
        self.assertEqual((view["agents"]["ops"].get("address"), view["agents"]["ops"]["servers"]), (None, {}))
        # The pin is the agent's one user, whatever the hub says. An agent that the owner removed, or that runs at
        # another address now, has no caller, also when the door did not read its box: a new agent with its install
        # name on that box has the same OS user, and got its databases, accounts and commit targets.
        stolen = dict(policy, servers={"kim": {}}, renamed={"ops": "kim"},
                      users={"ops": "fleet-kim", "kim": "fleet-kim"})
        removed = dict(policy, servers={"shop-devops": {"web": "fix"}}, users={"shop-devops": "fleet-shop-devops"})
        moved = dict(policy, addresses={"ops": "100.64.0.9"})
        shared = dict(policy, addresses={"ops": box, "kim": box})
        mine = {box: "fleet-shop-devops"}
        for said, words, users in (("another agent's user", stolen, {box: "fleet-kim"}),
                                   ("fleet-<name> beside a pin", policy, {box: "fleet-ops"}),
                                   ("removed", removed, mine), ("removed, its box not read", removed, {}),
                                   ("moved", moved, mine), ("moved, its old box not read", moved, {}),
                                   ("another agent on its server", shared, {})):
            view = door.peer_access(base, peers, users, words)
            self.assertEqual((view["agents"]["ops"].get("address"), view["agents"]["ops"]["servers"]), (None, {}), said)
        for said, words, users in (("before the first policy", {}, mine),
                                   ("at the hub's address", dict(policy, addresses={"ops": box, "kim": web}), {})):
            view = door.peer_access(base, peers, users, words)
            self.assertEqual(view["agents"]["ops"].get("address"), box, said)
        holder = dict(base, agents={"ops": {"address": box, "business": "fleet"}})
        for words in (removed, moved, shared):
            self.assertNotIn("address", door.peer_access(holder, peers, {}, words)["agents"]["ops"],
                             "a holder of the fleet's own servers")
        base["agents"]["ops"]["servers"] = {}
        for user in ("root", "fleet-", "fleet-Ops"):
            policy["users"] = {"ops": user}
            base["agents"]["ops"]["user"] = user
            self.assertNotIn("address", door.peer_access(base, peers, {box: user}, policy)["agents"]["ops"],
                             f"only a user of the shape fleet-<name> counts, not {user!r}")
        # Root's file still names the agent by its old name (the hub's `renamed`), and the hub gives the user under
        # the name now: the box keeps its caller and root's servers.
        base["agents"] = {"first": {"address": box, "business": "shop", "servers": {"web": "fix"}}}
        policy.update(servers={"ops": {"web": "fix"}}, renamed={"first": "ops"}, users={"ops": "fleet-shop-devops"})
        pinned = {"agents": {"first": dict(base["agents"]["first"], user="fleet-shop-devops", servers={})}}
        for said, file, words in (("the hub's user", base, policy),
                                  ("root's pin", dict(base, **pinned), {k: policy[k] for k in policy if k != "users"})):
            view = door.peer_access(file, peers, {box: "fleet-shop-devops"}, words)
            self.assertEqual((view["agents"]["first"].get("address"), view["agents"]["first"]["servers"]),
                             (box, {"web": "fix"}), said)
            for place, kept in ((box, box), ("100.64.0.9", None)):
                view = door.peer_access(file, peers, {box: "fleet-shop-devops"}, dict(words, addresses={"ops": place}))
                self.assertEqual(view["agents"]["first"].get("address"), kept, "the address of the agent's name now")

    def test_a_renamed_agent_keeps_its_access_and_a_removed_one_loses_it(self):
        """rename_agent leaves the old name in root's file until the owner's Mac writes it again. A bug here: the door
        took that name for a removed agent and ended all its servers, repositories and cards (round 1 of R22)."""
        base = {"hub": {"address": "100.64.0.1"},
                "hosts": {"db": {"business": "fleet", "address": "100.64.0.3", "host_key": "pinned-db", "mode": "fix"}},
                "agents": {"old": {"servers": {"db": "fix"}, "github": {"acme/web": "read"},
                                   "providers": ["hetzner:main"]},
                           "gone": {"servers": {"db": "fix"}, "github": {"acme/web": "read"},
                                    "providers": ["hetzner:main"]}}}
        policy = {"hub": base["hub"], "holds": {}, "servers": {"new": {"db": "fix"}},
                  "repos": {"new": {"acme/web": "read"}}, "credentials": {"hetzner:main": ["new"]},
                  "renamed": {"old": "new"}}
        view = door.peer_access(base, [], {}, policy)
        self.assertEqual(view["agents"]["old"]["servers"], {"db": "fix"})
        self.assertEqual(view["agents"]["old"]["github"], {"acme/web": "read"})
        self.assertEqual(view["agents"]["old"]["providers"], ["hetzner:main"])
        self.assertEqual((view["agents"]["gone"]["servers"], view["agents"]["gone"]["github"],
                          view["agents"]["gone"]["providers"]), ({}, {}, []), "a removed agent's access ends")
        policy["servers"]["new"] = {"db": "read"}
        self.assertEqual(door.peer_access(base, [], {}, policy)["agents"]["old"]["servers"], {"db": "read"},
                         "the name now still limits the old entry")
