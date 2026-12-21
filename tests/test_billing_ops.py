"""An app's billing operation (ops-root billing-ops, the access file's calls.billing-ops): the door's decision, the
access file's check, the door's request and the host's run, with a temporary host folder and a stubbed spawn. Nothing
here reaches a network or a real host."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import door
import door_targets
from door_targets import OPS_ROOT as ROOT

HOST, KEY = "app-1", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"
STATUS = '{"project":"shop-api","environment":"production","account":"5d2f67e0"}'
ENTRY = {"host": HOST, "unit": "shop-api.service", "project": "shop-api", "environment": "production",
         "port": 3100, "notices": False,
         "callers": {"status": ["ops-one", "dev-one"], "notice-prepare": ["dev-one"], "notice-send": ["dev-one"]}}
ACCESS = {
    "v": 1,
    "hub": {"address": "100.64.0.2", "port": 8765},
    "agents": {"ops-one": {"address": "100.64.0.11", "business": "one", "servers": {HOST: "fix"}},
               "dev-one": {"business": "one"},
               "ops-two": {"address": "100.64.0.12", "business": "two"},
               "other-one": {"address": "100.64.0.13", "business": "one", "servers": {HOST: "fix"}}},
    "hosts": {HOST: {"address": "100.64.1.1", "host_key": KEY, "business": "one", "mode": "fix", "kind": "app"},
              "web-1": {"address": "100.64.1.2", "host_key": KEY, "business": "one", "mode": "fix", "kind": "app"}},
    "calls": {"billing-ops": ENTRY},
}


def body(**changes):
    b = json.loads(STATUS)
    b.update(changes)
    return json.dumps({k: v for k, v in b.items() if v is not None})


SEND = body(invoice="in_ABC123def", consent="abc." + "0" * 64, approval="def." + "1" * 64, case="C-1")


def access(**entry):
    data = copy.deepcopy(ACCESS)
    data["calls"]["billing-ops"].update(entry)
    return data


class DoorDecision(unittest.TestCase):
    def decide(self, agent, args, host=HOST, data=None, content=None):
        return door_targets.decide(data or ACCESS, agent, host, "billing-ops", list(args), content)

    def refused(self, d, words):
        self.assertEqual(d.kind, "refused", d.why)
        self.assertIn(words, d.why)

    def test_status_by_a_listed_caller_is_a_read_with_the_owner_s_app(self):
        for agent in ("ops-one", "dev-one"):     # dev-one holds no server grant: the entry is the grant
            d = self.decide(agent, ["status", STATUS.replace(",", ", ")])
            self.assertEqual((d.kind, d.form, d.write, d.host), ("read", "billing-ops", False, HOST), d.why)
            self.assertEqual(d.args, ["status", STATUS])
            self.assertEqual(d.call, {"unit": "shop-api.service", "project": "shop-api",
                                      "environment": "production", "port": 3100})

    def test_an_unknown_action_is_refused(self):
        for action in ("approve", "notice-delivery", "exec", "STATUS", ""):
            self.refused(self.decide("ops-one", [action, STATUS]), "takes one of the actions")

    def test_a_second_argument_is_refused(self):
        self.refused(self.decide("ops-one", ["status", STATUS, STATUS]), "two arguments")
        self.refused(self.decide("ops-one", ["status", STATUS, "--port=9"]), "two arguments")
        self.refused(self.decide("ops-one", ["status"]), "two arguments")

    def test_a_shell_metacharacter_is_refused(self):
        for ch in (";", "|", "&", "$", "`", "\\", "<", ">", "(", ")", "'", "*", "!", "\t", "[", "\n"):
            self.refused(self.decide("ops-one", ["status", body(requestedBy=f"x{ch}id")]), "")
            self.assertIn(self.decide("ops-one", ["status", body(requestedBy=f"x{ch}id")]).why,
                          ("the JSON holds a character that no schema of billing-ops takes, such as a shell "
                           "metacharacter", "the arguments are text"))
        self.refused(self.decide("ops-one", ["status", "$(id)"]), "shell metacharacter")

    def test_a_caller_not_on_the_list_is_refused(self):
        self.refused(self.decide("other-one", ["status", STATUS]), "no caller of billing-ops status")
        self.refused(self.decide("ops-one", ["status", STATUS], data=access(callers={})), "no caller")
        self.refused(self.decide("nobody", ["status", STATUS]), "not in the door's access file")

    def test_no_entry_means_no_caller(self):
        data = copy.deepcopy(ACCESS)
        del data["calls"]
        self.refused(self.decide("ops-one", ["status", STATUS], data=data), "has no callers")

    def test_a_send_or_prepare_while_the_flag_is_off_is_refused(self):
        self.refused(self.decide("dev-one", ["notice-send", SEND]), "notice-send is off at the door")
        self.refused(self.decide("dev-one", ["notice-prepare", body(invoice="in_ABC123def")]), "is off at the door")

    def test_a_wrong_project_or_environment_is_refused(self):
        for b in (body(project="other-api"), body(environment="staging")):
            self.refused(self.decide("ops-one", ["status", b]), "serves project shop-api, environment production")
        for b in (body(project=None), body(project="shop-api "), body(environment=7)):
            self.refused(self.decide("ops-one", ["status", b]), "names its project and its environment")

    def test_a_wrong_host_is_refused(self):
        self.refused(self.decide("ops-one", ["status", STATUS], host="web-1"), f"runs on {HOST} only")

    def test_another_business_is_refused_even_when_listed(self):
        d = self.decide("ops-two", ["status", STATUS], data=access(callers={"status": ["ops-two"]}))
        self.refused(d, "another business")

    def test_no_recipient_body_or_provider_id_passes(self):
        for key, value in (("email", "a@b.example"), ("recipient", "a@b.example"), ("body", "hi"),
                           ("subject", "x"), ("customer", "cus_ABCDEF1"), ("subscription", "sub_ABCDEF1"),
                           ("invoice", "in_ABCDEF1"), ("rehearsal", True), ("port", 3100)):
            self.refused(self.decide("ops-one", ["status", body(**{key: value})]), "takes no key")
        self.refused(self.decide("ops-one", ["status", body(account="5D2F67E0")]), "value of account")
        self.refused(self.decide("ops-one", ["status", body(account=None)]), "needs the key account")

    def test_size_key_twice_and_non_object_are_refused(self):
        self.refused(self.decide("ops-one", ["status", body(requestedBy="x" * 120) + " " * 400]), "at most 512")
        self.refused(self.decide("ops-one", ["status", STATUS[:-1] + ',"account":"5d2f67e1"}']), "key twice")
        self.refused(self.decide("ops-one", ["status", '"shop-api"']), "one object")
        self.refused(self.decide("ops-one", ["status", STATUS], content=b"x"), "takes no content")

    def test_the_door_sends_the_owner_s_call_with_the_request(self):
        sent = []
        d = self.decide("ops-one", ["status", STATUS])
        self.assertEqual(d.kind, "read")
        fake = door.Door.__new__(door.Door)
        fake.ssh = lambda host, req, stdin: sent.append((host, req, stdin)) or (0, '{"ok":true}\n')
        out = door.Door.act(fake, ACCESS, d, "billing-ops", ["status", STATUS], None)
        self.assertIn('"ok":true', out)
        [(host, req, stdin)] = sent
        self.assertEqual(host, ACCESS["hosts"][HOST])
        self.assertIsNone(stdin)
        self.assertEqual(req, {"v": 1, "op": "billing-ops", "args": ["status", STATUS], "call": d.call})


class AccessFile(unittest.TestCase):
    def test_the_entry_is_checked_whole(self):
        door.validate_access(copy.deepcopy(ACCESS))
        data = copy.deepcopy(ACCESS)
        del data["calls"]
        door.validate_access(data)
        bad = ({"calls": {"run-anything": {}}}, {"port": 22}, {"port": "3100"}, {"unit": "../x"},
               {"unit": "ops-sshd.service"}, {"project": "Shop API"}, {"host": "web-9"}, {"notices": "no"},
               {"callers": {"exec": ["ops-one"]}}, {"callers": {"status": "ops-one"}}, {"extra": 1})
        for change in bad:
            data = copy.deepcopy(ACCESS)
            if "calls" in change:
                data.update(change)
            else:
                data["calls"]["billing-ops"].update(change)
            with self.assertRaises(ValueError, msg=change):
                door.validate_access(data)


TOKEN = "t" * 40
NODE = "/opt/shop-api/runtime/node-v24.24.0-linux-x64/bin/node"
CALL = {"unit": "shop-api.service", "project": "shop-api", "environment": "production", "port": 3100}


class HostRun(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.tree = self.root / "var/www/shop-api"
        release = self.tree / "releases/abc"
        (release / "scripts/ops").mkdir(parents=True)
        (release / "scripts/ops/billingOpsCall.mjs").write_text("// stub\n")
        (self.tree / "current").symlink_to("releases/abc")
        (self.tree / "shared").mkdir()
        (self.tree / "shared/.env").write_text(f"DB=x\nBILLING_OPS_TOKEN={TOKEN}\nPORT=3000\n")
        (self.tree / "shared/runtime.env").write_text("OTHER=1\n")
        self.unit = self.root / "etc/systemd/system/shop-api.service"
        self.unit.parent.mkdir(parents=True)
        self.write_unit()
        node = self.root / NODE.lstrip("/")
        node.parent.mkdir(parents=True)
        node.write_text("")
        self.calls, self.answer = [], (0, '{"ok":true,"state":"paid"}\n')
        for p in (patch.object(ROOT, "ROOT", str(self.root)), patch.object(ROOT, "billing_spawn", self.spawn)):
            p.start()
            self.addCleanup(p.stop)

    def write_unit(self, user="shop", folder="/var/www/shop-api/current", start=NODE + " dist/index.js"):
        self.unit.write_text(f"[Service]\nUser={user}\nWorkingDirectory={folder}\n"
                             f"EnvironmentFile=/var/www/shop-api/shared/.env\n"
                             f"EnvironmentFile=-/var/www/shop-api/shared/runtime.env\nExecStart={start}\n")
        self.unit.chmod(0o644)

    def spawn(self, argv, env, cwd, timeout):
        self.calls.append((argv, env, cwd))
        return self.answer

    def call(self, *args, call=CALL):
        req = {"v": 1, "op": "billing-ops", "args": list(args)}
        if call is not None:
            req["call"] = call
        return ROOT.call(req)

    def refused(self, words, *args, **more):
        with self.assertRaises(ROOT.Refused) as e:
            self.call(*args, **more)
        self.assertIn(words, str(e.exception))
        self.assertEqual(self.calls, [])

    def test_status_runs_the_script_with_only_the_token_and_port_on_loopback(self):
        self.assertIn('"state":"paid"', self.call("status", STATUS))
        [(argv, env, cwd)] = self.calls
        self.assertEqual(env, {"BILLING_OPS_TOKEN": TOKEN, "PORT": "3100"})
        self.assertEqual(argv[-4:], [NODE, "scripts/ops/billingOpsCall.mjs", "status", STATUS])
        self.assertEqual(argv[:2], ["/usr/bin/systemd-run", "--scope"])
        self.assertEqual(argv[argv.index("--uid") + 1], "shop")
        self.assertIn("IPAddressDeny=any", argv)
        self.assertIn("IPAddressAllow=127.0.0.1/32", argv)
        self.assertEqual(cwd, str(self.tree / "releases/abc"))

    def test_the_host_checks_the_arguments_again(self):
        self.refused("two arguments", "status", STATUS, "x")
        self.refused("one of the actions", "approve", STATUS)
        self.refused("shell metacharacter", "status", body(requestedBy="a;b"))
        self.refused("takes no key", "status", body(email="a@b.example"))

    def test_a_wrong_project_is_refused_on_the_host(self):
        self.refused("serves project shop-api", "status", body(project="other-api"))
        self.refused("serves project shop-api", "status", body(environment="staging"))

    def test_no_call_of_the_door_runs_nothing(self):
        self.refused("needs the door's call", "status", STATUS, call=None)
        self.refused("needs the door's call", "status", STATUS, call=dict(CALL, port=22))
        self.refused("not a unit name", "status", STATUS, call=dict(CALL, unit="../x"))

    def test_notices_are_off_on_the_host_whatever_the_door_says(self):
        self.assertFalse(ROOT.BILLING_NOTICES)
        self.refused("off on this host", "notice-send", SEND)
        self.refused("off on this host", "notice-prepare", body(invoice="in_ABC123def"))

    def test_the_unit_must_be_root_s_and_name_a_plain_app(self):
        self.write_unit(user="root")
        self.refused("no one user of its own", "status", STATUS)
        self.write_unit(folder="/etc")
        self.refused("no app folder", "status", STATUS)
        self.write_unit(start="/bin/sh -c node")
        self.refused("no bundled node runtime", "status", STATUS)
        self.write_unit()
        self.unit.chmod(0o666)
        self.refused("only root writes", "status", STATUS)

    def test_no_token_runs_nothing(self):
        (self.tree / "shared/.env").write_text("BILLING_OPS_TOKEN=\n")
        self.refused("no BILLING_OPS_TOKEN", "status", STATUS)

    def test_the_last_settings_file_wins_as_systemd_reads_it(self):
        (self.tree / "shared/runtime.env").write_text(f'BILLING_OPS_TOKEN="{"u" * 40}"\n')
        self.call("status", STATUS)
        self.assertEqual(self.calls[0][1]["BILLING_OPS_TOKEN"], "u" * 40)

    def test_a_refusal_of_the_app_fails_and_no_token_is_printed(self):
        self.answer = (2, f'{{"httpStatus":403,"error":"wrong_account","echo":"{TOKEN}"}}')
        with self.assertRaises(ROOT.Failed) as e:
            self.call("status", STATUS)
        self.assertIn("the app refused status", str(e.exception))
        self.assertNotIn(TOKEN, str(e.exception))


if __name__ == "__main__":
    unittest.main()
