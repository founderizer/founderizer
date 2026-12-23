"""An app's billing operation (ops-root billing-ops, the access file's calls.billing-ops): the door's decision, the
access file's check, the door's request and the host's run, with a temporary host folder and a stubbed spawn. Nothing
here reaches a network or a real host."""
import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import door
import door_targets
import hub
from door_targets import OPS_ROOT as ROOT
from leftovers import scratch_home
from test_ui_api import OwnerAPI

HOST, KEY = "app-1", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"
STATUS = '{"project":"shop-api","environment":"production","account":"5d2f67e0"}'
ENTRY = {"host": HOST, "unit": "shop-api.service", "environment": "production", "port": 3100, "notices": False,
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
    "calls": {"billing-ops": {"shop-api": ENTRY}},
}
# A second product on the same host: its own unit, port and callers, and the callers of one never call the other.
MAIL = {"host": HOST, "unit": "mail-api.service", "environment": "production", "port": 3200, "notices": False,
        "callers": {"status": ["other-one"]}}
MAIL_STATUS = '{"project":"mail-api","environment":"production","account":"5d2f67e0"}'


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    """The tests that this file writes, and none that a class takes from test_ui_api.OwnerAPI, HubTool's base."""
    return unittest.TestSuite(cls(name) for cls in (DoorDecision, TwoProducts, AccessFile, OwnerRoute, HubRoute,
                                                    HubTool, HostRun)
                              for name in cls.__dict__ if name.startswith("test_"))


def body(**changes):
    b = json.loads(STATUS)
    b.update(changes)
    return json.dumps({k: v for k, v in b.items() if v is not None})


SEND = body(invoice="in_ABC123def", consent="abc." + "0" * 64, approval="def." + "1" * 64, case="C-1")


def access(**entry):
    data = copy.deepcopy(ACCESS)
    data["calls"]["billing-ops"]["shop-api"].update(entry)
    return data


def two_products(**mail):
    data = copy.deepcopy(ACCESS)
    data["calls"]["billing-ops"]["mail-api"] = dict(copy.deepcopy(MAIL), **mail)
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
            self.assertEqual(d.args, ["status", STATUS[:-1] + f',"requestedBy":"{agent}"}}'])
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
        self.refused(self.decide("other-one", ["status", STATUS]), "no caller of billing-ops status for shop-api")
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
        self.refused(self.decide("ops-one", ["status", body(project="other-api")]), "no entry for project other-api")
        self.refused(self.decide("ops-one", ["status", body(environment="staging")]),
                     "serves project shop-api, environment production")
        for b in (body(project=None), body(project="shop-api "), body(environment=7)):
            self.refused(self.decide("ops-one", ["status", b]), "names its project and its environment")

    def test_a_wrong_host_is_refused(self):
        self.refused(self.decide("ops-one", ["status", STATUS], host="web-1"), f"of shop-api runs on {HOST} only")

    def test_another_business_is_refused_even_when_listed(self):
        d = self.decide("ops-two", ["status", STATUS], data=access(callers={"status": ["ops-two"]}))
        self.refused(d, "another business")

    def test_no_recipient_body_or_provider_id_passes(self):
        for key, value in (("email", "a@b.example"), ("recipient", "a@b.example"), ("body", "hi"),
                           ("subject", "x"), ("customer", "cus_ABCDEF1"), ("subscription", "sub_ABCDEF1"),
                           ("invoice", "in_ABCDEF1"), ("rehearsal", True), ("port", 3100)):
            self.refused(self.decide("ops-one", ["status", body(**{key: value})]), "takes no key")
        self.refused(self.decide("ops-one", ["status", body(account="5D2F67E0")]), "value of account")
        for account in ("5d2f67e0-1a2b-4c3d-8e9f-0123456789ab", "acct_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3"):
            self.assertEqual(self.decide("ops-one", ["status", body(account=account)]).kind, "read", account)
        for account in ("a@b.example", "cus_ABCDEF1", "acct_short", "acct_" + "A" * 27, "5d2f67e0-1a2b-4c3d-8e9f",
                        "5D2F67E0-1A2B-4C3D-8E9F-0123456789AB", "5d2f67e01"):
            self.refused(self.decide("ops-one", ["status", body(account=account)]), "value of account")
        self.refused(self.decide("ops-one", ["status", body(account=None)]), "needs the key account")
        # the wider forms are for a status read only: the notice actions keep the 8 hex
        data = access(notices=True, callers={"notice-prepare": ["dev-one"], "notice-send": ["dev-one"]})
        for account in ("5d2f67e0-1a2b-4c3d-8e9f-0123456789ab", "acct_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3"):
            for action, args in (("notice-prepare", body(invoice="in_ABC123def", account=account)),
                                 ("notice-send", json.dumps(dict(json.loads(SEND), account=account)))):
                self.refused(self.decide("dev-one", [action, args], data=data), "value of account")

    def test_the_app_is_told_the_door_s_caller_and_never_the_caller_s_label(self):
        for label in ("owner", "dev-one", "rehearsal", None):
            d = self.decide("ops-one", ["status", body(requestedBy=label)])
            self.assertEqual(d.kind, "read", d.why)
            self.assertEqual(json.loads(d.args[1]), dict(json.loads(STATUS), requestedBy="ops-one"))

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
        self.assertEqual(req, {"v": 1, "op": "billing-ops", "args": ["status", STATUS[:-1] + ',"requestedBy":"ops-one"}'],
                               "call": d.call})


class TwoProducts(unittest.TestCase):
    """Each project's entry picks its own callers, also for two products on one host, and a second project is set up
    and refused independently of the first."""
    def decide(self, agent, b, data, host=HOST):
        return door_targets.decide(data, agent, host, "billing-ops", ["status", b], None)

    def test_each_product_s_callers_reach_only_their_product(self):
        data = two_products()
        d = self.decide("other-one", MAIL_STATUS, data)
        self.assertEqual((d.kind, d.call), ("read", {"unit": "mail-api.service", "project": "mail-api",
                                                     "environment": "production", "port": 3200}), d.why)
        d = self.decide("ops-one", STATUS, data)
        self.assertEqual((d.kind, d.call["unit"], d.call["port"]), ("read", "shop-api.service", 3100), d.why)
        for agent, b, project in (("ops-one", MAIL_STATUS, "mail-api"), ("dev-one", MAIL_STATUS, "mail-api"),
                                  ("other-one", STATUS, "shop-api")):
            d = self.decide(agent, b, data)
            self.assertEqual(d.kind, "refused", (agent, project))
            self.assertIn(f"no caller of billing-ops status for {project}", d.why)

    def test_a_second_project_with_no_entry_is_refused_and_the_first_still_runs(self):
        d = self.decide("other-one", MAIL_STATUS, copy.deepcopy(ACCESS))
        self.assertEqual(d.kind, "refused")
        self.assertIn("no entry for project mail-api", d.why)
        self.assertEqual(self.decide("ops-one", STATUS, copy.deepcopy(ACCESS)).kind, "read")

    def test_turning_one_project_off_leaves_the_other(self):
        data = two_products(callers={})
        self.assertEqual(self.decide("other-one", MAIL_STATUS, data).kind, "refused")
        self.assertEqual(self.decide("ops-one", STATUS, data).kind, "read")
        data = two_products(host="web-1")
        self.assertIn("of mail-api runs on web-1 only", self.decide("other-one", MAIL_STATUS, data).why)
        self.assertEqual(self.decide("ops-one", STATUS, data).kind, "read")

    def test_a_label_or_a_caller_s_words_never_widen_it(self):
        data = two_products()
        for b in (MAIL_STATUS[:-1] + ',"requestedBy":"owner"}', MAIL_STATUS[:-1] + ',"requestedBy":"ops-one"}'):
            self.assertEqual(self.decide("ops-one", b, data).kind, "refused")


class AccessFile(unittest.TestCase):
    def test_the_entry_is_checked_whole(self):
        door.validate_access(copy.deepcopy(ACCESS))
        data = copy.deepcopy(ACCESS)
        del data["calls"]
        door.validate_access(data)
        bad = ({"calls": {"run-anything": {}}}, {"port": 22}, {"port": "3100"}, {"unit": "../x"},
               {"unit": "ops-sshd.service"}, {"project": "shop-api"}, {"host": "Web 9"}, {"notices": "no"},
               {"callers": {"exec": ["ops-one"]}}, {"callers": {"status": "ops-one"}}, {"extra": 1})
        for change in bad:
            data = copy.deepcopy(ACCESS)
            if "calls" in change:
                data.update(change)
            else:
                data["calls"]["billing-ops"]["shop-api"].update(change)
            with self.assertRaises(ValueError, msg=change):
                door.validate_access(data)
        for name in ("Shop API", "host", "callers", "project", "-x", "a" * 42):
            data = copy.deepcopy(ACCESS)
            data["calls"]["billing-ops"][name] = copy.deepcopy(MAIL)
            with self.assertRaises(ValueError, msg=name):
                door.validate_access(data)

    def test_two_products_on_one_host_need_their_own_unit_and_port(self):
        door.validate_access(two_products())
        for same in ({"unit": "shop-api.service"}, {"port": 3100}):
            with self.assertRaises(ValueError, msg=same):
                door.validate_access(two_products(**same))
        door.validate_access(two_products(host="web-1", port=3100, unit="shop-api.service"))   # another host

    def test_an_entry_stays_valid_while_its_host_is_out_of_the_file(self):
        # the owner's Mac takes a host out of `hosts` while it does not answer: its write must still pass
        data = copy.deepcopy(ACCESS)
        del data["hosts"][HOST]
        for agent in data["agents"].values():      # and its holdings, as the Mac's plan takes them out
            agent.get("servers", {}).pop(HOST, None)
        door.validate_access(data)
        self.assertEqual(door_targets.decide(data, "ops-one", HOST, "billing-ops", ["status", STATUS], None).kind,
                         "refused")

    def test_the_first_release_shape_is_one_project(self):
        data = copy.deepcopy(ACCESS)
        data["calls"]["billing-ops"] = dict(ENTRY, project="shop-api")
        door.validate_access(data)
        self.assertEqual(door_targets.billing_projects(data["calls"]), {"shop-api": ENTRY})
        d = door_targets.decide(data, "ops-one", HOST, "billing-ops", ["status", STATUS], None)
        self.assertEqual((d.kind, d.call["project"]), ("read", "shop-api"), d.why)


class OwnerRoute(unittest.TestCase):
    """`door.py billing-call`: the owner's narrow route for one project's entry, its exact check and its read-back,
    and the entry through the owner's Mac's whole-file writes (`door.py access --was`)."""
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fleet-door-")
        self.addCleanup(shutil.rmtree, self.root, True)
        p = patch.dict(os.environ, {"FLEET_DOOR_ROOT": self.root})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(self.root + door.SECRETS_DIR, exist_ok=True)
        data = copy.deepcopy(ACCESS)
        del data["calls"]
        door.write_json(door.ACCESS_FILE, data, mode=0o640)
        self.before = data

    def run_door(self, *argv, stdin=None):
        """(exit code, printed text) of `door.py <argv>` with stdin."""
        out = io.StringIO()
        with patch("sys.stdin", io.TextIOWrapper(io.BytesIO((stdin or "").encode()))), \
                contextlib.redirect_stdout(out):
            try:
                door.main(list(argv))
            except SystemExit as e:
                return (e.code if isinstance(e.code, int) else 1), out.getvalue() + str(e.code or "")
        return 0, out.getvalue()

    def file(self):
        return door.read_json(door.ACCESS_FILE, {})

    def raw(self):
        with open(self.root + door.ACCESS_FILE, "rb") as f:
            return f.read()

    def test_set_writes_one_entry_reads_it_back_and_keeps_the_rest(self):
        code, out = self.run_door("billing-call", "set", "shop-api", stdin=json.dumps(ENTRY))
        self.assertEqual(code, 0, out)
        text, digest = door.billing_entry_text("shop-api", ENTRY)
        self.assertEqual(out.splitlines(), [text, f"billing-call shop-api sha256 {digest}"])
        after = self.file()
        self.assertEqual(after.pop("calls"), {"billing-ops": {"shop-api": ENTRY}})
        self.assertEqual(after, self.before)        # nothing else of the file moved
        self.assertEqual(self.run_door("billing-call", "show", "shop-api"), (0, out))
        self.assertEqual(self.run_door("billing-call", "check", "shop-api", stdin=json.dumps(ENTRY))[0], 0)
        code, out = self.run_door("billing-call", "check", "shop-api", stdin=json.dumps(dict(ENTRY, port=3101)))
        self.assertEqual(code, 1)
        self.assertIn("differs: port", out)

    def test_check_and_set_take_the_file_s_exact_types(self):
        self.assertEqual(self.run_door("billing-call", "set", "shop-api", stdin=json.dumps(ENTRY))[0], 0)
        before = self.raw()
        for entry in (dict(ENTRY, notices=0), dict(ENTRY, notices=1), dict(ENTRY, port=3100.0),
                      dict(ENTRY, port="3100")):
            for verb in ("check", "set"):
                code, out = self.run_door("billing-call", verb, "shop-api", stdin=json.dumps(entry))
                self.assertEqual(code, 1, (verb, entry, out))
                self.assertIn("refused", out)
        self.assertEqual(self.raw(), before)
        code, out = self.run_door("billing-call", "check", "shop-api", stdin=json.dumps(ENTRY))
        self.assertEqual((code, out.strip()),
                         (0, f"billing-call shop-api same sha256 {door.billing_entry_text('shop-api', ENTRY)[1]}"))

    def test_at_most_the_set_number_of_projects(self):
        data = copy.deepcopy(ACCESS)
        data["calls"]["billing-ops"] = {f"p{i}-api": dict(copy.deepcopy(ENTRY), port=3000 + i,
                                                          unit=f"p{i}-api.service")
                                        for i in range(door_targets.BILLING_PROJECTS_MAX)}
        door.validate_access(data)
        data["calls"]["billing-ops"]["one-more"] = dict(copy.deepcopy(ENTRY), port=2999, unit="one-more.service")
        with self.assertRaisesRegex(ValueError, "at most"):
            door.validate_access(data)

    def test_a_bad_entry_or_name_changes_nothing(self):
        before = self.raw()
        for project, entry in (("shop-api", dict(ENTRY, port=22)), ("shop-api", dict(ENTRY, extra=1)),
                               ("shop-api", dict(ENTRY, callers={"exec": ["ops-one"]})),
                               ("Shop API", ENTRY), ("callers", ENTRY), ("../x", ENTRY)):
            code, out = self.run_door("billing-call", "set", project, stdin=json.dumps(entry))
            self.assertEqual(code, 1, (project, entry))
            self.assertIn("refused", out)
        self.assertEqual(self.raw(), before)
        self.assertEqual(self.run_door("billing-call", "set", "shop-api", stdin="not json")[0], 1)
        self.assertEqual(self.raw(), before)

    def test_a_second_project_is_set_and_removed_on_its_own(self):
        self.run_door("billing-call", "set", "shop-api", stdin=json.dumps(ENTRY))
        code, out = self.run_door("billing-call", "set", "mail-api", stdin=json.dumps(MAIL))
        self.assertEqual(code, 0, out)
        self.assertEqual(door_targets.billing_projects(self.file()["calls"]), {"shop-api": ENTRY, "mail-api": MAIL})
        # the same unit or port as shop-api on its host is refused, and shop-api stays as it was
        code, out = self.run_door("billing-call", "set", "mail-api", stdin=json.dumps(dict(MAIL, port=3100)))
        self.assertEqual(code, 1)
        self.assertIn("same port", out)
        self.assertEqual(self.run_door("billing-call", "remove", "mail-api")[0], 0)
        self.assertEqual(self.file()["calls"], {"billing-ops": {"shop-api": ENTRY}})
        self.assertEqual(door_targets.decide(self.file(), "other-one", HOST, "billing-ops", ["status", MAIL_STATUS],
                                             None).kind, "refused")
        self.assertEqual(self.run_door("billing-call", "remove", "shop-api")[0], 0)
        self.assertNotIn("calls", self.file())
        self.assertEqual(self.run_door("billing-call", "show"), (0, "no billing-ops entry\n"))

    def test_the_first_release_shape_moves_to_one_entry_per_project(self):
        data = self.file()
        data["calls"] = {"billing-ops": dict(ENTRY, project="shop-api")}
        door.write_json(door.ACCESS_FILE, data, mode=0o640)
        self.assertEqual(self.run_door("billing-call", "set", "mail-api", stdin=json.dumps(MAIL))[0], 0)
        self.assertEqual(self.file()["calls"], {"billing-ops": {"shop-api": ENTRY, "mail-api": MAIL}})

    def test_the_owner_s_mac_writes_keep_the_entry_and_a_stale_one_is_refused(self):
        stale = self.raw()
        self.run_door("billing-call", "set", "shop-api", stdin=json.dumps(ENTRY))
        # a round of the Mac made from the read before the set: --was refuses it, so the entry is not lost
        sha = hashlib.sha256(stale.strip()).hexdigest()
        code, out = self.run_door("access", "--was", sha, stdin=stale.decode())
        self.assertEqual(code, 1)
        self.assertIn("changed after the read", out)
        # the next round reads again: DoorAccess.plan keeps every field that it does not make, `calls` with them
        read = self.raw()
        made = json.loads(read)
        made["hosts"]["web-1"]["address"] = "100.64.1.3"
        code, out = self.run_door("access", "--was", hashlib.sha256(read.strip()).hexdigest(), stdin=json.dumps(made))
        self.assertEqual(code, 0, out)
        self.assertEqual(self.file()["calls"], {"billing-ops": {"shop-api": ENTRY}})
        self.assertEqual(self.run_door("billing-call", "check", "shop-api", stdin=json.dumps(ENTRY))[0], 0)

    def test_only_root_runs_it(self):
        with patch.dict(os.environ, {"FLEET_DOOR_ROOT": ""}), patch.object(os, "geteuid", lambda: 1000):
            code, out = self.run_door("billing-call", "show")
        self.assertEqual(code, 1)
        self.assertIn("runs as root", out)


TOKEN = "t" * 40
NODE = "/opt/shop-api/runtime/node-v24.24.0-linux-x64/bin/node"
CALL = {"unit": "shop-api.service", "project": "shop-api", "environment": "production", "port": 3100}


class HubRoute(unittest.TestCase):
    """An agent with no address of its own on the private network, and no business (as one of the owner's approved
    status callers is, 21 December 2026): the hub, which authenticated it in its own session, asks the
    door with its token secret and names it. Only billing-ops status, only on the host of the project's entry, only
    for a caller that the owner's entry of that project names. Isolated: a temporary door root, and no host is run."""
    HUB_TOKEN = "hub-token-of-the-test-0123456789"

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fleet-door-")
        self.addCleanup(shutil.rmtree, self.root, True)
        p = patch.dict(os.environ, {"FLEET_DOOR_ROOT": self.root})
        p.start()
        self.addCleanup(p.stop)
        self.data = two_products()
        self.data["agents"]["ac-one"] = {}                  # no address, no business, no server
        self.data["agents"]["far-two"] = {"business": "two"}
        self.data["calls"]["billing-ops"]["shop-api"]["callers"]["status"].append("ac-one")
        self.data["calls"]["billing-ops"]["shop-api"]["callers"]["status"].append("far-two")
        door.validate_access(self.data)
        door.write_json(door.ACCESS_FILE, self.data, mode=0o640)
        door.write_json(door.HUB_FILE, {"token_sha256": hashlib.sha256(self.HUB_TOKEN.encode()).hexdigest()},
                        mode=0o600)
        self.door = door.Door(conf={"address": "127.0.0.1"}, http=lambda *a, **k: (599, {}),
                              ssh=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no host is reached")))
        self.ran = []

        def run(agent, access, d, op, args, content):
            self.ran.append((agent, d.host, d.form, d.call, list(d.args)))
            return '{"ok":true,"state":"active"}'
        self.door.run = run

    def decide(self, agent, args, data=None):
        return door_targets.decide_billing_by_hub(data or self.data, agent, list(args))

    def post(self, data, address="100.64.0.2", token=None):
        """(status, answer) of POST /billing/status through the door's own handler, with no socket."""
        h = door.Handler.__new__(door.Handler)
        h.client_address, h.path, h.door = (address, 1), "/billing/status", self.door
        h.headers = {"Authorization": "Bearer " + (token or self.HUB_TOKEN)}
        h.body = lambda: data
        got = []
        h.answer = lambda status, answer: got.append((status, answer))
        h.do_POST()
        return got[0]

    def test_the_named_caller_reads_the_status_of_its_project_on_the_entry_s_host(self):
        d = self.decide("ac-one", ["status", STATUS])
        self.assertEqual((d.kind, d.form, d.host, d.write), ("read", "billing-ops", HOST, False), d.why)
        self.assertEqual(d.call, door_targets.billing_call("shop-api", ENTRY))
        status, answer = self.post({"agent": "ac-one", "args": ["status", STATUS], "task": "T-7"})
        self.assertEqual(status, 200, answer)
        sent = json.dumps(dict(json.loads(STATUS), requestedBy="ac-one"), separators=(",", ":"))
        self.assertEqual(self.ran, [("ac-one", HOST, "billing-ops", door_targets.billing_call("shop-api", ENTRY),
                                     ["status", sent])])
        record = [json.loads(x) for x in open(self.root + door.RECORD_FILE)]
        self.assertEqual([(r["caller"], r["via"], r["target"], r["outcome"], r["task"]) for r in record],
                         [("ac-one", "hub", HOST, "done", "T-7")])

    def test_the_record_names_the_host_of_the_decision_s_own_snapshot(self):
        stale = copy.deepcopy(self.data)
        stale["calls"]["billing-ops"]["shop-api"]["host"] = "web-1"     # an earlier reading that the call must not use
        with patch.object(self.door, "access", lambda: stale):
            status, answer = self.post({"agent": "ac-one", "args": ["status", STATUS]})
        self.assertEqual(status, 200, answer)
        self.assertEqual([r[1] for r in self.ran], [HOST])
        record = [json.loads(x) for x in open(self.root + door.RECORD_FILE)]
        self.assertEqual([r["target"] for r in record], [HOST])

    def test_the_other_product_on_the_same_host_is_refused_to_it(self):
        self.refused(self.decide("ac-one", ["status", MAIL_STATUS]), "ac-one is no caller of billing-ops status "
                                                                      "for mail-api")
        status, answer = self.post({"agent": "ac-one", "args": ["status", MAIL_STATUS]})
        self.assertEqual(status, 403)
        self.assertEqual(self.ran, [])

    def test_a_project_with_no_entry_and_a_wrong_environment_are_refused(self):
        self.refused(self.decide("ac-one", ["status", body(project="other-api")]), "no entry for project other-api")
        self.refused(self.decide("ac-one", ["status", body(environment="test")]), "environment production")

    def test_status_only_whatever_the_entry_lists(self):
        data = copy.deepcopy(self.data)
        entry = data["calls"]["billing-ops"]["shop-api"]
        entry["notices"] = True
        entry["callers"]["notice-prepare"].append("ac-one")
        entry["callers"]["notice-send"].append("ac-one")
        for action, args in (("notice-prepare", body(invoice="in_ABC123def")), ("notice-send", SEND),
                             ("restart", "shop-api")):
            with self.subTest(action=action):
                self.refused(self.decide("ac-one", [action, args], data), "status action only")
        self.refused(self.decide("ac-one", ["status"]), "two arguments")
        self.refused(self.decide("ac-one", "status"), "")

    def test_an_agent_with_an_address_keeps_its_own_route(self):
        self.refused(self.decide("ops-one", ["status", STATUS]), "calls the door from its own address")

    def test_an_address_that_the_working_view_dropped_still_keeps_the_agent_off(self):
        # door.peer_access drops the address of an agent that moved, shares it or is not verified: the owner's file
        # still names it, so the hub's route refuses it, as Door.call gives both readings of one snapshot.
        configured = copy.deepcopy(self.data)
        configured["agents"]["ac-one"]["address"] = "100.64.0.21"
        view = copy.deepcopy(self.data)
        self.refused(door_targets.decide_billing_by_hub(view, "ac-one", ["status", STATUS], configured),
                     "calls the door from its own address")
        self.assertEqual(door_targets.decide_billing_by_hub(view, "ac-one", ["status", STATUS],
                                                            copy.deepcopy(self.data)).kind, "read")
        self.door.access_pair = lambda: (configured, view)
        status, answer = self.post({"agent": "ac-one", "args": ["status", STATUS]})
        self.assertEqual((status, answer["kind"]), (403, "refused"))
        self.assertEqual(self.ran, [])

    def test_a_host_on_the_never_list_is_refused(self):
        data = copy.deepcopy(self.data)
        data["never"] = {"hosts": [HOST]}
        self.refused(self.decide("ac-one", ["status", STATUS], data), f"{HOST} is never a target of the door")

    def test_a_business_that_is_set_must_still_match_the_host(self):
        self.refused(self.decide("far-two", ["status", STATUS]), "another business")

    def test_the_address_route_keeps_its_business_check(self):
        d = door_targets.decide(self.data, "ac-one", HOST, "billing-ops", ["status", STATUS])
        self.refused(d, "another business")

    def test_an_agent_that_is_not_in_the_file_or_not_named_is_refused(self):
        for agent in ("ghost", None, 7, ["ac-one"]):
            with self.subTest(agent=agent):
                self.refused(self.decide(agent, ["status", STATUS]), "not in the door's access file")
                status, answer = self.post({"agent": agent, "args": ["status", STATUS]})
                self.assertEqual((status, answer["kind"]), (403, "refused"))
        self.assertEqual(self.ran, [])

    def test_only_the_hub_with_its_secret_asks(self):
        for address, token in (("100.64.0.11", None), ("100.64.0.2", "not-the-hub-token-0123456789"),
                               ("100.64.0.99", None)):
            with self.subTest(address=address, token=token):
                status, answer = self.post({"agent": "ac-one", "args": ["status", STATUS]}, address, token)
                self.assertEqual(status, 403)
                self.assertIn("hub", answer["error"])
        self.assertEqual(self.ran, [])

    def test_no_field_of_the_body_chooses_the_host_the_form_or_the_entry(self):
        status, answer = self.post({"agent": "ac-one", "args": ["status", STATUS], "target": "web-1",
                                    "action": "script", "call": {"unit": "mail-api.service", "port": 3200},
                                    "host": "web-1"})
        self.assertEqual(status, 200, answer)
        self.assertEqual([(r[1], r[3]) for r in self.ran], [(HOST, door_targets.billing_call("shop-api", ENTRY))])

    def test_a_label_in_the_json_changes_nothing(self):
        plain = self.decide("ac-one", ["status", STATUS])
        for label in ("owner", "admin", "rehearsal"):
            with self.subTest(label=label):
                d = self.decide("ac-one", ["status", body(requestedBy=label)])
                self.assertEqual((d.kind, d.form, d.host, d.write, d.call, d.args),
                                 (plain.kind, plain.form, plain.host, False, plain.call, plain.args), d.why)
                self.assertEqual(json.loads(d.args[1])["requestedBy"], "ac-one")    # the door's caller, never the label
                self.refused(self.decide("ac-one", ["notice-send", body(requestedBy=label)]), "status action only")

    def test_the_owner_s_route_keeps_the_entry_through_a_sync_that_drops_the_host(self):
        data = copy.deepcopy(self.data)
        del data["hosts"][HOST]
        for a in data["agents"].values():
            a.get("servers", {}).pop(HOST, None)
        door.validate_access(data)          # the entry stays valid: the owner re-adds the host or removes the entry
        self.refused(self.decide("ac-one", ["status", STATUS], data), f"{HOST} is no host of the door")

    def refused(self, d, words):
        self.assertEqual(d.kind, "refused", d.why)
        self.assertIn(words, d.why)


class HubTool(OwnerAPI):
    """billing_status, the hub's tool for HubRoute's route: a task session of a worker or a lead asks, and the hub
    sends POST /billing/status with its token secret and exactly {agent, args, task}. The agent is the session's own,
    which the hub authenticated; the task is the session's own; args is the status action with the three keys that
    the tool takes. Isolated: hub.door_conf and hub.door_call are the test's, and the door behind them is HubRoute's
    own handler with no socket, so no door, no network and no key is used."""
    CONF = {"address": "100.64.0.9", "port": 8770, "token": HubRoute.HUB_TOKEN, "record": "record-secret-of-the-test"}
    ASK = {"project": "shop-api", "environment": "production", "account": "5d2f67e0"}

    def setUp(self):
        super().setUp()
        hub.TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "box": "127.0.0.3"},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                               "ac-one": {"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"]},
                               "far-two": {"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"]}}}
        self.sent, self.answer = [], (200, {"ok": True, "kind": "read", "out": '{"ok":true,"state":"active"}', "n": 4})

        def door_call(conf, method, path, secret, body=None, clock=None, timeout=None):
            self.assertFalse(hub.LOCK._is_owned(), "the door is asked under LOCK")
            self.sent.append((conf, method, path, secret, copy.deepcopy(body)))
            return self.answer(body) if callable(self.answer) else self.answer
        for name, value in (("door_conf", lambda: dict(self.CONF)), ("door_call", door_call)):
            p = patch.object(hub, name, value)
            p.start()
            self.addCleanup(p.stop)

    def task(self, owner="ac-one"):
        """A task of a worker that works, and the context of its session."""
        text = hub.t_create_task("manager", {"owner": owner, "title": "Read an account", "done_when": "read"})
        tid = int(text.split()[1][2:].rstrip("."))
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), tid))
        return ("test-generation", f"T-{tid}", "1")

    def ask(self, who, where, /, **changes):
        args = dict(self.ASK, **changes)
        return hub.call_tool(who, "billing_status", {k: v for k, v in args.items() if v is not None}, where)

    def test_a_worker_s_task_session_has_it_and_no_other_session(self):
        work = self.task()
        (tool,) = [t for t in hub.tools_for("ac-one", work) if t["name"] == "billing_status"]
        self.assertEqual(sorted(tool["inputSchema"]["properties"]), ["account", "environment", "project"])
        self.assertEqual(sorted(tool["inputSchema"]["required"]), ["account", "environment", "project"])
        self.assertIn("billing_status", hub.CAPABILITY_PACKS["vault_logins"][1])
        self.assertNotIn("billing_status", hub.CORE_TOOLS)
        for agent, context in (("manager", None), ("ac-one", ("test-generation", "owner-chat", "1"))):
            with self.subTest(agent=agent, context=context):
                self.assertNotIn("billing_status", {t["name"] for t in hub.tools_for(agent, context)})
                text, err = self.ask(agent, context)
                self.assertTrue(err, text)
        with patch.object(hub, "contact_session", return_value=True):   # a task that a person's words drive
            self.assertNotIn("billing_status", {t["name"] for t in hub.tools_for("ac-one", work)})
            self.assertTrue(self.ask("ac-one", work)[1])
        for cut in (hub.SCOPE_TOOLS, hub.APART_TOOLS, hub.STEP_TOOLS, hub.SHELL_OFF_TOOLS, hub.CHAT_TOOLS):
            self.assertNotIn("billing_status", cut)
        self.assertEqual(self.sent, [])

    def test_it_sends_the_session_s_own_agent_and_task_and_the_status_action_and_nothing_else(self):
        work = self.task()
        text, err = self.ask("ac-one", work)
        self.assertFalse(err, text)
        self.assertEqual(text, '{"ok":true,"state":"active"}')
        self.assertEqual(self.sent, [(self.CONF, "POST", "/billing/status", self.CONF["token"],
                                      {"agent": "ac-one", "args": ["status", STATUS], "task": work[1]})])
        # another agent's session names that agent, and its own task
        other = self.task("far-two")
        self.assertFalse(self.ask("far-two", other)[1])
        self.assertEqual(self.sent[1][4], {"agent": "far-two", "args": ["status", STATUS], "task": other[1]})
        self.assertNotEqual(other[1], work[1])

    def test_no_field_names_another_agent_task_host_or_action(self):
        work = self.task()
        for field, value in (("agent", "far-two"), ("target", "web-1"), ("host", "web-1"), ("action", "notice-send"),
                             ("args", ["notice-send", SEND]), ("call", {"port": 3200}), ("requestedBy", "owner"),
                             ("task", "T-1"), ("task_id", "T-999999")):
            with self.subTest(field=field):
                text, err = self.ask("ac-one", work, **{field: value})
                self.assertTrue(err, text)
        for bad in ({"project": None}, {"account": None}, {"environment": None}, {"project": 7},
                    {"account": ["5d2f67e0"]}, {"environment": {"is": "production"}}, {"project": ""},
                    {"account": "x" * 200}, {"project": 'shop-api","requestedBy":"owner'}):
            with self.subTest(bad=bad):
                text, err = self.ask("ac-one", work, **bad)
                self.assertTrue(err, text)
        self.assertEqual(self.sent, [])

    def test_the_door_takes_the_request_and_records_the_agent_and_the_task(self):
        route = HubRoute("test_only_the_hub_with_its_secret_asks")
        route.setUp()
        self.addCleanup(route.doCleanups)
        self.answer = lambda body: route.post(body, token=self.sent[-1][3])
        work = self.task()
        text, err = self.ask("ac-one", work)
        self.assertFalse(err, text)
        self.assertEqual(text, '{"ok":true,"state":"active"}')
        sent = json.dumps(dict(json.loads(STATUS), requestedBy="ac-one"), separators=(",", ":"))
        self.assertEqual(route.ran, [("ac-one", HOST, "billing-ops", door_targets.billing_call("shop-api", ENTRY),
                                      ["status", sent])])
        record = [json.loads(x) for x in open(route.root + door.RECORD_FILE)]
        self.assertEqual([(r["caller"], r["via"], r["target"], r["outcome"], r["task"]) for r in record],
                         [("ac-one", "hub", HOST, "done", work[1])])
        # the other product of the same host, which the owner's entry does not give this agent: the door's refusal
        text, err = self.ask("ac-one", work, project="mail-api")
        self.assertTrue(err, text)
        self.assertIn("ac-one is no caller of billing-ops status for mail-api", text)
        self.assertEqual(len(route.ran), 1)

    def test_a_refusal_a_failure_and_a_silent_door_are_said_and_nothing_is_guessed(self):
        work = self.task()
        for answer, said in (((403, {"ok": False, "kind": "refused", "why": "billing-ops has no entry for project "
                                     "shop-api", "n": 5}), "The door refused: billing-ops has no entry for project"),
                             ((403, {"error": "the hub's billing route is the hub's to ask, with its token secret"}),
                              "The door refused: the hub's billing route"),
                             ((502, {"ok": False, "kind": "read", "why": "billing-ops took longer than 90 seconds",
                                     "n": 6}), "The call failed: billing-ops took longer"),
                             ((None, {"error": "the door does not answer"}), "the door does not answer"),
                             ((200, {"ok": True, "kind": "read", "n": 7}), "gave no answer"),
                             ((200, ["not", "an", "object"]), "gave no answer")):
            with self.subTest(said=said):
                self.answer = answer
                text, err = self.ask("ac-one", work)
                self.assertTrue(err, text)
                self.assertIn(said, text)
                self.assertNotIn(self.CONF["token"], text)

    def test_a_fleet_with_no_door_asks_nobody(self):
        work = self.task()
        with patch.object(hub, "door_conf", lambda: None):
            text, err = self.ask("ac-one", work)
        self.assertTrue(err, text)
        self.assertIn("no door", text)
        self.assertEqual(self.sent, [])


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
