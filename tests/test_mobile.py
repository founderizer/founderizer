"""The owner's phone (MOBILE-APP.md): owner devices with their own key, the enrollment code, the routes that a
device may use, and the compact reads with their ETag. A local hub with a test source address for the owner's Mac and
for the phone. No real network, device, key or AI call. The team.json save itself is the existing owner save
(save_integration), which its own tests cover; these checks use hub.TEAM, as the owner API 1.12 checks do.

The compact read builds its answer from its own moment of the records since 11 November 2026, as GET /ui/state does
(hub.state_moment): MobileMoment holds it with the records in WAL mode, as the hub opens them. The other checks keep
their records in MEMORY journal mode, so they read the phone's page under the hub's lock, as before."""
import ast
import base64
import hashlib
import inspect
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from unittest.mock import patch

import hub
from leftovers import hub_source
# not `from test_ui_api import OwnerAPI`: a test class among this module's names runs all its tests here again
import test_ui_api
from test_ui_api import PATIENCE

PHONE, OTHER = "127.0.0.5", "127.0.0.6"         # the owner's phone, and a second device
MAC = "127.0.0.1"                               # the owner's Mac, as OwnerAPI sets it
T0 = 1794322671.5               # MobileMoment: the hub's clock stands still, so two reads of a page are the same bytes
LOGIN = "Pr4ct!ce-Login#2026"   # MobileMoment: a registered login, inside a text of each part of the phone's page
LATER = "L4ter-Login!9090"      # MobileMoment: registered while the phone's page is built
PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(64))  # a file that the phone sends with a message


class Devices(test_ui_api.OwnerAPI):
    """The hub side, through the real routes."""

    def setUp(self):
        super().setUp()
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": PHONE}}

    def own_kit(self):
        """For a test that saves: the hub's checkout (hub.kit_dir) is a temporary repository that holds the test's
        team.json, with a bare origin beside it. Without it the checkout is the one that the tests run from: on 29
        December 2026 the save of a device below committed there, and pushed the commit to the branch at GitHub."""
        self.kit, self.origin = os.path.join(self.tmp.name, "checkout"), os.path.join(self.tmp.name, "origin.git")
        os.makedirs(self.kit)
        with open(os.path.join(self.kit, "team.json"), "w", encoding="utf-8") as f:
            json.dump(dict(hub.TEAM, hub={"machine": "hub"}), f)
        self.git("init", "-q", "-b", "main")
        self.git("add", "team.json")
        self.git("commit", "-q", "-m", "The test's team")
        self.git("clone", "-q", "--bare", self.kit, self.origin)
        self.git("remote", "add", "origin", self.origin)
        self.git("fetch", "-q", "origin")
        hub.CFG["team_path"] = os.path.join(self.kit, "team.json")
        self.addCleanup(hub.CFG.pop, "team_path", None)

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c",
                               "commit.gpgsign=false", *args], cwd=self.kit, check=True, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL).stdout.strip()

    # ---- helpers
    def call(self, path, body=None, source=MAC, token=None, headers=None):
        head = dict({"Content-Type": "application/json", "X-Fleet-Client": "founderizer-swift/1/test"},
                    **(headers or {}))
        if token is not None:
            head["Authorization"] = "Bearer " + token
        return self.request(path, body, headers=head, source=source)

    def raw(self, path, source=MAC, token=None, headers=None):
        """The status, the headers and the body, so that a 304 without a body can be checked."""
        head = dict({"Accept": "application/json", "X-Test-Source": source}, **(headers or {}))
        if token is not None:
            head["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + path, headers=head)
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with op.open(req, timeout=5) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as r:
            with r:
                return r.code, dict(r.headers), r.read()

    def code(self, device="iphone", **body):
        return self.call(f"/ui/owner/devices/{device}/code",
                         dict({"request_id": str(uuid.uuid4()), "db": "test-generation"}, **body))

    def enroll(self, code, source=PHONE):
        return self.call("/ui/owner/enroll", {"code": code}, source=source)

    def enrolled(self, device="iphone", source=PHONE):
        """The owner makes one code on the Mac; the device takes its key with it, once."""
        status, made = self.code(device)
        self.assertEqual(status, 200, made)
        status, got = self.enroll(made["code"], source=source)
        self.assertEqual(status, 200, got)
        return got["key"]

    def burst(self, code, count=8):
        """The statuses of `count` enrollments with one code from the phone at one moment. Each one waits in
        enroll_device's transaction until all have come, or 0.2 s, so that all of them meet a gap between the count of
        wrong codes and the record of a try, where there is one."""
        real, came, everyone, statuses = hub.transaction, [], threading.Event(), []

        def held():
            if inspect.currentframe().f_back.f_code.co_name == "enroll_device":
                came.append(1)
                if len(came) >= count:
                    everyone.set()
                everyone.wait(0.2)
            return real()
        threads = [threading.Thread(target=lambda: statuses.append(self.enroll(code)[0])) for _ in range(count)]
        with patch.object(hub, "transaction", held):
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        return sorted(statuses)

    def task(self, title="Work", state="working", owner="manager", details="d" * 2000):
        return hub.ins("INSERT INTO tasks(title,details,done_when,owner,requester,state,created,needs,attempt) "
                       "VALUES(?,?,?,?,?,?,?,'none',1)",
                       (title, details, "it is done", owner, "manager", state, hub.now()))

    def message(self, agent="manager", text="A goal"):
        event = hub.emit(agent, "chat", text)
        hub.ins("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                "VALUES(?,'message',?,?,?,'founderizer-swift/1/test',?)",
                (str(uuid.uuid4()), text, event, hub.now(), agent))
        return event

    def report(self, agent="manager", text="A reply"):
        return hub.ins("INSERT INTO owner_reports(text,about,created,agent) VALUES(?,'',?,?)",
                       (text, hub.now(), agent))

    def upload(self, data=PNG, source=PHONE, token=None):
        """POST /ui/attachments with the raw bytes, as the phone's MobileClient.upload sends them."""
        head = {"Content-Type": "image/png", "X-Fleet-Client": "founderizer-swift/1/test", "X-Fleet-Name": "shot.png",
                "X-Fleet-Request-Id": str(uuid.uuid4()), "X-Test-Source": source}
        if token is not None:
            head["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + "/ui/attachments?db=test-generation", data=data, headers=head,
                                     method="POST")
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with op.open(req, timeout=PATIENCE) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as r:
            with r:
                return r.code, json.load(r)

    # ---- team.json: what an owner device may be
    def test_a_device_and_its_codes_come_only_from_the_owners_own_hand(self):
        """Door's finding of 28 November 2026 (rows A2 and A3): an AI session that the owner tools steer, or a program
        on the Mac, could save a stranger's node as an owner device, or take a device's code or a new phone's code and
        give it to a stranger, whose requests then count as the owner's. The hub takes these only from the owner's own
        hand (the app, an owner device, a chat). A bug here gives one of them to the owner MCP, the app's program, a
        session's mark or a shell, refuses the owner's own app, or refuses a removal, which links nothing."""
        self.own_kit()
        hub.REFUSED_HANDS.clear()
        self.addCleanup(hub.REFUSED_HANDS.clear)
        others = {"the owner MCP": {"X-Fleet-Client": "founderizer-mcp/1/test"},
                  "the app's program": {"X-Fleet-Client": "founderizer-cli/1/test"},
                  "a session's mark": {"X-Fleet-Client": "founderizer-swift/1/test", "X-Fleet-Session": "codex/x"},
                  "a shell": {"X-Fleet-Client": "curl/8.7.1"}}
        base = lambda: hub.team_view(hub.kit_revision(fresh=True))[1]       # noqa: E731
        calls = {"a device's code": ("/ui/owner/devices/iphone/code", dict),
                 "a new phone's code": ("/ui/owner/devices/code", dict),
                 "a new device": ("/ui/owner/devices", lambda: {"device": "ipad", "label": "iPad",
                                                                "address": "100.64.0.9", "base_sha256": base()}),
                 # the owner's phone moved to a stranger's address, with its label as it is
                 "a changed device": ("/ui/owner/devices", lambda: {"device": "iphone", "label": "iPhone",
                                                                    "address": "100.64.0.10", "base_sha256": base()})}
        others["a job of the hub's own"] = {"X-Fleet-Client": "founderizer-release/1/test"}
        for who, headers in others.items():
            for what, (path, body) in calls.items():
                with self.subTest(who=who, what=what):
                    status, answer = self.call(path, dict({"request_id": str(uuid.uuid4()), "db": "test-generation"},
                                                          **body()), headers=headers)
                    self.assertEqual(status, 409, answer)
                    # a new phone's code is a route that no tool sends (owner_mcp.NOT_TOOLS), which Door's rule 5
                    # refuses for a tool or a program before this check, with its own words; a job reaches this check
                    if what != "a new phone's code" or who.startswith("a job"):
                        self.assertEqual(answer.get("error"), hub.OWNER_DEVICE_HAND)
        self.assertEqual(hub.TEAM.get("owner_devices"), {"iphone": {"label": "iPhone", "address": PHONE}})
        # each refused try is logged by the route's own name, once for each hand and route: a path that a caller
        # writes (a fragment, an empty part) never reaches the log, and a loop of tries adds no line
        self.call("/ui//owner/devices/iphone/code", {"request_id": str(uuid.uuid4()), "db": "test-generation"},
                  headers=others["the owner MCP"])
        lines = [r["what"] for r in hub.q("SELECT what FROM log WHERE what LIKE 'refused %'")]
        self.assertIn("refused POST /ui/owner/devices/<device>/code: the hand tool is not the owner's own", lines)
        self.assertEqual(len(lines), len(set(lines)))
        self.assertFalse([line for line in lines if "iphone" in line or "//" in line])
        self.assertIsNone(hub.q1("SELECT 1 FROM owner_device_codes"))
        self.assertEqual(self.git("ls-remote", "origin", "main").split()[0], self.git("rev-parse", "HEAD"))
        self.assertEqual(self.git("rev-list", "--count", "HEAD"), "1")      # and none of them wrote team.json
        # the owner's own app passes the check: it gets its codes, and each save of a device is a commit of team.json in
        # the test's own checkout and its origin (own_kit)
        for what, (path, body) in calls.items():
            with self.subTest(app=what):
                status, answer = self.call(path, dict({"request_id": str(uuid.uuid4()), "db": "test-generation"},
                                                      **body()))
                self.assertEqual(status, 200, answer)
        status, answer = self.call("/ui/owner/devices", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                         "device": "iphone", "delete": True, "base_sha256": base()},
                                   headers=others["the owner MCP"])
        self.assertEqual(status, 200, answer)                                       # a tool may take a device out
        self.assertEqual(json.loads(self.git("show", "origin/main:team.json"))["owner_devices"],
                         {"ipad": {"label": "iPad", "address": "100.64.0.9"}})

    def test_validate_team_takes_a_device_and_refuses_a_bad_one(self):
        team = {"addresses": {"owner": MAC, "hub": "127.0.0.2"}, "hub": {"machine": "hub"},
                "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []}},
                "owner_devices": {"iphone": {"label": "iPhone", "address": PHONE}}}
        hub.validate_team(team)                                                     # a device is accepted
        for devices, why in (
                ({"iphone": {"label": "iPhone"}}, "a device without an address"),
                ({"iphone": {"label": "iPhone", "address": "not-an-address"}}, "an address that is not one"),
                ({"iphone": {"label": "iPhone", "address": MAC}}, "the address of a machine"),
                ({"iphone": {"label": "", "address": PHONE}}, "an empty label"),
                ({"iphone": {"label": "x\ny", "address": PHONE}}, "a label on two lines"),
                ({"IPHONE": {"label": "iPhone", "address": PHONE}}, "a name that is not a device name"),
                ({"iphone": {"label": "iPhone", "address": PHONE, "push": True}}, "an unknown field"),
                ({"iphone": {"label": "iPhone", "address": PHONE},
                  "ipad": {"label": "iPad", "address": PHONE}}, "two devices with one address"),
                ({f"d{n}": {"label": f"D{n}", "address": f"127.0.1.{n}"} for n in range(5)}, "more than four devices")):
            with self.subTest(why=why):
                with self.assertRaises(ValueError):
                    hub.validate_team(dict(team, owner_devices=devices))

    def test_no_agent_may_sit_on_a_device_address(self):
        team = {"addresses": {"owner": MAC, "hub": "127.0.0.2", "box": PHONE}, "hub": {"machine": "hub"},
                "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                           "worker": {"role": "worker", "runtime": "codex", "machine": "box", "can": []}},
                "owner_devices": {"iphone": {"label": "iPhone", "address": PHONE}}}
        with self.assertRaises(ValueError):
            hub.validate_team(team)

    # ---- the owner's Mac keeps its rule
    def test_the_owner_mac_reads_without_a_token_and_is_refused_with_one(self):
        self.assertEqual(self.call("/ui/mobile")[0], 200)
        status, body = self.call("/ui/mobile", token="whatever")
        self.assertEqual((status, body["auth"]), (403, "key_not_expected"))

    # ---- enrollment
    def test_a_device_without_a_key_cannot_read_and_enrolls_with_one_code(self):
        status, body = self.call("/ui/mobile", source=PHONE)
        self.assertEqual((status, body["auth"]), (403, "device_not_enrolled"))
        key = self.enrolled()
        self.assertEqual(self.call("/ui/mobile", source=PHONE, token=key)[0], 200)
        self.assertEqual(hub.q1("SELECT sha256 FROM owner_devices WHERE device='iphone'")["sha256"],
                         hub.hashlib.sha256(key.encode()).hexdigest())

    def test_a_phone_sends_words_about_a_key_request_and_no_note(self):
        """Owner API 1.252 (Needs clarification from the iPhone): an enrolled phone's key sends `clarify` for a request
        for a key or a login, the hub closes the item with those words, and the receipt has each field that the phone
        reads of the receipt of an answer, also when the same request comes again. The phone saves no secret, so
        `note` from it is refused. A hub that refused a phone's words, or a receipt with a field missing, leaves the
        phone's saved request with no way out. Each answer keeps the hand that sent it (request_hand), which the agent
        reads: a tool's label counts before the device (the equal-Macs design of 22 November 2026, piece E3), so the
        owner tools on an enrolled device, as on a second main Mac, never write the owner's own words, and neither does
        a program that has the device's key (piece E3b): only the label of one of the owner's apps is the device's
        hand."""
        key = self.enrolled()
        spec = {"kind": "login", "site": "https://shop.example/login", "give": {}}
        nid = hub.ins("INSERT INTO needs(title,why,todo,raised,by,kind,secret) VALUES(?,?,?,?,?,?,?)",
                      ("Enter a login for shop.example", "The orders.", hub.SECRET_TODO, hub.now(), "manager", "secret",
                       json.dumps(spec)))
        self.assertIn("secret_clarify_phone", self.call("/ui/mobile", source=PHONE, token=key)[1]["ui_features"])
        body = {"request_id": str(uuid.uuid4()), "db": "test-generation"}
        path = f"/ui/needs/{nid}/secret"
        status, refused = self.call(path, dict(body, login="bws://11111111-2222-4333-8444-555555555555", note="A note"),
                                    source=PHONE, token=key)
        self.assertEqual(status, 400, refused)
        status, receipt = self.call(path, dict(body, clarify="Which account?"), source=PHONE, token=key)
        self.assertEqual(status, 200, receipt)
        self.assertEqual({k: type(receipt.get(k)) for k in ("ok", "request_id", "client", "event_id", "created", "replayed")},
                         {"ok": bool, "request_id": str, "client": str, "event_id": int, "created": float, "replayed": bool})
        self.assertEqual(hub.q1("SELECT answer FROM needs WHERE id=?", (nid,))["answer"], "Which account?")
        # Fable's second check of 20 November 2026: the phone's own answer is its hand, also with the label of another
        # app of the owner's (here the Mac app's), and the agent reads the owner's words with no mark of a program
        self.assertEqual(hub.q1("SELECT hand FROM ui_requests WHERE request_id=?", (body["request_id"],))["hand"],
                         "device")
        self.assertTrue(hub.q1("SELECT text FROM events WHERE id=?", (receipt["event_id"],))["text"].startswith(
            f"[owner] Answer to Needs-you N-{nid} "))
        again = self.call(path, dict(body, clarify="Which account?"), source=PHONE, token=key)[1]
        self.assertEqual((again["replayed"], again["created"], again["event_id"]), (True, receipt["created"], receipt["event_id"]))
        # The hand of each sender, and what the agent reads (Fable's third check of 20 November 2026 for the owner's
        # computer; pieces E3 and E3b for a device): a tool's label or a session is an AI session's, on a device too,
        # and its words are not the owner's; any other label is a program's, on a device too; each app of the owner's
        # writes the owner's words from its own place, and the iPhone app's label is no app of the owner's computer.
        hub.TEAM["owner_devices"]["pc"] = {"label": "PC", "address": OTHER}
        status, made = self.code("pc")
        self.assertEqual(status, 200, made)
        status, got = self.call("/ui/owner/enroll", {"code": made["code"], "kind": "windows"}, source=OTHER)
        self.assertEqual(status, 200, got)
        pc = got["key"]
        cli, mcp = {"X-Fleet-Client": "founderizer-cli/1/test"}, {"X-Fleet-Client": "founderizer-mcp/1/test"}
        ios, curl = {"X-Fleet-Client": "founderizer-ios/1/test"}, {"X-Fleet-Client": "curl/8.7.1"}
        session = {"X-Fleet-Session": "claude-code/1"}
        for n, (who, source, token, headers, hand, mark) in enumerate((
                ("the phone's app", PHONE, key, ios, "device", ""),
                ("the CLI on the phone", PHONE, key, cli, "tool", " via ai-session"),
                ("a session on the phone", PHONE, key, session, "tool", " via ai-session"),
                ("a program on the phone", PHONE, key, curl, "other", " via program"),
                ("a label that only starts like an app's, on the phone", PHONE, key,
                 {"X-Fleet-Client": "founderizer-proof-a-reference/1"}, "other", " via program"),
                ("a label that holds an app's label inside it, on the phone", PHONE, key,
                 {"X-Fleet-Client": "proof-founderizer-ios/1"}, "other", " via program"),
                ("the PC's app", OTHER, pc, {"X-Fleet-Client": "founderizer-windows/1/test"}, "device", ""),
                ("the MCP server on the PC", OTHER, pc, mcp, "tool", " via ai-session"),
                ("a program on the PC", OTHER, pc, curl, "other", " via program"),
                ("the Mac app", MAC, None, {}, "app", ""),
                ("the CLI on the owner's computer", MAC, None, cli, "tool", " via ai-session"),
                ("a session on the owner's computer", MAC, None, session, "tool", " via ai-session"),
                ("a program on the owner's computer", MAC, None, curl, "other", " via program"),
                ("the iPhone app's label on the owner's computer", MAC, None, ios, "other", " via program"))):
            with self.subTest(who=who):
                need = hub.ins("INSERT INTO needs(title,why,todo,raised,by,kind,secret) VALUES(?,?,?,?,?,?,?)",
                               (f"Enter a login for site{n}.example", "The tickets.", hub.SECRET_TODO, hub.now(),
                                "manager", "secret", json.dumps(spec)))
                request_id = str(uuid.uuid4())
                status, told = self.call(f"/ui/needs/{need}/secret", {"request_id": request_id, "db": "test-generation",
                                                                    "clarify": "The support one."},
                                         source=source, token=token, headers=headers)
                self.assertEqual(status, 200, told)
                self.assertEqual(hub.q1("SELECT hand FROM ui_requests WHERE request_id=?", (request_id,))["hand"],
                                 hand)
                said = hub.q1("SELECT text FROM events WHERE id=?", (told["event_id"],))["text"]
                self.assertTrue(said.startswith(f"[owner{mark}] Answer to Needs-you N-{need} "), said)
                self.assertEqual("An AI session or a program wrote the words before this line for the owner" in said,
                                 bool(mark), said)
        # the route refuses an answer with no label, from a device or the owner's computer, and the item stays open
        required = {"error": "X-Fleet-Client is required (at most 128 characters)"}
        for source, token in ((PHONE, key), (MAC, None)):
            need = hub.ins("INSERT INTO needs(title,why,todo,raised,by,kind,secret) VALUES(?,?,?,?,?,?,?)",
                           ("Enter a login for none.example", "The tickets.", hub.SECRET_TODO, hub.now(), "manager",
                            "secret", json.dumps(spec)))
            status, refused = self.call(f"/ui/needs/{need}/secret", {"request_id": str(uuid.uuid4()),
                                                                   "db": "test-generation", "clarify": "Which one?"},
                                        source=source, token=token, headers={"X-Fleet-Client": ""})
            self.assertEqual((status, refused), (400, required))
            self.assertIsNone(hub.q1("SELECT answer FROM needs WHERE id=?", (need,))["answer"])

    def test_a_code_works_once_and_only_from_its_device(self):
        status, made = self.code()
        self.assertEqual(status, 200)
        self.assertEqual(self.enroll(made["code"])[0], 200)
        status, again = self.enroll(made["code"])                       # the same code a second time
        self.assertEqual((status, again["error"]), (403, "that code is not valid"))

    def test_only_a_device_address_may_enroll(self):
        status, made = self.code()
        status, body = self.enroll(made["code"], source=OTHER)          # an address that is not a device
        self.assertEqual(status, 403)
        self.assertIn("isn't registered as an owner's device", body["error"])
        self.assertIsNone(hub.q1("SELECT 1 FROM owner_devices"))

    def test_a_browser_origin_never_enrolls(self):
        status, made = self.code()
        # an Origin of another site is refused before any route, as on every write (devops task 1.1)
        status, body = self.call("/ui/owner/enroll", {"code": made["code"]}, source=PHONE,
                                 headers={"Origin": "http://localhost"})
        self.assertEqual((status, body["error"]), (403, "foreign origin"))
        # and the hub's own Origin still meets the route's own rule: no browser enrolls
        status, body = self.call("/ui/owner/enroll", {"code": made["code"]}, source=PHONE,
                                 headers={"Origin": self.base})
        self.assertEqual((status, body["error"]), (403, "Open Founderizer to do this. This action isn’t available in a web browser."))

    def test_five_wrong_codes_stop_the_device_for_an_hour(self):
        """Five wrong codes from one device in an hour, then 429 before the hub reads a code: also the code of Add
        device, which a device may bring now (F7 A2 of the owner's feedback of 22 November 2026, safety claim 5: a wrong
        code counts as before). A new code ends the wait, as UI-API.md and the apps say ("Wait an hour, or make a new
        code"): the row's New code and Add device's code each clear the count (F7 A3). Before, the device waited the
        hour after a new code too. The wrong codes come at one moment, eight of them: the count, the code and the record
        of a try are one step. Before, each read the count under a take of the lock of its own and wrote its try after
        the transaction, so all eight met a count of less than five, and the code of Add device had eight tries."""
        for new in (self.code, self.new_code):
            with self.subTest(new=new.__name__):
                made = self.code()[1]["code"]
                added = self.new_code()[1]["code"]                      # Add device's code is open too
                self.assertEqual(self.burst("AAAA-BBBB"), [403] * 5 + [429] * 3)
                for code in ("AAAA-BBBB", made, added):                 # stopped before the hub reads the code
                    status, body = self.enroll(code)
                    self.assertEqual(status, 429, body)
                self.assertEqual(hub.q1("SELECT COUNT(*) n FROM owner_device_tries WHERE device='iphone'")["n"], 5)
                self.assertEqual(hub.q1("SELECT COUNT(*) n FROM owner_device_tries")["n"], 5)
                status, again = new()
                self.assertEqual(status, 200, again)
                status, got = self.enroll(again["code"])
                self.assertEqual((status, got.get("device")), (200, "iphone"), got)

    def test_the_hub_keeps_no_code_and_no_key(self):
        status, made = self.code()
        key = self.enroll(made["code"])[1]["key"]
        kept = hub.q1("SELECT result FROM ui_controls WHERE route='owner/devices/iphone/code'")["result"]
        self.assertIsNone(json.loads(kept)["code"])                     # a repeat of the command gives no code
        rows = json.dumps([dict(r) for r in hub.q("SELECT * FROM owner_device_codes")])
        self.assertNotIn(made["code"].replace("-", ""), rows)
        self.assertNotIn(key, rows)
        log = json.dumps([dict(r) for r in hub.q("SELECT * FROM log")])
        for secret in (key, made["code"], made["code"].replace("-", "")):
            self.assertNotIn(secret, log)
        self.assertNotIn(key, json.dumps(self.call("/ui/owner/devices")[1]))

    def test_a_new_key_replaces_the_old_one(self):
        first = self.enrolled()
        second = self.enrolled()
        self.assertNotEqual(first, second)
        self.assertEqual(self.call("/ui/mobile", source=PHONE, token=first)[1]["auth"], "device_key_mismatch")
        self.assertEqual(self.call("/ui/mobile", source=PHONE, token=second)[0], 200)

    # ---- the key rules of a device
    def test_a_device_needs_its_own_key_on_every_read(self):
        key = self.enrolled()
        for token, auth in ((None, "device_key_required"), ("", "device_key_mismatch"),
                            ("another-key", "device_key_mismatch")):
            with self.subTest(auth=auth):
                status, body = self.call("/ui/mobile", source=PHONE, token=token)
                self.assertEqual((status, body["auth"]), (403, auth))
        headers = {"Authorization": "Basic " + key}                     # a header that is not a bearer token
        self.assertEqual(self.call("/ui/mobile", source=PHONE, headers=headers)[1]["auth"], "device_key_mismatch")

    def test_a_refused_request_shows_that_the_phone_reached_the_hub(self):
        self.assertEqual(self.call("/ui/mobile", source=PHONE)[1]["auth"], "device_not_enrolled")
        row = self.call("/ui/owner/devices")[1]["devices"][0]
        self.assertIsNone(row["last_seen"])                             # it read nothing: it has no key
        self.assertEqual(row["last_answer"], "device_not_enrolled")     # but the hub heard it
        self.assertGreater(row["last_contact"], 0)
        key = self.enrolled()
        self.assertEqual(self.call("/ui/mobile", source=PHONE, token=key)[0], 200)
        row = self.call("/ui/owner/devices")[1]["devices"][0]
        self.assertGreater(row["last_seen"], 0)                         # now it read
        self.assertIsNone(row["last_answer"])                           # and the hub refused nothing
        self.assertEqual(self.call("/ui/mobile", source=PHONE, token="wrong")[1]["auth"], "device_key_mismatch")
        self.assertEqual(self.call("/ui/owner/devices")[1]["devices"][0]["last_answer"], "device_key_mismatch")

    def test_a_device_that_never_arrives_has_no_contact(self):
        self.enrolled()
        row = self.call("/ui/owner/devices")[1]["devices"][0]
        self.assertIsNone(row["last_contact"])                          # enrollment is not a device request
        self.assertIsNone(row["last_seen"])

    def test_the_owner_removes_a_device_and_it_is_refused_at_once(self):
        key = self.enrolled()
        self.assertEqual(self.call("/ui/mobile", source=PHONE, token=key)[0], 200)
        hub.q("DELETE FROM owner_devices WHERE device='iphone'")        # what save_owner_device does on a removal
        self.assertEqual(self.call("/ui/mobile", source=PHONE, token=key)[1]["auth"], "device_not_enrolled")
        hub.TEAM["owner_devices"] = {}                                  # and the device leaves team.json
        status, body = self.call("/ui/mobile", source=PHONE, token=key)
        self.assertEqual(status, 403)
        self.assertIn("isn't the computer assigned to owner", body["error"])      # not a device and not the Mac

    def test_a_device_reads_its_own_routes_only(self):
        key = self.enrolled()
        for path in ("/ui/mobile", "/ui/mobile/chat/manager", "/ui/state", "/ui/owner/devices"):
            with self.subTest(path=path):
                self.assertEqual(self.call(path, source=PHONE, token=key)[0], 200)
        for path in ("/ui/team", "/ui/machines", "/ui/capacity", "/ui/secrets/salts", "/ui/secrets/same", "/ui/people"):
            with self.subTest(path=path):
                status, body = self.call(path, source=PHONE, token=key)
                self.assertEqual((status, body["auth"]), (403, "device_not_allowed"))

    def test_a_device_writes_a_message_but_never_the_team(self):
        key = self.enrolled()
        status, receipt = self.call("/ui/messages", self.command(text="A goal from the phone"), source=PHONE, token=key)
        self.assertEqual(status, 200, receipt)
        self.assertEqual(hub.q1("SELECT client FROM ui_requests WHERE request_id=?",
                                (receipt["request_id"],))["client"], "founderizer-swift/1/test")
        for path in ("/ui/owner/devices", "/ui/team/google", "/ui/knowledge"):
            with self.subTest(path=path):
                status, body = self.call(path, {"request_id": str(uuid.uuid4()), "db": "test-generation"},
                                         source=PHONE, token=key)
                self.assertEqual(status, 403, body)

    def test_a_device_sends_a_file_and_reads_the_same_bytes_from_its_chat(self):
        """The phone's client sends a file before its message and reads it from the chat (MobileClient.upload and
        .attachment). A device reads only a file that a message carries: an upload alone is in none of its reads."""
        key = self.enrolled()
        status, sent = self.upload(token=key)
        self.assertEqual(status, 200, sent)
        self.assertEqual((sent["size"], sent["sha256"]), (len(PNG), hashlib.sha256(PNG).hexdigest()))
        path = f"/ui/attachments/{sent['id']}?db=test-generation"
        self.assertEqual(self.raw(path, source=PHONE, token=key)[0], 404)       # no message carries it yet
        self.assertEqual(self.raw(path)[2], PNG)                                # the owner's Mac reads it as before
        status, receipt = self.call("/ui/messages", self.command(text="", attachments=[sent["id"]]), source=PHONE,
                                    token=key)
        self.assertEqual(status, 200, receipt)
        status, chat = self.call("/ui/mobile/chat/manager", source=PHONE, token=key)
        self.assertEqual(status, 200, chat)
        self.assertEqual([[f["id"] for f in i["attachments"]] for i in chat["items"]], [[sent["id"]]])
        status, headers, data = self.raw(path, source=PHONE, token=key)
        self.assertEqual((status, data), (200, PNG))
        self.assertEqual(headers["X-Fleet-SHA256"], sent["sha256"])
        self.assertEqual(self.raw(f"/ui/attachments/{sent['id'] + 1}?db=test-generation", source=PHONE,
                                  token=key)[0], 404)

    def test_a_device_reads_a_file_that_an_agents_report_carries(self):
        """CHAT-APPS.md 20: a file that the manager sent with its words is in the chat that the phone reads, so the phone
        reads it as a file of the owner's own message. A file that no report carries yet is in none of its reads."""
        key = self.enrolled()
        text, error = hub.call_tool("manager", "attach_file", {"name": "Report.pdf"}, None)
        self.assertFalse(error, text)
        token = re.search(r'/attachment/file/([A-Za-z0-9_-]+)"', text).group(1)
        req = urllib.request.Request(self.base + f"/attachment/file/{token}", data=b"%PDF-1.4\nreport", method="POST",
                                     headers={"X-Test-Source": "127.0.0.2"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=PATIENCE) as r:
            aid = int(re.match(r"A-(\d+) ", r.read().decode()).group(1))
        path = f"/ui/attachments/{aid}?db=test-generation"
        self.assertEqual(self.raw(path, source=PHONE, token=key)[0], 404)
        text, error = hub.call_tool("manager", "message_owner", {"news": "answer",
                                                                 "request_id": str(uuid.uuid4()), "text": "The report.",
                                                                 "files": [f"A-{aid}"]}, None)
        self.assertFalse(error, text)
        status, chat = self.call("/ui/mobile/chat/manager", source=PHONE, token=key)
        self.assertEqual(status, 200, chat)
        report = [i for i in chat["items"] if i["kind"] == "report"][-1]
        self.assertEqual(([f["id"] for f in report["attachments"]], report["attachments"][0]["name"]), ([aid], "Report.pdf"))
        status, headers, data = self.raw(path, source=PHONE, token=key)
        self.assertEqual((status, data), (200, b"%PDF-1.4\nreport"))

    def test_a_device_never_keeps_a_file_and_its_key_is_checked_on_each_file_route(self):
        key = self.enrolled()
        status, sent = self.upload(token=key)
        self.assertEqual(status, 200, sent)
        self.assertEqual(self.call("/ui/messages", self.command(attachments=[sent["id"]]), source=PHONE,
                                   token=key)[0], 200)
        keep = f"/ui/attachments/{sent['id']}/keep"
        mark = lambda: {"request_id": str(uuid.uuid4()), "db": "test-generation", "keep": True}
        status, body = self.call(keep, mark(), source=PHONE, token=key)
        self.assertEqual((status, body["auth"]), (403, "device_not_allowed"))   # it writes the owner's knowledge
        self.assertIsNone(hub.q1("SELECT kept FROM attachments WHERE id=?", (sent["id"],))["kept"])
        status, body = self.call(keep, mark())                                  # the route is there, on the Mac
        self.assertEqual(status, 200, body)
        files = hub.q1("SELECT COUNT(*) AS n FROM attachments")["n"]
        for token, auth in ((None, "device_key_required"), ("wrong-key", "device_key_mismatch")):
            with self.subTest(auth=auth):
                status, body = self.upload(token=token)
                self.assertEqual((status, body["auth"]), (403, auth))
                status, _, data = self.raw(f"/ui/attachments/{sent['id']}?db=test-generation", source=PHONE,
                                           token=token)
                self.assertEqual((status, json.loads(data)["auth"]), (403, auth))
        self.assertEqual(hub.q1("SELECT COUNT(*) AS n FROM attachments")["n"], files)  # no file came in
        self.assertEqual([hub.device_may(path, method) for method, path in (
            ("POST", "/ui/attachments"), ("GET", "/ui/attachments/3"), ("POST", "/ui/attachments/3/keep"),
            ("GET", "/ui/attachments"), ("POST", "/ui/attachments/3"), ("GET", "/ui/attachments/3/keep"))],
            [True, True, False, False, False, False])

    def test_a_message_from_the_phone_says_via_iphone_and_names_no_device(self):
        """T3 Code idea 5: the agent reads that a message came from the phone, as the class only. The Mac's message
        and an answer to a Needs-you item keep their words, and a client label alone gives no mark."""
        hub.TEAM["owner_devices"] = {"iphone-2": {"label": "iPhone 2", "address": PHONE}}
        hub.TEAM["addresses"]["dev-host"] = "127.0.0.9"
        hub.TEAM["agents"]["dev-lead"] = {"role": "worker", "runtime": "claude", "machine": "dev-host", "can": []}
        key = self.enrolled("iphone-2")
        text = lambda receipt: hub.q1("SELECT text FROM events WHERE id=?", (receipt["event_id"],))["text"]
        status, boss = self.call("/ui/messages", self.command(text="A goal from the phone"), source=PHONE, token=key)
        self.assertEqual(status, 200, boss)
        self.assertEqual(text(boss), "[owner via iPhone] A goal from the phone")
        body = self.command(recipient="dev-lead", text="Look at the build")
        status, worker = self.call("/ui/messages", body, source=PHONE, token=key)
        self.assertEqual(status, 200, worker)
        self.assertEqual(text(worker), f"[owner chat request_id={body['request_id']} via=iPhone] Look at the build")
        edit = self.command(recipient="dev-lead", text="Look at the tests", replaces_request_id=body["request_id"])
        status, edited = self.call("/ui/messages", edit, source=PHONE, token=key)
        self.assertTrue(edited["edited"], edited)
        self.assertEqual(text(worker), f"[owner chat request_id={body['request_id']} via=iPhone] Look at the tests")
        for said in (text(boss), text(worker)):
            self.assertNotIn("iPhone 2", said)
            self.assertNotIn("iphone-2", said)
            self.assertNotIn("founderizer-swift/1/test", said)
        status, mac = self.call("/ui/messages", self.command(text="From the Mac"))
        self.assertEqual(status, 200, mac)
        self.assertEqual(text(mac), "[owner] From the Mac")
        # the phone's label from the Mac's address gives no phone's mark: it is a program's claim (UI-API.md 1.291)
        status, claimed = self.call("/ui/messages", self.command(text="Claimed"),
                                    headers={"X-Fleet-Client": "founderizer-ios/1/00000000-0000-4000-8000-000000000000"})
        self.assertEqual(status, 200, claimed)
        self.assertEqual(text(claimed), "[owner via program] Claimed")
        nid = self.need()
        status, answer = self.call(f"/ui/needs/{nid}", {"request_id": str(uuid.uuid4()), "db": "test-generation", "answer": "Yes"}, source=PHONE, token=key)
        self.assertEqual(status, 200, answer)
        self.assertTrue(text(answer).startswith(f"[owner] Answer to Needs-you N-{nid} "), text(answer))

    def test_spoken_words_say_so_in_their_header_and_a_press_does_not(self):
        """Owner feature voice_notes: the phone makes the words of a voice note itself, and a word can be heard wrong.
        So the header of spoken words tells their reader to ask when a name or a number does not fit, in each form of
        it. An edit or a correction with no `spoken` (an older app) keeps the note, and one with `spoken: false` loses
        it: the bug would be words that he typed read as dictated, or dictated words that lose their note. `spoken` is
        the app's claim: it must be a boolean, no app reads it back, and an AI session's has no force, since its
        header says who wrote the words. An answer by a press holds no words of his."""
        said = "spoken: dictated, so a word can be wrong; ask when a name or a number does not fit"
        hub.TEAM["addresses"]["dev-host"] = "127.0.0.9"
        hub.TEAM["agents"]["dev-lead"] = {"role": "worker", "runtime": "claude", "machine": "dev-host", "can": []}
        key = self.enrolled()
        text = lambda receipt: hub.q1("SELECT text FROM events WHERE id=?", (receipt["event_id"],))["text"]
        voice = lambda receipt: hub.q1("SELECT voice FROM ui_requests WHERE request_id=?",
                                       (receipt["message_request_id"],))["voice"]
        status, boss = self.call("/ui/messages", self.command(text="Call Ana Ruiz at nine", spoken=True), source=PHONE,
                                 token=key)
        self.assertEqual(status, 200, boss)
        self.assertEqual((text(boss), voice(boss)), (f"[owner via iPhone, {said}] Call Ana Ruiz at nine", "spoken"))
        body = self.command(recipient="dev-lead", text="Look at the build", spoken=True)
        status, worker = self.call("/ui/messages", body, source=PHONE, token=key)
        self.assertEqual(status, 200, worker)
        self.assertEqual(text(worker),
                         f"[owner chat request_id={body['request_id']} via=iPhone {said}] Look at the build")
        # an edit in place with no `spoken` (an older app) keeps the voice of the words that it changes
        edit = self.command(recipient="dev-lead", text="Look at the tests", replaces_request_id=body["request_id"])
        status, edited = self.call("/ui/messages", edit, source=PHONE, token=key)
        self.assertTrue(edited["edited"], edited)
        self.assertEqual(text(worker),
                         f"[owner chat request_id={body['request_id']} via=iPhone {said}] Look at the tests")
        # an edit in place that he typed (`spoken: false`) loses the note, in the header and in the row
        row_voice = lambda: hub.q1("SELECT voice FROM ui_requests WHERE request_id=?", (body["request_id"],))["voice"]
        typed_edit = self.command(recipient="dev-lead", text="Look at the logs", replaces_request_id=body["request_id"],
                                  spoken=False)
        status, retyped_edit = self.call("/ui/messages", typed_edit, source=PHONE, token=key)
        self.assertTrue(retyped_edit["edited"], retyped_edit)
        self.assertEqual((text(worker), row_voice()),
                         (f"[owner chat request_id={body['request_id']} via=iPhone] Look at the logs", None))
        # and an edit that he spoke brings it back
        spoken_edit = self.command(recipient="dev-lead", text="Look at the tests",
                                   replaces_request_id=body["request_id"], spoken=True)
        status, respoken = self.call("/ui/messages", spoken_edit, source=PHONE, token=key)
        self.assertTrue(respoken["edited"], respoken)
        self.assertEqual((text(worker), row_voice()),
                         (f"[owner chat request_id={body['request_id']} via=iPhone {said}] Look at the tests", "spoken"))
        # so does a correction after the agent read it
        hub.q("UPDATE events SET read_at=? WHERE id=?", (hub.now(), worker["event_id"]))
        fix = self.command(recipient="dev-lead", text="Look at the tests too", replaces_request_id=body["request_id"])
        status, fixed = self.call("/ui/messages", fix, source=PHONE, token=key)
        self.assertFalse(fixed["edited"], fixed)
        self.assertTrue(text(fixed).startswith(f"[owner chat request_id={fix['request_id']} via=iPhone {said}] Look "
                                               f"at the tests too\n[Correction to request "), text(fixed))
        self.assertEqual(voice(fixed), "spoken")
        # a correction that he typed (`spoken: false`) has no note
        typed_fix = self.command(recipient="dev-lead", text="Look at the docs", replaces_request_id=body["request_id"],
                                 spoken=False)
        status, retyped = self.call("/ui/messages", typed_fix, source=PHONE, token=key)
        self.assertEqual(status, 200, retyped)
        self.assertTrue(text(retyped).startswith(f"[owner chat request_id={typed_fix['request_id']} via=iPhone] "
                                                 f"Look at the docs\n[Correction to request "), text(retyped))
        self.assertIsNone(voice(retyped))
        # an AI session's spoken is no claim of his: its header already says who wrote the words
        status, session = self.call("/ui/messages", self.command(text="From a session", spoken=True),
                                    headers={"X-Fleet-Client": "founderizer-cli/1/test"})
        self.assertEqual((status, text(session), voice(session)), (200, "[owner via ai-session] From a session", None))
        # the Mac's own message has no device mark; false and no field are typed words; another value is no boolean
        status, mac = self.call("/ui/messages", self.command(text="From the Mac", spoken=True))
        self.assertEqual((status, text(mac)), (200, f"[owner, {said}] From the Mac"), mac)
        status, typed = self.call("/ui/messages", self.command(text="Typed", spoken=False))
        self.assertEqual((status, text(typed), voice(typed)), (200, "[owner] Typed", None), typed)
        for value in ("true", 1, 0, []):
            status, refused = self.call("/ui/messages", self.command(text="Odd", spoken=value))
            self.assertEqual((status, refused.get("error")),
                             (400, "spoken is true or false: whether the owner spoke the words"), value)
        # an answer in words gets the note; a press of an option gets none, whatever the app says
        nid = self.need()
        status, answer = self.call(f"/ui/needs/{nid}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                        "answer": "Blue", "spoken": True}, source=PHONE, token=key)
        self.assertEqual(status, 200, answer)
        self.assertTrue(text(answer).startswith(f"[owner, {said}] Answer to Needs-you N-{nid} (Choose label): Blue"),
                        text(answer))
        self.assertEqual(voice(answer), "spoken")
        pressed = hub.ins("INSERT INTO needs(title,why,todo,raised,by,options) VALUES(?,?,?,?,?,?)",
                          ("Choose a colour", "w", "t", hub.now(), "manager", json.dumps(["Blue", "Green"])))
        status, answer = self.call(f"/ui/needs/{pressed}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                            "choice": 1, "spoken": True}, source=PHONE, token=key)
        self.assertEqual(status, 200, answer)
        self.assertTrue(text(answer).startswith(f"[owner] Answer to Needs-you N-{pressed} (Choose a colour): Green"),
                        text(answer))
        self.assertEqual(voice(answer), None)
        status, state = self.call("/ui/state")
        self.assertEqual(status, 200)
        self.assertIn("voice_notes", state["ui_features"])
        self.assertFalse([m for m in state["messages"] if "voice" in m])

    def test_words_of_a_live_talk_ask_their_reader_for_a_reply_that_reads_well_aloud(self):
        """Owner feature voice_talk: in a live talk the phone reads the agent's reply aloud, so the header of the words
        (`spoken` with `talk`) asks their reader to start with short sentences and no table, in each form of it. The
        bugs: the note in one form alone, so that a worker answers with a table; an edit or a correction with no field
        (an older app) that loses the note, one that he typed or only dictated that keeps it, or one in the talk that
        does not get it; typed words with it (`talk` alone); the note on the words of an AI session or a program, or on
        an answer to an item; and an app that draws the mark or cannot find the feature."""
        dictated = "dictated, so a word can be wrong; ask when a name or a number does not fit"
        notes = {"spoken": f" spoken: {dictated}", None: "",
                 "talk": f" spoken in a live talk: {dictated}; your reply is read aloud: start with one to three short "
                         f"sentences that sound natural, with no table or list, and put a link or code that they need "
                         f"after them"}
        hub.TEAM["addresses"]["dev-host"] = "127.0.0.9"
        hub.TEAM["agents"]["dev-lead"] = {"role": "worker", "runtime": "claude", "machine": "dev-host", "can": []}
        key = self.enrolled()
        phone = dict(source=PHONE, token=key)
        text = lambda receipt: hub.q1("SELECT text FROM events WHERE id=?", (receipt["event_id"],))["text"]
        voice = lambda receipt: hub.q1("SELECT voice FROM ui_requests WHERE request_id=?",
                                       (receipt["message_request_id"],))["voice"]
        for route, via in ((phone, " via iPhone,"), ({}, ",")):         # the manager's, from the phone and from the Mac
            status, boss = self.call("/ui/messages", self.command(text="What is new?", spoken=True, talk=True), **route)
            self.assertEqual(status, 200, boss)
            self.assertEqual((text(boss), voice(boss)), (f"[owner{via}{notes['talk']}] What is new?", "talk"))
        for read in (False, True):      # a worker's: edits in place, then corrections of a message that it read
            said = self.command(recipient="dev-lead", text="Look at the build", spoken=True, talk=True)
            status, first = self.call("/ui/messages", said, **phone)
            self.assertEqual(status, 200, first)
            self.assertEqual(text(first), f"[owner chat request_id={said['request_id']} via=iPhone{notes['talk']}] "
                                          f"Look at the build")
            if read:
                hub.q("UPDATE events SET read_at=? WHERE id=?", (hub.now(), first["event_id"]))
            for fields, now in (({}, "talk"), ({"spoken": True}, "spoken"), ({"spoken": True, "talk": True}, "talk"),
                                ({"spoken": True, "talk": False}, "spoken"), ({"spoken": True, "talk": True}, "talk"),
                                ({"spoken": False}, None)):
                status, changed = self.call("/ui/messages", self.command(
                    recipient="dev-lead", text="Look at the tests", replaces_request_id=said["request_id"], **fields),
                    **phone)
                self.assertEqual((status, changed.get("edited")), (200, not read), changed)
                self.assertEqual(text(changed).split("\n")[0],
                                 f"[owner chat request_id={changed['message_request_id']} via=iPhone{notes[now]}] Look "
                                 f"at the tests", fields)
                self.assertEqual(voice(changed), now, fields)
        # the words of an AI session or of a program have their own mark, and no claim of his
        for label, via in (("founderizer-cli/1/test", "ai-session"), ("curl/8", "program")):
            status, other = self.call("/ui/messages", self.command(text="Not his", spoken=True, talk=True),
                                      headers={"X-Fleet-Client": label})
            self.assertEqual((status, text(other), voice(other)), (200, f"[owner via {via}] Not his", None))
        # typed words are no talk, and a value that is no boolean says nothing
        for fields, why in [({"talk": True}, "talk is true only with spoken true"),
                            ({"talk": True, "spoken": False}, "talk is true only with spoken true")] + \
                [({"spoken": True, "talk": value}, "talk is true or false: whether the owner spoke the words in a live "
                                                   "talk") for value in ("true", 1, 0, [])]:
            status, refused = self.call("/ui/messages", self.command(text="Odd", **fields), **phone)
            self.assertEqual((status, refused.get("error")), (400, why), fields)
        status, typed = self.call("/ui/messages", self.command(text="Typed", talk=False), **phone)
        self.assertEqual((status, text(typed), voice(typed)), (200, "[owner via iPhone] Typed", None), typed)
        # an answer to an item is dictated words and no talk
        nid = self.need()
        status, answer = self.call(f"/ui/needs/{nid}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                        "answer": "Blue", "spoken": True, "talk": True}, **phone)
        self.assertEqual(status, 200, answer)
        self.assertTrue(text(answer).startswith(f"[owner,{notes['spoken']}] Answer to Needs-you N-{nid} "), text(answer))
        self.assertEqual(voice(answer), "spoken")
        state, page = self.call("/ui/state")[1], self.call("/ui/mobile", **phone)[1]
        for seen in (state, page):
            self.assertIn("voice_talk", seen["ui_features"])
        self.assertFalse([m for m in state["messages"] if "voice" in m])

    def test_a_card_takes_a_spoken_answer_only_when_it_is_not_about_access_a_key_a_sign_in_or_money(self):
        """Owner feature voice_notes, the voice study's section 6: a key, a sign-in, access and money never go by voice.
        So needs[].voice, which shows the phone's microphone, is false on such a card, also on a sign-in card whose
        fields the view does not give and on one whose words speak of money in Spanish, and the hub ignores spoken on
        it, nor on an answered card. The bugs: a microphone on a card that renews a key or spends money, the note on
        such an answer, and a card that names $HOME or a person "in charge" read as money."""
        key = self.enrolled()
        def card(title, why, **columns):
            names = ",".join(["title", "why", "todo", "raised", "by", *columns])
            return hub.ins(f"INSERT INTO needs({names}) VALUES({','.join('?' * (5 + len(columns)))})",
                           (title, why, "Answer here", hub.now(), "manager", *columns.values()))
        plain = card("Set the path", "Put the tools in $HOME/bin; Leo is in charge of the build.")
        signs_in = card("Sign in to Codex", "The session needs it.", sign_in_agent="manager", sign_in_runtime="codex")
        renews = card("Renew the App's key", "It ends soon.", github_key="example-org")
        swaps = card("Change the server's key", "Its key is old.", key_swap_server="studio")
        costs = card("Renew the domain", "It costs 12 EUR a year.")
        spanish = card("La factura del dominio", "Hay que pagarla hoy.")
        spends = card("¿Seguimos con los anuncios?", "Gastamos demasiado en ellos.")
        after = card("El dominio", "Cuesta 20$ al año.")
        status, page = self.call("/ui/mobile", source=PHONE, token=key)
        self.assertEqual(status, 200, page)
        self.assertEqual({n["id"]: n["voice"] for n in page["needs"]},
                         {plain: True, signs_in: False, renews: False, swaps: False, costs: False, spanish: False,
                          spends: False, after: False})
        # each kind and each column of a card about access, a key or a person, and money in the words, take no voice
        row = dict(hub.q1("SELECT * FROM needs WHERE id=?", (plain,)))
        self.assertTrue(hub.need_voice(row))
        never = [("kind " + kind, {"kind": kind}) for kind in ("secret", "takeover", "join", "question", "work")]
        never += [("column " + column, {column: value}) for column, value in
                  [("team_plan", "{}"), ("door_call", "a" * 64), ("door_host", "web-1"), ("github_app", "example-org"),
                   ("github_key", "example-org"), ("key_swap_server", "web-1"), ("add_device", 1),
                   ("sign_in_agent", "manager"), ("sign_in_runtime", "codex"), ("sign_in_server", "web-1")]]
        never += [("Give", {"give_agent": "nova", "give_level": "write", "give_repos": '["example/web"]'}),
                  ("an answered card", {"answer": "Done", "answered": hub.now()}),
                  ("the asker's words behind Details (need_question_fold)",
                   {"question_quotes": json.dumps([{"agent": "nova", "text": "It costs 12 EUR a year."}])})]
        never += [(words, {"title": words}) for words in
                  ("Twenty pounds", "Ten yen", "Doscientos pesos", "Unas libras", "By credit card", "A bank transfer",
                   "A wire transfer", "Renew it in CHF", "JPY", "MXN", "BRL", "CNY", "La cuota anual", "El cargo mensual",
                   "La tarifa nueva", "El importe", "Abonar hoy", "Aboné ayer", "Facturación de octubre",
                   "Se facturó", "Facturo hoy", "Reembolsó todo", "Que reembolsen todo", "Tarjeta de crédito",
                   "Una transferencia bancaria", "Autoriza el cargo", "Un cargo no reconocido", "Cargo en la tarjeta",
                   "La cuota del gimnasio")]
        for what, fields in never:
            self.assertFalse(hub.need_voice({**row, **fields}), what)
        for words in ("Leo está a cargo del despliegue", "Nova se hace cargo", "Run cargo test", "El peso del archivo",
                      "La cuota de la API", "comprobar"):       # ordinary words of a technical card
            self.assertTrue(hub.need_voice({**row, "title": words}), words)
        status, answer = self.call(f"/ui/needs/{costs}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                          "answer": "Yes, renew it", "spoken": True},
                                   source=PHONE, token=key)
        self.assertEqual(status, 200, answer)
        said = hub.q1("SELECT text FROM events WHERE id=?", (answer["event_id"],))["text"]
        self.assertTrue(said.startswith(f"[owner] Answer to Needs-you N-{costs} (Renew the domain): Yes, renew it"),
                        said)
        self.assertIsNone(hub.q1("SELECT voice FROM ui_requests WHERE request_id=?", (answer["request_id"],))["voice"])

    # ---- the devices page of the Mac
    def test_the_mac_sees_each_device_its_key_and_its_open_code(self):
        status, before = self.call("/ui/owner/devices")
        self.assertEqual(status, 200)
        self.assertEqual([d["device"] for d in before["devices"]], ["iphone"])
        self.assertEqual((before["devices"][0]["key"], before["devices"][0]["this_device"]), (False, False))
        self.code()
        self.enrolled()
        row = self.call("/ui/owner/devices")[1]["devices"][0]
        self.assertTrue(row["key"] and row["since"] and row["label"] == "iPhone" and row["address"] == PHONE)
        self.assertIsNone(row["code_expires"])                          # the enrollment used the open code
        self.assertNotIn("sha256", row)

    def test_a_code_for_an_unknown_device_is_refused(self):
        status, body = self.code("ipad")
        self.assertEqual((status, body["error"]), (404, "no such owner device"))

    # ---- an owner's device code never has the form of a Teams member's join code (the join wire v16, limit 11)
    def test_an_owners_device_code_with_a_members_form_is_drawn_again(self):
        """An app reads a code by its form: 8 of the 20 letters of a Teams member's code, with a right check letter,
        go to the mailbox's find, and not to the owner's enrollment. The codes are those of the vectors' group join2
        (app/vectors/agent-sharing-vectors.json). Bugs: Core's copy of the rule misses a code that the member form
        takes, so the hub gives a code that an app sends to find; or it takes a code that the form refuses (a wrong
        check letter, a swap, a vowel, a Y, a digit, 7 or 9 letters), so the hub draws again for nothing."""
        for raw in ("KTPDQXMJ", "MHRVDJZX", "BBBBBBBB", "ZZZZZZZZ", "GSNVHCTK", "HCTKGSNV", "HGRQJPKD", "FLBDZFFS",
                    "HVWJCTTH"):
            self.assertTrue(hub.member_form(raw), raw)
        for raw in ("KTPDQXMR", "TKPDQXMJ", "KTPDQNMJ", "KTPAQXMJ", "KTPDQXMY", "KTPDQXM1", "KTPDQXM", "KTPDQXMJB",
                    "QXMJKTPD"):
            self.assertFalse(hub.member_form(raw), raw)
        draws = self.symbol_source("KTPDQXMJ" "MHRVDJZX" "KTPDQXMR")   # two member codes, then a code that is not
        self.assertEqual(hub.owner_device_raw(draws), "KTPDQXMR")

    def symbol_source(self, symbols):
        """A source of symbols for hub.owner_device_raw: the symbols of `symbols`, in order. It fails the test when the
        hub draws from another alphabet than LINK_ALPHABET (an owner's device code from MEMBER_LETTERS is always a
        code of 8 member letters)."""
        symbols = iter(symbols)

        def choice(alphabet):
            self.assertEqual(alphabet, hub.LINK_ALPHABET)
            return next(symbols)
        return choice

    def test_both_routes_draw_an_owners_device_code_again_on_a_hub_with_no_teams_part(self):
        """Core cannot call a Teams file, and the redraw must hold on a fleet with no Teams: no part is loaded, and an
        import of teams_links fails. Bugs: the redraw stands behind the Teams part (teams_part, an import of
        teams_links), so such a fleet gives an owner's device code of a member's form; or one of the two routes
        draws its code with no redraw; or the hub keeps the SHA-256 of a code that it did not give."""
        real = hub.owner_device_raw
        with patch.dict(hub.TEAMS_CODE, clear=True), patch.dict(hub.TEAMS_PARTS, clear=True), \
                patch.dict(sys.modules, {"teams_links": None}):
            for device, make in (("iphone", lambda: hub.new_device_code("iphone")),
                                 (hub.NEW_DEVICE, hub.new_phone_code)):
                with self.subTest(device=device):
                    draws = self.symbol_source("KTPDQXMJ" "MHRVDJZX" "KTPDQXMR")
                    with patch.object(hub, "owner_device_raw", lambda: real(draws)):
                        made = make()
                    self.assertEqual(made["code"], "KTPD-QXMR")
                    row = hub.q1("SELECT sha256 FROM owner_device_codes WHERE device=? AND used IS NULL", (device,))
                    self.assertEqual(row["sha256"], hashlib.sha256(b"KTPDQXMR").hexdigest())

    # ---- a phone added with a code alone (device_by_code: Add device shows the QR at once)
    def new_code(self, source=MAC, token=None):
        return self.call("/ui/owner/devices/code", {"request_id": str(uuid.uuid4()), "db": "test-generation"},
                         source=source, token=token)

    def team_saves(self, devices):
        """The team.json save is save_integration's, which its own tests cover: here it edits hub.TEAM, after the same
        validate_team, and a refusal of it is the same 400."""
        hub.TEAM = dict(hub.TEAM, hub={"machine": "hub"}, owner_devices=devices)

        def save(base, change, message, by="owner"):
            team = json.loads(json.dumps(hub.TEAM))
            if not change(team):
                return {"changed": False}
            try:
                hub.validate_team(team)
            except ValueError as e:
                raise hub.Refusal(400, str(e)) from None
            hub.TEAM = team
            return {"changed": True}
        return patch.object(hub, "save_integration", save)

    def test_a_new_phone_enrolls_with_a_code_alone_from_its_own_address(self):
        with self.team_saves({}):
            status, made = self.new_code()
            self.assertEqual((status, made["device"]), (200, None), made)
            status, got = self.enroll(made["code"])
            self.assertEqual((status, got["device"], got["label"]), (200, "iphone", "iPhone"), got)
            self.assertEqual(hub.TEAM["owner_devices"], {"iphone": {"label": "iPhone", "address": PHONE}})
            self.assertEqual(self.call("/ui/mobile", source=PHONE, token=got["key"])[0], 200)
            status, again = self.enroll(made["code"], source=OTHER)     # the code went with the first phone
            self.assertEqual(status, 403, again)
            self.assertNotIn(OTHER, json.dumps(hub.TEAM))

    def test_a_new_phone_takes_its_key_when_its_code_ends_during_the_save_or_its_name_has_old_wrong_codes(self):
        """enroll_new_device checks the code (its time, the wrong codes of the address), commits the new device in
        team.json (a git commit and its push, which can take long), and then gives the key (enroll_device). That
        second step read the clock again, and counted the wrong codes of the device's name: a code whose time ended
        during the commit, or a name whose earlier device had five wrong codes in the hour (a removal through git or a
        restore takes none of its rows), got 403 or 429, with the device left in team.json and no key. Now the code
        that was checked gives the key while it is unused, and the new device starts with no wrong code."""
        real_now = hub.now
        for case in ("the code's time ends during the save", "the name has the wrong codes of an earlier device"):
            with self.subTest(case=case), self.team_saves({}):
                later = [0.0]
                made = self.new_code()[1]["code"]
                saving = hub.save_integration

                def slow(*args, **kwargs):
                    answer = saving(*args, **kwargs)
                    if case.startswith("the code's"):
                        later[0] = hub.DEVICE_CODE_LIFE + 60     # the commit and its push outlast the code
                    return answer
                if case.startswith("the name"):
                    for _ in range(hub.DEVICE_TRIES):
                        hub.q("INSERT INTO owner_device_tries(device,ts) VALUES('iphone',?)", (real_now(),))
                with patch.object(hub, "save_integration", slow), \
                        patch.object(hub, "now", lambda: real_now() + later[0]):
                    status, got = self.enroll(made)
                self.assertEqual((status, got.get("device")), (200, "iphone"), got)
                self.assertEqual(hub.TEAM["owner_devices"], {"iphone": {"label": "iPhone", "address": PHONE}})
                self.assertEqual(self.call("/ui/mobile", source=PHONE, token=got["key"])[0], 200)
                self.assertIsNone(hub.q1("SELECT 1 FROM owner_device_tries WHERE device='iphone'"))
                self.assertEqual(self.enroll(made, source=OTHER)[0], 403)        # the code went with this phone
                hub.q("DELETE FROM owner_device_tries")

    def test_a_second_phone_is_iphone_2(self):
        with self.team_saves({"iphone": {"label": "iPhone", "address": PHONE}}):
            status, got = self.enroll(self.new_code()[1]["code"], source=OTHER)
            self.assertEqual((status, got["device"], got["label"]), (200, "iphone-2", "iPhone 2"), got)
            self.assertEqual(hub.TEAM["owner_devices"]["iphone-2"], {"label": "iPhone 2", "address": OTHER})

    def test_a_phone_that_is_a_device_takes_the_code_for_a_new_phone(self):
        """F7 A2 of the owner's feedback of 22 November 2026: a phone that was linked before (a new install, a lost
        key) calls from an address that is a device of team.json, and its owner presses Add device. The phone takes
        that code for its own device: a new key, the old key ends, no second device and no save of team.json (safety
        claim 4: validate_team stays the one way for an address to become a device). Only the device at the calling
        address changes (claim 2): the other device keeps its key, and the new key works from no other address. The
        code works once. Before, the hub looked for the code under the device's name only: "that code is not valid".
        The key also ends the open code of the device's own row, which gave one more key at that address in its ten
        minutes, and the log says which code gave the key: the code's row has the device's name now. Another device's
        row code is that device's alone: from this phone's address it is not valid, from that device's own it is."""
        with self.team_saves({"iphone": {"label": "iPhone", "address": PHONE},
                              "tab": {"label": "Tab", "address": OTHER}}):
            old, tab = self.enrolled(), self.enrolled("tab", source=OTHER)
            team = hub.TEAM
            own, tabs = self.code()[1]["code"], self.code("tab")[1]["code"]     # each row's code is open too
            made = self.new_code()[1]["code"]
            status, got = self.enroll(made)
            self.assertEqual((status, got["device"], got["label"]), (200, "iphone", "iPhone"), got)
            self.assertIs(hub.TEAM, team)                                   # no save of team.json
            self.assertEqual(sorted(hub.TEAM["owner_devices"]), ["iphone", "tab"])
            self.assertEqual(self.call("/ui/mobile", source=PHONE, token=old)[1]["auth"], "device_key_mismatch")
            self.assertEqual(self.call("/ui/mobile", source=PHONE, token=got["key"])[0], 200)
            self.assertEqual(self.call("/ui/mobile", source=OTHER, token=tab)[0], 200)
            self.assertEqual(self.call("/ui/mobile", source=OTHER, token=got["key"])[1]["auth"], "device_key_mismatch")
            for source in (PHONE, OTHER, "127.0.0.7"):                     # the code went with the phone
                with self.subTest(source=source):
                    status, again = self.enroll(made, source=source)
                    self.assertEqual(status, 403, again)
            self.assertEqual(self.enroll(own)[0], 403)                      # the key ended the row's own code
            rows = {d["device"]: d for d in self.call("/ui/owner/devices")[1]["devices"]}
            self.assertEqual((rows["iphone"]["code_expires"], rows["tab"]["code_expires"] > 0), (None, True))
            self.assertIn("the owner device iphone took its key with the code of Add device",
                          [r["what"] for r in hub.q("SELECT what FROM log")])
            self.assertEqual(self.enroll(tabs)[0], 403)                     # Tab's code is not this phone's
            status, took = self.enroll(tabs, source=OTHER)
            self.assertEqual((status, took.get("device")), (200, "tab"), took)
            self.assertIs(hub.TEAM, team)

    def test_a_device_that_the_owner_removes_while_it_enrolls_gets_no_key(self):
        """The handler reads the device from the calling address with no lock. When the owner removes that device before
        enroll_device runs, the open code of Add device, which a removal leaves, gave the removed device a key and rows
        of a device that team.json no longer holds, and then a 500 (its label was gone). Before F7 A2 the same moment
        gave a 403. Now enroll_device asks team.json under the lock: the phone gets the 403 of an address that is no
        device, the hub writes nothing, and the code stays open, so the same phone is added as a new one."""
        with self.team_saves({"iphone": {"label": "iPhone", "address": PHONE}}):
            self.enrolled()
            made = self.new_code()[1]["code"]
            kind = hub.device_kind

            def removed(form):          # the owner presses Remove between the handler's read and enroll_device
                hub.save_owner_device({"device": "iphone", "delete": True, "base_sha256": None})
                return kind(form)
            with patch.object(hub, "device_kind", removed):
                status, body = self.enroll(made)
            self.assertEqual((status, body.get("code")), (403, "not_owner_device"), body)
            self.assertEqual(hub.owner_devices(), {})
            for table in ("owner_devices", "owner_device_codes", "owner_device_tries", "owner_device_signing"):
                self.assertIsNone(hub.q1(f"SELECT 1 FROM {table} WHERE device='iphone'"), table)
            status, got = self.enroll(made)
            self.assertEqual((status, got.get("device")), (200, "iphone"), got)
            self.assertEqual(hub.owner_devices(), {"iphone": {"label": "iPhone", "address": PHONE}})

    def test_a_new_device_of_a_removed_devices_name_takes_none_of_its_files_or_messages(self):
        """A device's place is its name (UI-API.md 1.351), and a new device of the same kind gets the name again
        (enroll_new_device). Bug (the review of 24 November 2026, round 3): the new phone took the removed phone's
        upload that no message had taken, and rewrote its message that nothing had read. The name loses its place both
        when it leaves a device and when the hub gives it to one (place_cleared), and each of the two holds alone: a
        removal or an addition can come through git, a restore or a reload of team.json, where no step of the hub runs.
        The new phone still sends and edits its own."""
        def removed_in_the_hub():
            hub.save_owner_device({"device": "iphone", "delete": True, "base_sha256": None})

        def removed_by_a_reload():
            hub.TEAM = dict(hub.TEAM, owner_devices={})
            hub.q("DELETE FROM owner_devices WHERE device='iphone'")

        def added_with_the_code_for_a_new_phone():
            status, got = self.enroll(self.new_code()[1]["code"], source=OTHER)
            self.assertEqual((status, got.get("device")), (200, "iphone"), got)
            return got["key"]

        def added_by_a_reload():
            hub.TEAM = dict(hub.TEAM, owner_devices={"iphone": {"label": "iPhone", "address": OTHER}})
            return hub.enroll_device("iphone", hub.new_device_code("iphone")["code"])["key"]

        def added_in_the_hub_by_name():
            hub.save_owner_device({"device": "iphone", "label": "iPhone", "address": OTHER, "base_sha256": None})
            return hub.enroll_device("iphone", hub.new_device_code("iphone")["code"])["key"]
        for removed, added in ((removed_in_the_hub, added_by_a_reload),
                               (removed_by_a_reload, added_with_the_code_for_a_new_phone),
                               (removed_by_a_reload, added_in_the_hub_by_name)):
            with self.subTest(removed=removed.__name__, added=added.__name__), \
                    self.team_saves({"iphone": {"label": "iPhone", "address": PHONE}}):
                old = self.enrolled()
                status, sent = self.upload(token=old)
                self.assertEqual(status, 200, sent)
                said = self.command(text="Look at the build")
                self.assertEqual(self.call("/ui/messages", said, source=PHONE, token=old)[0], 200)
                removed()
                new = added()
                status, refused = self.call("/ui/messages", self.command(text="", attachments=[sent["id"]]),
                                            source=OTHER, token=new)
                self.assertEqual((status, refused.get("error")), (409, "an attachment was sent up by another client"))
                status, refused = self.call("/ui/messages", self.command(text="Look at the tests",
                                                                         replaces_request_id=said["request_id"]),
                                            source=OTHER, token=new)
                self.assertEqual((status, refused.get("error")),
                                 (409, "correction must refer to this client's message in the same agent chat"))
                self.assertEqual(hub.q1("SELECT text FROM ui_requests WHERE request_id=?",
                                        (said["request_id"],))["text"], "Look at the build")
                status, own = self.upload(source=OTHER, token=new)
                mine = self.command(text="", attachments=[own["id"]])
                self.assertEqual(self.call("/ui/messages", mine, source=OTHER, token=new)[0], 200)
                status, edited = self.call("/ui/messages", self.command(text="My words",
                                                                        replaces_request_id=mine["request_id"]),
                                           source=OTHER, token=new)
                self.assertEqual((status, edited.get("edited")), (200, True), edited)

    def test_the_code_for_a_new_phone_gives_a_device_what_its_own_code_gives(self):
        """F7 A2, safety claim 3: from a device's address the code of Add device has the result of the row's New code
        (new_device_code), and no more: the new signing key replaces the certified one and has no certificate, the
        copy of the recovery code goes, the device's wrong codes go, and its kind is the newest enrollment's. The same
        steps, once with each code, give the same row."""
        signing = {"signing_key": base64.b64encode(b"\x04" + b"\x11" * 64).decode(),
                   "binding": base64.b64encode(b"\x22" * 32).decode(), "kind": "windows"}

        def taken(code):
            self.enrolled()                         # linked before: a key, a certified signing key, a recovery copy
            hub.q("INSERT OR REPLACE INTO owner_device_signing(device,key,binding,created,statement,signature) "
                  "VALUES('iphone','b2xk','b2xk',1,'{}','c2ln')")
            hub.q("INSERT OR REPLACE INTO owner_device_recovery(device,sealed,created,held) "
                  "VALUES('iphone','c2Vh',1,2)")
            made = code()[1]["code"]
            hub.ins("INSERT INTO owner_device_tries(device,ts) VALUES('iphone',?)", (hub.now(),))
            status, got = self.call("/ui/owner/enroll", dict(signing, code=made), source=PHONE)
            self.assertEqual((status, got.get("device")), (200, "iphone"), got)
            row = next(d for d in self.call("/ui/owner/devices")[1]["devices"] if d["device"] == "iphone")
            tries = hub.q1("SELECT COUNT(*) n FROM owner_device_tries WHERE device='iphone'")["n"]
            devices = json.loads(json.dumps(hub.TEAM["owner_devices"]))
            return {k: v for k, v in row.items() if k != "since"}, tries, devices

        with self.team_saves({"iphone": {"label": "iPhone", "address": PHONE}}):
            own, added = taken(self.code), taken(self.new_code)
        self.assertEqual(added, own)
        row, tries, devices = added
        self.assertEqual((row["signing_key"], row["certified"], row["recovery"], row["kind"], tries),
                         (signing["signing_key"], False, None, "windows", 0))
        self.assertEqual(devices, {"iphone": {"label": "iPhone", "address": PHONE}})

    def test_a_pc_enrolls_as_pc_and_its_messages_say_via_windows(self):
        """Owner API 1.149: the app sends its kind at its enrollment. A PC is "PC" where a phone is "iPhone", its
        message says via=Windows, and a device that names no kind stays an iPhone, as every phone of before the kind."""
        text = lambda receipt: hub.q1("SELECT text FROM events WHERE id=?", (receipt["event_id"],))["text"]
        with self.team_saves({}):
            status, got = self.call("/ui/owner/enroll", {"code": self.new_code()[1]["code"], "kind": "windows"},
                                    source=PHONE)
            self.assertEqual((status, got["device"], got["label"]), (200, "pc", "PC"), got)
            self.assertEqual(hub.TEAM["owner_devices"], {"pc": {"label": "PC", "address": PHONE}})
            pc = got["key"]
            status, second = self.call("/ui/owner/enroll", {"code": self.new_code()[1]["code"], "kind": "windows"},
                                       source=OTHER)
            self.assertEqual((status, second["device"], second["label"]), (200, "pc-2", "PC 2"), second)
            status, said = self.call("/ui/messages", self.command(text="A goal from the PC"), source=PHONE, token=pc)
            self.assertEqual((status, text(said)), (200, "[owner via Windows] A goal from the PC"), said)
            hub.TEAM["addresses"]["dev-host"] = "127.0.0.9"
            hub.TEAM["agents"]["dev-lead"] = {"role": "worker", "runtime": "claude", "machine": "dev-host", "can": []}
            body = self.command(recipient="dev-lead", text="Look at the build")
            status, worker = self.call("/ui/messages", body, source=PHONE, token=pc)
            self.assertEqual(text(worker), f"[owner chat request_id={body['request_id']} via=Windows] Look at the build")
            rows = {d["device"]: d for d in self.call("/ui/owner/devices")[1]["devices"]}
            self.assertEqual((rows["pc"]["kind"], rows["pc-2"]["kind"]), ("windows", "windows"))
        # A phone that names no kind: "iPhone", via=iPhone, and the kind iphone in the Mac's list.
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": OTHER}}
        self.code()
        self.assertIsNone(self.call("/ui/owner/devices")[1]["devices"][0]["kind"], "no key, no kind")
        phone = self.enrolled(source=OTHER)
        status, said = self.call("/ui/messages", self.command(text="A goal from the phone"), source=OTHER, token=phone)
        self.assertEqual((status, text(said)), (200, "[owner via iPhone] A goal from the phone"), said)
        self.assertEqual(self.call("/ui/owner/devices")[1]["devices"][0]["kind"], "iphone")
        # A key of before the kind (its row has none) is an iPhone's.
        hub.q("UPDATE owner_devices SET kind=NULL WHERE device='iphone'")
        self.assertEqual((hub.owner_device_class("iphone"), hub.owner_device_class(None)), ("iPhone", None))
        self.assertEqual(self.call("/ui/owner/devices")[1]["devices"][0]["kind"], "iphone")
        # The same device takes a new key as a PC: the kind is the newest enrollment's.
        status, made = self.code()
        status, got = self.call("/ui/owner/enroll", {"code": made["code"], "kind": "windows"}, source=OTHER)
        self.assertEqual((status, got["label"], hub.owner_device_class("iphone")), (200, "iPhone", "Windows"), got)
        # A database of before the kind gets the column from migrate, and its keys are iPhones'.
        hub.q("ALTER TABLE owner_devices DROP COLUMN kind")
        self.assertEqual(hub.migrate(), [])
        self.assertEqual(hub.owner_device_class("iphone"), "iPhone")

    def test_an_unknown_kind_is_refused_and_burns_no_code(self):
        with self.team_saves({}):
            made = self.new_code()[1]
            for kind in ("android", "", 1, "Windows", ["windows"], {"kind": "windows"}):
                with self.subTest(kind=kind):
                    status, body = self.call("/ui/owner/enroll", {"code": made["code"], "kind": kind}, source=PHONE)
                    self.assertEqual((status, body["error"]), (400, "kind is iphone or windows"), body)
            self.assertEqual(hub.TEAM["owner_devices"], {})
            status, got = self.call("/ui/owner/enroll", {"code": made["code"], "kind": "iphone"}, source=PHONE)
            self.assertEqual((status, got["device"], got["label"]), (200, "iphone", "iPhone"), got)

    def test_no_machine_of_the_fleet_becomes_a_device_and_the_code_stays_open(self):
        with self.team_saves({}):
            made = self.new_code()[1]
            status, body = self.enroll(made["code"], source="127.0.0.2")    # the hub's own machine
            self.assertEqual(status, 400, body)
            self.assertIn("uses the same address as a computer", body["error"])
            self.assertEqual(hub.TEAM["owner_devices"], {})
            self.assertEqual(self.enroll(made["code"])[0], 200)             # the phone still can

    def test_five_wrong_codes_stop_an_unknown_address_for_an_hour(self):
        """And a new code of Add device ends the wait (F7 A3 of the owner's feedback of 22 November 2026)."""
        with self.team_saves({}):
            made = self.new_code()[1]["code"]
            for _ in range(5):
                self.assertEqual(self.enroll("AAAA-BBBB", source=OTHER)[0], 403)
            for code in ("AAAA-BBBB", made):
                status, body = self.enroll(code, source=OTHER)
                self.assertEqual(status, 429, body)
            self.assertEqual(hub.TEAM["owner_devices"], {})
            status, got = self.enroll(self.new_code()[1]["code"], source=OTHER)
            self.assertEqual((status, got.get("device")), (200, "iphone"), got)

    def test_the_hub_keeps_no_new_code_and_a_new_one_replaces_it(self):
        with self.team_saves({}):
            first = self.new_code()[1]["code"]
            second = self.new_code()[1]["code"]
            self.assertEqual(self.enroll(first)[0], 403)                    # one open code for a new phone
            self.assertNotIn(second, json.dumps([dict(r) for r in hub.q("SELECT * FROM ui_controls")]))
            self.assertEqual(self.enroll(second)[0], 200)

    def test_only_the_mac_makes_a_code_for_a_new_phone_and_at_most_four_devices(self):
        """Since F7 A2 (22 November 2026) the code of Add device also gives a device that exists a new key (safety
        claim 1): so a phone never makes it, with its key or without one, as after a new install."""
        status, body = self.new_code(source=PHONE)
        self.assertEqual((status, body.get("auth")), (403, "device_not_enrolled"), body)
        key = self.enrolled()
        status, body = self.new_code(source=PHONE, token=key)
        self.assertEqual((status, body["auth"]), (403, "device_not_allowed"))
        self.assertIsNone(hub.q1("SELECT 1 FROM owner_device_codes WHERE device=?", (hub.NEW_DEVICE,)))
        hub.TEAM["owner_devices"].update({f"tab-{n}": {"label": f"Tab {n}", "address": f"127.0.0.{20 + n}"}
                                          for n in range(3)})
        status, body = self.new_code()
        self.assertEqual(status, 409, body)

    # ---- the compact read
    def test_the_mobile_read_gives_heads_and_stays_small(self):
        for n in range(30):
            self.task(title=f"Task {n}", state="completed" if n else "working")
        hub.touch("manager")
        need = self.need()
        answered = self.need()
        hub.q("UPDATE needs SET answer='yes', answered=? WHERE id=?", (hub.now(), answered))
        status, state = self.call("/ui/mobile")
        self.assertEqual(status, 200)
        self.assertEqual(set(state), {"schema_version", "db", "time", "manager_flag", "manager_warning", "agents",
                                      "needs", "answered_needs", "tasks", "recent", "holds", "outcomes", "chat_apps",
                                      "counts", "ui_features", "token", "ended_mark", "asked",
                                      "owner_computer", "asks", "seq", "mask"})
        self.assertEqual([n["id"] for n in state["needs"]], [need])     # the open item only
        # owner API 1.244: an item that is no team card says so, so the phone draws each of its options to press
        self.assertIs(state["needs"][0]["team"], False)
        self.assertEqual([(n["id"], n["answer"]) for n in state["answered_needs"]], [(answered, "yes")])
        # a head carries what the Mac's state word reads, so the phone's Tasks row can say "Stalled" as its page does
        self.assertLessEqual({"stalled_since", "nudge_level", "missing_since"}, set(state["tasks"][0]))
        self.assertEqual([t["state"] for t in state["tasks"]], ["working"])
        self.assertEqual(len(state["recent"]), 20)                      # the last twenty that ended
        self.assertNotIn("details", state["tasks"][0])                  # a head has no text of its own
        self.assertEqual(state["counts"], {"tasks_open": 1, "needs_open": 1, "messages": 0, "reports": 0})
        self.assertEqual([a["name"] for a in state["agents"]], ["manager"])
        self.assertEqual(state["agents"][0]["open_tasks"], 1)
        self.assertEqual(state["agents"][0]["machine"], "hub")          # its server, for its page (Runs on)
        whole = self.call("/ui/state")[1]
        self.assertLess(len(json.dumps(state)), len(json.dumps(whole)) // 4)

    def test_an_unchanged_fleet_answers_304(self):
        status, headers, body = self.raw("/ui/mobile")
        self.assertEqual(status, 200)
        tag = headers["ETag"]
        again = self.raw("/ui/mobile", headers={"If-None-Match": tag})
        self.assertEqual((again[0], again[2]), (304, b""))
        self.assertEqual(again[1]["ETag"], tag)
        self.task()                                                     # one change, and the tag is another one
        status, headers, body = self.raw("/ui/mobile", headers={"If-None-Match": tag})
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], tag)
        self.assertTrue(json.loads(body)["tasks"])

    def test_check_ins_keep_the_tag_and_a_helper_that_goes_quiet_changes_it(self):
        """live_changes: the tag hashes whether each helper was seen in the last minute, not when, so a check-in is
        no new tag and an idle fleet answers 304. The change token rides in the answer and is no new tag either."""
        hub.touch("manager")
        status, headers, body = self.raw("/ui/mobile")
        tag = headers["ETag"]
        self.assertEqual(json.loads(body)["token"], hub.change_token())
        hub.touch("manager")                                            # a check-in: a new last_seen
        with hub.area("quiet"):                                         # and a new time of its window list
            hub.q("UPDATE agents SET alive_ts=? WHERE name='manager'", (hub.now(),))
        hub.log("hub", "a line of the hub's own log")                   # activity: a new token
        self.assertEqual(self.raw("/ui/mobile", headers={"If-None-Match": tag})[0], 304)
        with hub.area("quiet"):                                         # time passes: the helper is quiet a minute
            hub.q("UPDATE agents SET last_seen=? WHERE name='manager'", (hub.now() - hub.MOBILE_SEEN - 1,))
        status, headers, _ = self.raw("/ui/mobile", headers={"If-None-Match": tag})
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], tag)

    def test_a_tasks_activity_is_a_new_tag(self):
        """The Tasks list says how long ago each task did something, so the tag keeps `last_activity`. It moves only
        while a task works: an idle fleet still answers 304."""
        task = self.task()
        tag = self.raw("/ui/mobile")[1]["ETag"]
        self.assertEqual(self.raw("/ui/mobile", headers={"If-None-Match": tag})[0], 304)
        time.sleep(0.01)
        hub.activity(task, "Bash")
        self.assertEqual(self.raw("/ui/mobile", headers={"If-None-Match": tag})[0], 200)

    def test_a_device_waits_for_a_change_and_its_own_requests_wake_nothing(self):
        key = self.enrolled()
        status, body = self.call("/ui/mobile", source=PHONE, token=key)
        self.assertEqual(status, 200)
        before = hub.CHANGE["state"]
        for _ in range(3):                                              # each request writes the device's own times
            self.call("/ui/mobile", source=PHONE, token=key)
            status, waited = self.call(f"/ui/wait?db=test-generation&since={body['token']}&wait=0",
                                       source=PHONE, token=key)
            self.assertEqual(status, 200, waited)
            self.assertEqual(waited["token"].split(".")[:2], body["token"].split(".")[:2])
        self.assertEqual(hub.CHANGE["state"], before)                   # so a phone never wakes itself
        status, refused = self.call("/ui/wait?db=test-generation&wait=0", source=PHONE)
        self.assertEqual((status, refused["auth"]), (403, "device_key_required"))

    def test_the_reads_refuse_another_generation(self):
        for path in ("/ui/mobile", "/ui/mobile/chat/manager", "/ui/mobile/task/1"):
            with self.subTest(path=path):
                self.assertEqual(self.call(path + "?db=other")[0], 409)

    # ---- one conversation, one task
    def test_the_phone_reads_the_fifty_newest_answered_items_oldest_first(self):
        """D-7 item 2: an answered request card folds to two lines in its chat, so the phone needs the items that
        were answered as well as the open ones: the fifty newest, oldest first."""
        ids = [self.need() for _ in range(55)]
        hub.q("UPDATE needs SET answer='done', answered=? WHERE id<>?", (hub.now(), ids[-1]))   # the last stays open
        state = self.call("/ui/mobile")[1]
        self.assertEqual([n["id"] for n in state["needs"]], [ids[-1]])
        self.assertEqual([n["id"] for n in state["answered_needs"]], ids[4:-1])         # 50 of the 54 answered
        self.assertEqual(len(state["answered_needs"]), hub.MOBILE_ANSWERED)

    def test_an_answer_in_a_chat_names_the_item_it_answers(self):
        """The Mac's chat links an owner's answer to its request card by the message's kind and need; the phone's
        chat page says the same as `answer_to`, and an ordinary message has none."""
        need = self.need()
        self.message(text="An ordinary message")
        hub.ins("INSERT INTO ui_requests(request_id,kind,need_id,text,event_id,created,client,recipient) "
                "VALUES(?,'answer',?,'yes',?,?,'founderizer-swift/1/test','manager')",
                (str(uuid.uuid4()), need, hub.emit("manager", "say", "[owner] yes"), hub.now() + 1))
        items = self.call("/ui/mobile/chat/manager")[1]["items"]
        self.assertEqual([(i["kind"], i["text"], i["answer_to"]) for i in items],
                         [("message", "An ordinary message", None), ("message", "yes", need)])

    def test_a_chat_page_holds_the_messages_and_the_reports_in_time_order(self):
        self.message(text="First")
        time.sleep(0.01)
        self.report(text="Answer")
        self.message(agent="manager", text="Second")
        status, page = self.call("/ui/mobile/chat/manager")
        self.assertEqual(status, 200)
        self.assertEqual([(i["kind"], i["text"]) for i in page["items"]],
                         [("message", "First"), ("report", "Answer"), ("message", "Second")])
        self.assertEqual(page["cursor"], page["items"][-1]["ts"])
        after = self.call(f"/ui/mobile/chat/manager?since={page['cursor']}")[1]
        self.assertEqual(after["items"], [])                            # the cursor gives what comes after it
        self.assertEqual(self.call("/ui/mobile/chat/nobody")[0], 404)
        # A since that is no finite number gave 200 with "cursor": Infinity or NaN, which no strict JSON reader takes
        # (the owner tools' page owner_chat passes since as it is given).
        for since in ("x", "1e400", "inf", "-inf", "nan"):
            self.assertEqual(self.call(f"/ui/mobile/chat/manager?since={since}")[0], 400, since)

    def test_the_compact_read_names_the_features_as_the_whole_snapshot_does(self):
        state, mobile = self.call("/ui/state")[1], self.call("/ui/mobile")[1]
        self.assertEqual(mobile["ui_features"], state["ui_features"])    # the phone reads /ui/state for nothing
        self.assertIn("mobile", mobile["ui_features"])

    def test_each_message_says_its_hand_and_never_its_session(self):
        """Owner feature message_hands (UI-API.md 1.332; the owner, 24 November 2026: "why does it look like I sent
        that message? I didn't", and "B, go ahead"): each owner's message of GET /ui/state and of a phone's chat page,
        and the owner's side of agents[].last of GET /ui/mobile (the phone's and the PC's chat list), give the hand
        that sent it and the AI program of its session, and never the session's id. The apps draw his filled bubble
        only for his own hand (app, device, chat) or a row of before; the AI's mark only for a tool with a runtime that
        they know. Bugs: a view that drops the hand (an AI session's words in his filled bubble again), that gives the
        session's id, that gives a runtime for any first part of a session (an app draws a mark of an AI that it does
        not know) or for a hand that is no tool (here a connected app's row with a session), that passes on a hand
        that no app knows (a later hub's "job", which an app could draw as his), or a route that names no feature (an
        app reads no field)."""
        self.message(text="From before the hand")              # a row of before owner API 1.289: no hand
        for text, hand, session in (("From a connected app", "connected", "claude-code/3c4d5e6f7a"),
                                    ("From a later hand", "job", None)):
            self.message(text=text)
            hub.q("UPDATE ui_requests SET hand=?, session=? WHERE text=?", (hand, session, text))
        sent = (("From the Mac app", {}, ("app", None)),
                ("From Codex", {"X-Fleet-Client": "founderizer-cli/1/test",
                                "X-Fleet-Session": "codex/0d8aa41c"}, ("tool", "codex")),
                ("From an unknown AI", {"X-Fleet-Session": "helper-ai/5b21c9e07a"}, ("tool", None)),
                ("From curl", {"X-Fleet-Client": "curl/8.7.1"}, ("other", None)),
                ("From Claude Code", {"X-Fleet-Client": "founderizer-mcp/1/test",
                                      "X-Fleet-Session": "claude-code/7e350cc6"}, ("tool", "claude-code")))
        for text, headers, _ in sent:
            status, receipt = self.call("/ui/messages", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                         "text": text}, headers=headers)
            self.assertEqual(status, 200, receipt)
        expected = dict([("From before the hand", (None, None)), ("From a connected app", ("connected", None)),
                         ("From a later hand", ("other", None))] + [(text, hand) for text, _, hand in sent])
        state = self.call("/ui/state")[1]
        chat = self.call("/ui/mobile/chat/manager")[1]
        mobile = self.call("/ui/mobile")[1]
        self.assertEqual({m["text"]: (m["hand"], m["runtime"]) for m in state["messages"]}, expected)
        self.assertEqual({i["text"]: (i["hand"], i["runtime"]) for i in chat["items"] if i["kind"] == "message"},
                         expected)
        last = lambda page: next(a for a in page["agents"] if a["name"] == "manager")["last"]
        self.assertEqual({k: last(mobile)[k] for k in ("side", "preview", "hand", "runtime")},
                         {"side": "owner", "preview": "From Claude Code", "hand": "tool", "runtime": "claude-code"})
        self.assertFalse([m for m in state["messages"] + chat["items"] + [last(mobile)] if "session" in m])
        for answer in (state, chat, mobile):
            for session in ("7e350cc6", "0d8aa41c", "5b21c9e07a", "3c4d5e6f7a"):
                self.assertNotIn(session, json.dumps(answer))
        self.assertIn("message_hands", state["ui_features"])
        self.assertIn("message_hands", mobile["ui_features"])
        self.report(text="Done")                                # the agent's side has neither
        self.assertEqual({k: last(self.call("/ui/mobile")[1])[k] for k in ("side", "hand", "runtime")},
                         {"side": "agent", "hand": None, "runtime": None})

    def test_a_chat_page_says_which_report_the_agent_wrote_first(self):
        self.report(text="An answer")
        hub.ins("INSERT INTO owner_reports(text,about,created,agent,pushed) VALUES(?,'',?,'manager',1)",
                ("The build is broken.", hub.now()))
        items = self.call("/ui/mobile/chat/manager")[1]["items"]
        self.assertEqual([(i["text"], i["pushed"]) for i in items],
                         [("An answer", False), ("The build is broken.", True)])

    def test_a_chat_page_holds_at_most_thirty_items_and_the_newest(self):
        for n in range(35):
            self.report(text=f"Report {n}")
        items = self.call("/ui/mobile/chat/manager")[1]["items"]
        self.assertEqual(len(items), 30)
        self.assertEqual(items[-1]["text"], "Report 34")

    def test_a_task_page_holds_the_task_its_notes_and_its_holds(self):
        task = self.task()
        first = hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,?,?,?)", (task, "manager", hub.now(), "Started"))
        status, page = self.call(f"/ui/mobile/task/{task}")
        self.assertEqual(status, 200)
        self.assertEqual(page["task"]["id"], task)
        self.assertEqual(page["task"]["details"], "d" * 2000)           # the details come with the task itself
        self.assertEqual([n["text"] for n in page["notes"]], ["Started"])
        self.assertEqual(page["cursor"], first)
        hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,?,?,?)", (task, "manager", hub.now(), "Ready"))
        after = self.call(f"/ui/mobile/task/{task}?since={first}")[1]
        self.assertEqual([n["text"] for n in after["notes"]], ["Ready"])
        self.assertEqual(self.call("/ui/mobile/task/9999")[0], 404)

    def test_a_task_page_holds_the_permissions_that_the_mac_thread_shows(self):
        """Owner API 1.161: the task's permission that waits and its refusal, with the six fields of the Mac's row; an
        allowed one and another task's are not in it, and nothing that GET /ui/state does not give a device already."""
        task, other = self.task(), self.task(title="Other")
        t0 = hub.now()
        rows = [(task, "Bash", '{"command":"curl -s https://help.example.com"}', None, None),
                (task, "Write", '{"file_path":"replies/1.json"}', "deny", "not that folder"),
                (task, "Read", '{"file_path":"notes.md"}', "allow", "fine"),
                (other, "Bash", '{"command":"ls"}', None, None)]
        for n, (on, tool, given, decision, reason) in enumerate(rows):
            hub.ins("INSERT INTO prompts(task,agent,tool,input,key,created,decision,reason) VALUES(?,?,?,?,?,?,?,?)",
                    (on, "manager", tool, given, f"key-{n}", t0 + n, decision, reason))
        page = self.call(f"/ui/mobile/task/{task}")[1]
        self.assertEqual([p["tool"] for p in page["permissions"]], ["Bash", "Write"])
        self.assertEqual(set(page["permissions"][0]), {"id", "tool", "input", "created", "decision", "reason"})
        self.assertEqual((page["permissions"][1]["decision"], page["permissions"][1]["reason"]), ("deny", "not that folder"))
        self.assertIn('"curl -s https://help.example.com"', page["permissions"][0]["input"])
        state = {p["id"]: p for p in self.call("/ui/state")[1]["permissions"]}
        for p in page["permissions"]:
            self.assertTrue(set(p.items()) <= set(state[p["id"]].items()), "the state gives a device the same and more")

    def test_a_task_page_holds_its_guidance_as_the_state_does(self):
        """Owner API 1.162: the task's guidance, with the fields and values of GET /ui/state's steers; another task's is
        not in it."""
        task, other = self.task(), self.task(title="Other")
        for on, text in ((task, "Look at the logs first."), (other, "Not this one."), (task, "Then the config.")):
            status, body = self.call(f"/ui/tasks/{on}/steer", {"request_id": str(uuid.uuid4()), "db": hub.kv_get("db_id"),
                                                              "expected_attempt": 1, "text": text})
            self.assertEqual(status, 200, body)
        page = self.call(f"/ui/mobile/task/{task}")[1]
        self.assertEqual([s["text"] for s in page["steers"]], ["Look at the logs first.", "Then the config."])
        state = {s["id"]: s for s in self.call("/ui/state")[1]["steers"]}
        for steer in page["steers"]:
            self.assertEqual(steer, state[steer["id"]])

    def test_a_task_head_names_its_parent_as_the_state_does(self):
        """Owner API 1.162: each head carries parent, the value of GET /ui/state, so a device can see that a task waits
        for its open subtasks."""
        lead = self.task(title="Lead")
        child = self.task(title="Child")
        hub.q("UPDATE tasks SET parent=? WHERE id=?", (lead, child))
        heads = {t["id"]: t for t in self.call("/ui/mobile")[1]["tasks"]}
        state = {t["id"]: t for t in self.call("/ui/state")[1]["tasks"]}
        self.assertEqual((heads[child]["parent"], heads[lead]["parent"]), (lead, None))
        self.assertEqual(heads[child]["parent"], state[child]["parent"])

    def test_a_task_head_names_its_ask_and_the_read_names_each_ask(self):
        """Owner API 1.189: each head carries ask, the value of GET /ui/state, in the open heads, the recent ones and
        the ended read; asked names each ask that a head of the read names, by its request_id, and nothing else. The
        phone's chat shows one row for each thing that the owner asked for there, as the Mac's does (the owner, 16
        November 2026: "this tasks should also show inside the conversation")."""
        self.message(text="Show the UTC time")
        self.message(text="Thanks")
        asked, thanks = (hub.q1("SELECT request_id FROM ui_requests WHERE text=?", (text,))["request_id"]
                         for text in ("Show the UTC time", "Thanks"))
        hub.q("UPDATE ui_requests SET asked='Show the UTC time' WHERE request_id=?", (asked,))
        open_task, ended, alone = self.task(title="Open"), self.task(title="Ended", state="completed"), self.task()
        hub.q("UPDATE tasks SET ask=? WHERE id IN (?,?)", (asked, open_task, ended))
        mobile = self.call("/ui/mobile")[1]
        heads = {t["id"]: t for t in mobile["tasks"] + mobile["recent"]}
        state = {t["id"]: t for t in self.call("/ui/state")[1]["tasks"]}
        self.assertEqual([heads[t]["ask"] for t in (open_task, ended, alone)], [asked, asked, None])
        self.assertEqual(heads[open_task]["ask"], state[open_task]["ask"])
        page = self.call("/ui/mobile/ended?db=test-generation")[1]
        self.assertEqual([t["ask"] for t in page["tasks"]], [asked])
        self.assertEqual(page["asked"], {asked: "Show the UTC time"})       # the names of the ended heads' asks
        self.assertEqual(mobile["asked"], {asked: "Show the UTC time"})
        hub.q("UPDATE ui_requests SET asked='Say thanks' WHERE request_id=?", (thanks,))   # no head names it
        self.assertEqual(self.call("/ui/mobile")[1]["asked"], {asked: "Show the UTC time"})
        hub.q("UPDATE tasks SET ask=NULL")
        self.assertEqual(self.call("/ui/mobile")[1]["asked"], {})

    def test_the_apps_turn_is_only_the_words_of_the_turn_that_read_the_message(self):
        """Owner API 1.190: the Fleet Manager's report that names no message takes the turn of the oldest message from
        the app that waits (owner_reports.turn, the hub's own). The apps get it as turn, with no link, only when the
        words came in the runtime turn that read the message (turn_word): words of a later turn, after a turn that
        carried the message out with its tools and no words, are about something else, and the row of what the owner
        asked for must not move under them."""
        def said(text):
            return hub.q1("SELECT request_id FROM ui_requests WHERE text=?", (text,))["request_id"]

        def call(name, args):
            text, error = hub.call_tool("manager", name, args, None)
            self.assertFalse(error, text)

        def send(text):
            status, receipt = self.call("/ui/messages", self.command(text=text))
            self.assertEqual(status, 200, receipt)

        send("Move the images.")
        call("read_messages", {})
        call("tell_owner", {"text": "The developer has it.", "about": "the images"})
        send("Pin the base image.")
        call("read_messages", {})
        hub.kv_set("turn_ended:manager", str(hub.now() + 1))     # that turn ended, with no words
        call("tell_owner", {"text": "A standing item ended.", "about": "standing"})
        first, second = said("Move the images."), said("Pin the base image.")
        rows = hub.q("SELECT text, turn, turn_word FROM owner_reports WHERE text IN (?, ?) ORDER BY id",
                     ("The developer has it.", "A standing item ended."))
        self.assertEqual([tuple(r) for r in rows], [("The developer has it.", first, first),
                                                    ("A standing item ended.", second, None)])
        words = {"The developer has it.": first, "A standing item ended.": None}
        state = [r for r in self.call("/ui/state")[1]["reports"] if r["text"] in words]
        self.assertEqual([(r["text"], r["in_reply_to"], r["turn"]) for r in state],
                         [(text, None, turn) for text, turn in words.items()])
        self.assertNotIn("turn_word", state[0])
        items = [i for i in self.call("/ui/mobile/chat/manager")[1]["items"] if i["text"] in words]
        self.assertEqual([(i["text"], i["in_reply_to"], i["turn"]) for i in items],
                         [(text, None, turn) for text, turn in words.items()])

    def test_a_task_page_holds_its_subtasks_and_its_parent(self):
        """Owner API 1.163: the heads of its subtasks by id, an ended one too, and the head of its parent; a task with
        neither has an empty list and null."""
        lead, first, second, alone = (self.task(title=t) for t in ("Lead", "First", "Second", "Alone"))
        hub.q("UPDATE tasks SET parent=? WHERE id IN (?,?)", (lead, first, second))
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (first,))
        page = self.call(f"/ui/mobile/task/{lead}")[1]
        self.assertEqual([(t["id"], t["state"]) for t in page["subtasks"]], [(first, "completed"), (second, "working")])
        self.assertEqual(set(page["subtasks"][0]), set(hub.MOBILE_HEAD) | {"limit"})      # 1.330: the task's wait
        self.assertIsNone(page["parent_task"])
        child = self.call(f"/ui/mobile/task/{second}")[1]
        self.assertEqual((child["parent_task"]["id"], child["parent_task"]["title"]), (lead, "Lead"))
        self.assertEqual(self.call(f"/ui/mobile/task/{alone}")[1]["subtasks"], [])

    def test_a_device_reads_every_ended_task_with_its_schedule(self):
        """Owner API 1.166: GET /ui/mobile/ended gives the head of every ended task by id, with its schedule, and the
        mark of GET /ui/mobile; GET /ui/mobile keeps its 20 newest in recent, and its mark moves when a task ends and
        when an ended task's check comes."""
        key = self.enrolled()
        open_task = self.task(title="Open")
        ended = [self.task(title=f"Ended {n}", state="failed" if n % 7 == 0 else "completed", details="d") for n in range(25)]
        hub.q("UPDATE tasks SET trigger_id=3 WHERE id IN (?,?)", (ended[1], ended[2]))
        mobile = self.call("/ui/mobile", source=PHONE, token=key)[1]
        self.assertEqual(len(mobile["recent"]), hub.MOBILE_TASKS)
        self.assertIn("mobile_ended", mobile["ui_features"])
        status, page = self.call("/ui/mobile/ended?db=test-generation", source=PHONE, token=key)
        self.assertEqual(status, 200, page)
        self.assertEqual([t["id"] for t in page["tasks"]], ended)
        self.assertNotIn(open_task, [t["id"] for t in page["tasks"]])
        self.assertEqual(set(page["tasks"][0]), set(hub.MOBILE_HEAD) | {"trigger_id", "limit"})      # 1.330: no wait
        self.assertEqual([t["trigger_id"] for t in page["tasks"][:3]], [None, 3, 3])
        self.assertEqual(page["mark"], mobile["ended_mark"])
        hub.q("UPDATE tasks SET accepted=1 WHERE id=?", (ended[0],))
        checked = self.call("/ui/mobile", source=PHONE, token=key)[1]["ended_mark"]
        self.assertNotEqual(checked, page["mark"], "a check of an ended task moves the mark")
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (open_task,))
        self.assertNotEqual(self.call("/ui/mobile", source=PHONE, token=key)[1]["ended_mark"], checked, "a task that ends moves it")
        self.assertEqual(self.call("/ui/mobile/ended?db=another", source=PHONE, token=key)[0], 409)

    def test_a_device_that_may_not_reads_no_ended_task(self):
        """Owner API 1.166: the read is a device's under its key, as GET /ui/mobile is: a wrong key, an address that
        is no device and a removed device are refused, and the Mac reads it."""
        key = self.enrolled()
        self.task(title="Ended", state="completed")
        read = "/ui/mobile/ended?db=test-generation"
        self.assertEqual(self.call(read, source=PHONE, token=key)[0], 200)
        self.assertEqual(self.call("/ui/mobile/ended", source=PHONE, token=key)[0], 409, "a read names its generation")
        self.assertEqual(self.call(read, source=PHONE, token="wrong")[1].get("auth"), "device_key_mismatch")
        self.assertEqual(self.call(read, source=OTHER, token=key)[0], 403)
        hub.q("DELETE FROM owner_devices WHERE device='iphone'")
        self.assertEqual(self.call(read, source=PHONE, token=key)[1].get("auth"), "device_not_enrolled")
        self.assertEqual(len(self.call(read)[1]["tasks"]), 1, "the owner's Mac")

    def test_a_parked_task_head_says_until_when_as_the_state_does(self):
        """Owner API 1.161: an open task that its agent parked until a time has parked_until in the device's heads, the
        same value as GET /ui/state, which a device may read already; a task that is not parked has no such key."""
        parked, free = self.task(title="Parked"), self.task(title="Free")
        due = hub.now() + 3600
        with hub.LOCK:
            hub.DB.execute("UPDATE tasks SET live_path=? WHERE id=?", (hub.PARKED_PATH + "16:00", parked))
            hub.commit()
        hub.ins("INSERT INTO reminders(due,note,done,agent,task,created) VALUES(?,?,0,?,?,?)",
                (due, "come back", "manager", parked, hub.now()))
        heads = {t["id"]: t for t in self.call("/ui/mobile")[1]["tasks"]}
        self.assertEqual(heads[parked]["parked_until"], due)
        self.assertNotIn("parked_until", heads[free])
        state = {t["id"]: t for t in self.call("/ui/state")[1]["tasks"]}
        self.assertEqual(state[parked]["parked_until"], heads[parked]["parked_until"])

    def test_the_mobile_read_says_which_hub_it_is(self):
        """The phone records each saved hub's fleet id at each read, the `hub` of that hub's pings, so that it answers a
        ping at the hub that sent it. A hub with no fleet id gives none. Bug: the read says nothing of whose it is."""
        status, state = self.call("/ui/mobile")
        self.assertEqual(status, 200)
        self.assertNotIn("fleet_id", state)
        tag = hub.phone_mobile({}, None)[2]["ETag"]
        hub.kv_set("fleet_id", "0123456789abcdef")
        status, state = self.call("/ui/mobile")
        self.assertEqual((status, state["fleet_id"]), (200, "0123456789abcdef"))
        self.assertNotEqual(hub.phone_mobile({}, None)[2]["ETag"], tag)    # a phone that read before reads it again

    def test_a_registered_login_never_leaves_in_a_mobile_read(self):
        password, salt = "SyntheticPassword123", "synthetic-salt"
        hub.ins("INSERT INTO secrets(salt,hash,len) VALUES(?,?,?)",
                (salt, hashlib.sha256((salt + password).encode()).hexdigest(), len(password)))
        self.report(text=f"the password is {password}")
        page = self.call("/ui/mobile/chat/manager")[1]
        self.assertNotIn(password, json.dumps(page))
        self.assertIn(hub.MASK, json.dumps(page))

    def test_a_login_in_an_agents_newest_message_never_reaches_the_phone_in_part(self):
        """The phone's list shows the start of each agent's newest message (MOBILE_PREVIEW characters). Until
        11 November 2026 the hub cut it before scrub, and scrub finds no login in a part of one: a login that was
        registered after its message was stored, and that lay across the cut, reached the phone in part. Now a message
        that holds a login is the mask, wherever the login is in it, and a message with none is cut as before."""
        hub.TEAM["addresses"]["w1"] = "127.0.0.3"
        for name in ("leo", "mia"):
            hub.TEAM["agents"][name] = {"role": "worker", "runtime": "claude", "machine": "w1", "can": []}
        password, salt, cut = "Across-The-Cut-4242-Login", "cut-salt", hub.MOBILE_PREVIEW
        across = "w " * ((cut - 10) // 2) + password + " and the rest of it"
        self.assertLess(across.index(password), cut)
        self.assertGreater(across.index(password) + len(password), cut)
        clean = "a plain report " * 20
        self.report(agent="manager", text=across)
        self.report(agent="leo", text="x " * cut + password)         # the login after the cut
        self.report(agent="mia", text=clean)
        hub.ins("INSERT INTO secrets(salt,hash,len) VALUES(?,?,?)",  # registered after the messages were stored
                (salt, hashlib.sha256((salt + password).encode()).hexdigest(), len(password)))
        state = self.call("/ui/mobile")[1]
        self.assertEqual({a["name"]: a["last"]["preview"] for a in state["agents"]},
                         {"manager": hub.MASK, "leo": hub.MASK, "mia": clean[:cut]})
        self.assertNotIn(password[:6], json.dumps(state))

    def test_the_phones_list_knows_since_when_a_chat_waits_for_its_answer(self):
        """Owner feature chat_waits (UI-API.md 1.142): agents[].waits_since is the time of the owner's newest chat
        message to an agent that waits for its answer, by the apps' rule for "Thinking". The phone's list of chats had
        only each conversation's last line, so it could say "Thinking" only for a chat that the phone itself had read.
        For the manager, his answer to its Needs-you item waits too (UI-API.md 1.283, chat_waits_answers): the manager
        works on it in its chat session, and no row moved for three answers of 21 November 2026. A worker's or a lead's
        answer goes to the task that asked, and no chat turn follows it, so a wait on it would never end. A message
        whose press of Stop is over waits for nothing (UI-API.md 1.301, chat_stop): the bug is a row that moves for
        ever under a stopped message, or that stops while the interrupt still waits or did not take."""
        hub.TEAM["addresses"]["w1"] = "127.0.0.3"
        hub.TEAM["agents"]["leo"] = {"role": "worker", "runtime": "claude", "machine": "w1", "can": []}

        def waits():
            state = self.call("/ui/mobile")[1]
            self.assertTrue({"chat_waits", "chat_waits_answers"} <= set(state["ui_features"]))
            return {a["name"]: a["waits_since"] for a in state["agents"]}

        def says(agent, at, kind="message"):
            rid = str(uuid.uuid4())
            hub.ins("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                    "VALUES(?,?,'Is it live?',?,?,'founderizer-swift/1/test',?)",
                    (rid, kind, hub.emit(agent, "chat", "Is it live?"), at, agent))
            return rid

        def reports(agent, at, reply=None, pushed=0):
            hub.ins("INSERT INTO owner_reports(text,about,created,agent,in_reply_to,pushed) VALUES('Yes.','',?,?,?,?)",
                    (at, agent, reply, pushed))

        self.assertEqual(waits(), {"manager": None, "leo": None})          # no message yet
        first = says("leo", 100.0)
        self.assertEqual(waits(), {"manager": None, "leo": 100.0})         # his message waits
        reports("leo", 101.0, pushed=1)
        self.assertEqual(waits()["leo"], 100.0)                            # a report that the agent wrote first is no reply
        reports("leo", 102.0, reply=first)
        self.assertIsNone(waits()["leo"])                                  # a report that names it answers it
        second = says("leo", 103.0)
        self.assertEqual(waits()["leo"], 103.0)                            # a reply to an older message answers no newer one
        says("leo", 104.0, kind="answer")
        self.assertEqual(waits()["leo"], 103.0)                            # an answer to a Needs-you item is no message that waits
        reports("leo", 105.0)
        self.assertIsNone(waits()["leo"])                                  # the agent wrote since, with no name: nothing is known
        says("manager", 106.0)
        reports("manager", 105.5)
        self.assertEqual(waits(), {"manager": 106.0, "leo": None})         # what it wrote before the message says nothing
        reports("manager", 107.0)
        says("manager", 108.0, kind="answer")
        self.assertEqual(waits()["manager"], 108.0)                        # the manager's answer to its card waits
        reports("manager", 109.0)
        self.assertIsNone(waits()["manager"])                              # and its next word ends that wait
        hub.TEAM["agents"]["ava"] = {"role": "lead", "runtime": "claude", "machine": "w1", "can": []}
        says("ava", 110.0)
        says("ava", 111.0, kind="answer")
        self.assertEqual(waits()["ava"], 110.0)                            # a lead's answer waits as a worker's: never
        self.assertTrue(second)
        stopped = says("leo", 112.0)
        stop = hub.ins("INSERT INTO chat_stops(agent,request,state,created) VALUES('leo',?,'requested',113.0)",
                       (stopped,))
        self.assertEqual(waits()["leo"], 112.0)                            # its helper interrupts the turn: it works
        hub.q("UPDATE chat_stops SET state='not_confirmed' WHERE id=?", (stop,))
        self.assertEqual(waits()["leo"], 112.0)                            # the interrupt did not take: it works on
        line = hub.emit("leo", "chat", "[hub] The owner pressed Stop in this chat.", extra={"stop": stop})
        hub.q("UPDATE chat_stops SET line=? WHERE id=?", (line, stop))
        self.assertEqual(waits()["leo"], 112.0)
        hub.q("UPDATE events SET read_at=114.0 WHERE id=?", (line,))
        self.assertIsNone(waits()["leo"])                                  # it read the hub's line: the turn is over
        hub.q("UPDATE events SET read_at=NULL WHERE id=?", (line,))
        hub.q("UPDATE chat_stops SET state='stopped' WHERE id=?", (stop,))
        self.assertIsNone(waits()["leo"])                                  # the helper confirmed the interrupt
        says("leo", 115.0)
        self.assertEqual(waits()["leo"], 115.0)                            # the correction waits as every message


def register(secret, salt):
    hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
            (f"login {salt}", salt, hashlib.sha256((salt + secret).encode()).hexdigest(), len(secret), ""))


class MobileMoment(unittest.TestCase):
    """GET /ui/mobile from its own moment of the records, as main() opens them: in WAL mode, with read connections of
    their own (hub.wal_on, hub.readers_for, hub.state_moment). Until 11 November 2026 the whole build of the page held
    the hub's lock. It borrows the harness of OwnerAPI and the reads of Devices, and not their checks, which run once,
    above."""
    tearDown, connect, request = (test_ui_api.OwnerAPI.tearDown, test_ui_api.OwnerAPI.connect,
                                  test_ui_api.OwnerAPI.request)
    raw = Devices.raw

    def setUp(self):
        test_ui_api.OwnerAPI.setUp(self)
        clock = patch.object(hub, "now", return_value=T0)
        clock.start()
        self.addCleanup(clock.stop)
        self.assertEqual(hub.wal_on(), (True, None))
        hub.readers_for(self.path)
        self.addCleanup(hub.readers_for, None)

    def read(self, headers=None):
        """One GET /ui/mobile from the owner's Mac: (its status, its ETag, its body)."""
        status, got, body = self.raw("/ui/mobile", headers=headers)
        return status, got.get("ETag"), body

    def statements(self, fn):
        """fn(), and each statement that the hub's connection and its read connections ran meanwhile, in their order:
        (the statement, whether its thread held the hub's lock). As test_state_read.OwnMoment.statements."""
        seen, real_reader, real_back = [], hub.reader, hub.reader_back

        def trace(sql):
            seen.append((sql, hub.LOCK._is_owned()))

        def reader():
            got = real_reader()
            if got is not None:
                got[0].set_trace_callback(trace)
            return got

        def reader_back(conn, turn):
            conn.set_trace_callback(None)
            real_back(conn, turn)
        hub.DB.set_trace_callback(trace)
        try:
            with patch.object(hub, "reader", reader), patch.object(hub, "reader_back", reader_back):
                return fn(), seen
        finally:
            hub.DB.set_trace_callback(None)

    def fill(self):
        """Rows in each part of the phone's page, and a registered login inside a text of each part that shows one: the
        title of an open task, the why of an open item, the discussion of another, the answer of an answered one, the
        note of a hold, the title of an outcome and an agent's newest report (its chat preview). 23 tasks that ended,
        of which the page has the newest 20, and 3 open ones. The manager seen a moment ago, with a turn end and a
        limit that ended; a lead seen more than a minute ago, with an open limit and six usage windows, of which the
        page has four; an inactive worker with no row."""
        register(LOGIN, "s1")
        hidden = f"the key is {LOGIN} now"
        hub.TEAM["addresses"]["w1"] = "127.0.0.3"
        hub.TEAM["agents"].update({
            "leo": {"role": "lead", "runtime": "codex", "machine": "w1", "can": ["shell"], "title": "Developer",
                    "reports_to": "manager"},
            "ivy": {"role": "worker", "runtime": "claude", "machine": "w1", "can": [], "active": False,
                    "reports_to": "leo"}})
        with hub.LOCK:
            x = lambda sql, args=(): hub.DB.execute(sql, args).lastrowid
            for n in range(1, 27):
                state = ("completed", "failed", "canceled", "rejected")[n % 4] if n < 24 else \
                    ("working", "input-required")[n % 2]
                x("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,started,last_activity,"
                  "attempt,follows,stalled_since) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (hidden if n == 25 else f"Task {n}", f"details of task {n}", "a test passes", "[]",
                   ("leo", "manager")[n % 2], "manager", state, T0 - 900 * (27 - n), T0 - 800 * (27 - n),
                   T0 - 60 * (27 - n), 1, n - 1 if n % 5 == 0 else None, T0 - 300 if n == 26 else None))
            for n in range(1, 6):                       # three open items, then two answered ones
                answered = n > 3
                need = x("INSERT INTO needs(title,why,todo,raised,by,answer,answered,answered_by,options,chosen,kind,"
                         "secret,details,multi,chose) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (f"Item {n}", hidden if n == 1 else "the owner decides", "say yes", T0 - 600 + n, "manager",
                          (hidden if n == 5 else "Yes") if answered else None, T0 - 100 + n if answered else None,
                          "owner" if answered else None, json.dumps(["Yes", "No"]) if n % 2 else None,
                          0 if n == 5 else None, "secret" if n == 3 else None,
                          json.dumps({"kind": "api_key", "env": "SHOP_API_KEY"}) if n == 3 else None,
                          "the long part" if n == 2 else None, 1 if n == 2 else 0,
                          json.dumps([0, 1]) if n == 2 else None))
                x("INSERT INTO need_talk(need,ts,who,text,request_id) VALUES(?,?,?,?,?)",
                  (need, T0 - 500, "owner", hidden if n == 2 else "why this one?", f"talk-{n}"))
            x("UPDATE needs SET door_call=? WHERE id=1", ("ef" * 32,))          # its view reads the fleet's id
            for name, seen in (("manager", T0 - 5), ("leo", T0 - hub.MOBILE_SEEN - 30)):
                x("INSERT OR REPLACE INTO agents(name,last_seen,alive,alive_ts,client,client_seen) VALUES(?,?,?,?,?,?)",
                  (name, seen, "owner-chat", seen, "fleet-helper", seen))
            x("INSERT INTO agent_usage(name,data) VALUES(?,?)",
              ("leo", json.dumps({"limits": {"windows": [{"label": f"window {k}", "used_percent": 10 * k,
                                                          "resets_at": T0 + 3600 * k, "note": "kept out"}
                                                         for k in range(6)]}})))
            x("INSERT INTO agent_limits(agent,since,until,reset_known,task) VALUES(?,?,?,?,?)",
              ("leo", T0 - 300, T0 + 3600, 1, 25))
            x("INSERT INTO agent_limits(agent,since,until,reset_known,task,ended) VALUES(?,?,?,?,?,?)",
              ("manager", T0 - 900, T0 - 600, 1, None, T0 - 600))
            for n, (agent, said) in enumerate((("manager", "hello"), ("manager", "are you there?"), ("leo", "a plan"))):
                event = x("INSERT INTO events(agent,kind,task,text,created,extra,read_at) VALUES(?,?,?,?,?,?,?)",
                          (agent, "say", None, said, T0 - 400 + n, "{}", T0 - 390 + n if n < 2 else None))
                x("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                  "VALUES(?,?,?,?,?,?,?)", (f"req-{n}", "message", said, event, T0 - 400 + n, "mac-app", agent))
            x("INSERT INTO owner_reports(text,about,created,agent,pushed) VALUES(?,?,?,?,?)",
              (hidden, "the export", T0 - 200, "leo", 1))
            hold = x("INSERT INTO holds(task,kind,by,note,state,created,attempt) VALUES(?,?,?,?,?,?,?)",
                     (25, "limit", "leo", hidden, "held", T0 - 20, 1))
            x("INSERT INTO holds(task,kind,by,note,state,created,attempt,released,released_by) "
              "VALUES(?,?,?,?,?,?,?,?,?)",
              (24, "pause", "manager", "a pause", "released", T0 - 900, 1, T0 - 800, "owner"))
            x("INSERT INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created) VALUES(?,?,?,?,?,?,?,?)",
              (25, 1, hold, "toolu_1", hidden, "send", "open", T0 - 20))
            x("INSERT INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created,resolved,by) "
              "VALUES(?,?,?,?,?,?,?,?,?,?)", (24, 1, hold, "toolu_2", "a send", "send", "resolved", T0 - 900,
                                              T0 - 800, "owner"))
            for key, value in (("fleet_id", "fleet-test-1"), ("turn_ended:manager", str(T0 - 50)), ("mgr_flag", "1"),
                               ("mgr_flag_kind", "manager_down"), ("mgr_flag_since", str(T0 - 120)),
                               ("chat_apps_paused", "1")):
                x("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", (key, value))
            hub.commit()

    def test_the_page_of_its_own_moment_is_the_same_bytes_and_statements_as_under_the_lock(self):
        """The phone's page read from its own connection is the same bytes, with the same ETag, as the page read under
        the lock, with the same statements in the same order, for a fleet with nothing yet and for one with every part.
        Of its statements only the start of its read transaction holds the lock (the moment), where the read under the
        lock holds it for the whole build; scrub's one read of the logins and the read of their mark come after the
        build. An unchanged fleet answers 304 from its own moment too."""
        for full in (False, True):
            with self.subTest(full=full):
                if full:
                    self.fill()
                    self.read()     # the first read after logins that no writer named gives them their mark
                hub.readers_for(self.path)
                own, seen = self.statements(self.read)
                hub.readers_for(None)
                locked, before = self.statements(self.read)
                self.assertEqual(own, locked)
                self.assertEqual(own[0], 200)
                start, end = seen.index(("BEGIN", True)), seen.index(("ROLLBACK", False))
                self.assertEqual(seen[start + 1], ("SELECT count(*) FROM sqlite_master", True))
                build = seen[start + 2:end]
                self.assertEqual([s for s, _ in seen[:start] + build + seen[end + 1:]], [s for s, _ in before])
                self.assertGreater(len(build), 30 if full else 10)
                self.assertEqual({held for _, held in build}, {False})
                self.assertEqual({held for _, held in before[start:start + len(build)]}, {True})
                self.assertIn(("SELECT * FROM needs WHERE answer IS NULL ORDER BY id", False), build)
                self.assertEqual(seen[end + 1:], [(hub.LOGINS_READ, True),
                                                  ("SELECT CAST(v AS BLOB) FROM kv WHERE k='login_marks'", True)])
                self.assertEqual(before[start + len(build):], seen[end + 1:])
        page, text = json.loads(own[2]), own[2].decode()
        self.assertEqual(([t["id"] for t in page["tasks"]], [t["id"] for t in page["recent"]]),
                         ([24, 25, 26], list(range(4, 24))))
        self.assertEqual(([n["id"] for n in page["needs"]], [n["id"] for n in page["answered_needs"]]),
                         ([1, 2, 3], [4, 5]))
        self.assertEqual([(a["name"], len(a["usage"]), bool(a["limit"])) for a in page["agents"]],
                         [("manager", 0, False), ("leo", 4, True), ("ivy", 0, False)])
        self.assertEqual((len(page["holds"]), len(page["outcomes"]), page["chat_apps"]), (1, 1, {"paused": True}))
        self.assertEqual(page["counts"], {"tasks_open": 3, "needs_open": 3, "messages": 3, "reports": 1})
        self.assertEqual((page["time"], page["token"], page["needs"][0]["door_fleet"]),
                         (T0, hub.change_token(), "fleet-test-1"))
        self.assertEqual((text.count(hub.MASK), LOGIN in text), (7, False))
        hub.readers_for(self.path)
        again, seen = self.statements(lambda: self.read({"If-None-Match": own[1]}))
        self.assertEqual(again, (304, own[1], b""))
        self.assertIn(("BEGIN", True), seen)

    def test_a_writer_does_not_wait_for_the_page_and_is_not_in_it(self):
        """Two writers come during a read of the phone's page: the first as soon as its moment lets the lock go, and the
        second at the build's first statement, while the build waits for it. Neither waits for the read. The page is
        the one of its moment: without their rows, with the team, the token and the time of before them. The second
        writer's thread reads its own row meanwhile and has no moment: SNAP is each thread's own. A login registered
        after the moment is masked all the same, because scrub reads the logins after the build. The next read has it
        all, with another ETag, and a phone that waits with the token of the first read reads again at once."""
        self.fill()
        hub.q("UPDATE tasks SET title=? WHERE id=24", (f"the new key is {LATER}",))
        clock, seen, real_reader, real_back = {"at": T0}, {}, hub.reader, hub.reader_back
        hub.now.side_effect = lambda: clock["at"]

        def first():                            # as an owner command writes: rows, and the team that goes with them
            hub.ins("INSERT INTO needs(title,why,todo,raised,by) VALUES(?,?,?,?,?)",
                    ("Item 6", "it came during the read", "say yes", T0, "manager"))
            hub.ins("INSERT INTO tasks(title,owner,requester,state,created,needs,attempt) VALUES(?,?,?,?,?,?,?)",
                    ("Task 27", "leo", "manager", "working", T0, "[]", 1))
            register(LATER, "s3")
            with hub.LOCK:
                hub.TEAM.update(agents=dict(hub.TEAM["agents"], uma={"role": "worker", "runtime": "codex",
                                                                    "machine": "w1", "can": []}))
                hub.changed()
            clock["at"] = T0 + 7
            seen["token"] = hub.change_token()

        def second():
            seen["its moment"] = hub.SNAP.conn
            hub.ins("INSERT INTO needs(title,why,todo,raised,by) VALUES(?,?,?,?,?)",
                    ("Item 7", "it came during the build", "say yes", T0, "manager"))
            seen["its rows"] = [r["title"] for r in hub.q("SELECT title FROM needs WHERE title='Item 7'")]

        def run(writer, name):
            thread = threading.Thread(target=writer)
            thread.start()
            thread.join(PATIENCE)
            seen[name] = thread.is_alive()      # it still waits: for the lock, which the read holds

        class Landing:
            """hub.LOCK, which lets the first writer in as soon as the read's moment lets it go."""
            def __init__(self, lock):
                self.lock = lock

            def acquire(self, *args, **kwargs):
                return self.lock.acquire(*args, **kwargs)

            def release(self):
                self.lock.release()
                if seen.get("moment") == threading.get_ident() and not self.lock._is_owned():
                    seen["moment"], seen["moment's token"] = None, hub.change_token()
                    run(first, "first waited")

            __enter__ = acquire

            def __exit__(self, *exc):
                self.release()

            def _is_owned(self):
                return self.lock._is_owned()

        def trace(sql):
            if sql == "SELECT count(*) FROM sqlite_master" and "first waited" not in seen:
                seen["moment"] = threading.get_ident()
            elif sql not in ("BEGIN", "ROLLBACK") and "first waited" in seen and "second waited" not in seen:
                run(second, "second waited")

        def reader():
            got = real_reader()
            if got is not None:
                got[0].set_trace_callback(trace)
            return got

        def reader_back(conn, turn):
            conn.set_trace_callback(None)
            real_back(conn, turn)
        team = list(hub.TEAM["agents"])
        with patch.object(hub, "LOCK", Landing(hub.LOCK)), patch.object(hub, "reader", reader), \
                patch.object(hub, "reader_back", reader_back):
            status, tag, body = self.read()
        page = json.loads(body)
        self.assertEqual((status, seen["first waited"], seen["second waited"]), (200, False, False))
        self.assertEqual((seen["its moment"], seen["its rows"]), (None, ["Item 7"]))
        self.assertEqual([n["title"] for n in page["needs"]], ["Item 1", "Item 2", "Item 3"])
        self.assertEqual([t["id"] for t in page["tasks"]], [24, 25, 26])
        self.assertEqual([a["name"] for a in page["agents"]], team)
        self.assertEqual((page["time"], page["token"]), (T0, seen["moment's token"]))
        self.assertNotEqual(page["token"], seen["token"])
        self.assertEqual(page["tasks"][0]["title"], hub.MASK)
        self.assertNotIn(LATER, body.decode())
        self.assertEqual(self.request(f"/ui/wait?db=test-generation&since={page['token']}&wait=5"),
                         (200, {"db": "test-generation", "token": hub.change_token()}))
        status, newer, body = self.read({"If-None-Match": tag})
        then = json.loads(body)
        self.assertEqual(status, 200)
        self.assertNotEqual(newer, tag)
        self.assertEqual([n["title"] for n in then["needs"]], ["Item 1", "Item 2", "Item 3", "Item 6", "Item 7"])
        self.assertEqual([t["id"] for t in then["tasks"]], [24, 25, 26, 27])
        self.assertEqual([a["name"] for a in then["agents"]], team + ["uma"])
        self.assertEqual((then["token"], then["time"]), (hub.change_token(), T0 + 7))

    def test_the_build_reads_the_records_and_the_team_only_through_its_moment(self):
        """Each function of the hub that the body of the phone's `with state_moment()` reaches reads the records through
        q, q1, read_rows, read_row or db_read (kv_get's since R13), and the team through team_read, which read the
        moment's (SNAP) first, and none writes, as test_state_read holds for GET /ui/state. One that named DB or TEAM
        itself would read the records or the team of now, and a writer would write from a read. scrub is not reached:
        it reads the logins after the build, so that a login registered meanwhile is masked. The scan follows names: a
        call through an attribute (self.x(), obj.y()), a function in a table or code in another module is not followed.
        The block has no self. at all, and this test keeps it so."""
        tree = ast.parse(hub_source())
        functions = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                functions[node.name] = node
                for sub in node.body if isinstance(node, ast.ClassDef) else ():
                    if isinstance(sub, ast.FunctionDef):
                        functions[f"{node.name}.{sub.name}"] = sub

        def names(node):
            return {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        # The route's body is hub.phone_mobile since the connected apps call it too (the build specification of the
        # MCP address, section 4), and the route calls it after ui_allowed. The route is Handler's own method or one of
        # a class of its routes (UiRoutes): the class that Handler takes it from.
        route = next(f"{c.__name__}.ui_mobile" for c in hub.Handler.__mro__ if "ui_mobile" in vars(c))
        self.assertIn("phone_mobile", names(functions[route]))
        block = next(n for n in ast.walk(functions["phone_mobile"]) if isinstance(n, ast.With)
                     and ast.unparse(n.items[0].context_expr) == "state_moment()")
        selfs = [ast.unparse(n) for stmt in block.body for n in ast.walk(stmt)      # the scan cannot follow these
                 if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self"]
        self.assertEqual(selfs, [])
        # q's write path is not followed: inside the moment q reads SNAP.conn and returns before it (execute_committed)
        apart = {"q": {"execute_committed"}}
        reached, todo = set(), [n for stmt in block.body for n in names(stmt) if n in functions]
        while todo:
            name = todo.pop()
            if name not in reached:
                reached.add(name)
                todo.extend(n for n in names(functions[name]) if n in functions and n not in apart.get(name, ()))
        watched = {"DB", "TEAM", "LOCK", "ins", "kv_set", "log", "emit", "transaction", "committed", "log_row",
                   "commit"}
        # chat_stop_tool_ready compares two objects and reads no row, as cursor_on does.
        self.assertEqual({name: names(functions[name]) & watched for name in reached
                          if names(functions[name]) & watched},
                         {"read_rows": {"DB", "LOCK"}, "team_read": {"TEAM"}, "held": {"LOCK"},
                          "db_read": {"LOCK"}, "reader": {"DB"}, "cursor_on": {"DB"}, "chat_stop_tool_ready": {"DB"}})
        self.assertGreater(len(reached), 25)
        self.assertTrue({"mobile_state", "mobile_agent", "need_view", "agents", "setting", "kv_get"} <= reached)
        self.assertNotIn("scrub", reached)
        writes = re.compile(r"\s*(INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER)\b", re.I)     # through q: refused
        self.assertEqual([(name, n.value) for name in sorted(reached) for n in ast.walk(functions[name])
                          if isinstance(n, ast.Constant) and isinstance(n.value, str) and writes.match(n.value)], [])


if __name__ == "__main__":
    unittest.main()
