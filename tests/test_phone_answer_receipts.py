"""The phone's answer to a Needs-you item, with one receipt (api/changes/phone_answer_receipts.md; plan A-604, section 3,
steps 2 and 3): the ping and the phone's read give the card's decision version, the ping its window and its own id; a
press that names them is checked at the hub against this hub's fleet, its records, the card's current version and
option, the ping's window and whether a ping may press this card at all, and refused with `open_current` when any of
them does not hold, with nothing applied. One request_id is one receipt: a retry gets the first one again, and a read
by request_id tells a phone whose answer was lost whether it arrived.

A local hub with test source addresses for the Mac and the phone, and a stand-in of our push side (test_push). No real
network, device, key or AI call."""
import base64
import json
import re
import time
import unittest
import urllib.error
import urllib.request
import uuid
from unittest import mock

import hub
import push
import test_push
from test_mobile import MAC, OTHER, PATIENCE, PHONE, PNG

FLEET = "0123456789abcdef"
DAY = 24 * 3600


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: the harness comes from test_push and test_mobile, whose tests stay in their files."""
    suite = unittest.TestSuite()
    for cls in (Receipts,):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class Receipts(test_push.PushCase):
    def setUp(self):
        super().setUp()
        hub.kv_set("fleet_id", FLEET)
        self.key = self.enrolled()
        self.give(self.key, seal=test_push.SEAL, receipts=True)       # an app that gives back what it was shown
        self.nid = self.raise_item(title="Which name?", options=["Tide", "Harbour", "Neither"])

    # ---- helpers
    def opened(self, payload):
        return json.loads(push.open_sealed(test_push.KEY, base64.b64decode(payload["sealed"])))

    def ping(self):
        """The card's ping, as our side got it, opened as the phone's extension opens it."""
        self.assertTrue(hub.send_ping())
        return self.opened(self.side.got[-1]["body"]["payload"])

    def mobile_need(self, nid=None):
        status, state = self.call("/ui/mobile?db=test-generation", source=PHONE, token=self.key)
        self.assertEqual(status, 200, state)
        return next(n for n in state["needs"] if n["id"] == (nid or self.nid))

    def press(self, said, choice=1, action=None, request_id=None, source=PHONE, token=None, nid=None, **more):
        """The phone's press of option `choice` on the ping `said`, with the fields of the agreed wire."""
        body = dict({"request_id": request_id or str(uuid.uuid4()), "db": said["db"], "choice": choice,
                     "fleet": said.get("hub"), "version": said["version"],
                     "action": action if action is not None else ["Tide", "Harbour", "Neither"][choice]},
                    **{k: said[k] for k in ("ping", "ping_token") if k in said}, **more)
        return self.call(f"/ui/needs/{nid or self.nid}", body, source=source, token=token or self.key)

    def in_app(self, said):
        """What an in-app press names of what it was shown: the ping's fields without the ping (a fresh read)."""
        return {k: v for k, v in said.items() if k not in ("ping", "ping_token")}

    def applied(self):
        """(the card's answer, the owner's answer rows, the agent's say events): what a press changed."""
        return (hub.q1("SELECT answer FROM needs WHERE id=?", (self.nid,))["answer"],
                hub.q1("SELECT COUNT(*) n FROM ui_requests WHERE need_id=?", (self.nid,))["n"],
                hub.q1("SELECT COUNT(*) n FROM events WHERE agent='manager' AND kind='say'")["n"])

    def say_count(self):
        return hub.q1("SELECT COUNT(*) n FROM events WHERE agent='manager' AND kind='say'")["n"]

    def refused(self, got, code):
        status, body = got
        self.assertEqual(status, 409, body)
        self.assertEqual(body.get("code"), code, body)
        self.assertIs(body.get("open_current"), True, body)
        self.assertEqual(self.applied(), (None, 0, 0))
        return body

    # ---- what the phone is given
    def test_the_ping_and_the_read_give_one_version_and_the_ping_its_window(self):
        """The ping's sealed part names the hub, the card's version, its own id and its window; the phone's read
        gives the same version, and its fleet id. Bug: a phone that cannot tell which question it answers."""
        t0 = hub.now()
        said = self.ping()
        row = hub.q1("SELECT * FROM pings WHERE item=? AND kind='needs'", (self.nid,))
        self.assertEqual((said["hub"], said["ping"]), (FLEET, row["id"]))
        self.assertRegex(said["version"], r"\A[0-9a-f]{16}\Z")
        self.assertEqual(said["version"], self.mobile_need()["version"])
        self.assertTrue(t0 + DAY - 5 <= said["expires"] <= hub.now() + DAY + 1, said)
        self.assertNotIn(FLEET, json.dumps({k: v for k, v in self.side.got[-1]["body"]["payload"].items()
                                            if k != "sealed"}))      # the open part says nothing of where
        status, state = self.call("/ui/mobile?db=test-generation", source=PHONE, token=self.key)
        self.assertEqual(state["fleet_id"], FLEET)

    def test_a_press_from_the_ping_records_one_receipt(self):
        said = self.ping()
        status, got = self.press(said)
        self.assertEqual(status, 200, got)
        receipt = got["receipt"]
        self.assertEqual({k: receipt[k] for k in ("request_id", "need", "state", "replayed")},
                         {"request_id": got["request_id"], "need": self.nid, "state": "recorded", "replayed": False})
        self.assertEqual(self.applied(), ("Harbour", 1, 1))

    # ---- two hubs, one fleet id
    def test_two_hubs_with_one_fleet_id_refuse_each_others_answer(self):
        """A copy of the records on a second hub keeps the fleet id and gets another generation: a press made for
        the first hub is refused at the second with open_current, and nothing is applied. Another fleet's press is
        refused by its fleet. Bug: the hub that the phone shows takes an answer that was meant for the other one."""
        said = self.ping()
        self.refused(self.press(dict(said, db="the-other-hubs-generation")), "hub_changed")
        self.refused(self.press(dict(said, hub="fedcba9876543210")), "fleet_mismatch")
        status, got = self.press(said)
        self.assertEqual(status, 200, got)

    # ---- a stale version
    def test_a_press_of_a_changed_card_is_refused_and_an_unrelated_change_is_not(self):
        """The agent replaced the options after the ping: the old version, or an option whose words are not the
        card's any more, is refused. A change that leaves the question and what each option does alone (the
        recommendation, the waits) keeps the version; a change of its why, details or line of what to do does not,
        because those words can name the cost or the recipient. Bug: a press answers a question that the owner never
        saw, or a harmless write makes every ping useless."""
        said = self.ping()
        with hub.LOCK:
            hub.q("UPDATE needs SET recommended=?, awaits=? WHERE id=?", ("Harbour", hub.now(), self.nid))
        self.assertEqual(self.mobile_need()["version"], said["version"])
        for column, words in (("why", "It now costs 900 USD"), ("details", "Paid to another registrar"),
                              ("todo", "Press by Friday")):
            with self.subTest(column=column):
                with hub.LOCK:
                    was = hub.q1(f"SELECT {column} FROM needs WHERE id=?", (self.nid,))[column]
                    hub.q(f"UPDATE needs SET {column}=? WHERE id=?", (words, self.nid))
                self.assertNotEqual(self.mobile_need()["version"], said["version"])
                self.refused(self.press(said), "need_changed")
                with hub.LOCK:
                    hub.q(f"UPDATE needs SET {column}=? WHERE id=?", (was, self.nid))
        self.assertEqual(self.mobile_need()["version"], said["version"])
        with hub.LOCK:
            hub.q("UPDATE needs SET options=? WHERE id=?", (json.dumps(["Tide", "Anchor", "Neither"]), self.nid))
        self.assertNotEqual(self.mobile_need()["version"], said["version"])
        self.refused(self.press(said), "need_changed")
        fresh = dict(self.in_app(said), version=self.mobile_need()["version"])   # the app's read, with no ping
        self.refused(self.press(fresh, action="Harbour"), "need_changed")         # the words he pressed are gone
        status, got = self.press(fresh, action="Anchor")
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied()[0], "Anchor")

    def test_an_unrelated_change_keeps_a_press_valid(self):
        said = self.ping()
        with hub.LOCK:
            hub.q("UPDATE needs SET recommended=?, ask=?, later_until=NULL WHERE id=?", ("Tide", "push", self.nid))
            hub.need_talk_said({"need": self.nid, "text": "Which one costs less?"})
        status, got = self.press(said)
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied()[0], "Harbour")

    def test_an_in_place_rewrite_of_a_team_card_refuses_the_older_ping(self):
        """The existing write that changes an open card in place: team_plan_move puts an open team card onto a
        profile that changed, with a new plan and new Details, under the same id. A press from the ping of the old
        plan is refused and applies nothing; a press of the card as it is now is taken. Bug: an older notice approves
        an effect that the owner never saw. Today only a team card is so rewritten, and its notice has no buttons:
        a press of its current version from a notice is refused too (need_not_on_phone), and applies nothing."""
        old = {"changes": [{"agent": "manager", "base_sha256": "a" * 64, "patch": "budget: 10 USD"}]}
        with hub.LOCK:
            hub.q("UPDATE needs SET team_plan=?, details=? WHERE id=?",
                  (json.dumps(old, sort_keys=True), "Raise the budget to 10 USD a month", self.nid))
        said = self.ping()
        self.assertNotIn("options", said)       # a team card is answered on a Mac or a PC: its notice has no buttons
        said = dict(said, version=self.mobile_need()["version"])        # a phone that presses it all the same
        new = {"changes": [{"agent": "manager", "base_sha256": "b" * 64, "patch": "budget: 900 USD"}]}
        with hub.LOCK:
            hub.team_plan_move(hub.q1("SELECT * FROM needs WHERE id=?", (self.nid,)), new,
                               {"details": "Raise the budget to 900 USD a month"})
        row = hub.q1("SELECT team_plan, details, answer FROM needs WHERE id=?", (self.nid,))
        self.assertEqual((json.loads(row["team_plan"]), row["answer"]), (new, None))      # the same card, rewritten
        self.assertIn("900 USD", row["details"])
        moved = self.applied()                  # (None, 0, 1): the move tells the card's agent of itself
        status, body = self.press(said)
        self.assertEqual((status, body.get("code"), body.get("open_current")), (409, "need_changed", True), body)
        self.assertEqual(self.applied(), moved)
        status, body = self.press(dict(said, version=self.mobile_need()["version"]))
        self.assertEqual((status, body.get("code"), body.get("open_current")), (409, "need_not_on_phone", True), body)
        self.assertEqual(self.applied(), moved)

    def test_an_app_from_before_gets_no_buttons(self):
        """A phone whose push registration did not say `receipts` cannot give back what it was shown: its ping
        carries no options (a tap opens the app), and its press in the app is answered as before. The one that says
        it gets them. Bug: an older app answers a card that changed since its notice."""
        self.assertIn("options", self.ping())
        self.give(self.key, seal=test_push.SEAL)          # the app of before, at its next start
        self.raise_item(title="Which port?", options=["80", "443"])
        said = self.ping()
        self.assertNotIn("options", said)
        self.assertEqual(self.give(self.key, seal=test_push.SEAL, receipts="yes")[0], 400)
        status, got = self.call(f"/ui/needs/{self.nid}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                          "choice": 1}, source=PHONE, token=self.key)
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied()[0], "Harbour")

    def test_a_newer_phone_never_retries_a_refused_press_without_the_fields(self):
        """A phone that said `receipts` sends fleet, version and action with each press: a refused press sent again
        without them, under its own request_id or a new one, is refused and applies nothing. Bug: a resend of a
        refused press goes round the checks."""
        said = self.ping()
        rid = str(uuid.uuid4())
        with hub.LOCK:
            hub.q("UPDATE needs SET options=? WHERE id=?", (json.dumps(["Tide", "Anchor", "Neither"]), self.nid))
        self.refused(self.press(said, request_id=rid), "need_changed")
        for again in (rid, str(uuid.uuid4())):
            with self.subTest(request_id=again):
                status, body = self.call(f"/ui/needs/{self.nid}", {"request_id": again, "db": "test-generation",
                                                                   "choice": 1}, source=PHONE, token=self.key)
                self.assertEqual((status, body.get("code")), (400, "press_fields_missing"), body)
                self.assertEqual(self.applied(), (None, 0, 0))

    def test_an_old_or_foreign_ping_is_refused(self):
        """A ping's window is the hub's own record of the ping, never a number of the phone's: a ping older than a
        day, a ping of another device and a ping of another card are refused with need_expired."""
        said = self.ping()
        with hub.LOCK:
            hub.q("UPDATE pings SET created=? WHERE id=?", (hub.now() - DAY - 60, said["ping"]))
        self.refused(self.press(said), "need_expired")
        self.refused(self.press(dict(said, ping=said["ping"] + 1000)), "need_expired")
        with hub.LOCK:
            hub.q("UPDATE pings SET created=?, device='ipad' WHERE id=?", (hub.now(), said["ping"]))
        self.refused(self.press(said), "need_expired")

    def test_a_card_that_a_ping_may_not_press_any_more_is_refused(self):
        """The card became one whose first option starts on the Mac after the ping: a press from the ping is refused
        with need_not_on_phone, and the version check does not hide it."""
        said = self.ping()
        with hub.LOCK:
            hub.q("UPDATE needs SET add_device=1 WHERE id=?", (self.nid,))
        said = dict(said, version=self.mobile_need()["version"])
        self.refused(self.press(said, choice=0), "need_not_on_phone")

    # ---- a retry, and a lost response
    def test_a_retry_of_one_press_gets_the_first_receipt_and_no_second_effect(self):
        said = self.ping()
        rid = str(uuid.uuid4())
        status, first = self.press(said, request_id=rid)
        self.assertEqual(status, 200, first)
        status, again = self.press(said, request_id=rid)
        self.assertEqual(status, 200, again)
        self.assertTrue(again["receipt"]["replayed"])
        self.assertEqual({k: v for k, v in again["receipt"].items() if k != "replayed"},
                         {k: v for k, v in first["receipt"].items() if k != "replayed"})
        self.assertEqual(self.applied(), ("Harbour", 1, 1))
        # a retry with other words under the same id is no retry
        self.assertEqual(self.press(said, request_id=rid, choice=2)[0], 409)
        self.assertEqual(self.applied(), ("Harbour", 1, 1))

    def test_a_lost_response_is_read_back_by_its_request_id(self):
        """The phone's answer may have arrived when its response was lost: GET /ui/mobile/requests/<id> says
        `recorded` with the receipt, or `none`, and writes nothing. Only the device that sent it reads it."""
        said = self.ping()
        rid = str(uuid.uuid4())
        path = f"/ui/mobile/requests/{rid}?db=test-generation"
        status, before = self.call(path, source=PHONE, token=self.key)
        self.assertEqual((status, before), (200, {"request_id": rid, "state": "none"}))
        status, got = self.press(said, request_id=rid)
        self.assertEqual(status, 200, got)
        status, after = self.call(path, source=PHONE, token=self.key)
        self.assertEqual(status, 200, after)
        self.assertEqual(after, dict(got["receipt"], replayed=False))
        self.assertEqual(self.applied(), ("Harbour", 1, 1))             # the read wrote nothing
        self.assertEqual(self.call(f"/ui/mobile/requests/{rid}?db=other", source=PHONE, token=self.key)[0], 409)
        self.assertEqual(self.call(f"/ui/mobile/requests/not-a-uuid?db=test-generation", source=PHONE,
                                   token=self.key)[0], 400)
        # another enrolled device does not learn of this phone's answer
        hub.TEAM["owner_devices"]["ipad"] = {"label": "iPad", "address": OTHER}
        other = self.enrolled("ipad", source=OTHER)
        status, theirs = self.call(path, source=OTHER, token=other)
        self.assertEqual((status, theirs), (200, {"request_id": rid, "state": "none"}))

    # ---- an answer already recorded elsewhere
    def test_an_answer_recorded_elsewhere_is_refused_with_its_time(self):
        """The owner answered on the Mac after the ping: the phone's press is refused with request_answered,
        open_current and when it was answered, and the Mac's answer stands."""
        said = self.ping()
        status, mac = self.call(f"/ui/needs/{self.nid}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                          "choice": 0})
        self.assertEqual(status, 200, mac)
        status, body = self.press(said)
        self.assertEqual(status, 409, body)
        self.assertEqual((body.get("code"), body.get("open_current")), ("request_answered", True), body)
        self.assertAlmostEqual(body["answered_at"], hub.q1("SELECT answered FROM needs WHERE id=?",
                                                           (self.nid,))["answered"])
        self.assertEqual(hub.q1("SELECT answer FROM needs WHERE id=?", (self.nid,))["answer"], "Tide")

    # ---- review of PR #335 (Hugo's points 1 to 4, Vera's F1 to F3)
    def test_a_retry_is_the_same_press_from_the_same_device_and_needs_no_options_of_today(self):
        """Point 1. The request row keeps what was pressed and where: a retry of its request_id with another action,
        another ping or from another device with the same label gets no receipt (409 command_reused_content), and the
        exact retry gets the first receipt even after the card's options changed. Bug: a changed press, or another
        device, is told that it was recorded; or a lost 200 cannot be read back once the card changed."""
        said = self.ping()
        rid = str(uuid.uuid4())
        status, first = self.press(said, request_id=rid)
        self.assertEqual(status, 200, first)
        hub.TEAM["owner_devices"]["ipad"] = {"label": "iPad", "address": OTHER}
        other = self.enrolled("ipad", source=OTHER)
        for case, got in (("another action", self.press(said, request_id=rid, action="Tide")),
                          ("another ping", self.press(dict(said, ping=said["ping"] + 7), request_id=rid)),
                          ("no ping", self.press(self.in_app(said), request_id=rid)),
                          ("another device", self.press(said, request_id=rid, source=OTHER, token=other))):
            with self.subTest(case=case):
                status, body = got
                self.assertEqual((status, body.get("code")), (409, "command_reused_content"), body)
                self.assertNotIn("receipt", body)
                self.assertEqual(self.applied(), ("Harbour", 1, 1))
        with hub.LOCK:
            hub.q("UPDATE needs SET options=? WHERE id=?", (json.dumps(["Tide"]), self.nid))
        status, again = self.press(said, request_id=rid)
        self.assertEqual(status, 200, again)
        self.assertEqual((again["receipt"]["replayed"], again["receipt"]["at"], again["event_id"]),
                         (True, first["receipt"]["at"], first["event_id"]))
        self.assertEqual(self.applied(), ("Harbour", 1, 1))

    def test_a_receipts_phone_keeps_its_fields_after_apple_ends_its_token(self):
        """Point 2. Apple's 410 deletes the push token row, and the device stays enrolled: its refused press sent
        again without fields is still 400 press_fields_missing, because the enrollment keeps what its app said. Bug:
        the resend takes the path of an app from before and applies the changed option."""
        said = self.ping()
        rid = str(uuid.uuid4())
        with hub.LOCK:
            hub.q("UPDATE needs SET options=? WHERE id=?", (json.dumps(["Tide", "Anchor", "Neither"]), self.nid))
        self.refused(self.press(said, request_id=rid), "need_changed")
        self.raise_item(title="Another card")
        self.side.answer = (200, {"status": 410, "reason": "Unregistered"})
        self.assertTrue(hub.send_ping())
        self.assertIsNone(hub.q1("SELECT 1 FROM owner_device_push WHERE device='iphone'"))     # the token is gone
        self.assertIn("iphone", hub.owner_devices())                                          # the phone is not
        for again in (rid, str(uuid.uuid4())):
            with self.subTest(request_id=again):
                status, body = self.call(f"/ui/needs/{self.nid}", {"request_id": again, "db": "test-generation",
                                                                   "choice": 1}, source=PHONE, token=self.key)
                self.assertEqual((status, body.get("code")), (400, "press_fields_missing"), body)
                self.assertEqual(self.applied(), (None, 0, 0))

    def test_the_fields_are_checked_again_in_the_hold_that_applies_the_press(self):
        """Point 2. The app says receipts between the first check and the hold that applies the press: that hold
        refuses the press without fields too. Bug: a check before the wait alone lets the press through."""
        self.give(self.key, seal=test_push.SEAL)          # an app from before, at the first check
        real = hub.team_plan_ahead

        def between(nid):                       # runs between the first check and the hold that applies it
            with hub.LOCK:
                hub.q("UPDATE owner_device_push SET receipts=1 WHERE device='iphone'")
                if "receipts" in {r["name"] for r in hub.q("PRAGMA table_info(owner_devices)")}:
                    hub.q("UPDATE owner_devices SET receipts=1 WHERE device='iphone'")
            return real(nid)
        hub.team_plan_ahead = between
        try:
            status, body = self.call(f"/ui/needs/{self.nid}", {"request_id": str(uuid.uuid4()),
                                                               "db": "test-generation", "choice": 1},
                                     source=PHONE, token=self.key)
        finally:
            hub.team_plan_ahead = real
        self.assertEqual((status, body.get("code")), (400, "press_fields_missing"), body)
        self.assertEqual(self.applied(), (None, 0, 0))

    def test_ticked_and_stepped_presses_of_a_receipts_phone_name_their_decision(self):
        """Point 3. A receipts phone's press of choices or of steps without fleet and version is 400
        press_fields_missing, before its indexes meet the options of today; with them, a changed card refuses it.
        Bug: an old selection records the words of options that the owner never saw."""
        for source, token in ((MAC, None), (PHONE, self.key)):      # each app says that it draws steps
            status, got = self.call("/ui/state?head=1", source=source, token=token,
                                    headers={"X-Fleet-Draws": hub.NEED_STEPS})
            self.assertEqual(status, 200, got)
        self.assertTrue(hub.apps_draw(hub.NEED_STEPS))
        multi = self.raise_item(title="Which ports?", options=["80", "443", "8080"], multi=True)
        steps = hub.t_raise_needs_you("manager", {"title": "Switch the mail vendor?", "why": "Sends fail.",
                                                  "reason": "money", "steps": [
                                                      {"label": "Vendor", "options": ["Use Postmark", "No"],
                                                       "recommended": "Use Postmark", "ends": ["no"]},
                                                      {"label": "Plan", "question": "Which plan?",
                                                       "options": ["Monthly", "Yearly"], "recommended": "Yearly"}]})
        stepped = int(re.search(r"N-(\d+)", steps).group(1))
        for nid, body in ((multi, {"choices": [0, 1]}), (stepped, {"steps": [0, 1]}), (stepped, {"steps": [1]})):
            with self.subTest(nid=nid, body=body):
                status, got = self.call(f"/ui/needs/{nid}", dict({"request_id": str(uuid.uuid4()),
                                                                 "db": "test-generation"}, **body),
                                        source=PHONE, token=self.key)
                self.assertEqual((status, got.get("code")), (400, "press_fields_missing"), got)
                self.assertIsNone(hub.q1("SELECT answer FROM needs WHERE id=?", (nid,))["answer"])
        old = self.mobile_need(multi)["version"]
        with hub.LOCK:
            hub.q("UPDATE needs SET options=? WHERE id=?", (json.dumps(["22", "80", "443"]), multi))
        status, got = self.call(f"/ui/needs/{multi}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                       "fleet": FLEET, "version": old, "choices": [0, 1]},
                                source=PHONE, token=self.key)
        self.assertEqual((status, got.get("code"), got.get("open_current")), (409, "need_changed", True), got)
        status, got = self.call(f"/ui/needs/{multi}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                       "fleet": FLEET, "version": self.mobile_need(multi)["version"],
                                                       "choices": [1, 2]}, source=PHONE, token=self.key)
        self.assertEqual(status, 200, got)
        self.assertEqual(hub.q1("SELECT answer FROM needs WHERE id=?", (multi,))["answer"], "80; 443")

    def test_a_ping_of_other_records_a_reply_a_buttonless_notice_or_an_older_version_is_refused(self):
        """Point 4. A press from a ping counts only for this generation's ping of the card that offered buttons, with
        the version that it sent: a ping made before a restore, a reply's ping, a notice without buttons, and an old
        ping with the card's newer version and action are refused and apply nothing; an in-app press of the newer
        version, with no ping, is taken. Bug: each of them answers a question that the notice never showed."""
        said = self.ping()
        with hub.LOCK:
            hub.kv_set("db_id", "restored-generation")
        self.refused(self.press(dict(said, db="restored-generation")), "need_expired")
        with hub.LOCK:
            hub.kv_set("db_id", "test-generation")
        hub.need_talk_said({"need": self.nid, "text": "Which one costs less?"})
        hub.t_read_messages("manager", {})
        hub.t_discuss_need("manager", {"need": f"N-{self.nid}", "text": "Harbour costs less."})
        reply = self.ping()
        self.assertNotIn("options", reply)
        self.assertEqual(hub.q1("SELECT kind FROM pings WHERE id=?", (reply["ping"],))["kind"], "talk")
        talked = self.applied()                 # (None, 0, 1): the reply is the agent's say
        status, body = self.press(dict(said, ping=reply["ping"], **({"ping_token": reply["ping_token"]}
                                                                    if "ping_token" in reply else {})))
        self.assertEqual((status, body.get("code")), (409, "need_expired"), body)
        self.assertEqual(self.applied(), talked)
        self.give(self.key, seal=test_push.SEAL)          # the app of before: a notice with no buttons
        hub.ping_need(self.nid)
        plain = self.ping()
        self.assertNotIn("options", plain)
        self.give(self.key, seal=test_push.SEAL, receipts=True)     # then the newer app presses that notice
        status, body = self.press(plain)
        self.assertEqual((status, body.get("code")), (409, "need_not_on_phone"), body)
        self.assertEqual(self.applied(), talked)
        with hub.LOCK:
            hub.q("UPDATE needs SET options=? WHERE id=?", (json.dumps(["Tide", "Anchor", "Neither"]), self.nid))
        fresh = self.mobile_need()["version"]
        status, body = self.press(dict(said, version=fresh), action="Anchor")
        self.assertEqual((status, body.get("code")), (409, "need_changed"), body)
        self.assertEqual(self.applied(), talked)
        status, got = self.press(dict(self.in_app(said), version=fresh), action="Anchor")
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied()[0], "Anchor")

    def held_send(self):
        """One send of this card's queued ping that a proxy's 502 holds (it may have reached the phone): what it said.
        Pings of other cards that are still queued go first, so the held send is this card's own."""
        self.side.answer = (200, {"status": 200, "reason": ""})
        while any(p["state"] == "queued" and p["item"] != self.nid for p in self.pings()):
            self.assertTrue(hub.send_ping())
        sent = min(p["id"] for p in self.pings() if p["state"] == "queued")
        self.side.answer = (502, {"error": "bad_gateway"})
        self.assertTrue(hub.send_ping())
        held = next(p for p in self.pings() if p["id"] == sent)
        self.assertEqual((held["item"], held["state"], held["status"]), (self.nid, "queued", 502))
        hub._ping_hold.update(until=0.0, licence=None)
        hub.PHONE_HOLDS.clear()
        self.side.answer = (200, {"status": 200, "reason": ""})
        said = self.opened(self.side.got[-1]["body"]["payload"])
        self.assertEqual(said["ping"], sent)
        return said

    def test_a_resend_that_offers_other_buttons_or_another_version_has_a_new_token(self):
        """Hugo's point 2 (T-13766). A proxy's 502 holds a sent notice and queues it again. When its resend offers
        buttons that the first did not (the newer app registered in between), or another version of the card (an
        edit in between), the resend gets a new random word, and a press with the first notice's word is refused;
        a resend that offers the same keeps it. Bug: the resend wrote buttons=1 and the new version over the row and
        kept its word, so the first notice's word passed the check of buttons and version."""
        self.give(self.key, seal=test_push.SEAL)                    # the app of before: a notice with no buttons
        hub.ping_need(self.nid)
        first = self.held_send()
        self.assertNotIn("options", first)
        self.give(self.key, seal=test_push.SEAL, receipts=True)     # the newer app, before the resend
        again = self.ping()
        self.assertEqual(again["ping"], first["ping"])
        self.assertIn("options", again)
        self.assertNotEqual(again["ping_token"], first["ping_token"])
        self.refused(self.press(first), "need_expired")
        # an edit between a held send and its resend: the first notice's word with the newer version is refused
        nid = self.raise_item(title="Which colour?", options=["Red", "Blue"])
        self.nid = nid
        shown = self.held_send()
        self.assertIn("options", shown)
        with hub.LOCK:
            hub.q("UPDATE needs SET options=? WHERE id=?", (json.dumps(["Red", "Green"]), nid))
        newer = self.ping()
        self.assertEqual(newer["ping"], shown["ping"])
        self.assertNotEqual((newer["version"], newer["ping_token"]), (shown["version"], shown["ping_token"]))
        self.refused(self.press(dict(shown, version=newer["version"]), choice=1, action="Green"), "need_expired")
        # the same offer again keeps its word
        nid = self.raise_item(title="Which size?", options=["Small", "Large"])
        self.nid = nid
        held = self.held_send()
        same = self.ping()
        self.assertEqual((same["ping"], same["ping_token"], same["version"]),
                         (held["ping"], held["ping_token"], held["version"]))
        status, got = self.press(held, choice=1, action="Large")
        self.assertEqual(status, 200, got)

    def test_a_re_enrolled_phone_offers_no_buttons_until_its_app_says_receipts_again(self):
        """Vera's M3 (T-13765). Enrolling the phone again clears what its app said of receipts, on the enrollment and
        on its push token row alike: its next notice has no buttons, and a press without fields is answered as an app
        of before, until its app registers with receipts again. Bug: the push row kept receipts=1, so the re-enrolled
        phone's pings still carried buttons."""
        key = self.enrolled()
        self.assertIsNone(hub.q1("SELECT receipts FROM owner_devices WHERE device='iphone'")["receipts"])
        self.assertIsNone(hub.q1("SELECT receipts FROM owner_device_push WHERE device='iphone'")["receipts"])
        said = self.ping()
        self.assertNotIn("options", said)
        self.assertEqual(hub.q1("SELECT buttons FROM pings WHERE id=?", (said["ping"],))["buttons"], 0)
        self.give(key, seal=test_push.SEAL, receipts=True)
        hub.ping_need(self.nid)
        self.assertIn("options", self.ping())

    # ---- a new setup of the same device name (Vera's N1 and Hugo's points 1 and 2, T-13924 and T-13925)
    def test_a_new_key_of_the_same_name_reads_and_replays_none_of_the_old_answers(self):
        """The phone takes a new key under its name (enroll_device). The old key's answer keeps its request_id, so a
        press of it from the new key is a refusal and never a second answer, and the receipt read gives the new key
        `none`. Bug: the old rows kept the device name, so the new setup read the old receipt and replayed it."""
        said = self.ping()
        rid = str(uuid.uuid4())
        status, got = self.press(said, request_id=rid)
        self.assertEqual(status, 200, got)
        path = f"/ui/mobile/requests/{rid}?db=test-generation"
        self.assertEqual(self.call(path, source=PHONE, token=self.key)[1]["state"], "recorded")
        key = self.enrolled()
        self.give(key, seal=test_push.SEAL, receipts=True)
        status, read = self.call(path, source=PHONE, token=key)
        self.assertEqual((status, read), (200, {"request_id": rid, "state": "none"}))
        status, again = self.press(said, request_id=rid, token=key)
        self.assertEqual((status, again.get("code")), (409, "command_reused_content"), again)
        self.assertNotIn("receipt", again)
        self.assertEqual(self.applied(), ("Harbour", 1, 1))
        self.assertEqual(hub.q1("SELECT device FROM ui_requests WHERE request_id=?", (rid,))["device"],
                         hub.NO_OWNER_PLACE)
        # the new key's own answers are its own again
        nid = self.raise_item(title="Which day?", options=["Monday", "Friday"])
        self.nid = nid
        mine = self.ping()
        rid2 = str(uuid.uuid4())
        status, got = self.press(mine, choice=1, action="Friday", request_id=rid2, token=key)
        self.assertEqual(status, 200, got)
        status, again = self.press(mine, choice=1, action="Friday", request_id=rid2, token=key)
        self.assertEqual(status, 200, again)
        self.assertTrue(again["receipt"]["replayed"])
        self.assertEqual(self.call(f"/ui/mobile/requests/{rid2}?db=test-generation", source=PHONE,
                                   token=key)[1]["state"], "recorded")

    def test_an_old_notice_after_a_new_key_is_expired_and_the_card_stays_open(self):
        """A notice that the old setup got, sent and held alike, is need_expired from the new key and leaves the card
        open; a held notice that goes again gets a new random word. Bug: the ping rows kept their word, buttons and
        device name, so the old notice closed the card from the new setup."""
        sent = self.ping()
        hub.ping_need(self.nid)
        held = self.held_send()
        self.assertTrue(hub.q1("SELECT token FROM pings WHERE id=?", (held["ping"],))["token"])
        key = self.enrolled()
        self.give(key, seal=test_push.SEAL, receipts=True)
        for old in (sent, held):
            with self.subTest(ping=old["ping"]):
                self.refused(self.press(old, token=key), "need_expired")
        self.assertEqual({(p["token"], p["buttons"]) for p in self.pings() if p["device"] == "iphone"},
                         {(None, None)})
        again = self.ping()
        self.assertEqual(again["ping"], held["ping"])
        self.assertNotEqual(again["ping_token"], held["ping_token"])
        self.refused(self.press(held, token=key), "need_expired")
        status, got = self.press(again, token=key)
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied(), ("Harbour", 1, 1))

    def test_a_removed_devices_notice_answers_nothing_for_a_new_device_of_its_name(self):
        """The owner removes the phone (save_owner_device): its ping rows lose their word and buttons in the same
        transaction, so a new phone that gets the name, through the hub or a reload of team.json, answers nothing
        with the old notice. Bug: the rows kept the name and the word, and the new phone's press closed the card."""
        said = self.ping()
        team = json.loads(json.dumps(hub.TEAM))

        def save(base, change, message, by="owner"):
            edited = json.loads(json.dumps(hub.TEAM))
            changed = change(edited)
            hub.TEAM = edited
            return {"changed": bool(changed)}
        with mock.patch.object(hub, "save_integration", save):
            hub.save_owner_device({"device": "iphone", "delete": True, "base_sha256": None})
        self.assertNotIn("iphone", hub.owner_devices())
        self.assertEqual(dict(hub.q1("SELECT token, buttons FROM pings WHERE id=?", (said["ping"],))),
                         {"token": None, "buttons": None})
        hub.TEAM = team                                     # the name back, as a reload of team.json gives it
        key = hub.enroll_device("iphone", hub.new_device_code("iphone")["code"])["key"]
        self.give(key, seal=test_push.SEAL, receipts=True)
        self.refused(self.press(said, token=key), "need_expired")

    # ---- a request that waited while its device name took a new key (Hugo's points 1 and 2, T-13970)
    def held(self, name, swap, call):
        """call(), with swap() run once at the hub's first use of hub.<name> in it: after the route checked the old
        key, before the hold that writes, replays or reads."""
        real = getattr(hub, name)

        def between(*args, **kwargs):
            setattr(hub, name, real)
            swap()
            return real(*args, **kwargs)
        setattr(hub, name, between)
        try:
            return call()
        finally:
            setattr(hub, name, real)

    def new_setup(self, then=None, receipts=True):
        """The phone takes a new key under its name, registers with it, and then does `then` with it."""
        key = self.enrolled()
        self.give(key, seal=test_push.SEAL, **({"receipts": True} if receipts else {}))
        self.new_key = key
        if then:
            then(key)

    def test_a_press_that_waited_while_the_name_took_a_new_key_writes_nothing(self):
        """Hugo's probe: an in-app press passes the old key's check, the name takes a new key, and the press goes on.
        It writes no answer, and the new key reads none. Bug: the hold checked the name and its address alone, so the
        old key's press wrote an answer that the new setup read as its own. Also an app from before, whose press names
        no decision and meets only the hold's own check."""
        said = self.ping()
        in_app = {"db": said["db"], "choice": 1, "fleet": said["hub"], "version": said["version"], "action": "Harbour"}
        before = {"db": "test-generation", "choice": 1}
        for body, receipts in ((in_app, True), (before, False)):
            with self.subTest(receipts=receipts):
                if not receipts:
                    self.give(self.key, seal=test_push.SEAL)          # an app from before
                rid = str(uuid.uuid4())
                status, got = self.held("team_plan_ahead", lambda: self.new_setup(receipts=receipts),
                                        lambda: self.call(f"/ui/needs/{self.nid}", dict(body, request_id=rid),
                                                          source=PHONE, token=self.key))
                self.key = self.new_key                         # each case on its own, whatever the last one gave
                self.assertEqual((status, got.get("code")), (403, "not_owner_device"), got)
                self.assertEqual(self.applied(), (None, 0, 0))
                status, read = self.call(f"/ui/mobile/requests/{rid}?db=test-generation", source=PHONE,
                                         token=self.new_key)
                self.assertEqual((status, read), (200, {"request_id": rid, "state": "none"}))
        status, got = self.call(f"/ui/needs/{self.nid}", dict(before, request_id=str(uuid.uuid4())), source=PHONE,
                                token=self.key)
        self.assertEqual(status, 200, got)                     # the new setup's own press answers

    def test_a_replay_that_waited_while_the_name_took_a_new_key_gets_nothing(self):
        """The old key's press waits; the new key sends the same request_id and body, which records. The old key's
        press, on again, is no replay of it. Bug: the replay compared the name, so it gave the old key the new
        setup's answer and receipt."""
        said = self.in_app(self.ping())
        # before the first check (phone_decision_shape) and before the hold that applies it (team_plan_ahead)
        for where in ("phone_decision_shape", "team_plan_ahead"):
            with self.subTest(where=where):
                rid, mine, says = str(uuid.uuid4()), [], self.say_count()

                def swap():
                    self.new_setup(lambda key: mine.append(self.press(said, request_id=rid, token=key)))
                status, got = self.held(where, swap, lambda: self.press(said, request_id=rid))
                self.key = self.new_key
                self.nid, nid = self.raise_item(title="Which name?", options=["Tide", "Harbour", "Neither"]), self.nid
                said = self.in_app(self.ping())                     # the next case's card
                self.assertEqual(mine[0][0], 200, mine)
                self.assertEqual((status, got.get("code")), (403, "not_owner_device"), got)
                self.assertNotIn("receipt", got)
                self.assertEqual((hub.q1("SELECT answer FROM needs WHERE id=?", (nid,))["answer"],
                                  hub.q1("SELECT COUNT(*) n FROM ui_requests WHERE need_id=?", (nid,))["n"],
                                  self.say_count()), ("Harbour", 1, says + 1))       # the new key's answer alone

    def test_a_receipt_read_that_waited_while_the_name_took_a_new_key_reads_none(self):
        """The old key's GET passes its check and waits; the new key answers with that request_id. The old key's
        read, on again, gives none. Bug: the read compared the name, so the old key read the new setup's receipt."""
        said, rid = self.in_app(self.ping()), str(uuid.uuid4())
        path = f"/ui/mobile/requests/{rid}?db=test-generation"
        mine = []

        def swap():
            self.new_setup(lambda key: mine.append(self.press(said, request_id=rid, token=key)))
        status, read = self.held("kv_get", swap, lambda: self.call(path, source=PHONE, token=self.key))
        self.assertEqual(mine[0][0], 200, mine)
        self.assertEqual((status, read), (200, {"request_id": rid, "state": "none"}))
        self.assertEqual(self.call(path, source=PHONE, token=self.new_key)[1]["state"], "recorded")

    def test_an_answer_without_the_fields_replays_to_its_own_setup_alone(self):
        """Hugo's point 2: an app from before answers with none of the fields, and the name takes a new key. The same
        body from the new key is command_reused_content, with nothing of the first answer; the old setup's own retry
        was its replay, and a chat message's retry stays as it was. Bug: that replay compared the client and the
        content alone, and gave the new key the old answer and its option."""
        self.give(self.key, seal=test_push.SEAL)          # an app from before
        rid = str(uuid.uuid4())
        body = {"request_id": rid, "db": "test-generation", "choice": 1}
        path = f"/ui/mobile/requests/{rid}?db=test-generation"
        message = self.command(text="Ship it on Friday.")
        for _ in range(2):
            status, got = self.call(f"/ui/needs/{self.nid}", body, source=PHONE, token=self.key)
            self.assertEqual(status, 200, got)
        self.assertTrue(got["replayed"])
        self.assertEqual(self.call(path, source=PHONE, token=self.key)[1]["state"], "recorded")
        self.assertEqual(self.call("/ui/messages", message, source=PHONE, token=self.key)[0], 200)
        says = self.say_count()
        key = self.enrolled()
        self.assertEqual(self.call(path, source=PHONE, token=key)[1]["state"], "none")
        status, again = self.call(f"/ui/needs/{self.nid}", body, source=PHONE, token=key)
        self.assertEqual((status, again.get("code")), (409, "command_reused_content"), again)
        self.assertNotIn("chosen", again)
        self.assertEqual(self.applied()[:2], ("Harbour", 1))
        self.assertEqual(self.say_count(), says)                   # the answer's and the message's say alone
        status, again = self.call("/ui/messages", message, source=PHONE, token=key)
        self.assertEqual((status, again.get("replayed")), (200, True), again)

    def test_a_failed_answer_leaves_no_receipt_and_the_press_is_written_only_inside_it(self):
        """CI run 50825802410 (test_write_atomic): the press and the answer are one write. When the answer's
        transaction fails after the press was written into it, nothing of either stays: no request row, no answer,
        no receipt, and the read by request_id says `none`; and the press's write refuses to run outside a
        transaction. Bug: phone_press_rows wrote with a plain DB.execute that no guard held to the answer's
        transaction."""
        said = self.ping()
        rid = str(uuid.uuid4())
        real = hub.phone_press_rows

        def then_fail(request_id):
            real(request_id)
            raise hub.Refusal(409, "the answer's write failed after its press")
        with mock.patch.object(hub, "phone_press_rows", then_fail):
            status, body = self.press(said, request_id=rid)
        self.assertEqual(status, 409, body)
        self.assertNotIn("receipt", body)
        self.assertEqual(self.applied(), (None, 0, 0))
        self.assertIsNone(hub.q1("SELECT 1 FROM ui_requests WHERE request_id=?", (rid,)))
        status, read = self.call(f"/ui/mobile/requests/{rid}?db=test-generation", source=PHONE, token=self.key)
        self.assertEqual((status, read["state"]), (200, "none"), read)
        hub.PHONE_PRESS.now = (rid, "{}")
        try:
            with hub.LOCK, self.assertRaises(Exception):
                hub.phone_press_rows(rid)
        finally:
            hub.PHONE_PRESS.now = None
        status, got = self.press(said, request_id=rid)          # the same press again is applied, once
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied(), ("Harbour", 1, 1))

    def test_a_twin_hubs_ping_of_the_same_id_is_refused(self):
        """Vera's F1. A copy of the records with the same fleet id counts the same ping ids: its own ping of this
        card to this phone has the id of the other hub's ping. The other hub's notice, pressed with this hub's
        generation, is refused (need_expired), because each ping has its own random word; this hub's own is taken.
        Bug: the twin applies an answer that the owner gave to the other hub's notice."""
        theirs = self.ping()
        with hub.LOCK:
            hub.kv_set("db_id", "twin-generation")
            hub.q("DELETE FROM pings WHERE id=?", (theirs["ping"],))
        hub.ping_need(self.nid)
        ours = self.ping()
        self.assertEqual((ours["ping"], ours["version"], ours["hub"]), (theirs["ping"], theirs["version"], FLEET))
        self.refused(self.press(dict(theirs, db="twin-generation")), "need_expired")
        status, got = self.press(ours)
        self.assertEqual(status, 200, got)

    def test_a_replaced_card_is_a_changed_question(self):
        """Vera's F2. The agent replaced the card after the ping: the press is need_changed, never "Already
        answered", which the owner never did."""
        said = self.ping()
        hub.need_talk_said({"need": self.nid, "text": "Is there a fourth name?"})
        hub.t_raise_needs_you("manager", {"title": "Which name?", "why": "The card is the owner's",
                                          "what_to_do": "Press one", "reason": "person",
                                          "options": ["Tide", "Harbour", "Quay"], "replaces": f"N-{self.nid}"})
        self.assertTrue(hub.q1("SELECT replaced_by FROM needs WHERE id=?", (self.nid,))["replaced_by"])
        status, body = self.press(said)
        self.assertEqual((status, body.get("code"), body.get("open_current")), (409, "need_changed", True), body)

    def test_a_hub_with_no_fleet_id_takes_fleet_null(self):
        """Vera's F3. A hub that has no fleet id yet sends no `hub`: a receipts phone's press names `fleet: null`,
        and it is taken; another fleet's id is still refused. Bug: every option press of the newer app is a 400."""
        with hub.LOCK:
            hub.q("DELETE FROM kv WHERE k='fleet_id'")
        said = self.ping()
        self.assertNotIn("hub", said)
        self.refused(self.press(dict(said, hub=FLEET)), "fleet_mismatch")
        status, got = self.press(said)
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied()[0], "Harbour")

    # ---- a push registration that waited, and the upgrade (Hugo's points 1 and 2, T-14001; Vera's N3, T-14000)
    def test_a_push_registration_that_waited_while_the_name_took_a_new_key_changes_nothing(self):
        """Hugo's point 1: the old key's registration passes the route's check and waits; the name takes a new key,
        whose app registers with receipts. The old one, on again, is 403 and leaves the new setup's token, seal and
        receipts, and no record of its request_id. Bug: the locked write checked no key, so it put the old app's
        token and seal over the new one's and cleared its receipts."""
        rid = str(uuid.uuid4())
        old_seal = base64.b64encode(bytes(range(1, 33))).decode()

        def swap():
            self.new_setup()                                    # registers TOKEN, SEAL and receipts for the new key
        status, got = self.held_push(swap, lambda: self.give(self.key, request_id=rid, token="cd" * 32,
                                                             seal=old_seal))
        self.assertEqual((status, got.get("code")), (403, "not_owner_device"), got)
        row = hub.q1("SELECT token, seal, receipts FROM owner_device_push WHERE device='iphone'")
        self.assertEqual(dict(row), {"token": test_push.TOKEN, "seal": test_push.SEAL, "receipts": 1})
        self.assertEqual(hub.q1("SELECT receipts FROM owner_devices WHERE device='iphone'")["receipts"], 1)
        self.assertIsNone(hub.q1("SELECT 1 FROM ui_controls WHERE request_id=?", (rid,)))
        status, got = self.give(self.new_key, seal=test_push.SEAL, receipts=True)
        self.assertEqual(status, 200, got)                     # the new setup's own registration is taken

    def held_push(self, swap, call):
        """call(), with swap() run once while the push route reads its body: after ui_allowed checked the old key,
        before the hold that writes (push.seal_key runs in the route's read)."""
        real = push.seal_key

        def between(*args, **kwargs):
            push.seal_key = real
            swap()
            return real(*args, **kwargs)
        push.seal_key = between
        try:
            return call()
        finally:
            push.seal_key = real

    def test_the_upgrade_takes_every_device_answer_of_before_from_the_name(self):
        """Hugo's point 2 (T-14001), and Hugo's point 1 and Vera's N2 (T-14019, T-14018): before
        phone_answer_receipts, a new key of the name left the name on the old key's answers, and an old key's answer
        that waited for LOCK while the name took a new key was written after the enrolment. No row shows its setup,
        so the upgrade's migration takes the place of every device answer: at or before the enrolment, a tie, after
        it (the old key's late one, and the new key's own), and of a name with no enrolment. Each keeps its
        request_id; a row of no device and a message stay, and the push registrations of before end. The new key
        then reads `none`, its press of an old request_id is refused, and its repeat of an old registration is 403.
        Bug: the timestamp rule kept the name on the old key's late answer, so the new key read its receipt and
        replayed it; and the new key's repeat of the old setup's registration got its result."""
        self.give(self.key, seal=test_push.SEAL)                  # an app from before: its presses name nothing
        claim = {"request_id": str(uuid.uuid4()), "db": "test-generation", "token": test_push.TOKEN,
                 "environment": "production", "seal": test_push.SEAL}
        self.assertEqual(self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=self.key)[0], 200)
        kept = hub.q1("SELECT body FROM ui_controls WHERE request_id=?", (claim["request_id"],))["body"]
        rid, tie, late = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        body = {"request_id": rid, "db": "test-generation", "choice": 1}
        status, got = self.call(f"/ui/needs/{self.nid}", body, source=PHONE, token=self.key)
        self.assertEqual(status, 200, got)
        second = self.raise_item(title="Which day?", options=["Monday", "Friday"])
        status, got = self.call(f"/ui/needs/{second}", {"request_id": tie, "db": "test-generation", "choice": 0},
                                source=PHONE, token=self.key)
        self.assertEqual(status, 200, got)
        fourth = self.raise_item(title="Which crate?", options=["Oak", "Pine"])
        status, got = self.call(f"/ui/needs/{fourth}", {"request_id": late, "db": "test-generation", "choice": 0},
                                source=PHONE, token=self.key)
        self.assertEqual(status, 200, got)
        mac = self.command(text="Ship it on Friday.")
        self.assertEqual(self.call("/ui/messages", mac)[0], 200)
        key = self.enrolled()
        self.give(key, seal=test_push.SEAL)
        third = self.raise_item(title="Which port?", options=["Tide", "Harbour"])
        mine = str(uuid.uuid4())
        status, got = self.call(f"/ui/needs/{third}", {"request_id": mine, "db": "test-generation", "choice": 1},
                                source=PHONE, token=key)
        self.assertEqual(status, 200, got)
        lost = str(uuid.uuid4())
        enrolled = hub.q1("SELECT created FROM owner_devices WHERE device='iphone'")["created"]
        with hub.LOCK:
            # the records as the hub of before left them: the old answers keep the name, one at the enrolment's time
            # and the old key's late answer, written after the enrolment; the registration's claim as it was
            hub.q("UPDATE ui_requests SET device='iphone' WHERE request_id IN (?,?,?)", (rid, tie, late))
            hub.q("UPDATE ui_requests SET created=? WHERE request_id=?", (enrolled, tie))
            hub.q("UPDATE ui_requests SET created=? WHERE request_id=?", (enrolled + 1, mine))
            hub.q("UPDATE ui_requests SET created=? WHERE request_id=?", (enrolled + 2, late))
            hub.q("UPDATE ui_controls SET body=? WHERE request_id=?", (kept, claim["request_id"]))
            hub.q("INSERT INTO ui_requests(request_id,kind,event_id,created,client,device) "
                  "VALUES(?,'message',0,?,'founderizer-swift/1/test','ipad')", (lost, hub.now()))
            hub.q("ALTER TABLE ui_requests DROP COLUMN pressed")
            before = hub.q1("SELECT COUNT(*) n FROM ui_requests")["n"]
            self.assertEqual(hub.migrate(), [])
            places = {r["request_id"]: r["device"] for r in hub.q("SELECT request_id, device FROM ui_requests")}
            self.assertEqual(len(places), before)                # each request_id stays
            self.assertEqual(hub.migrate(), [])                  # and the step is once
        self.assertEqual({r: places[r] for r in (rid, tie, late, mine, lost, mac["request_id"])},
                         {rid: hub.NO_OWNER_PLACE, tie: hub.NO_OWNER_PLACE, late: hub.NO_OWNER_PLACE,
                          mine: hub.NO_OWNER_PLACE, lost: "ipad", mac["request_id"]: hub.OWNER_COMPUTER_PLACE})
        for old in (rid, late):
            status, read = self.call(f"/ui/mobile/requests/{old}?db=test-generation", source=PHONE, token=key)
            self.assertEqual((status, read), (200, {"request_id": old, "state": "none"}))
        says = self.say_count()
        for nid, old, choice in ((self.nid, rid, 1), (fourth, late, 0)):
            status, again = self.call(f"/ui/needs/{nid}", {"request_id": old, "db": "test-generation",
                                                           "choice": choice}, source=PHONE, token=key)
            self.assertEqual((status, again.get("code")), (409, "command_reused_content"), again)
        self.assertEqual(self.say_count(), says)
        status, again = self.call(f"/ui/needs/{third}", {"request_id": mine, "db": "test-generation", "choice": 1},
                                  source=PHONE, token=key)
        self.assertEqual((status, again.get("code")), (409, "command_reused_content"), again)  # every answer of before
        status, again = self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=key)
        self.assertEqual((status, again.get("code")), (403, "not_owner_device"), again)

    def test_the_mac_keeps_the_replay_of_its_answer_of_before_the_place(self):
        """Vera's N3: an answer of the Mac written before ui_requests.device has no place (NO_OWNER_PLACE). The Mac's
        retry of its request_id is its replay, as the comment of the message replay says; a phone's is refused.
        Bug: the place check of a card's answer gave the Mac 409 command_reused_content."""
        rid = str(uuid.uuid4())
        body = {"request_id": rid, "db": "test-generation", "choice": 1}
        status, got = self.call(f"/ui/needs/{self.nid}", body)
        self.assertEqual(status, 200, got)
        # Hugo's point, T-14042: a row of before the column can hold SQL NULL as well as NO_OWNER_PLACE
        for place in (None, hub.NO_OWNER_PLACE):
            with hub.LOCK:
                hub.q("UPDATE ui_requests SET device=? WHERE request_id=?", (place, rid))
            status, again = self.call(f"/ui/needs/{self.nid}", body)
            self.assertEqual((status, again.get("replayed"), again.get("event_id")), (200, True, got["event_id"]),
                             (place, again))
        self.give(self.key, seal=test_push.SEAL)                  # a phone from before sends the same body
        status, again = self.call(f"/ui/needs/{self.nid}", body, source=PHONE, token=self.key)
        self.assertEqual((status, again.get("code")), (409, "command_reused_content"), again)
        self.assertEqual(self.applied(), ("Harbour", 1, 1))

    def test_a_late_first_send_keeps_its_buttons_no_longer_than_their_window(self):
        """Hugo, T-14054: a ping queued a while before its first send (a hub that was down) offers buttons only inside
        its press window, and Apple keeps it no longer than that window; one sent after it is a notice only. Bug: a
        first send got a day from its send, so its buttons outlived the window that the hub checks."""
        with hub.LOCK:
            hub.q("UPDATE pings SET created=? WHERE item=? AND state='queued'",
                  (hub.now() - hub.PHONE_PRESS_WINDOW + 3600, self.nid))
        said = self.ping()
        made = hub.q1("SELECT created FROM pings WHERE id=?", (said["ping"],))["created"]
        self.assertIn("options", said)
        self.assertLessEqual(self.side.got[-1]["body"]["expires"], made + hub.PHONE_PRESS_WINDOW)
        late = self.raise_item(title="Which dock?", options=["North", "South"])
        with hub.LOCK:
            hub.q("UPDATE pings SET created=? WHERE item=? AND state='queued'",
                  (hub.now() - hub.PHONE_PRESS_WINDOW - 60, late))
        said = self.ping()
        self.assertNotIn("options", said)
        self.assertEqual(hub.q1("SELECT buttons FROM pings WHERE id=?", (said["ping"],))["buttons"], 0)

    def test_the_first_upgrade_of_a_records_of_before_the_device_column_ends_its_push_claims(self):
        """Hugo, T-14065: records of before ui_requests.device have no device's answer, but their push claims end all
        the same, and the column comes from that step alone. Bug: the step ran only with the device column, so the
        column loop added pressed and the claims never ended."""
        claim = {"request_id": str(uuid.uuid4()), "db": "test-generation", "token": test_push.TOKEN,
                 "environment": "production", "seal": test_push.SEAL, "receipts": True}
        self.assertEqual(self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=self.key)[0], 200)
        with hub.LOCK:
            hub.q("UPDATE ui_controls SET body='{}' WHERE request_id=?", (claim["request_id"],))
            for index in [r["name"] for r in hub.q("PRAGMA index_list(ui_requests)")
                          if not r["name"].startswith("sqlite_")]:
                if "device" in {c["name"] for c in hub.q(f"PRAGMA index_info({index})")}:
                    hub.q(f"DROP INDEX {index}")
            hub.q("ALTER TABLE ui_requests DROP COLUMN pressed")
            hub.q("ALTER TABLE ui_requests DROP COLUMN device")
            self.assertEqual(hub.migrate(), [])
            self.assertEqual(hub.q1("SELECT body FROM ui_controls WHERE request_id=?", (claim["request_id"],))
                             ["body"], hub.PUSH_CLAIM_ENDED)
            self.assertLessEqual({"device", "pressed"}, {r["name"] for r in hub.q("PRAGMA table_info(ui_requests)")})
            self.assertEqual(hub.migrate(), [])

    def test_a_first_send_whose_window_ends_while_it_is_made_offers_no_buttons(self):
        """Hugo, T-14070: the buttons are chosen in the hold that makes the send, and the window can end before the
        notice is built. It then goes as a plain notice. Bug: it carried the buttons chosen a moment before, which
        the hub refuses at once."""
        real, ahead = hub.now, {"by": 0.0}
        counted = hub.owner_count
        with hub.LOCK:
            hub.q("UPDATE pings SET created=? WHERE item=? AND state='queued'",
                  (real() - hub.PHONE_PRESS_WINDOW + 5, self.nid))

        def count(*args, **kwargs):          # the window ends while the send is made
            ahead["by"] = 10.0
            return counted(*args, **kwargs)
        with mock.patch.object(hub, "now", lambda: real() + ahead["by"]), mock.patch.object(hub, "owner_count", count):
            said = self.ping()
        self.assertEqual(ahead["by"], 10.0)
        self.assertNotIn("options", said)
        made = hub.q1("SELECT created FROM pings WHERE id=?", (said["ping"],))["created"]
        self.assertGreater(self.side.got[-1]["body"]["expires"], made + hub.PHONE_PRESS_WINDOW)   # a plain notice's day

    def test_a_window_that_ends_while_the_words_are_made_gives_a_plain_notice(self):
        """Hugo, T-14093: the notice's words and buttons are screened after the window is read, and the screening can
        wait. A window that ends meanwhile gives a plain notice with a plain notice's day. Bug: the buttons went."""
        real, ahead, made = hub.now, {"by": 0.0}, hub.ping_buttons
        with hub.LOCK:
            hub.q("UPDATE pings SET created=? WHERE item=? AND state='queued'",
                  (real() - hub.PHONE_PRESS_WINDOW + 5, self.nid))
        calls = []

        def screened(*args, **kwargs):      # the hold's choice, then the payload's, which waits past the window
            calls.append(1)
            if len(calls) == 2:
                ahead["by"] = 10.0
            return made(*args, **kwargs)
        with mock.patch.object(hub, "now", lambda: real() + ahead["by"]), mock.patch.object(hub, "ping_buttons",
                                                                                            screened):
            said = self.ping()
        self.assertGreaterEqual(len(calls), 2)
        self.assertNotIn("options", said)
        created = hub.q1("SELECT created FROM pings WHERE id=?", (said["ping"],))["created"]
        self.assertGreater(self.side.got[-1]["body"]["expires"], created + hub.PHONE_PRESS_WINDOW)

    def test_a_plain_offer_never_gains_buttons_when_its_notice_is_made(self):
        """Hugo, T-14093: the hold saves the offer with its token; a later screening that would allow buttons does
        not add them to a plain offer. Bug: the payload screened again and sent buttons under the plain offer's token,
        whose press is need_not_on_phone."""
        made, calls = hub.ping_buttons, []

        def screened(*args, **kwargs):      # masked when the hold chose, clear when the payload is made
            calls.append(1)
            return None if len(calls) == 1 else made(*args, **kwargs)
        with mock.patch.object(hub, "ping_buttons", screened):
            said = self.ping()
        self.assertNotIn("options", said)
        self.assertEqual(hub.q1("SELECT buttons FROM pings WHERE id=?", (said["ping"],))["buttons"], 0)

    def test_a_plain_notice_and_a_resend_with_buttons_never_share_a_token(self):
        """Hugo, T-14095: the hold offers buttons, the payload's screening drops them, and the plain notice that goes
        meets a proxy's 502; the resend screens them in again. The plain notice is saved as a plain offer of its own
        word first, so the resend with buttons has a new word. Bug: both notices carried one word."""
        made, calls = hub.ping_buttons, []

        def screened(need, *args, **kwargs):     # this card's buttons pass the hold, then the payload drops them
            if need["id"] == self.nid:
                calls.append(1)
                if len(calls) == 2:
                    return None
            return made(need, *args, **kwargs)
        with mock.patch.object(hub, "ping_buttons", screened):
            first = self.held_send()
        self.assertEqual(len(calls), 2)
        self.assertNotIn("options", first)
        row = hub.q1("SELECT token, buttons FROM pings WHERE id=?", (first["ping"],))
        self.assertEqual((row["token"], row["buttons"]), (first["ping_token"], 0))
        again = self.ping()
        self.assertEqual(again["ping"], first["ping"])
        self.assertIn("options", again)
        self.assertNotEqual(again["ping_token"], first["ping_token"])
        self.refused(self.press(first), "need_expired")
        status, got = self.press(again)
        self.assertEqual(status, 200, got)

    def test_a_ping_id_beyond_sqlites_integers_is_an_expired_ping(self):
        """Hugo, T-14095 and T-14106: a ping id below 1 or larger than SQLite binds names no ping, and is refused as
        need_expired. Bug: the lookup raised OverflowError, and an id below 1 got a 400."""
        said = self.ping()
        for ping in (2 ** 63, 0, -1, -2 ** 63 - 1):         # T-14106: below 1 too, at both ends of the range
            self.refused(self.press(dict(said, ping=ping, ping_token="a" * 32)), "need_expired")
        self.assertEqual(self.applied()[0], None)

    def test_a_notice_whose_offer_ended_while_it_was_made_is_not_sent_and_is_made_again(self):
        """Hugo, T-14106: a new setup of the device clears the row's offer while the notice is made. The send stops
        and the ping is queued again, then made with a new word of the new offer. Bug: the old offer's buttons, or a
        plain word that the row never saved, went to the phone."""
        made, calls = hub.ping_buttons, []

        def screened(need, *args, **kwargs):     # a new setup of the phone while the payload is screened
            if need["id"] == self.nid:
                calls.append(1)
                if len(calls) == 2:
                    with hub.LOCK:
                        hub.q("UPDATE pings SET token=NULL, buttons=NULL WHERE item=?", (self.nid,))
            return made(need, *args, **kwargs)
        before = len(self.side.got)
        with mock.patch.object(hub, "ping_buttons", screened):
            self.assertTrue(hub.send_ping())
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(self.side.got), before)            # nothing went
        row = next(p for p in self.pings() if p["item"] == self.nid)
        self.assertEqual((row["state"], row["token"]), ("queued", None))
        said = self.ping()
        self.assertEqual(said["ping"], row["id"])
        self.assertEqual(hub.q1("SELECT token FROM pings WHERE id=?", (row["id"],))["token"], said["ping_token"])

    def test_a_window_that_ends_while_the_last_check_waits_sends_nothing_and_goes_again_plain(self):
        """Hugo, T-14115: the window can end after the payload is made, while the send waits for its last check of the
        row. Nothing goes, and the ping goes again as a plain notice of a new word. Bug: the buttons went."""
        real, ahead, collapsed = hub.now, {"by": 0.0}, hub.ping_collapse
        with hub.LOCK:
            hub.q("UPDATE pings SET created=? WHERE item=? AND state='queued'",
                  (real() - hub.PHONE_PRESS_WINDOW + 5, self.nid))

        def collapse(*args, **kwargs):      # made just before the last check, which waits past the window
            ahead["by"] = 10.0
            return collapsed(*args, **kwargs)
        before = len(self.side.got)
        with mock.patch.object(hub, "now", lambda: real() + ahead["by"]), \
                mock.patch.object(hub, "ping_collapse", collapse):
            self.assertTrue(hub.send_ping())
            self.assertEqual(len(self.side.got), before)                # nothing went
            row = next(p for p in self.pings() if p["item"] == self.nid)
            self.assertEqual((row["state"], row["buttons"]), ("queued", 1))
            said = self.ping()
        self.assertNotIn("options", said)
        self.assertNotEqual(said["ping_token"], row["token"])
        self.assertGreater(self.side.got[-1]["body"]["expires"], row["created"] + hub.PHONE_PRESS_WINDOW)

    def test_a_door_calls_card_offers_buttons_only_to_a_phone_whose_key_the_mac_certified(self):
        """The owner's AI session, M-155765: a door call's Yes counts from a phone only with its certified signing
        key (phone_submit), so a phone with none gets a plain notice that opens the card; a certified phone, and an
        ordinary card, keep their buttons. Bug: the notice offered a Yes that the hub then refused."""
        with hub.LOCK:
            hub.q("UPDATE needs SET door_call=? WHERE id=?", ("e" * 64, self.nid))
        plain = self.ping()
        self.assertNotIn("options", plain)
        self.assertEqual(hub.q1("SELECT buttons FROM pings WHERE id=?", (plain["ping"],))["buttons"], 0)
        device = hub.q1("SELECT device FROM pings WHERE id=?", (plain["ping"],))["device"]
        with hub.LOCK:          # a key that the Mac certified (certify_device): the signed path keeps its buttons
            hub.q("INSERT INTO owner_device_signing(device,key,binding,created,statement,signature) "
                  "VALUES(?,?,?,?,?,?)", (device, "k", "b", hub.now(), "{}", "s"))
        hub.ping_need(self.nid)
        self.assertEqual(self.ping()["options"], ["Tide", "Harbour", "Neither"])
        self.nid = self.raise_item(title="Which colour?", options=["Red", "Blue"])
        with hub.LOCK:
            hub.q("DELETE FROM owner_device_signing WHERE device=?", (device,))
        self.assertEqual(self.ping()["options"], ["Red", "Blue"])      # an ordinary card, with no certificate

    def test_a_card_of_several_choices_gets_a_plain_notice_and_a_single_choice_keeps_its_buttons(self):
        """The owner's AI session, M-155787: the phone's notice takes one option per press and refuses a card of
        several choices (multi), whose list the app shows. Such a card gets a plain notice that opens it, on a phone
        with a certified key too, and a press of it from a ping is need_not_on_phone. Bug: its options went as buttons
        that the phone then refused."""
        self.ping()                                     # the single-choice card of setUp keeps its buttons
        device = self.pings()[0]["device"]
        with hub.LOCK:
            hub.q("INSERT INTO owner_device_signing(device,key,binding,created,statement,signature) "
                  "VALUES(?,?,?,?,?,?)", (device, "k", "b", hub.now(), "{}", "s"))
        self.nid = self.raise_item(title="Which ports?", options=["80", "443", "8080"], multi=True)
        said = self.ping()
        self.assertNotIn("options", said)
        self.assertEqual(hub.q1("SELECT buttons FROM pings WHERE id=?", (said["ping"],))["buttons"], 0)
        self.nid = self.raise_item(title="Which port?", options=["80", "443"])
        self.assertEqual(self.ping()["options"], ["80", "443"])

    def test_receipts_is_a_boolean_not_a_number(self):
        """Hugo, T-14054 and T-14065: the push registration's receipts is true, false or absent. Bug: 1, 0 and null
        passed, as 1 == True and null was taken as absent."""
        for value in (1, 0, None):
            claim = {"request_id": str(uuid.uuid4()), "db": "test-generation", "token": test_push.TOKEN,
                     "environment": "production", "seal": test_push.SEAL, "receipts": value}
            status, got = self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=self.key)
            self.assertEqual(status, 400, (value, got))

    def test_a_failed_first_upgrade_is_not_marked_done_and_runs_again(self):
        """Hugo, T-14054: the first upgrade's two updates and its pressed column are one step. A failure of either
        update leaves no column, so the next start runs the step again; the request ids stay. Bug: each statement went
        on after an error, so the column came anyway and the failed update never ran."""
        rid = str(uuid.uuid4())
        status, got = self.call(f"/ui/needs/{self.nid}", {"request_id": rid, "db": "test-generation", "choice": 1})
        self.assertEqual(status, 200, got)          # the device's answer of before is written as the old hub left it
        claim = {"request_id": str(uuid.uuid4()), "db": "test-generation", "token": test_push.TOKEN,
                 "environment": "production", "seal": test_push.SEAL, "receipts": True}
        self.assertEqual(self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=self.key)[0], 200)
        for table in ("ui_requests", "ui_controls"):
            with hub.LOCK:
                hub.q("UPDATE ui_requests SET device='iphone' WHERE request_id=?", (rid,))
                hub.q("UPDATE ui_controls SET body='{}' WHERE request_id=?", (claim["request_id"],))
                hub.q("ALTER TABLE ui_requests DROP COLUMN pressed")
                hub.q(f"CREATE TEMP TRIGGER busy BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT, 'busy'); END")
                try:
                    problems = hub.migrate()
                finally:
                    hub.q("DROP TRIGGER temp.busy")
                self.assertTrue(problems, table)
                names = {r["name"] for r in hub.q("PRAGMA table_info(ui_requests)")}
                self.assertNotIn("pressed", names, table)
                self.assertEqual(hub.q1("SELECT device FROM ui_requests WHERE request_id=?", (rid,))["device"],
                                 "iphone", table)            # nothing of the step stayed
                self.assertEqual(hub.migrate(), [], table)  # the next start runs it, whole
                self.assertEqual(hub.q1("SELECT device FROM ui_requests WHERE request_id=?", (rid,))["device"],
                                 hub.NO_OWNER_PLACE, table)
                self.assertEqual(hub.q1("SELECT body FROM ui_controls WHERE request_id=?", (claim["request_id"],))
                                 ["body"], hub.PUSH_CLAIM_ENDED, table)
                self.assertIn("pressed", {r["name"] for r in hub.q("PRAGMA table_info(ui_requests)")}, table)

    # ---- an ended setup's push registration repeat and upload (Hugo's point 2, T-14019; Vera's B1, T-14018)
    def test_a_push_registration_repeat_that_waited_while_the_name_took_a_new_key_gets_403(self):
        """Hugo's point 2: the old key's registration S lost its reply; its exact repeat passes the route's check and
        waits; the name takes a new key, whose app registers. The repeat, on again, is 403 and S stays taken. Bug:
        the receipt of S was read before any key check, so the repeat got 200 with S's first result."""
        claim = {"request_id": str(uuid.uuid4()), "db": "test-generation", "token": test_push.TOKEN,
                 "environment": "production", "seal": test_push.SEAL, "receipts": True}
        self.assertEqual(self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=self.key)[0], 200)
        status, got = self.held_push(self.new_setup, lambda: self.call("/ui/owner/devices/iphone/push", claim,
                                                                       source=PHONE, token=self.key))
        self.assertEqual((status, got.get("code")), (403, "not_owner_device"), got)
        self.assertIsNotNone(hub.q1("SELECT 1 FROM ui_controls WHERE request_id=?", (claim["request_id"],)))
        self.assertEqual(hub.q1("SELECT receipts FROM owner_devices WHERE device='iphone'")["receipts"], 1)

    def test_the_new_setups_repeat_of_an_old_push_registration_gets_403(self):
        """Hugo's point 2: the new setup sends the old setup's request_id with the same body and client. It is 403,
        and its own registration with a new request_id is taken. Bug: the claim matched route, body and client
        across setups, so the new setup got the old setup's result as its replay."""
        claim = {"request_id": str(uuid.uuid4()), "db": "test-generation", "token": test_push.TOKEN,
                 "environment": "production", "seal": test_push.SEAL, "receipts": True}
        self.assertEqual(self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=self.key)[0], 200)
        key = self.enrolled()
        status, got = self.call("/ui/owner/devices/iphone/push", claim, source=PHONE, token=key)
        self.assertEqual((status, got.get("code")), (403, "not_owner_device"), got)
        self.assertFalse(hub.q1("SELECT receipts FROM owner_devices WHERE device='iphone'")["receipts"])
        status, got = self.call("/ui/owner/devices/iphone/push", dict(claim, request_id=str(uuid.uuid4())),
                                source=PHONE, token=key)
        self.assertEqual((status, got.get("replayed")), (200, False), got)
        self.assertEqual(hub.q1("SELECT receipts FROM owner_devices WHERE device='iphone'")["receipts"], 1)

    def upload_as(self, token, request_id=None):
        """POST /ui/attachments from the phone with `token`, as MobileClient.upload sends it, with its request_id."""
        head = {"Content-Type": "image/png", "X-Fleet-Client": "founderizer-swift/1/test", "X-Fleet-Name": "shot.png",
                "X-Fleet-Request-Id": request_id or str(uuid.uuid4()), "X-Test-Source": PHONE,
                "Authorization": "Bearer " + token}
        req = urllib.request.Request(self.base + "/ui/attachments?db=test-generation", data=PNG, headers=head,
                                     method="POST")
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=PATIENCE) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as r:
            with r:
                return r.code, json.load(r)

    def test_a_new_key_leaves_the_old_setups_unsent_files_to_no_one(self):
        """Vera's B1: the old key sends a file up, and the name takes a new key. The new setup's message that names
        the file is 409, and its repeat of the upload's request_id is 409 too; the old key's repeat is 403. Bug:
        setup_ended left the file on the name, so the new setup's message took it and the new key got its
        receipt."""
        rid = str(uuid.uuid4())
        status, sent = self.upload_as(self.key, rid)
        self.assertEqual(status, 200, sent)
        key = self.enrolled()
        status, got = self.call("/ui/messages", self.command(text="Look", attachments=[sent["id"]]), source=PHONE,
                                token=key)
        self.assertEqual(status, 409, got)
        self.assertIsNone(hub.q1("SELECT message FROM attachments WHERE id=?", (sent["id"],))["message"])
        status, got = self.upload_as(key, rid)
        self.assertEqual((status, got.get("code")), (409, "command_reused_file"), got)
        self.assertEqual(self.upload_as(self.key, rid)[0], 403)            # ui_allowed: the old key is no key now

    def test_an_upload_that_waited_while_the_name_took_a_new_key_writes_nothing(self):
        """Vera's B1: the old key's upload passes ui_allowed and waits before LOCK; the name takes a new key. The
        upload, on again, is 403 and writes no row; so is the old key's repeat of an upload that it sent before.
        Bug: the locked insert and its replay checked no key, so the first wrote the file on the name after the
        enrolment, where the new setup's message could take it, and the second answered the old setup's receipt."""
        rid, sent, real = str(uuid.uuid4()), str(uuid.uuid4()), hub.attachment_write
        self.assertEqual(self.upload_as(self.key, sent)[0], 200)

        def held(request_id):
            def between(*args, **kwargs):
                hub.attachment_write = real
                self.new_key = self.enrolled()
                return real(*args, **kwargs)
            hub.attachment_write = between
            try:
                return self.upload_as(self.key, request_id)
            finally:
                hub.attachment_write = real
        status, got = held(sent)
        self.assertEqual((status, got.get("code")), (403, "not_owner_device"), got)
        self.key = self.new_key
        status, got = held(rid)
        self.assertEqual((status, got.get("code")), (403, "not_owner_device"), got)
        self.assertIsNone(hub.q1("SELECT 1 FROM attachments WHERE request_id=?", (rid,)))
        status, got = self.upload_as(self.new_key)
        self.assertEqual(status, 200, got)                     # the new setup's own upload is taken

    # ---- what stays as before
    def test_a_press_with_none_of_the_fields_is_answered_as_before(self):
        """The Mac sends none of fleet, version, ping or action: its press is as before (a phone from before:
        test_an_app_from_before_gets_no_buttons)."""
        status, got = self.call(f"/ui/needs/{self.nid}", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                          "choice": 1})
        self.assertEqual(status, 200, got)
        self.assertEqual(self.applied()[0], "Harbour")

    def test_the_fields_have_one_shape(self):
        said = self.ping()
        for bad in ({"hub": 7}, {"version": "x"}, {"ping": "1"}, {"ping": True}, {"action": ["Harbour"]}):
            with self.subTest(bad=bad):
                status, body = self.press(dict(said, **{k: v for k, v in bad.items() if k != "action"}),
                                          **({"action": bad["action"]} if "action" in bad else {}))
                self.assertEqual(status, 400, body)
        self.assertEqual(self.applied(), (None, 0, 0))


if __name__ == "__main__":
    unittest.main()
