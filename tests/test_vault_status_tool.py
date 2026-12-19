"""see_vault: the manager's read of the central vault's last status (hub.CENTRAL["status"]).

The answer gives the reading's time, the count of items, the owner's decision keys (count and fingerprints), the door
signing key's fingerprint, the pins (machine and time), the recovery key (present and fingerprint) and the list of the
owner's devices (each one's os and device name, and the ended count). It never gives a value, a title, the "stored",
"money" or "made" references, or any bws:// reference, and a hub with no reading says so. Only the manager lists it.
"""
import base64
import hashlib
import json
import unittest

import hub
from leftovers import scratch_home
from test_ui_api import OwnerAPI

REF_STORED = "bws://11111111-2222-4333-8444-55555555555b"
REF_MONEY = "bws://21111111-2222-4333-8444-55555555555b"
REF_MADE = "bws://31111111-2222-4333-8444-55555555555b"
TITLE = "shop.example.com · ops"            # a title that the status must never carry out, even if it held one
VALUE = "sk-example-value-0123456789"       # a value-shaped string in a place where none belongs
SIGN_A = base64.b64encode(b"\x04" + b"\x01" * 64).decode()
SAVE_B = base64.b64encode(b"\x04" + b"\x02" * 64).decode()
SIGN_B = base64.b64encode(b"\x04" + b"\x03" * 64).decode()
LIST_A = base64.b64encode(b"\x04" + b"\x04" * 64).decode()
DOOR = base64.b64encode(b"\x04" + b"\x05" * 64).decode()
RECOVERY = "age1" + "e" * 58
READ_AT = 1_766_000_000.0                   # 2025-12-17T19:33:20Z
PIN_AT = 1_765_000_000                      # 2025-12-06T05:46:40Z


def print_of(key):
    return hashlib.sha256(base64.b64decode(key)).hexdigest()


def status():
    """A status answer of the shape of vault.central_status, with a planted title and value where it could leak."""
    return {"ok": True, "v": 1, "central": True, "recipient": "age1" + "c" * 58, "store_recipient": "age1" + "d" * 58,
            "fleet": "example-fleet", "owner_keys": 2, "door_sign_public": DOOR,
            "pins": {"vps": {"recipient": "age1" + "q" * 58, "at": PIN_AT}},
            "recovery": RECOVERY, "grants": {REF_STORED: {"vps": "use"}}, "pool": {REF_STORED: {"in": True}},
            "items": 3, "money": [REF_MONEY], "stored": [REF_STORED, REF_MONEY, REF_MADE],
            "unpooled": [REF_MONEY], "values": {REF_STORED: {"sha256": "a" * 64}},
            "made": {REF_MADE: {"hash": "b" * 64, "request_id": "example-request"}},
            "clients": {"entries": [
                {"device": "computer-1", "os": "macos", "label": TITLE, "sign": SIGN_A, "list": LIST_A,
                 "by": None, "when": PIN_AT},
                {"device": "phone-1", "os": "iphone", "label": VALUE, "sign": SIGN_B, "save": SAVE_B, "list": None,
                 "by": "c" * 64, "when": PIN_AT}], "ended": 1},
            "launch_pins": {}, "source": TITLE}


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(SeeVault(name) for name in SeeVault.__dict__ if name.startswith("test_"))


class SeeVault(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                               "vps": {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell"]}}}
        kept = dict(hub.CENTRAL)
        self.addCleanup(lambda: (hub.CENTRAL.clear(), hub.CENTRAL.update(kept)))
        hub.CENTRAL.clear()
        hub.CENTRAL.update(hub.CENTRAL_START)

    def see(self, agent="manager"):
        text, error = hub.call_tool(agent, "see_vault", {}, None)
        return text, error

    def test_only_the_manager_lists_it(self):
        self.assertIn("see_vault", [t["name"] for t in hub.tools_for("manager")])
        self.assertNotIn("see_vault", [t["name"] for t in hub.tools_for("vps")])
        self.assertIn("see_vault", hub.CAPABILITY_PACKS["team_admin"][1])
        _text, error = self.see("vps")
        self.assertTrue(error)

    def test_no_reading_says_so(self):
        text, error = self.see()
        self.assertFalse(error, text)
        said = json.loads(text)
        self.assertIs(said["read"], False)
        self.assertIn("no reading", said["said"])
        self.assertNotIn("items", said)

    def test_a_failed_read_with_no_reading_gives_its_error(self):
        hub.CENTRAL.update(tried_at=READ_AT, error="the central vault did not answer in 10 seconds")
        said = json.loads(self.see()[0])
        self.assertIs(said["read"], False)
        self.assertEqual(said["error"], "the central vault did not answer in 10 seconds")
        self.assertEqual(said["tried_at"], "2025-12-17T19:33:20Z")

    def test_the_reading_gives_the_safe_fields(self):
        hub.CENTRAL.update(status=status(), read_at=READ_AT, tried_at=READ_AT)
        text, error = self.see()
        self.assertFalse(error, text)
        said = json.loads(text)
        self.assertIs(said["read"], True)
        self.assertEqual(said["at"], "2025-12-17T19:33:20Z")
        self.assertEqual(said["items"], 3)
        # with a list, the decision keys are each entry's sign key, and an iPhone's save key in its place
        self.assertEqual(said["owner_keys"], {"count": 2, "fingerprints": [print_of(SIGN_A), print_of(SAVE_B)]})
        self.assertEqual(said["door_sign_public"], print_of(DOOR))
        self.assertEqual(said["pins"], {"vps": "2025-12-06T05:46:40Z"})
        self.assertEqual(said["recovery"], {"present": True,
                                            "fingerprint": hashlib.sha256(RECOVERY.encode()).hexdigest()})
        self.assertEqual(said["clients"], {"count": 2, "entries": [{"device": "computer-1", "os": "macos"},
                                                                   {"device": "phone-1", "os": "iphone"}],
                                           "ended": 1})

    def test_the_answer_never_holds_a_value_a_title_or_a_reference(self):
        hub.CENTRAL.update(status=status(), read_at=READ_AT, tried_at=READ_AT)
        text, error = self.see()
        self.assertFalse(error, text)
        for leak in ("bws://", REF_STORED, REF_MONEY, REF_MADE, TITLE, VALUE, '"stored"', '"money"', '"made"',
                     '"values"', '"grants"', '"pool"', "example-request", SIGN_A, SAVE_B, DOOR, RECOVERY, LIST_A,
                     "age1"):
            self.assertNotIn(leak, text)

    def test_no_list_and_no_recovery(self):
        plain = dict(status(), clients=None, recovery=None, owner_keys=1)
        hub.CENTRAL.update(status=plain, read_at=READ_AT, tried_at=READ_AT)
        said = json.loads(self.see()[0])
        self.assertIsNone(said["clients"])
        self.assertEqual(said["recovery"], {"present": False, "fingerprint": None})
        # with no list, the status names no decision key itself: only the count
        self.assertEqual(said["owner_keys"], {"count": 1, "fingerprints": None})


if __name__ == "__main__":
    unittest.main()
