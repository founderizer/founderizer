"""A server named `door` (the owner's "Yes, fix it" of 16 November 2026, C49). The central vault keeps the door's pin
and the seals of its grants under that name (`hub.DOOR_PIN`), and each server's pin and grants by the server's name,
so a server with that name would take the door's pin. The join refuses the name with its code, a rename in Tailscale
to it waits for ever, and a fleet that has such a server from before starts, gives its vault nothing from the central
vault, and tells the fleet manager, again while nobody acts on it. Against a local hub, as test_machine_names."""
import copy
import json
import unittest
from unittest.mock import patch

import hub
import refusal_words
from test_machine_names import Names
from test_servers import NEW, OTHER, tailnet_status


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(DoorName(name) for name in DoorName.__dict__ if name.startswith("test_"))


class DoorName(Names):
    def test_the_name_is_the_doors_own_in_the_central_vault(self):
        self.assertEqual(hub.DOOR_PIN, "door")
        self.assertEqual(refusal_words.WORDS["server_name_kept"], "This server is named {name} in Tailscale. "
                                                                  "Founderizer reserves that name for its own use. "
                                                                  "Open Tailscale, rename the server, then repeat "
                                                                  "the connection step.")

    def test_a_join_refuses_the_doors_name_with_its_code(self):
        self.tailnet[OTHER] = "door"
        status, answer = self.join(self.code("door", "linux")["code"], source=OTHER, kind="linux", user="fleet")
        self.assertEqual(status, 409, answer)
        self.assertEqual((answer.get("code"), answer.get("names")), ("server_name_kept", {"name": "door"}))
        self.assertEqual(answer["error"], "This server is named door in Tailscale. Founderizer reserves that name "
                                          "for its own use. Open Tailscale, rename the server, then repeat the "
                                          "connection step.")
        self.assertNotIn("door", self.origin_team()["addresses"])
        self.tailnet[OTHER] = "owner"                                   # the name of before: its refusal as it was
        status, answer = self.join(self.code("owner", "linux")["code"], source=OTHER, kind="linux", user="fleet")
        self.assertEqual(status, 409)
        self.assertIn("a server's name in Fleet has 2 to 31 characters", answer["error"])

    def test_a_rename_to_the_doors_name_waits_and_says_why_once(self):
        self.tailnet[NEW] = "door"
        self.read_twice()
        self.read_twice()
        self.assertIn("mini", self.origin_team()["addresses"])
        self.assertNotIn("door", self.origin_team()["addresses"])
        hub.MACHINE_NAMES.update(waits={}, names={})                    # a restart forgets what it read
        self.read_twice()
        told = [t for t in self.said() if "is called door in Tailscale" in t]
        self.assertEqual(len(told), 1, told)                            # a lasting reason, told once, a restart too
        self.assertIn("door is the name under which the central vault keeps the door's pin and grants", told[0])
        self.assertTrue(hub.tailnet_rename_wait("mini", "door", hub.now())[1])

    def test_a_fleet_with_such_a_server_from_before_starts_and_its_vault_gets_nothing(self):
        team = copy.deepcopy(self.origin_team())
        team["addresses"]["door"] = "100.80.1.9"
        team.setdefault("servers", {})["door"] = {"kind": "linux", "user": "fleet"}
        hub.validate_team(team)                                         # an older team.json still loads
        agents = {"scout": {"role": "worker", "machine": "door", "vault": "broker"}}
        found = hub.deposit_machines({"agents": agents})
        self.assertEqual(found["door"], {"machine": "door", "agents": ["scout"], "carrier": None, "recipient": None,
                                         "missing": ["machine_name_kept"]})
        # The fleet manager hears what the owner must do once, across sweeps and restarts, and again, quiet, while
        # that server stays and no card of the manager's names "the server named door". The believable bugs: the
        # mark is never cleared, so a dropped line leaves that vault with nothing for good; a card about the door
        # that does not name it holds the line ("door" alone is in every card about the door); the card that the
        # line asks for is refused, or does not hold it; the record stays after the server leaves; a record of
        # before is news again, or counts from the release.
        def reads(count):
            for _ in range(count):
                with hub.LOCK:
                    hub.follow_tailnet_names(tailnet_status(self.tailnet), hub.now())
                hub.MACHINE_NAMES.update(waits={}, names={})

        def again():
            return [(r["text"], json.loads(r["extra"])) for r in hub.q(
                "SELECT text, extra FROM events WHERE agent='manager' AND text LIKE '[hub] Again, as first told%' "
                "ORDER BY id")]
        with patch.dict(hub.TEAM["addresses"], {"door": "100.80.1.9"}):
            reads(3)
            told = [t for t in self.said() if t.startswith("[hub] The server named door has the name")]
            self.assertEqual(len(told), 1, self.said())
            self.assertIn("It must leave Fleet and join again under another name", told[0])
            self.assertTrue(told[0].endswith('Name "the server named door" in the card, so that the hub sees it.'))
            hub.ins("INSERT INTO needs(title, why, todo, raised, by) VALUES(?, 'w', 'd', ?, 'manager')",
                    ("Move the agents off door", hub.now()))
            reads(hub.DOOR_NAME_START - 3)
            self.assertEqual(again(), [])
            reads(1)                            # about an hour of reads; a card that names door alone holds nothing
            (line, extra), = again()
            self.assertIn("still so now: The server named door has the name under which", line)
            self.assertEqual(extra, hub.LATER_SAY)
            raised = hub.t_raise_needs_you("manager", {
                "title": "Remove the server named door", "reason": "person", "details": line,
                "why": "Its vault gets nothing from the central vault while it keeps that name.",
                "what_to_do": "In Founderizer, open Servers and remove door. Then rename it in Tailscale.",
                "options": ["Done", "Not now"]})
            card = int(raised.split("N-")[1].split(".")[0])
            record = json.loads(hub.kv_get("door_name_told"))
            hub.kv_set("door_name_told", json.dumps(dict(record, seen=record["next"] - 1)))
            reads(2)
            self.assertEqual((len(again()), json.loads(hub.kv_get("door_name_told"))["held"]), (1, ["need", card]))
        reads(1)
        self.assertIsNone(hub.kv_get("door_name_told"))                 # it left: a later one is news again
        # a record of before this release holds "1": its count starts at the line that told it, with no new tell
        old = hub.now() - 3 * 86400
        hub.ins("INSERT INTO events(agent, kind, task, text, created, extra) VALUES('manager', 'say', NULL, ?, ?, "
                "'{}')", ("[hub] The server door has the name under which the central vault keeps its pin.", old))
        hub.kv_set("door_name_told", "1")
        loud = len(self.said())
        with patch.dict(hub.TEAM["addresses"], {"door": "100.80.1.9"}):
            reads(1)
        self.assertEqual((len(self.said()), json.loads(hub.kv_get("door_name_told"))["first"]), (loud, old))


if __name__ == "__main__":
    unittest.main()
