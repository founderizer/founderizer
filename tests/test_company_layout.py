"""Tests for Living Company canvas layout persistence (feature company_layout: GET/POST /ui/company/layout).

Verifies coordinate storage in Hub SQLite (without touching team.json or /ui/state), partial updates, null/reset
clearing, validation of unknown agents and non-finite/out-of-bounds numbers, generation fencing, and cleanup across
agent rename and removal.

python3 -m unittest -v test_company_layout
"""

import json
import unittest
import uuid

import hub
from test_ui_api import OwnerAPI

TEAM = {
    "hub": {"machine": "hub", "port": 8765},
    "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
    "agents": {
        "manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
        "marco": {"role": "lead", "runtime": "claude", "machine": "vps", "can": ["shell"]},
        "sofia": {"role": "worker", "runtime": "codex", "machine": "vps", "reports_to": "marco", "can": ["shell"]},
    },
}


def load_tests(loader, _tests, _pattern):
    return loader.loadTestsFromTestCase(CompanyLayoutTests)


class CompanyLayoutTests(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))

    def _get(self, db="test-generation"):
        return self.request(f"/ui/company/layout?db={db}")

    def _post(self, **body):
        return self.request(
            "/ui/company/layout",
            dict(request_id=str(uuid.uuid4()), db="test-generation", **body),
        )

    def test_save_read_partial_update_null_delete_and_reset(self):
        # Empty at first and advertised in UI_FEATURES.
        self.assertIn("company_layout", hub.UI_FEATURES)
        code, body = self._get()
        self.assertEqual(code, 200)
        self.assertEqual(body["positions"], {})

        # Save initial canvas positions for two agents.
        code, saved = self._post(positions={"manager": {"x": 84, "y": 212}, "marco": {"x": 330.5, "y": 26.25}})
        self.assertEqual(code, 200, saved)
        self.assertEqual(saved["positions"]["manager"]["x"], 84.0)
        self.assertEqual(saved["positions"]["marco"]["y"], 26.25)

        # Partial update adds sofia without losing manager or marco.
        code, saved = self._post(positions={"sofia": {"x": 576, "y": 16}})
        self.assertEqual(code, 200, saved)
        self.assertEqual(set(saved["positions"]), {"manager", "marco", "sofia"})

        # Setting an agent to null removes only that coordinate.
        code, saved = self._post(positions={"marco": None})
        self.assertEqual(code, 200, saved)
        self.assertEqual(set(saved["positions"]), {"manager", "sofia"})

        # GET reflects persisted state; stale generation gets 409.
        code, read = self._get()
        self.assertEqual(code, 200)
        self.assertEqual(set(read["positions"]), {"manager", "sofia"})
        self.assertEqual(self._get(db="wrong-generation")[0], 409)

        # Reset clears all saved positions.
        code, cleared = self._post(reset=True)
        self.assertEqual(code, 200, cleared)
        self.assertEqual(cleared["positions"], {})

    def test_validation_rejects_unknown_agents_and_bad_coordinates(self):
        for bad in (
            {},
            {"positions": {"ghost": {"x": 10, "y": 20}}},
            {"positions": {"marco": {"x": 10}}},
            {"positions": {"marco": {"x": True, "y": 20}}},
            {"positions": {"marco": {"x": 200_000, "y": 0}}},
            {"positions": {"marco": {"x": "10", "y": 20}}},
            {"reset": "yes"},
        ):
            code, _ = self._post(**bad)
            self.assertEqual(code, 400, bad)

    def test_follows_agent_rename_and_removal(self):
        code, _ = self._post(positions={"marco": {"x": 330, "y": 26}, "sofia": {"x": 576, "y": 16}})
        self.assertEqual(code, 200)

        # Rename moves marco's coordinate row to lucas via hub.rename_rows.
        with hub.LOCK, hub.transaction():
            hub.rename_rows("marco", "lucas", hub.now())
        row = hub.q1("SELECT agent, x, y FROM company_layout WHERE agent='lucas'")
        self.assertIsNotNone(row)
        self.assertEqual((row["x"], row["y"]), (330.0, 26.0))
        self.assertIsNone(hub.q1("SELECT 1 FROM company_layout WHERE agent='marco'"))

        # Removal deletes sofia's coordinate row via hub.remove_rows.
        with hub.LOCK, hub.transaction():
            hub.remove_rows("sofia", hub.now())
        self.assertIsNone(hub.q1("SELECT 1 FROM company_layout WHERE agent='sofia'"))


if __name__ == "__main__":
    unittest.main()
