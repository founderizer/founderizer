"""The onboarding contract (activation brief 1.2 and 1.4, slate item T-A0; api/changes/onboarding_contract.md): the
grants microsoft:<account> and tool:<name>:read, each shut behind a wall in the hub until the piece that serves it, and
the gate microsoft_drawn, computer_draws("microsoft_365", device). A local hub through the real routes, as
test_need_pictures has it. No real network, device, key or AI call."""
import copy
import json
import unittest
from unittest.mock import patch

import hub
from test_need_pictures import AGENTS, DrawsCase, KEY
from test_resources import TEAM as RESOURCES_TEAM

ACCOUNT = "72f988bf-86f1-41af-91ab-2d7cd011db47.0b5c9d3e-1a2b-4c3d-8e9f-0a1b2c3d4e5f"     # <tid>.<oid>


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: the harness comes from test_mobile, whose own tests stay in their own file."""
    suite = unittest.TestSuite()
    suite.addTests(Contract(name) for name in Contract.__dict__ if name.startswith("test_"))
    return suite


class Contract(DrawsCase):

    def setUp(self):
        super().setUp()
        for name, a in AGENTS.items():
            hub.TEAM["agents"].setdefault(name, dict(a))

    def team_with(self, agent, **fields):
        team = copy.deepcopy(hub.TEAM)
        team["agents"][agent].update(fields)
        return team

    def test_one_bad_draws_name_is_dropped_alone(self):
        """The bug: one name that the parser does not take (a digit, a dash: a later app's word) made the whole header
        empty, so the app's other words, need_pictures and key_give among them, were gone on this hub."""
        self.assertEqual(hub.draws_names("Not-A-Name,need_pictures"), ("need_pictures",))
        self.assertEqual(hub.draws_names("need_pictures, microsoft_365"), ("need_pictures", "microsoft_365"))
        self.assertEqual(hub.draws_names(",".join(["need_pictures"] * (hub.DRAWS_NAMES_MOST + 1))), ())
        self.assertEqual(hub.draws_names("x" * (hub.DRAWS_CHARS + 1)), ())
        self.read(draws="later-word,need_pictures")
        self.assertTrue(hub.computer_draws("need_pictures"))

    def test_microsoft_steps_go_only_to_an_app_that_said_microsoft_365_on_a_hub_that_serves_it(self):
        """Compatibility Gate First: a Mac app or a phone of before never says microsoft_365, so it is never handed a
        Microsoft 365 step; and no app is, while the hub's wall is shut."""
        self.assertEqual(hub.MICROSOFT_DRAWS, "microsoft_365")
        self.assertIn(hub.MICROSOFT_DRAWS, hub.APP_DRAWS)
        phone = self.enrolled()
        self.keyed(KEY)
        self.read(token=KEY, draws="need_pictures,microsoft_365")
        self.assertTrue(hub.computer_draws("microsoft_365"))
        self.assertFalse(hub.microsoft_drawn())                 # the wall alone
        with patch.object(hub, "MICROSOFT_SHIPPED", True):
            self.assertTrue(hub.microsoft_drawn())
            self.assertFalse(hub.microsoft_drawn("iphone"))     # the phone said nothing
            self.read("127.0.0.5", phone, draws="microsoft_365", path="/ui/mobile")
            self.assertTrue(hub.microsoft_drawn("iphone"))
            self.read(token=KEY, draws="need_pictures")          # a read without the word takes it back
            self.assertFalse(hub.microsoft_drawn())

    def test_the_features_stay_out_of_ui_features_until_their_walls_open(self):
        self.assertFalse(hub.MICROSOFT_SHIPPED or hub.TOOL_READ_SHIPPED)
        self.assertFalse({"microsoft", "tool_read"} & set(hub.ui_features()))
        with patch.object(hub, "MICROSOFT_SHIPPED", True), patch.object(hub, "TOOL_READ_SHIPPED", True):
            self.assertLessEqual({"microsoft", "tool_read"}, set(hub.ui_features()))

    def test_a_tool_hold_takes_use_or_none_and_never_turns_another_level_into_a_use(self):
        """The bug: resource_hold_set put a tool into "tools" for any level, so a "read" from a later piece, or any
        word, became a full use."""
        a = {}
        for level in ("read", "write", True):
            with self.assertRaises(ValueError):
                hub.resource_hold_set(a, "tool", "notes", level)
        self.assertEqual(a, {})
        self.assertTrue(hub.resource_hold_set(a, "tool", "notes", "use"))
        self.assertEqual(a, {"tools": ["notes"]})
        self.assertTrue(hub.resource_hold_set(a, "tool", "notes", None))
        self.assertEqual(a, {})

    def test_a_microsoft_hold_never_lands_in_the_google_entry(self):
        a = {}
        with self.assertRaises(ValueError):
            hub.resource_hold_set(a, "microsoft", ACCOUNT, "read")
        self.assertEqual(a, {})

    def test_every_generic_grant_path_still_refuses_read_of_a_tool_and_a_microsoft_account(self):
        """As a hub of before: read is no level of a tool and microsoft no kind, so grant_access, needs_level, a card
        and GET /ui/resources refuse them or leave them out, whatever a later piece adds beside them."""
        self.assertEqual(hub.RESOURCE_LEVELS["tool"], ("use",))
        self.assertNotIn("microsoft", hub.RESOURCE_LEVELS)
        self.assertEqual(hub.resource_parts("microsoft:" + ACCOUNT), (None, None))
        self.assertEqual(hub.resource_parts("tool:notes:read"), ("tool", "notes:read"))
        self.assertFalse(hub.resource_known("tool", "notes:read", hub.TEAM))

    def test_the_owner_tool_route_refuses_a_read_field_as_a_hub_of_before_does(self):
        status, body = self.call("/ui/team/tools", self.command(tool="notes", agents=[], reads=["wes"]))
        self.assertEqual(status, 400, body)
        self.assertIn("reads", json.dumps(body))

    def test_tool_read_is_refused_in_order_until_every_condition_holds(self):
        catalog = {"notes": {"title": "Notes", "auth": "oauth"}, "crm": {"title": "CRM", "auth": "key"}}
        uses = {"notes": ([], "oauth"), "crm": (["bws://x"], "key")}
        with patch.object(hub, "tool_catalog", return_value=catalog), \
                patch.object(hub, "resource_uses", side_effect=lambda kind, what, team=None: uses[what]):
            self.assertIn("does not give", hub.tool_read_refusal("sol", "notes"))       # the wall
            with patch.object(hub, "TOOL_READ_SHIPPED", True):
                self.assertIn("no MCP server", hub.tool_read_refusal("sol", "other"))
                self.assertIn("no worker or lead", hub.tool_read_refusal("manager", "notes"))
                with patch.object(hub, "helper_features", return_value=["shell_box"]):
                    self.assertIn("tool_read", hub.tool_read_refusal("sol", "notes"))   # a helper of before
                with patch.object(hub, "helper_features", return_value=["tool_read"]):
                    self.assertIsNone(hub.tool_read_refusal("sol", "notes"))
                    self.assertIn("Shell box", hub.tool_read_refusal("sol", "crm"))     # its key reaches the session
                    self.assertIsNone(hub.tool_read_refusal("nat", "crm"))              # Shell box off

    def test_team_json_takes_tool_reads_and_microsoft_only_behind_their_walls(self):
        """The bug: a team.json with an agent's tool_reads or microsoft passed on a hub that serves neither, so a
        later reader of the field could give what no check gave."""
        def team(agent="dev", **fields):
            got = copy.deepcopy(RESOURCES_TEAM)
            del got["agents"]["lead"]           # one agent for each machine of this hub's own (os_user_rule)
            got["agents"][agent].update(fields)
            return got

        def refused(why, **fields):
            with self.assertRaises(ValueError, msg=fields) as got:
                hub.validate_team(team(**fields))
            self.assertIn(why, str(got.exception))

        hub.validate_team(team())               # the team itself passes, so each refusal below is its field's
        refused("tool_reads", tool_reads=["crm"])
        refused("microsoft", microsoft={"account": ACCOUNT, "level": "read"})
        with patch.object(hub, "MICROSOFT_SHIPPED", True):
            hub.validate_team(team(microsoft={"account": ACCOUNT, "level": "send"}))
            refused("microsoft", microsoft={"account": "a@b.com", "level": "read"})
            refused("microsoft", microsoft={"account": ACCOUNT, "level": "admin"})
            with self.assertRaises(ValueError):
                hub.validate_team(team("manager", microsoft={"account": ACCOUNT, "level": "read"}))
        with patch.object(hub, "TOOL_READ_SHIPPED", True):
            hub.validate_team(team(tool_reads=["crm"]))
            refused("tool_reads", tools=["crm"], tool_reads=["crm"])       # one tool, one level
            refused("tool_reads", tool_reads=["nope"])

if __name__ == "__main__":
    unittest.main()
