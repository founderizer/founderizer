"""The refusals that agents met most often in the diagnostics window of 21 December 2026 (W1-5 of the A-613 kit),
each in words that name what was missing and the exact call to make next: an unknown field (call_tool's check), a
reminder with no time or two, a message to a task that is not linked or to one of several, a backlog link of the
wrong kind, and an item for a decision without the owner's own words. No hub runs: each text comes from its own
function."""
import unittest
import unittest.mock

import hub
from test_ui_api import OwnerAPI


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: the harness comes from OwnerAPI, its own tests stay in its own file."""
    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromTestCase(NextStep))
    suite.addTests(OnTheHub(name) for name in OnTheHub.__dict__ if name.startswith("test_"))
    return suite


class NextStep(unittest.TestCase):
    def test_an_unknown_field_names_the_fields_that_the_tool_takes_and_the_call_again(self):
        said = hub.stale_instructions("reply", ["own_work"])
        self.assertTrue(said.startswith("reply does not take own_work. This field is not part of it, so nothing "
                                        "happened: call reply again without it, with only the fields that its "
                                        "description lists, because its description is the current contract."), said)
        self.assertIn("those words are out of date: say so in your report", said)
        two = hub.stale_instructions("reply", ["a", "b"])
        self.assertIn("call reply again without them", two)
        form = ("form", {"properties": {"text": {}, "in_reply_to": {}}})
        self.assertEqual(hub.taken_fields("reply", form), " The fields of reply here: in_reply_to, text.")
        self.assertEqual(hub.taken_fields("reply", ("form", {"properties": {}})),
                         " reply takes no fields here: call it with none.")
        with unittest.mock.patch.object(hub, "TAKEN_FIELDS_MOST", 1):
            self.assertEqual(hub.taken_fields("reply", form), " The fields of reply here: in_reply_to and 1 more.")
        listed = hub.taken_fields("set_reminder", role="worker")
        self.assertIn("minutes", listed)
        self.assertIn("ci", listed)
        self.assertIn("at", listed.split(": ", 1)[1].rstrip(".").split(", "))

    def test_a_reminder_names_what_it_lacks_or_what_it_has_too_much_of(self):
        none = hub.reminder_one_of([])
        self.assertTrue(none.startswith("Give one of minutes"))
        self.assertIn("this call gave none, so nothing was set; call set_reminder again with one of them, for "
                      "example minutes=30.", none)
        two = hub.reminder_one_of(["minutes", "at"])
        self.assertEqual(two, "Give one of minutes, at or ci, and not two of them: this call gave minutes and at, so "
                              "nothing was set; call set_reminder again with minutes alone.")
        self.assertIn("call set_reminder again with at alone.", hub.reminder_one_of(["at", "ci"]))

    def test_a_message_to_a_task_that_is_not_linked_names_the_one_that_is(self):
        alone = hub.unlinked_task_text("T-9", "vps", [])
        self.assertEqual(alone, "T-9 is no open task of vps that the hub links to yours, so nothing was sent. A "
                                "message without to_task lands in vps's chat, in no task. If your words are not for "
                                "that place, go on without them.")
        one = hub.unlinked_task_text("T-9", "vps", [("T-4", "Fix the build")], "ask your requester")
        self.assertIn("Only if your words are for T-4, call message_agent again with to_task T-4; if not, ask your "
                      "requester.", one)
        self.assertNotIn("again without it", one)       # that call goes into T-4, never to the chat
        two = hub.unlinked_task_text("T-9", "vps", [("T-4", "Fix the build"), ("T-5", "Read the logs")])
        self.assertIn("It links 2: T-4 (Fix the build); T-5 (Read the logs). Call message_agent again with the same "
                      "words and, in to_task, the task that they are for. Leaving to_task out", two)
        several = hub.several_links_text("vps", [("T-4", "Fix the build"), ("T-5", "Read the logs")])
        self.assertEqual(several, "Your message could go to 2 tasks of vps: T-4 (Fix the build); T-5 (Read the logs). "
                                  "Nothing was sent. Call message_agent again with the same words and, in to_task, the "
                                  "task that they are for. Leaving to_task out does not reach vps's chat: if the words "
                                  "are for none of these tasks, go on without them.")

    def test_a_backlog_link_of_the_wrong_kind_is_written_out_as_it_should_be(self):
        wrong = hub.backlog_link_kinds("add_links", "worked_by", "need")
        self.assertEqual(wrong, 'A worked_by link takes task, and this one has kind "need", so nothing was saved: '
                                'call backlog_save again with add_links [{"relation": "worked_by", "kind": "task", '
                                '"ref": "T-7"}], with your own id.')
        self.assertIn('[{"relation": "serves", "kind": "goal", "ref": "G-7"}]',
                      hub.backlog_link_kinds("remove_links", "serves", "task"))
        unknown = hub.backlog_link_kinds("add_links", "x" * 90, "task")
        self.assertIn("A link's relation is one of serves, blocked_by, worked_by, governed_by, ref", unknown)
        self.assertIn('"' + "x" * 40 + '"', unknown)
        self.assertNotIn("x" * 41, unknown)
        for relation, kinds in hub.BACKLOG_RELATIONS.items():       # every example is a link that the check takes
            text = hub.backlog_link_kinds("add_links", relation, "nothing")
            self.assertIn(f'"kind": "{kinds[0]}", "ref": "{hub.BACKLOG_PREFIX.get(kinds[0], "T")}-7"', text)

    def test_a_decision_without_the_owners_words_says_how_to_quote_them(self):
        def refused(**fields):
            a = dict({"reason": "decision", "title": "Pay for a service", "why": "It costs money every month."},
                     **fields)
            with self.assertRaises(hub.ToolError) as caught:
                hub.card_reason(a, a["title"], a["why"], "", [])
            return str(caught.exception)

        short = refused(owner_words="mine to choose")
        self.assertTrue(short.startswith("Not raised: an item for a decision quotes in owner_words"), short)
        self.assertIn("at least 15 characters, so call raise_needs_you again with reason decision and owner_words "
                      "copied from a line of", short)
        self.assertIn("for example, for a choice to pay for a new service, the whole line of a profile's \"Must ask "
                      "first\" that names costs", short)
        with unittest.mock.patch.object(hub, "owner_words_source", lambda words: None):
            other = refused(owner_words="The owner would surely want to choose this one")
        self.assertTrue(other.startswith("Not raised: owner_words are not the owner's own words, so call "
                                         "raise_needs_you again with owner_words copied word for word"), other)
        self.assertIn("for example a whole line of the policy file as it stands there, and not your summary of it",
                      other)


class OnTheHub(OwnerAPI):
    """The same words where the hub raises them: an in-process hub with the owner API's harness, no fleet."""

    def test_call_tool_lists_the_fields_of_the_tool_after_an_unknown_one(self):
        said, error = hub.call_tool("manager", "raise_needs_you", {"title": "Pick a day", "why": "Two fit.",
                                                                   "colour": "red"})
        self.assertTrue(error, said)
        self.assertIn(hub.stale_instructions("raise_needs_you", ["colour"]), said)
        listed = said.split(" The fields of raise_needs_you here: ", 1)[1].rstrip(".").split(", ")
        for field in ("title", "why", "reason", "owner_words"):
            self.assertIn(field, listed)
        self.assertNotIn("colour", listed)
        self.assertEqual(self.count("needs"), 0)

    def test_set_reminder_with_no_time_says_which_call_sets_it(self):
        said, error = hub.call_tool("manager", "set_reminder", {"note": "Look at the build again."})
        self.assertTrue(error, said)
        self.assertIn(hub.reminder_one_of([]), said)
        said, error = hub.call_tool("manager", "set_reminder", {"note": "Again.", "minutes": 5, "at": "2030-01-01"})
        self.assertTrue(error, said)
        self.assertIn(hub.reminder_one_of(["minutes", "at"]), said)


if __name__ == "__main__":
    unittest.main()
