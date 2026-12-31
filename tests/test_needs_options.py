"""Owner API 1.18: the options of a Needs-you item. The agent writes the options with the question, the owner
presses one, and its own words become the item's answer on the path every answer already takes. An in-process hub
with the owner API's harness; no fleet, no network and no AI call."""
import base64
import email
import email.policy
import hashlib
import itertools
import json
import os
import re
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from unittest import mock

import hub
import leftovers
import push
from test_ui_api import OwnerAPI

OWNER = "127.0.0.1"             # the owner's Mac, as OwnerAPI sets it
# A card with steps (owner API 1.404): which vendor, and then which plan. "no" names the option No in another case
STEPS = [{"label": "Vendor", "options": ["Use Postmark", "Use Mailgun", "No"], "recommended": "Use Postmark",
          "ends": ["no"]},
         {"label": "Plan", "question": "Which plan?", "options": ["Monthly", "Yearly", "Two years"],
          "recommended": "Yearly"}]
TOOL = {"Content-Type": "application/json", "X-Fleet-Client": "founderizer-cli/1/test",
        "X-Fleet-Session": "claude-code/0d8aa41c"}         # an AI session, through the owner tools
SEAL_KEY = bytes(range(32))                                 # a phone's own key for the sealed part of a ping


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """The board answers a write with 303 back to the page; the checks read that code, not the page."""
    def redirect_request(self, *_args):
        return None


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: the harness comes from OwnerAPI, its own tests stay in its own file."""
    suite = unittest.TestSuite()
    for cls in (Options, Choice, Board, Talk, Steps, Later, Proposal, DraftEmail, DoneWords, Repeats):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def draws_steps(case):
    """The Mac app says that it draws steps, on its read of the state's head (X-Fleet-Draws), as each app of the
    owner's does (owner API 1.404). This test hub has no device with a key, so the Mac's word opens the guard."""
    code, body = case.request("/ui/state?head=1", headers={"Content-Type": "application/json",
                                                          "X-Fleet-Client": "founderizer-swift/1/test",
                                                          "X-Fleet-Draws": hub.NEED_STEPS})
    case.assertEqual(code, 200, body)
    case.assertTrue(hub.apps_draw(hub.NEED_STEPS))


class NeedsCase(OwnerAPI):
    def raise_item(self, **extra):
        """The manager's tool, as the manager calls it."""
        return hub.t_raise_needs_you("manager", dict({"title": "Which name?", "why": "The owner names it",
                                                      "what_to_do": "Press one", "reason": "person"}, **extra))

    def row(self, nid=1):
        return hub.q1("SELECT * FROM needs WHERE id=?", (nid,))

    def said(self, nid=1):
        """The number of the owner's newest message under the card, by which a reply names it (need_talk.id)."""
        return hub.q1("SELECT MAX(id) n FROM need_talk WHERE need=? AND who='owner'", (nid,))["n"]

    def item(self, nid=1):
        """The item as /ui/state gives it."""
        code, state = self.request()
        self.assertEqual(code, 200, state)
        return next(n for n in state["needs"] if n["id"] == nid)

    def dispatched(self):
        """What left the hub for the agent: the receipt and the say event. The notify of raise_needs_you does not
        count, because it goes to the owner and is not an answer."""
        return (self.count("ui_requests"),
                hub.q1("SELECT COUNT(*) n FROM events WHERE agent='manager' AND kind='say'")["n"])

    def register(self, text):
        salt = "synthetic-salt"
        hub.ins("INSERT INTO secrets(salt,hash,len) VALUES(?,?,?)",
                (salt, hashlib.sha256((salt + text).encode()).hexdigest(), len(text)))


class Options(NeedsCase):
    """What the agent may write, and what the hub refuses rather than letting the app cut it."""

    def test_an_item_without_options_is_the_item_of_before(self):
        answer = self.raise_item()
        self.assertIn("N-1", answer)
        self.assertNotIn("presses one", answer)
        self.assertIsNone(self.row()["options"])
        self.assertIsNone(self.row()["chosen"])
        self.assertEqual(self.item()["options"], [])
        self.assertIsNone(self.item()["chosen"])

    def test_the_options_are_kept_in_the_agents_own_words_and_order(self):
        answer = self.raise_item(options=["  Tide  ", "Harbour", "Neither"])
        self.assertEqual(json.loads(self.row()["options"]), ["Tide", "Harbour", "Neither"])
        self.assertEqual(self.item()["options"], ["Tide", "Harbour", "Neither"])
        self.assertIn("Tide, Harbour, Neither", answer)

    def test_markup_is_stored_as_text_and_never_as_markup(self):
        self.raise_item(options=["<b>Tide</b>", "**Harbour**"])
        self.assertEqual(self.item()["options"], ["<b>Tide</b>", "**Harbour**"])

    def test_none_and_the_empty_list_both_mean_no_options(self):
        self.raise_item(options=None)
        self.raise_item(options=[], title="Which other name?")      # the same words again would be a repeat
        self.assertIsNone(self.row(1)["options"])
        self.assertIsNone(self.row(2)["options"])

    def refusal(self, options):
        """The sentence that says what is wrong, and no item raised by this call."""
        before = self.count("needs")
        with self.assertRaises(hub.ToolError) as caught:
            self.raise_item(options=options)
        self.assertEqual(self.count("needs"), before)
        return str(caught.exception)

    def test_one_option_is_not_a_choice(self):
        self.assertIn("2 to 6", self.refusal(["Tide"]))

    def test_a_list_too_long_to_read_as_rows_is_refused_not_cut(self):
        self.raise_item(options=["A", "B", "C", "D", "E", "F"])
        self.assertEqual(len(json.loads(self.row()["options"])), 6)
        self.assertIn("2 to 6", self.refusal(["A", "B", "C", "D", "E", "F", "G"]))

    def test_an_empty_option_is_refused(self):
        self.assertIn("empty", self.refusal(["Tide", "   "]))

    def test_an_option_that_does_not_fit_a_row_is_refused_not_cut(self):
        """P7 section 5, "The advice on a card" (the owner, 22 November 2026: "Reason at most 140, option at most
        50"; 120 before). Bugs: an agent's option of more than two lines on the owner's phone reaches the card, or
        loses its end; or the refusal does not name the limit, or not where the cut words go, so the agent guesses
        again. The options that the hub writes keep 120: test_resources (Give), test_server_access (the door's card)
        and test_team_changes (a team plan's yes)."""
        said = self.refusal(["Tide", "x" * 51])
        self.assertIn("an option is at most 50 characters", said)
        self.assertIn("what it does and what it costs, in a few words, and put the rest in details and your pick in "
                      "recommended", said)
        self.raise_item(options=["Tide", "x" * 50])
        self.assertEqual(len(json.loads(self.row()["options"])[1]), 50)

    def test_an_option_can_be_a_short_sentence(self):
        sentence = "Move the export to vps and stop Studio's run first"
        self.raise_item(options=[sentence, "Wait for mini to answer"])
        self.assertEqual(self.item()["options"][0], sentence)

    def test_an_option_is_one_line(self):
        self.assertIn("one line", self.refusal(["Tide", "Har\nbour"]))
        self.assertIn("one line", self.refusal(["Tide", "Har\tbour"]))

    def test_two_options_cannot_say_the_same_thing(self):
        self.assertIn("same thing", self.refusal(["Tide", "TIDE"]))

    def test_options_must_be_a_list_of_texts(self):
        self.assertIn("list of short texts", self.refusal("Tide, Harbour"))
        self.assertIn("list of short texts", self.refusal(["Tide", 2]))
        self.assertIn("list of short texts", self.refusal({"a": "Tide"}))

    def test_an_option_that_holds_a_login_raises_nothing(self):
        self.register("SyntheticPassword123")
        with self.assertRaises(hub.ToolError) as caught:
            self.raise_item(options=["Tide", "SyntheticPassword123"])
        self.assertIn("login", str(caught.exception))
        self.assertEqual(self.count("needs"), 0)
        self.assertEqual(hub.leak_scan(), [])


    def test_the_agent_recommends_one_option_or_its_own_few_words(self):
        """Owner API 1.269 (the owner, 20 November 2026: "the model should recommend one response", and his pick B of
        three pictures): the answer that the agent recommends is one of its options, word for word, or on an item with
        no options one line of its own words, which the state gives the apps; any other value is refused, and an item
        with none says null."""
        def nid(said):
            return int(said.split("N-")[1].split(".")[0])
        picked = nid(self.raise_item(title="Which colour?", options=["Blue", "Green"], recommended="Green"))
        words = nid(self.raise_item(title="What do we tell them?", recommended=" No refund, a store credit "))
        none = nid(self.raise_item(title="Which day?", options=["Monday", "Friday"]))
        self.assertEqual([self.item(n)["recommended"] for n in (picked, words, none)],
                         ["Green", "No refund, a store credit", None])
        for bad, refusal in ((dict(options=["Blue", "Green"], recommended="Red"), "one of options, word for word"),
                             (dict(recommended="two\nlines"), "one line"),
                             (dict(recommended="x" * 51), "it is at most 50 characters"),
                             (dict(recommended=["Blue"]), "the answer that you recommend")):
            with self.subTest(refusal=refusal), self.assertRaises(hub.ToolError) as refused:
                self.raise_item(title="Which one now?", **bad)
            self.assertIn(refusal, str(refused.exception))
        self.assertIn("need_recommended", self.request()[1]["ui_features"])
        # free words take an agent's option's limit, 50 characters since owner API 1.380: at the limit they pass whole
        limit = nid(self.raise_item(title="What do we offer?", recommended="No refund; a store credit for the full "
                                                                          "price today"))
        self.assertEqual(len(self.item(limit)["recommended"]), 50)
        # an option matches in any case and keeps its own words; free words get an option's checks
        case = nid(self.raise_item(title="Which size?", options=["Small", "Large"], recommended="large"))
        self.assertEqual(self.item(case)["recommended"], "Large")
        self.register("Synthetic-Login-Value-77")
        for said, refusal in (("Close T-61 first", "in plain words"),
                              ("Use Synthetic-Login-Value-77", "login")):
            with self.subTest(refusal=refusal), self.assertRaises(hub.ToolError) as refused:
                self.raise_item(title="What now?", recommended=said)
            self.assertIn(refusal, str(refused.exception))
        # a press of the recommended words is the agent's words, not the owner's typed ones (CARD_TYPED)
        row = self.row(words)
        self.assertEqual(hub.need_words_note(row, None, None, "No refund, a store credit", "app"),
                         " The owner pressed the answer that you recommended.")
        self.assertIn("in their own words", hub.need_words_note(row, None, None, "Refund it all", "app"))

    def test_a_recommended_quick_answer_takes_the_apps_own_word(self):
        """Card N-635 of 21 December 2026 had no options and recommended "done": the apps drew "done" as a Recommended
        row above their own "Done". With no options, the three answers that the apps give such a card are kept in the
        apps' own words, and a press of the recommended answer is that press in any case."""
        def nid(said):
            return int(said.split("N-")[1].split(".")[0])
        for said, kept in (("done", "Done"), (" SKIP ", "Skip"), ("tell me MORE", "Tell me more")):
            with self.subTest(said=said):
                item = nid(self.raise_item(title=f"Is the step for {kept.lower()} over?", recommended=said))
                self.assertEqual(self.item(item)["recommended"], kept)
                for options in (None, []):
                    self.assertEqual(hub.need_recommended(said, options), kept)
        # every other answer keeps the agent's own words, and an option keeps its own
        self.assertEqual(hub.need_recommended("done today", None), "done today")
        self.assertEqual(hub.need_recommended("DONE", ["done", "Later"]), "done")
        # a row of before the fix holds "done": the app's "Done" is the press of it, and so is any other case
        old = nid(self.raise_item(title="Is the old step over?", recommended="No refund, a store credit"))
        hub.q("UPDATE needs SET recommended='done' WHERE id=?", (old,))
        for pressed in ("Done", "done", "DONE"):
            with self.subTest(pressed=pressed):
                self.assertEqual(hub.need_words_note(self.row(old), None, None, pressed, "app"),
                                 " The owner pressed the answer that you recommended.")
        self.assertIn("in their own words", hub.need_words_note(self.row(old), None, None, "Done, and more", "app"))


class Choice(NeedsCase):
    """The owner's press, on the route that answers every Needs-you item."""

    def setUp(self):
        super().setUp()
        self.raise_item(options=["Tide", "Harbour", "Neither"])

    def press(self, choice, nid=1, **extra):
        return self.request(f"/ui/needs/{nid}",
                            dict({"request_id": str(uuid.uuid4()), "db": "test-generation", "choice": choice}, **extra))

    def test_the_press_becomes_the_answer_in_the_agents_own_words(self):
        code, receipt = self.press(1)
        self.assertEqual(code, 200, receipt)
        self.assertEqual(receipt["chosen"], 1)
        self.assertFalse(receipt["replayed"])
        self.assertEqual(self.row()["answer"], "Harbour")
        self.assertEqual(self.row()["chosen"], 1)
        self.assertEqual(hub.q1("SELECT text FROM ui_requests WHERE request_id=?",
                                (receipt["request_id"],))["text"], "Harbour")

    def test_the_agent_reads_the_answer_on_the_path_of_every_answer(self):
        self.press(0)
        inbox = hub.t_read_messages("manager", {})
        self.assertIn("[owner] Answer to Needs-you N-1 (Which name?): Tide", inbox)

    def test_the_owner_can_write_an_answer_that_is_none_of_them(self):
        code, receipt = self.request("/ui/needs/1", self.command(answer="Call it Anchor"))
        self.assertEqual(code, 200, receipt)
        self.assertIsNone(receipt["chosen"])
        self.assertEqual(self.row()["answer"], "Call it Anchor")
        self.assertIsNone(self.row()["chosen"])
        self.assertIn("Call it Anchor", hub.t_read_messages("manager", {}))

    def test_a_typed_answer_that_matches_an_option_is_still_typed(self):
        self.request("/ui/needs/1", self.command(answer="Tide"))
        self.assertEqual(self.row()["answer"], "Tide")
        self.assertIsNone(self.row()["chosen"])

    def test_the_same_press_sent_again_gives_the_first_receipt(self):
        body = {"request_id": str(uuid.uuid4()), "db": "test-generation", "choice": 2}
        code, first = self.request("/ui/needs/1", body)
        self.assertEqual(code, 200, first)
        code, again = self.request("/ui/needs/1", body)
        self.assertEqual(code, 200, again)
        self.assertTrue(again["replayed"])
        self.assertEqual((again["event_id"], again["chosen"]), (first["event_id"], 2))
        self.assertEqual(self.dispatched(), (1, 1))

    def test_the_same_id_with_another_press_or_with_text_is_refused(self):
        body = {"request_id": str(uuid.uuid4()), "db": "test-generation", "choice": 0}
        self.assertEqual(self.request("/ui/needs/1", body)[0], 200)
        self.assertEqual(self.request("/ui/needs/1", dict(body, choice=1))[0], 409)
        self.assertEqual(self.request("/ui/needs/1", {"request_id": body["request_id"], "db": "test-generation",
                                                      "answer": "Call it Anchor"})[0], 409)
        self.assertEqual(self.row()["answer"], "Tide")
        self.assertEqual(self.row()["chosen"], 0)

    def test_an_answered_item_takes_no_second_press(self):
        self.assertEqual(self.press(0)[0], 200)
        self.assertEqual(self.press(1)[0], 409)
        self.assertEqual(self.row()["answer"], "Tide")
        self.assertEqual(self.row()["chosen"], 0)

    def test_a_press_past_the_last_option_is_refused(self):
        code, body = self.press(3)
        self.assertEqual(code, 400, body)
        self.assertIn("0 to 2", body["error"])
        self.assertIsNone(self.row()["answer"])
        self.assertEqual(self.dispatched(), (0, 0))

    def test_a_press_that_is_not_an_index_is_refused(self):
        for bad in ("1", 1.5, True, -1, [1]):
            with self.subTest(choice=bad):
                self.assertEqual(self.press(bad)[0], 400)
        self.assertEqual(self.dispatched(), (0, 0))

    def test_a_press_cannot_carry_its_own_text(self):
        code, body = self.press(0, answer="Something else")
        self.assertEqual(code, 400, body)
        self.assertIn("words of the option", body["error"])
        self.assertEqual(self.dispatched(), (0, 0))

    def test_an_item_without_options_takes_no_press(self):
        self.raise_item()
        code, body = self.press(0, nid=2)
        self.assertEqual(code, 400, body)
        self.assertIn("no options", body["error"])
        self.assertEqual(self.dispatched(), (0, 0))

    def test_a_message_to_an_agent_takes_no_press(self):
        code, body = self.request("/ui/messages", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                   "text": "A goal", "choice": 0})
        self.assertEqual(code, 400, body)
        self.assertIn("Needs-you", body["error"])
        self.assertEqual(self.dispatched(), (0, 0))

    def test_a_login_registered_after_the_item_stops_the_press(self):
        self.raise_item(options=["Tide", "Harbourside"])        # a login is never shorter than eight characters
        self.register("Harbourside")
        code, body = self.press(1, nid=2)
        self.assertEqual(code, 422, body)
        self.assertEqual(self.dispatched(), (0, 0))
        self.assertIsNone(self.row(2)["answer"])
        self.assertEqual(hub.leak_scan(), [])

    def test_an_unanswered_item_carries_its_options_to_both_reads(self):
        self.assertEqual(self.item()["options"], ["Tide", "Harbour", "Neither"])
        phone = hub.mobile_state("test-generation")["needs"]
        self.assertEqual([n["options"] for n in phone], [["Tide", "Harbour", "Neither"]])
        self.assertEqual([n["chosen"] for n in phone], [None])

    def test_a_question_of_a_conversation_offers_no_options(self):
        nid = hub.ins("INSERT INTO needs(title,why,todo,raised,by,kind,conversation) VALUES(?,?,?,?,?,?,?)",
                      ("Studio asks you", "Can you call Ana?", "goes back to Ana", hub.now(), "manager",
                       "question", 1))
        self.assertEqual(self.item(nid)["options"], [])
        self.assertEqual(self.press(0, nid=nid)[0], 400)


class Board(NeedsCase):
    """The hub's own page: the same options, one row each, so the fallback owner path needs no app."""

    def form(self, path, fields):
        """One press or one written answer on the board, without following its redirect back to the page."""
        req = urllib.request.Request(self.base + path, data=urllib.parse.urlencode(fields).encode(),
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "X-Test-Source": OWNER})
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            with op.open(req, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as response:
            with response:
                return response.code

    def page(self):
        req = urllib.request.Request(self.base + "/board", headers={"X-Test-Source": OWNER})
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with op.open(req, timeout=5) as response:
            return response.read().decode()

    def test_the_board_draws_one_row_for_each_option(self):
        self.raise_item(options=["Tide", "Harbour"])
        page = self.page()
        self.assertIn("<div><button name='choice' value='0'>Tide</button></div>", page)
        self.assertIn("<div><button name='choice' value='1'>Harbour</button></div>", page)
        self.assertIn("name='answer'", page)                # the owner can still write his own

    def test_a_press_on_the_board_answers_the_item(self):
        self.raise_item(options=["Tide", "Harbour"])
        self.assertEqual(self.form("/needs/1", {"choice": "1"}), 303)
        self.assertEqual(self.row()["answer"], "Harbour")
        self.assertEqual(self.row()["chosen"], 1)
        self.assertIn("Harbour", hub.t_read_messages("manager", {}))

    def test_the_board_takes_a_written_answer_only_on_an_item_with_no_options(self):
        """The review of 20 November 2026, issue 4: since the owner key, only a program posts to the board, so its
        words close no card that has its own answers, as on /ui/needs/<id> (card_words_from_tool); a press still
        goes, and words still answer an item with no options."""
        # the board's hand: a program's on a hub that holds the Mac's key (no browser sends it), the owner's on one
        # that holds none (this test hub holds none)
        with mock.patch.object(hub, "owner_key", lambda: {"sha256": "0" * 64}):
            self.assertEqual(hub.board_hand(), "other")
        self.assertIsNone(hub.board_hand())
        keyed = mock.patch.object(hub, "board_hand", lambda: "other")      # a hub that holds the Mac's key
        keyed.start()
        self.addCleanup(keyed.stop)
        self.raise_item(options=["Tide", "Harbour"])
        self.assertEqual(self.form("/needs/1", {"answer": "Call it Anchor"}), 303)
        self.assertIsNone(self.row()["answer"])
        self.assertEqual(self.form("/needs/1", {"choice": "1"}), 303)
        self.assertEqual((self.row()["answer"], self.row()["chosen"]), ("Harbour", 1))
        said = hub.q1("SELECT text FROM events WHERE agent='manager' ORDER BY id DESC")["text"]
        self.assertTrue(said.startswith("[owner via program] Answer to Needs-you N-1 (Which name?): Harbour"), said)
        self.assertIn(hub.NEED_PROGRAM_PRESSED, said)
        self.raise_item(title="Name?")
        self.assertEqual(self.form("/needs/2", {"answer": "Call it Anchor"}), 303)
        self.assertEqual(self.row(2)["answer"], "Call it Anchor")
        self.assertIn(hub.NEED_PROGRAM_WORDS, hub.q1("SELECT text FROM events WHERE agent='manager' ORDER BY id DESC")["text"])
        self.form("/say", {"text": "Ship it today."})
        self.assertEqual(hub.q1("SELECT text FROM events WHERE agent='manager' ORDER BY id DESC")["text"],
                         "[owner via program] Ship it today.")
        # a hub that holds no owner key: the owner's own browser may use the board, so its words are his
        keyed.stop()
        self.raise_item(title="Colour?", options=["Blue", "Green"])
        self.assertEqual(self.form("/needs/3", {"answer": "Red"}), 303)
        self.assertEqual(self.row(3)["answer"], "Red")
        self.assertTrue(hub.q1("SELECT text FROM events WHERE agent='manager' ORDER BY id DESC")["text"].startswith(
            "[owner] Answer to Needs-you N-3"))

    def test_the_board_refuses_a_press_that_names_no_option(self):
        self.raise_item(options=["Tide", "Harbour"])
        self.assertEqual(self.form("/needs/1", {"choice": "7"}), 303)
        self.assertIsNone(self.row()["answer"])

    def test_give_is_pressed_in_founderizer_and_never_on_the_board(self):
        """The lane "Give on a card": the board makes no grant, so its Give, pressed or written, closes nothing that
        it did not give; No still answers."""
        nid = hub.ins("INSERT INTO needs(title,why,todo,raised,by,options,give_agent,give_level,give_repos) "
                      "VALUES(?,?,?,?,'manager',?,'dev','write',?)",
                      ("Let Dev write to acme/web", "Its fix needs acme/web.", "Press Give.", hub.now(),
                       json.dumps(["Give Dev write", "No"]), json.dumps(["acme/web"])))
        self.assertEqual(self.form(f"/needs/{nid}", {"choice": "0"}), 303)
        self.assertEqual(self.form(f"/needs/{nid}", {"answer": "Give Dev write"}), 303)
        self.assertIsNone(self.row(nid)["answer"])
        self.assertEqual(self.form(f"/needs/{nid}", {"choice": "1"}), 303)
        self.assertEqual(self.row(nid)["answer"], "No")

    def test_an_item_without_options_draws_no_button(self):
        self.raise_item()
        page = self.page()
        self.assertNotIn("name='choice'", page)
        self.assertIn("name='answer'", page)

    def test_the_board_takes_the_no_of_a_card_with_steps_with_its_label_and_no_press_that_goes_on(self):
        """Owner API 1.404: the board draws step 1 of a card with steps. Bugs: its press of Use Postmark, or those words
        typed, close the card with half a decision; its No writes "No" with no label and no indexes, so the manager
        and each asker find no line of their own, and the apps read the press as words."""
        draws_steps(self)
        hub.t_raise_needs_you("manager", {"title": "Switch the mail vendor?", "why": "Sends fail twice a week.",
                                          "reason": "money", "steps": STEPS})
        self.assertEqual(self.form("/needs/1", {"choice": "0"}), 303)
        self.assertEqual(self.form("/needs/1", {"answer": "use postmark"}), 303)
        self.assertIsNone(self.row()["answer"])
        self.assertEqual(self.form("/needs/1", {"choice": "2"}), 303)
        row = self.row()
        self.assertEqual((row["answer"], row["chosen"], json.loads(row["step_chose"])), ("Vendor: No", 2, [2]))
        self.assertIn("Answer to Needs-you N-1 (Switch the mail vendor?): Vendor: No",
                      hub.t_read_messages("manager", {}))


if __name__ == "__main__":
    unittest.main()


class Talk(NeedsCase):
    """Owner feature need_talk (the owner, 9 November 2026): a short card with its long part behind Details and no code,
    and options that combine. Its Discuss left the apps on 13 November 2026, and his own words answer; since 20
    November 2026 he may also ask under a card with Needs clarification (need_clarify), which keeps it open."""

    def test_a_card_is_short_and_its_long_part_goes_behind_details(self):
        """P7 section 5 (the owner, 22 November 2026: "Reason at most 140, option at most 50"; 240 before). Bugs: a
        reason longer than three or four lines on the owner's phone reaches the card; or the refusal does not name
        the limit and the count, so the agent guesses again; or a reason at the limit is refused or cut."""
        with self.assertRaisesRegex(hub.ToolError, "The title is at most 70 characters"):
            self.raise_item(title="x" * 71)
        with self.assertRaisesRegex(hub.ToolError, "why is at most 140 characters.*Put the reasoning.*This one has "
                                                   "141"):
            self.raise_item(why="y " * 70 + "y")
        # Plain manager-written details stay short and scannable (ADVICE_DETAILS_CHARS = 1200); hub-generated details
        # such as a multi-repo Give list still have NEED_DETAILS_CHARS (4000).
        with self.assertRaisesRegex(hub.ToolError, "details is at most 1200 characters.*short bullet lines.*This one "
                                                   "has 1201"):
            self.raise_item(details="d" * 1201)
        with self.assertRaisesRegex(hub.ToolError, "what_to_do is at most 4000 characters"):     # read under a lock
            self.raise_item(what_to_do="Press one. " * 400)
        self.raise_item(why="Two short sentences. He decides now.", details="The reasoning, and the facts, at length.")
        item = self.item()
        self.assertEqual((item["why"], item["details"], item["multi"], item["talk"]),
                         ("Two short sentences. He decides now.", "The reasoning, and the facts, at length.", False, []))
        said = self.raise_item(title="A reason at the limit", why="y " * 69 + "yy", details="d" * 1200)
        at_limit = self.item(int(said.split("N-")[1].split(".")[0]))
        self.assertEqual((len(at_limit["why"]), len(at_limit["details"])), (140, 1200))
        # Hub-appended repository lists on a Give card can pass 1,200 characters as long as the manager's own details
        # stay within 1,200 and the combined details stay within 4,000.
        self.assertIsNone(hub.need_words("Give access?", "Needs repos.", details="Short note.\n\n" + "- acme/repo-long-name-01\n" * 60,
                                         own_details="Short note."))

    def test_a_code_is_refused_anywhere_he_reads_it(self):
        """A hub code never reaches the owner's card: an artifact's PG-<n> too, whose title he knows (agent
        artifacts H2; the bug: "See PG-3" on a card, as NEED_CODES missed it)."""
        for field, value in (("title", "Close T-61"), ("why", "R-3 needs it"), ("details", "as Q-59 says"),
                             ("options", ["Yes to N-4", "No"]), ("what_to_do", "Answer AM-12"),
                             ("details", "See PG-3 for the numbers")):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(hub.ToolError, "in plain words"):
                self.raise_item(**{field: value})
        self.raise_item(title="Move the shop off .NET 8 by 7 Dec", why="Mia needs write on 8 repositories.")    # no code

    def test_a_command_in_a_code_block_is_literal_and_the_words_around_it_are_not(self):
        # the owner, 15 November 2026: "manager tasks need to be super specific. Like run "xxx"". Since 17 November
        # no item gives the owner a command to run (test_card_reasons), so a block stands in details and on the door's
        # card, and the words around it are read as before.
        command = "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem"
        self.raise_item(details=f"The agent ran, in the folder of the shop:\n\n```\n{command}\n```")
        self.assertIn(command, self.item()["details"])              # as written: the card draws the block
        with self.assertRaisesRegex(hub.ToolError, "Say P-256 in plain words"):
            self.raise_item(what_to_do=f"On your Mac, run {command}")                   # in a line of words
        # the way out of the refusal of a name that is no code of the fleet (the bugs: a refusal that sends the manager
        # to change an exact command so that it passes, or that gives a known name no form that passes): a command
        # goes into a code block, where it stays as it is written, and a name in words into another form
        with self.assertRaisesRegex(hub.ToolError, "Say P-256 in plain words.* If P-256 is part of an exact command, "
                                                   "put the command in a code block, where it stays as it is written"):
            self.raise_item(details=f"The agent ran {command} in the shop's folder.")
        with self.assertRaises(hub.ToolError) as said:      # a hand step: card_route refuses a code block in it
            self.raise_item(what_to_do="On the shop's admin page, choose the P-256 curve under Keys, then press Save.")
        self.assertIn("If P-256 is a name that the owner knows and no code of the fleet, write it in another form",
                      str(said.exception))
        self.assertNotIn("code block", str(said.exception))
        with self.assertRaisesRegex(hub.ToolError, "Say P-256 in plain words.* If P-256 is a name that the owner "
                                                   "knows and no code of the fleet, write it in another form"):
            self.raise_item(why="The P-256 curve is the standard here.")
        with self.assertRaisesRegex(hub.ToolError, "Say T-61 in plain words"):
            self.raise_item(what_to_do=f"For T-61, run:\n\n```\n{command}\n```")      # a hub code beside the block
        with self.assertRaisesRegex(hub.ToolError, "Say Q-59 in plain words"):
            self.raise_item(what_to_do=f"Run:\n\n```\n{command}\n```\n\nThen answer Q-59.")
        with self.assertRaisesRegex(hub.ToolError, "Say R-3 in plain words"):
            self.raise_item(what_to_do="Run `fleet R-3` on your Mac.")                   # code in a line is read
        # a block ends where the apps end it: at the first line that begins with three backticks
        with self.assertRaisesRegex(hub.ToolError, "Say T-61 in plain words"):
            self.raise_item(what_to_do="Run:\n```\nx\n```y\nFor T-61 do this\n```")
        with self.assertRaisesRegex(hub.ToolError, "Say T-61 in plain words"):
            self.raise_item(what_to_do="Run:\n```\nx\n\u00a0```\nFor T-61 do this\n```")
        with self.assertRaisesRegex(hub.ToolError, "Say P-256 in plain words"):
            self.raise_item(what_to_do=f"Run:\n\n```\n{command}")                      # a block that never ends
        # a title, a reason and an option are words only: a block there hides nothing
        for field, value in (("title", "```\nT-61\n```"), ("why", "```\nT-61\n```"),
                             ("options", ["```\nT-61\n```", "No"])):
            with self.subTest(field=field), self.assertRaises(hub.ToolError):
                self.raise_item(**{field: value})
        self.raise_item(details=f"The key is made with:\n\n```\n{command}\n```")      # the details draw a block too

    def test_options_that_combine_are_ticked_and_their_words_joined_are_the_answer(self):
        with self.assertRaisesRegex(hub.ToolError, "multi needs options"):
            self.raise_item(multi=True)
        self.raise_item(options=["Mia moves them", "Keep the pool", "Retire the copies"], multi=True)
        self.assertTrue(self.item()["multi"])
        code, receipt = self.request("/ui/needs/1", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                     "choices": [2, 0]})
        self.assertEqual(code, 200, receipt)
        row = self.row()
        self.assertEqual((row["answer"], json.loads(row["chose"]), row["chosen"]),
                         ("Mia moves them; Retire the copies", [0, 2], None))
        self.assertIn("[owner] Answer to Needs-you N-1 (Which name?): Mia moves them; Retire the copies",
                      hub.t_read_messages("manager", {}))
        self.assertEqual(self.item()["chose"], [0, 2])

    def test_a_wrong_tick_is_refused(self):
        self.raise_item(options=["A", "B"], multi=True)
        self.raise_item(options=["C", "D"])
        for nid, body, words in ((1, {"choices": []}, "each once"), (1, {"choices": [0, 0]}, "each once"),
                                 (1, {"choices": [5]}, "choices are 0 to 1"), (1, {"choices": [True]}, "each once"),
                                 (1, {"choices": [0], "choice": 0}, "with no choice"),
                                 (2, {"choices": [0]}, "takes one choice")):
            with self.subTest(body=body):
                code, answer = self.request(f"/ui/needs/{nid}", dict({"request_id": str(uuid.uuid4()),
                                                                      "db": "test-generation"}, **body))
                self.assertEqual(code, 400, answer)
                self.assertIn(words, answer["error"])
        self.assertIsNone(self.row(1)["answer"])

    def test_one_press_on_options_that_combine_is_that_one_option(self):
        self.raise_item(options=["A", "B"], multi=True)
        code, receipt = self.request("/ui/needs/1", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                     "choice": 1})
        self.assertEqual(code, 200, receipt)
        self.assertEqual((self.row()["answer"], json.loads(self.row()["chose"])), ("B", [1]))

    def test_his_own_words_are_also_his_reply_and_a_question_back_gets_a_new_item(self):
        """The owner, 13 November 2026: "lets use the free-type text input as the general reply too, so we can remove
        the discuss option completely". Words close the item as every answer does, and the manager reads how to
        reply to a question back: with a new item, where the owner answered. Since 17 November 2026 the same words
        send the manager to the line that sent a card that went the wrong way, before its next card."""
        self.raise_item(options=["Read on both", "Read on one"])
        code, receipt = self.request("/ui/needs/1", self.command(answer="Does read on the second one show anything?"))
        self.assertEqual(code, 200, receipt)
        self.assertEqual(self.row()["answer"], "Does read on the second one show anything?")
        said = hub.t_read_messages("manager", {})
        self.assertIn("[owner] Answer to Needs-you N-1 (Which name?): Does read on the second one show anything? The "
                      "owner wrote this in their own words. If it asks you something back or does not settle the "
                      "item, reply with a new item (raise_needs_you) whose why answers what they asked. If it says "
                      "that the item was not needed or went the wrong way, find the line that sent it (a policy, a "
                      "profile, a standing item, your notes) and correct it before your next item", said)
        self.assertNotRegex(said, r"\b(he|his|him)\b")                 # the hub's words name no owner "he"
        # a press is the agent's own words, so it gets no such sentence
        self.raise_item(options=["Tide", "Harbour"])
        self.assertEqual(self.request("/ui/needs/2", self.command(choice=1))[0], 200)
        self.assertNotIn("their own words", hub.t_read_messages("manager", {}))
        # The review of 20 November 2026, issue 4: card N-230 was answered in the owner's voice by a Claude Code
        # session through founderizer-cli, the hub said "The owner wrote this in their own words", and the manager kept
        # the words as the owner's rule. Words that the owner tools send (their label, or a request that names its
        # session) are an AI session's: the hub says so to the agent, and the row keeps who sent them.
        tool = {"Content-Type": "application/json", "X-Fleet-Client": "founderizer-cli/1/test",
                "X-Fleet-Session": "claude-code/0d8aa41c"}
        self.raise_item(title="Add swap?")                      # N-3: no options, so words are its only answer
        code, receipt = self.request("/ui/needs/3", self.command(answer="Not my decision: Leo's call from now on."),
                                     headers=tool)
        self.assertEqual(code, 200, receipt)
        said = hub.t_read_messages("manager", {})
        self.assertIn("[owner via ai-session] Answer to Needs-you N-3 (Add swap?): Not my decision: Leo's call from "
                      "now on." + hub.NEED_TOOL_WORDS + hub.NEED_TOOL_RULE, said)
        self.assertNotIn("their own words", said)
        self.assertEqual([tuple(r) for r in hub.q("SELECT need_id, hand, session FROM ui_requests ORDER BY need_id")],
                         [(1, "app", None), (2, "app", None), (3, "tool", "claude-code/0d8aa41c")])
        # the program's label alone is enough, and a session's press says that a session pressed it
        self.raise_item(title="Window?", options=["Go to 80", "Stay at 70"])        # N-4
        code, receipt = self.request("/ui/needs/4", self.command(choice=0), headers={
            "Content-Type": "application/json", "X-Fleet-Client": "founderizer-mcp/1/test"})
        self.assertEqual(code, 200, receipt)
        self.assertIn("[owner via ai-session] Answer to Needs-you N-4 (Window?): Go to 80" + hub.NEED_TOOL_PRESSED,
                      hub.t_read_messages("manager", {}))
        # and words to a card that has its own answers are refused: the card stays open for the owner (N-230 had three)
        self.raise_item(title="Raise it?", options=["Go to 80", "Stay at 70"])      # N-5
        code, refused = self.request("/ui/needs/5", self.command(answer="Not my decision: go ahead."), headers=tool)
        self.assertEqual((code, refused.get("code"), self.row(5)["answer"]), (409, "card_words_from_tool", None))
        self.assertEqual(self.request("/ui/needs/5", self.command(choice=1), headers=tool)[0], 200)
        self.assertEqual(self.row(5)["answer"], "Stay at 70")
        # a session that is no name is refused before anything is written
        self.raise_item(title="Region?")                        # N-6
        code, _ = self.request("/ui/needs/6", self.command(answer="West"), headers=dict(tool, **{
            "X-Fleet-Session": "claude code/1"}))
        self.assertEqual((code, self.row(6)["answer"]), (400, None))
        # the hands of the labels: the Mac app's screen, the owner tools, a connected app, anything else
        self.assertEqual([hub.request_hand(c) for c in ("founderizer-swift/1/a", "founderizer-cli/1/a",
                                                        "founderizer-mcp/1/a", "connected:3", "deterministic-test")],
                         ["app", "tool", "tool", "other", "other"])        # a connected app's label alone is a claim
        self.assertEqual(hub.request_hand("connected:3", connection={"id": 3, "name": "Claude"}), "connected")
        self.assertEqual(hub.request_hand("deterministic-test", session="claude-code/1"), "tool")
        # a session that names itself is a tool from an enrolled device too, and the PC app's label is the owner's
        self.assertEqual(hub.request_hand("founderizer-swift/1/a", device="Windows", session="claude-code/1"), "tool")
        self.assertEqual(hub.request_hand("founderizer-windows/1/a"), "app")
        # Owner API 1.325: the release job's label is the hand "job", also when a session runs the job by hand, and a
        # connected app's record and a chat app's origin still come first. Bug: a session that runs the job makes its
        # words a session's, which the owner's chat shows as his own message again. On an enrolled device the label is
        # a program's: bug, a program on a PC makes a hidden note that says it is the owner's Mac's
        release = "founderizer-release/1/a"
        self.assertEqual([hub.request_hand(release), hub.request_hand(release, session="claude-code/1"),
                          hub.request_hand(release, device="Windows"),
                          hub.request_hand(release, connection={"id": 3, "name": "Claude"}),
                          hub.request_hand(release, origin={"app": "whatsapp"})],
                         ["job", "job", "other", "connected", "chat"])
        # Fable's check of 20 November 2026, finding 1: a label that no app of the owner's gives (here curl's) has no
        # owner's force either: its words close no card that has its own answers, and its words to an item with none
        # are a program's, never the owner's own. So are the release job's (owner API 1.325 on each route but POST
        # /ui/messages): bug, request_via gives the hand "job" no mark, and its answer reads "[owner]", his own words
        for label, card in (("curl/8.7.1", 7), (release, 9)):
            program = {"Content-Type": "application/json", "X-Fleet-Client": label}
            # each its own decision (its own why): the same words again fold into the open card (plan A-604)
            self.raise_item(title="Window again?", why=f"Asked by {label}",
                            options=["Go to 80", "Stay at 70"])                     # N-7, N-9
            code, refused = self.request(f"/ui/needs/{card}", self.command(answer="Go ahead, Leo decides."),
                                         headers=program)
            self.assertEqual((code, refused.get("code"), self.row(card)["answer"]),
                             (409, "card_words_from_tool", None), label)
            self.raise_item(title="Disk?", why=f"Asked by {label}")               # N-8, N-10
            self.assertEqual(self.request(f"/ui/needs/{card + 1}", self.command(answer="Add one."),
                                          headers=program)[0], 200, label)
            said = hub.t_read_messages("manager", {})
            self.assertIn(f"[owner via program] Answer to Needs-you N-{card + 1} (Disk?): Add one."
                          + hub.NEED_PROGRAM_WORDS, said)
            self.assertNotIn("their own words", said)

    def test_an_ai_session_reads_that_it_can_choose_from_the_options_of_one_answer_and_of_several(self):
        """Bug: the refusal of a session's words says that it can only submit what the owner selected, or only one
        option, while the hub takes the option that its finished work settles, and several on a card that lets them
        combine."""
        tool = {"Content-Type": "application/json", "X-Fleet-Client": "founderizer-mcp/1/test",
                "X-Fleet-Session": "claude-code/0d8aa41c"}
        for nid, multi, press, answer in ((1, False, {"choice": 1}, "Add a disk"),
                                          (2, True, {"choices": [0, 2]}, "Clean up; Move the logs")):
            with self.subTest(multi=multi):
                self.raise_item(title=f"Disk {nid}?", options=["Clean up", "Add a disk", "Move the logs"], multi=multi)
                code, refused = self.request(f"/ui/needs/{nid}", self.command(answer="I cleaned it up."), headers=tool)
                self.assertEqual((code, refused.get("code"), refused.get("error"), self.row(nid)["answer"]),
                                 (409, "card_words_from_tool",
                                  "AI and other programs can only choose from this card's options. Send any other "
                                  "comments to the agent in a message. The card stays open.", None))
                command = {"request_id": str(uuid.uuid4()), "db": "test-generation", **press}
                code, receipt = self.request(f"/ui/needs/{nid}", command, headers=tool)
                self.assertEqual((code, self.row(nid)["answer"]), (200, answer), receipt)
                self.assertIn(f"[owner via ai-session] Answer to Needs-you N-{nid} (Disk {nid}?): {answer}"
                              + hub.NEED_TOOL_PRESSED, hub.t_read_messages("manager", {}))

    def test_an_item_of_another_agent_gets_no_word_about_a_new_item(self):
        """raise_needs_you is the manager's, so the words of an answer to another agent's item name no such step."""
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by) VALUES(1,'Pick a region','For the new server.',"
              "'Press one',?,'dev')", (hub.now(),))
        self.assertEqual(self.request("/ui/needs/1", self.command(answer="Why two regions?"))[0], 200)
        said = hub.q1("SELECT text FROM events WHERE agent='dev' ORDER BY id DESC")["text"]
        self.assertTrue(said.startswith("[owner] Answer to Needs-you N-1 (Pick a region): Why two regions?"), said)
        self.assertNotIn("raise_needs_you", said)

    def test_needs_clarification_keeps_the_card_open_and_the_manager_replies_under_it(self):
        """Owner feature need_clarify (owner API 1.272; the owner, 20 November 2026: "a button link, that then shows the
        extra text input", and "Keep Your answer too"): his message under the card keeps the item open and reaches
        the manager with the hub's line on how to reply; the manager's reply joins the card's talk and rings his phone
        as a card does; his answer still closes the item, and then the card takes no more."""
        self.raise_item(options=["Tide", "Harbour"])
        self.assertTrue(self.item()["clarify"])
        self.assertIn("need_clarify", hub.ui_features())
        code, receipt = self.request("/ui/needs/1/talk", self.command(text="  Which one costs less?  "))
        self.assertEqual(code, 200, receipt)
        self.assertEqual((receipt["need"], [(t["who"], t["text"]) for t in receipt["talk"]]),
                         (1, [("owner", "Which one costs less?")]))
        self.assertIsNone(self.row()["answer"])
        said = hub.t_read_messages("manager", {})
        self.assertIn("[owner] About Needs-you N-1 (Which name?), before answering it: Which one costs less?", said)
        self.assertIn(f'discuss_need(need="N-1", reply_to={self.said()}, text=...)', said)
        self.assertIn('raise_needs_you(replaces="N-1")', said)
        with mock.patch.object(hub, "ping_reply") as ping:
            out = hub.t_discuss_need("manager", {"need": "N-1", "text": "Harbour costs 4 euros less a month."})
        ping.assert_called_once_with(hub.q1("SELECT id FROM need_talk WHERE who='manager'")["id"])   # the reply's ring
        self.assertIn("Your reply is under N-1", out)
        self.assertIn("replied about: Which name?",
                      hub.q1("SELECT text FROM events WHERE agent='owner' AND kind='notify' ORDER BY id DESC")["text"])
        self.assertEqual([(t["who"], t["text"]) for t in self.item()["talk"]],
                         [("owner", "Which one costs less?"), ("manager", "Harbour costs 4 euros less a month.")])
        self.assertEqual(self.request("/ui/needs/1", self.command(choice=1))[0], 200)
        self.assertEqual(self.row()["answer"], "Harbour")
        self.assertFalse(self.item()["clarify"])
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="And now?"))[0], 409)
        # The review of 20 November 2026, issue 4 (Fable's third check): an AI session's talk under a card says so in
        # its header and in one sentence, as its answer does
        self.raise_item(title="Which window?", options=["80", "70"])
        code, receipt = self.request("/ui/needs/2/talk", self.command(text="Is 80 safe?"), headers={
            "Content-Type": "application/json", "X-Fleet-Client": "founderizer-cli/1/test",
            "X-Fleet-Session": "claude-code/0d8aa41c"})
        self.assertEqual(code, 200)
        # Owner feature message_hands (UI-API.md 1.332): the route's answer gives the hand of each entry and the AI
        # program of its session, so that the app draws the outlined bubble with the AI's mark at once. Bug: need_talk
        # gives who, text and ts only, and the session's words stand in his filled bubble until the next read.
        self.assertEqual([(t["who"], t["hand"], t["runtime"]) for t in receipt["talk"]],
                         [("owner", "tool", "claude-code")])
        said = hub.t_read_messages("manager", {})
        self.assertIn("[owner via ai-session] About Needs-you N-2 (Which window?), before answering it: Is 80 safe?",
                      said)
        self.assertIn(hub.NEED_TALK_NOT_HIS, said)
        # and a program's (any label that no app of the owner's gives)
        code, _ = self.request("/ui/needs/2/talk", self.command(text="And 75?"), headers={
            "Content-Type": "application/json", "X-Fleet-Client": "curl/8.7.1"})
        self.assertEqual(code, 200)
        said = hub.t_read_messages("manager", {})
        self.assertIn("[owner via program] About Needs-you N-2 (Which window?), before answering it: And 75?", said)
        self.assertIn(hub.NEED_TALK_NOT_HIS, said)
        with self.assertRaisesRegex(hub.ToolError, "answered already"):
            hub.t_discuss_need("manager", {"need": "N-1", "text": "Late."})
        # The card's talk in GET /ui/state and GET /ui/mobile (need_reads) gives the same: his own words and an agent's
        # reply have null in both, and the session's id is in no answer. Bugs: need_reads drops the hand (the card
        # shows the session's words as his), gives an agent's reply a hand or a runtime, or gives the session's id.
        with mock.patch.object(hub, "ping_reply"):
            hub.t_discuss_need("manager", {"need": "N-2", "text": "Both are safe, and 80 is faster."})
        mobile = self.request("/ui/mobile")[1]
        talks = {"state": (self.item(1)["talk"], self.item(2)["talk"]),
                 "mobile": tuple(next(n for n in mobile["needs"] + mobile["answered_needs"] if n["id"] == nid)["talk"]
                                 for nid in (1, 2))}
        for read, (first, second) in talks.items():
            self.assertEqual([(t["who"], t["hand"], t["runtime"]) for t in first],
                             [("owner", None, None), ("manager", None, None)], read)
            self.assertEqual([(t["who"], t["hand"], t["runtime"]) for t in second],
                             [("owner", "tool", "claude-code"), ("owner", "other", None), ("manager", None, None)],
                             read)
        # the rows: a session only with words that he did not type, and none with his own (the Mac app's)
        self.assertEqual([tuple(r) for r in hub.q("SELECT text, hand, session FROM need_talk WHERE who='owner' "
                                                  "ORDER BY id")],
                         [("Which one costs less?", None, None), ("Is 80 safe?", "tool", "claude-code/0d8aa41c"),
                          ("And 75?", "other", None)])
        self.assertNotIn("0d8aa41c", json.dumps(self.request()[1]) + json.dumps(mobile))

    def test_the_manager_replies_once_until_the_owner_writes_again(self):
        """The area's word of 20 November 2026: one reply to each message of the owner's, so that no loop of replies
        rings his phone again and again; his next message opens the next reply."""
        self.raise_item(options=["Tide", "Harbour"])
        with self.assertRaisesRegex(hub.ToolError, r"no new message of the owner's to reply to.*replaces=\"N-1\""):
            hub.t_discuss_need("manager", {"need": "N-1", "text": "Before you ask: Harbour costs less."})
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="Which one costs less?"))[0], 200)
        with mock.patch.object(hub, "ping_reply") as ping:
            hub.t_read_messages("manager", {})
            hub.t_discuss_need("manager", {"need": "N-1", "text": "Harbour, by 4 euros a month."})
            with self.assertRaisesRegex(hub.ToolError, "Wait for their next message there"):
                hub.t_discuss_need("manager", {"need": "N-1", "text": "Also, Harbour is closer."})
            self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="And the setup?"))[0], 200)
            hub.t_discuss_need("manager", {"need": "N-1", "reply_to": self.said(), "text": "One hour for both."})
        self.assertEqual(ping.call_count, 2)
        self.assertEqual([t["who"] for t in self.item()["talk"]], ["owner", "manager", "owner", "manager"])

    def test_a_card_waits_for_the_manager_until_it_answers_or_two_turns_end_with_no_answer(self):
        """Owner API 1.316, feature need_updates (the owner, 22 November 2026: after his Needs clarification message
        the options go "until the agent decides what's next"). His message makes the card wait (awaits) while the
        manager can have a turn; its reply ends the wait; a manager that reads his words and ends two turns with no
        answer, or that cannot have a turn any more, ends it too, and the next second look names the card. Bug: a card
        that hides its options for ever because the manager's session was gone or never answered, or one that waits
        for a manager at a usage limit."""
        hub.touch("manager")                                  # its helper is online
        hub.kv_set("turn_ended:manager", hub.now() - 100)     # and reports turn ends
        self.raise_item(options=["Tide", "Harbour"])
        self.assertIn("need_updates", hub.ui_features())
        self.assertIsNone(self.item()["awaits"])
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="Which one costs less?"))[0], 200)
        self.assertEqual(self.item()["awaits"], hub.need_talk(1)[0]["ts"])
        said = hub.t_read_messages("manager", {})
        self.assertIn(f"(The hub: this is message {self.said()} under the card; the item stays open, and its card "
                      "waits for your answer. Answer the owner in one of "
                      f"three ways: reply under the card with discuss_need(need=\"N-1\", reply_to={self.said()}, "
                      "text=...), in plain words and in a few sentences, when the request stays as it is; raise it "
                      "again with "
                      "raise_needs_you(replaces=\"N-1\") when its words or options change; or close it with "
                      "withdraw_need(need=\"N-1\", why=...) when nothing in it is needed now, and the owner reads why "
                      "under the card. Their answer to the item comes as its own message.)", said)
        hub.t_discuss_need("manager", {"need": "N-1", "text": "Harbour, by 4 euros a month."})
        self.assertIsNone(self.item()["awaits"])                # the reply: the same request again
        # his next message, which the manager reads and leaves with no answer for two turns
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="And the setup?"))[0], 200)
        hub.need_wait_sweep(hub.now())
        hub.t_read_messages("manager", {})
        hub.need_wait_sweep(hub.now())                          # the turn that read it still runs
        asks = lambda: [r["text"] for r in hub.q("SELECT text FROM events WHERE agent='manager' AND kind='say' AND "
                                                 "text LIKE '[hub] The owner''s words under%' ORDER BY id")]
        self.assertEqual(asks(), [])
        hub.kv_set("turn_ended:manager", hub.now())             # a turn ended after its read
        hub.need_wait_sweep(hub.now())
        hub.need_wait_sweep(hub.now())
        # his words quoted, as no tool of the manager's reads a card's talk (the area's reader)
        ask = lambda entry, words, whose: (
            f"[hub] The owner's words under Needs-you N-1 (Which name?) have no answer from you yet, and its card "
            f"waits for one. Their newest words there, quoted: \"{words}\".{whose} "
            f"{hub.need_wait_ways(self.row(), entry)} If your next turn ends with none of these, the card stops "
            f"waiting for you, and a later second look names it.")
        setup = self.said()
        self.assertEqual(asks(), [ask(setup, "And the setup?", "")])        # once
        # a message of his while the ask waits makes a wait of its own, with its own ask: bug, the old ask ends the new
        # wait at the next turn end with no word to the manager. An AI session wrote this one, and both the ask and the
        # look say that its words are not the owner's (need_talk.hand): bug, the hub's line calls them the owner's
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="And who sets it up?"), headers={
            "Content-Type": "application/json", "X-Fleet-Client": "founderizer-cli/1/test"})[0], 200)
        hub.t_read_messages("manager", {})
        hub.kv_set("turn_ended:manager", hub.now())
        hub.need_wait_sweep(hub.now())
        self.assertEqual(asks(), [ask(setup, "And the setup?", ""),
                                  ask(self.said(), "And who sets it up?", hub.NEED_TALK_NOT_HIS)])
        self.assertIsNotNone(self.item()["awaits"])
        hub.t_read_messages("manager", {})
        hub.need_wait_sweep(hub.now())
        self.assertIsNotNone(self.item()["awaits"])             # the turn that read the ask still runs
        hub.kv_set("turn_ended:manager", hub.now())
        hub.tick()                                              # the hub's own pass ends it (and gives the look)
        self.assertIsNone(self.item()["awaits"])
        self.assertEqual([t["who"] for t in self.item()["talk"]], ["owner", "manager", "owner", "owner"])     # kept
        looks = lambda: [r["text"] for r in hub.q("SELECT text FROM events WHERE agent='manager' AND kind='say' AND "
                                                  "text LIKE '[hub] A second look%' ORDER BY id")]
        t0 = hub.now()
        hub.need_look_sweep(t0)                                 # a card of a minute ago: named for this alone
        self.assertEqual(len(looks()), 1)
        mark = hub.NEED_TALK_NOT_HIS.strip().rstrip(".")
        mark = mark[0].lower() + mark[1:]
        self.assertIn(f'- N-1 "Which name?", yours, open 0 hours: the owner\'s words under it have no reply (quoted: '
                      f'"And who sets it up?"; {mark}): reply there with discuss_need and reply_to={self.said()}, '
                      f'raise it again with raise_needs_you replaces or close it with withdraw_need.', looks()[0])
        hub.need_look_sweep(t0 + 120)
        self.assertEqual(len(looks()), 1)                       # once, then at its own time
        # a reply after the hub's ask ends the wait for good: bug, the ask that stays makes the next look name an
        # answered card as one whose words have no reply
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="Is it ready?"))[0], 200)
        hub.t_read_messages("manager", {})
        hub.kv_set("turn_ended:manager", hub.now())
        hub.need_wait_sweep(hub.now())
        self.assertEqual(len(asks()), 3)
        hub.t_discuss_need("manager", {"need": "N-1", "text": "Yes, since this morning."})
        hub.need_look_sweep(t0 + 240)
        self.assertEqual(len(looks()), 1)
        # a card whose manager cannot have a turn any more (its helper went away) waits no more either
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="Still there?"))[0], 200)
        self.assertIsNotNone(self.item()["awaits"])
        hub.q("UPDATE agents SET last_seen=? WHERE name='manager'", (hub.now() - 3600,))
        hub.need_wait_sweep(hub.now())
        self.assertIsNone(self.item()["awaits"])
        # a door card has no replaces among the ways, and his answer still closes a card that waits
        hub.touch("manager")
        t0 = hub.now()
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,options,door_call,door_host) VALUES(2,'Run one root "
              "script on web-1?','It reads the logs.','Press Run it once',?,'manager',?,?,'web-1')",
              (t0, json.dumps(["Run it once", "No"]), "a" * 64))
        self.assertEqual(self.request("/ui/needs/2/talk", self.command(text="Why root?"))[0], 200)
        self.assertIn("Answer the owner in one of two ways: reply under the card with discuss_need(need=\"N-2\"",
                      hub.t_read_messages("manager", {}))
        self.assertIsNotNone(self.item(2)["awaits"])
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="Which one is closer?"))[0], 200)
        self.assertIsNotNone(self.item()["awaits"])
        self.assertEqual(self.request("/ui/needs/1", self.command(choice=1))[0], 200)
        self.assertEqual((self.item()["answer"], self.item()["awaits"]), ("Harbour", None))
        # a card that only the hub or his phone closes does not wait: the manager neither withdraws it nor sees it in a
        # second look (an App key's renewal, a server's key swap, a phone to add)
        for nid, column, value in ((4, "github_key", "acme"), (5, "key_swap_server", "web-2"), (6, "add_device", 1)):
            with self.subTest(kind=column):
                hub.q(f"INSERT INTO needs(id,title,why,todo,raised,by,{column}) VALUES(?,'A card','Its why',"
                      "'Press one',?,'manager',?)", (nid, hub.now(), value))
                self.assertEqual(self.request(f"/ui/needs/{nid}/talk", self.command(text="Why now?"))[0], 200)
                self.assertIsNone(self.item(nid)["awaits"])
                said = hub.t_read_messages("manager", {})
                self.assertIn(f'discuss_need(need="N-{nid}", reply_to={self.said(nid)}, text=...), in plain words and '
                              f'in a few sentences. Their answer to the item comes as its own message.)', said)
                self.assertNotIn(f'withdraw_need(need="N-{nid}"', said)
        # a manager at a usage limit: his message goes to it as before, and the card does not wait
        hub.q("INSERT INTO agent_limits(agent,since,until,reset_known) VALUES('manager',?,?,1)",
              (hub.now(), hub.now() + 3600))
        self.raise_item(title="Which day?", options=["Monday", "Friday"])
        self.assertEqual(self.request("/ui/needs/7/talk", self.command(text="Why Monday?"))[0], 200)
        self.assertIsNone(self.item(7)["awaits"])
        self.assertIn(f"(The hub: this is message {self.said(7)} under the card; the item stays open. Reply under the "
                      f"card with discuss_need(need=\"N-7\", reply_to={self.said(7)}, text=...)",
                      hub.t_read_messages("manager", {}))

    def test_an_ai_sessions_message_from_before_the_hand_keeps_its_mark(self):
        """Owner API 1.316: a message under a card from before need_talk.hand has no hand, which reads as the owner's
        own words. Bug: the second look quotes an old message of an AI session or a program as the owner's words with
        no mark, at each look while the card stays open. The one-time repair at the start reads each one's line to
        the manager, which has carried the mark since 21 November 2026; a row whose line has no mark, or that has no
        line, stays his own words, and a second start changes nothing."""
        self.raise_item(options=["Tide", "Harbour"])
        hub.need_talk_said({"need": 1, "text": "Is it cheaper?"}, hand="app")        # his own: its line has no mark
        hub.ins("INSERT INTO need_talk(need, ts, who, text) VALUES(1, ?, 'owner', 'From the old Discuss box')",
                (hub.now(),))                                                       # no line to the manager
        hub.need_talk_said({"need": 1, "text": "And next month?"}, hand="other")   # a program's
        hub.need_talk_said({"need": 1, "text": "Drop that vendor"}, hand="tool")   # an AI session's
        hub.q("UPDATE need_talk SET hand=NULL")                     # as a release before the column wrote them
        hands = lambda: [(r["text"], r["hand"]) for r in hub.q("SELECT text, hand FROM need_talk ORDER BY id")]
        look = lambda: hub.need_look_hints(self.row())[0]
        self.assertNotIn("an AI session", look())                   # the fault
        hub.settle_talk_hands()
        self.assertEqual(hands(), [("Is it cheaper?", None), ("From the old Discuss box", None),
                                   ("And next month?", "other"), ("Drop that vendor", "tool")])
        self.assertIn('(quoted: "Drop that vendor"; an AI session or a program on the owner\'s Mac wrote these words',
                      look())
        self.assertEqual(hub.kv_get(hub.TALK_HANDS_SETTLED), "2")
        hub.q("UPDATE need_talk SET hand=NULL WHERE text='Drop that vendor'")
        hub.settle_talk_hands()                                     # a second start
        self.assertEqual(hands()[3], ("Drop that vendor", None))

    def test_a_door_card_and_a_team_card_take_a_message_too(self):
        """The area's word of 20 November 2026: every card of the manager's takes it, a door card and a plan of team
        changes too, since the owner may ask about a script or a plan before he presses; the hub's line names no
        replaces for them, which raise_needs_you does not take the place of."""
        t0 = hub.now()
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,options,door_call,door_host) VALUES(1,'Run one root "
              "script on web-1?','It reads the logs.','Press Run it once',?,'manager',?,?,'web-1')",
              (t0, json.dumps(["Run it once", "Full access on web-1", "No"]), "a" * 64))
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,options,team_plan) VALUES(2,'Add Nova?','For the shop.',"
              "'Press one',?,'manager',?,?)", (t0, json.dumps(["Yes: add nova", "No"]), json.dumps({"steps": []})))
        for nid in (1, 2):
            with self.subTest(item=nid):
                self.assertTrue(self.item(nid)["clarify"])
                code, receipt = self.request(f"/ui/needs/{nid}/talk", self.command(text="Why this one?"))
                self.assertEqual(code, 200, receipt)
                said = hub.q1("SELECT text FROM events WHERE agent='manager' AND kind='say' ORDER BY id DESC")["text"]
                self.assertIn(f"About Needs-you N-{nid}", said)
                self.assertNotIn("replaces", said)
        # Owner API 1.316: on a card that waits, the hub's line and the second look name the calls that the card
        # takes, and on a card that takes a question to the owner they say to reply first (the area's reader, findings
        # 1 and 3). Bug: a way that the hub refuses, or the question's answer as a way, which closes the card with no
        # word to the owner, against his yes to a ring when the agent closes a card after his message; or a replace
        # with no question_id, whose new card drops the question, so that its asker waits with no card.
        hub.touch("manager")
        hub.kv_set("turn_ended:manager", hub.now() - 100)
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Export", "dev", "manager", "input-required", t0))
        qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                      (task, "dev", "manager", "Which export?", t0))
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,question) VALUES(3,'Which export?','Dev asks.','Answer',?,"
              "'manager',?)", (t0, qid))
        ways = {1: ("Answer the owner in one of two ways: reply under the card with discuss_need(need=\"N-1\", "
                    "{to}text=...), in plain words and in a few sentences, when the request stays as it is; or close "
                    "it with withdraw_need(need=\"N-1\", why=...) when nothing in it is needed now, and the owner "
                    "reads why under the card.",
                    "reply there with discuss_need{and_to} or close it with withdraw_need"),
                2: ("Answer the owner in one of three ways: reply under the card with discuss_need(need=\"N-2\", "
                    "{to}text=...), in plain words and in a few sentences, when the request stays as it is; make a new "
                    "plan with change_team when its changes change: a new card of a plan takes this one's place; or "
                    "close it with withdraw_need(need=\"N-2\", why=...) when nothing in it is needed now, and the "
                    "owner reads why under the card.",
                    "reply there with discuss_need{and_to}, make a new plan with change_team or close it with "
                    "withdraw_need"),
                3: ("Answer the owner in one of two ways: reply under the card with discuss_need(need=\"N-3\", "
                    "{to}text=...), in plain words and in a few sentences, when the request stays as it is; or raise "
                    f"it again with raise_needs_you(replaces=\"N-3\", question_id=\"Q-{qid}\") when its words or "
                    f"options change. Answering Q-{qid} closes the card with no word to the owner: reply under it "
                    "first.",
                    "reply there with discuss_need{and_to} or raise it again with raise_needs_you replaces and "
                    f"question_id, as answering Q-{qid} closes the card with no word to them")}
        for nid, (line, look) in ways.items():
            with self.subTest(waits=nid):
                self.assertEqual(self.request(f"/ui/needs/{nid}/talk", self.command(text="Why now?"))[0], 200)
                self.assertIsNotNone(self.item(nid)["awaits"])
                said = hub.t_read_messages("manager", {})
                to = self.said(nid)
                line = line.replace("{to}", f"reply_to={to}, ")
                look = look.replace("{and_to}", f" and reply_to={to}")
                self.assertIn(f"its card waits for your answer. {line} Their answer", said)
                self.assertEqual(hub.need_look_hints(self.row(nid))[0],
                                 f'the owner\'s words under it have no reply (quoted: "Why now?"): {look}')

    def test_a_card_that_answers_by_another_route_takes_no_message_under_it(self):
        """A key request has its own Needs clarification, whose words answer it (secret_clarify), a conversation's item
        is that person's question, and only the manager replies under a card: each says so, and its clarify is
        false, so the apps draw no link there."""
        t0 = hub.now()
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,kind,secret) VALUES(1,'Add the key','Scout reads prices.',"
              "'Save it',?,'manager','secret',?)", (t0, json.dumps({"kind": "api_key", "env": "SHOP_API_KEY"})))
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,kind,conversation) VALUES(2,'Which day?','Mia asks.',"
              "'Answer',?,'manager','question',5)", (t0,))
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by) VALUES(3,'Pick a region','For the new server.',"
              "'Press one',?,'dev')", (t0,))
        for nid, line in ((1, "its own Needs clarification"), (2, "that person's question"), (3, "only the manager")):
            with self.subTest(item=nid):
                self.assertFalse(self.item(nid)["clarify"])
                code, refused = self.request(f"/ui/needs/{nid}/talk", self.command(text="Why?"))
                self.assertEqual(code, 409, refused)
                self.assertIn(line, json.dumps(refused))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM need_talk")["n"], 0)
        with self.assertRaisesRegex(hub.ToolError, "you reply only under a card that you raised"):
            hub.t_discuss_need("manager", {"need": "N-3", "text": "It is cheaper."})
        with self.assertRaisesRegex(hub.ToolError, "takes no reply under its card"):
            hub.t_discuss_need("dev", {"need": "N-3", "text": "It is cheaper."})

    def test_a_message_under_a_card_is_one_message_of_plain_words(self):
        """The route takes its text and nothing else, and a registered login never goes to the manager in it; the
        manager's reply is one message of plain words, with no code, and asks for no key's value, which the owner's
        words under the card would hold."""
        self.raise_item()
        for body, status in ((self.command(text="   "), 400), (self.command(text="x" * 2001), 400),
                             (self.command(text="Why?", choice=0), 400)):
            with self.subTest(body=sorted(body)):
                self.assertEqual(self.request("/ui/needs/1/talk", body)[0], status)
        self.register("hunter2-for-the-test")
        self.assertEqual(self.request("/ui/needs/1/talk", self.command(text="It is hunter2-for-the-test"))[0], 422)
        self.assertEqual(hub.need_talk(1), [])
        with self.assertRaisesRegex(hub.ToolError, "Say T-12 in plain words"):
            hub.t_discuss_need("manager", {"need": "N-1", "text": "It waits on T-12."})
        with self.assertRaisesRegex(hub.ToolError, "1 to 2000 characters"):
            hub.t_discuss_need("manager", {"need": "N-1", "text": "x" * 2001})
        with self.assertRaisesRegex(hub.ToolError, "Not sent: this reply asks the owner for a key"):
            hub.t_discuss_need("manager", {"need": "N-1", "text": "Type the new API key as your answer."})

    def test_a_replaced_item_takes_the_record_of_its_earlier_discussion_along(self):
        """Bug: the talk of a replaced item stays on its closed card, or the closed card does not name the item that
        took its place, so that an app draws the hub's words "Replaced by ..." as a card of their own (owner API
        1.274)."""
        self.raise_item(options=["A", "B"])
        hub.q("INSERT INTO need_talk(need, ts, who, text) VALUES(1, ?, 'owner', 'Can you add a third way?')",
              (hub.now(),))                                             # a record from before 13 November 2026
        out = hub.t_raise_needs_you("manager", {"title": "Which name now?", "why": "With the third way.",
                                                "what_to_do": "Press one", "options": ["A", "B", "C"],
                                                "replaces": "N-1", "reason": "person"})
        self.assertIn("Raised N-2", out)
        self.assertEqual(self.row(1)["answer"], f"Replaced by {hub.shown_role('manager')} with a new item: Which name now?")
        self.assertEqual([hub.need_view(self.row(n))["replaced_by"] for n in (1, 2)], [2, None])
        self.assertEqual([t["text"] for t in self.item(2)["talk"]], ["Can you add a third way?"])
        self.assertEqual(hub.need_talk(1), [])
        with self.assertRaisesRegex(hub.ToolError, "closed already"):
            hub.t_raise_needs_you("manager", {"title": "Again", "why": "W", "what_to_do": "P", "replaces": "N-1",
                                              "reason": "person"})
        # Owner API 1.316 (need_updates): the card is a chain of versions, and its newest item gives the earlier ones,
        # oldest first, with the raise of the first. Bug: a history with a version missing or in the wrong order.
        hub.t_raise_needs_you("manager", {"title": "Which name, now with prices?", "why": "C costs more.",
                                          "what_to_do": "Press one", "options": ["A", "C"], "recommended": "A",
                                          "replaces": "N-2", "reason": "person"})
        first, second = self.row(1), self.row(2)
        self.assertEqual(self.item(3)["versions"], [
            {"id": 1, "title": "Which name?", "why": "The owner names it", "options": ["A", "B"], "recommended": None,
             "raised": first["raised"], "ended": first["answered"], "steps": None},
            {"id": 2, "title": "Which name now?", "why": "With the third way.", "options": ["A", "B", "C"],
             "recommended": None, "raised": second["raised"], "ended": second["answered"], "steps": None}])
        self.assertEqual(self.item(3)["since"], first["raised"])
        self.assertEqual(hub.mobile_state("test-generation")["needs"][0]["versions"], self.item(3)["versions"])
        # a replaced item gives none: its newest version gives the chain, which would else grow as n squared
        self.assertEqual((self.item(2)["versions"], self.item(2)["since"], self.item(1)["versions"],
                          self.item(1)["since"]), ([], second["raised"], [], first["raised"]))
        hub.q("DELETE FROM needs WHERE id=1")                   # a removed item: the chain starts after it
        self.assertEqual(([v["id"] for v in self.item(3)["versions"]], self.item(2)["versions"],
                          self.item(3)["since"]), ([2], [], second["raised"]))

    # each card of a question of one task beside an open one says that it is another need (P7 4.2)
    ANOTHER = "Another question of the survey."

    def test_a_question_s_words_go_behind_details_with_no_code(self):
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Survey", "dev", "manager", "input-required", hub.now()))
        qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                      (task, "dev", "manager", "I need read on the repository.", hub.now()))
        self.raise_item(question_id=f"Q-{qid}")
        item = self.item()
        self.assertNotIn("Quoting", item["why"])
        self.assertIsNone(item["details"])
        self.assertEqual(item["asked_questions"], [{"agent": "dev", "text": "I need read on the repository."}])
        self.assertIsNone(hub.NEED_CODES.search(item["why"] + item["asked_questions"][0]["text"]))
        self.assertIn("need_talk", hub.ui_features())
        self.assertIn("need_question_fold", hub.ui_features())
        # a question of several lines keeps them on the card, whole and never clipped at 1,000 characters
        qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                      (task, "dev", "manager", "Which way do I fix the check?\r\nA) Add the schema.  \n\n\n\n"
                       "B) Skip the file.\n  - one\tpart\nMy suggestion: A.\n", hub.now()))
        self.raise_item(question_id=f"Q-{qid}", also=self.ANOTHER)
        self.assertIsNone(self.item(2)["details"])
        self.assertEqual(self.item(2)["asked_questions"], [{"agent": "dev", "text":
                         "Which way do I fix the check?\nA) Add the schema.\n\nB) Skip the file.\n  - one part\n"
                         "My suggestion: A."}])
        # a long question (>1,000 chars) stays whole in asked_questions and never bloats or clips details
        long_q = ("Detailed context about the prospect's four stores and capacity constraints. " * 20).strip()
        self.assertGreater(len(long_q), 1200)
        qid_long = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                           (task, "dev", "manager", long_q, hub.now()))
        self.raise_item(question_id=f"Q-{qid_long}", also=self.ANOTHER, details="Summary table of the prospect.")
        item_long = self.item(3)
        self.assertEqual(item_long["details"], "Summary table of the prospect.")
        self.assertEqual(item_long["asked_questions"], [{"agent": "dev", "text": long_q}])
        # details that quote the question already get no second copy of it (the owner, 20 November 2026: "why is the
        # text like repeated ... I need more brevity and clarity")
        qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                      (task, "dev", "manager", "Strip the seller's branding on import, or keep it?\nOption 1 is faster.",
                       hub.now()))
        self.raise_item(question_id=f"Q-{qid}", also=self.ANOTHER,
                        details="The lead's proposal, as written:\n> **Strip the seller's branding** on import, or "
                                "keep it? Option 1 is faster.\n\nI agree with option 1.")
        self.assertEqual(self.item(4)["details"].count("branding"), 1)
        self.assertIsNone(self.item(4)["asked_questions"])
        # details that quote only the start of a long question keep the whole question in the fold: the manager's own
        # details take at most 1,200 characters, so a cut quote would else be all that the owner reads of it
        cut_q = ("The supplier offers two delivery windows for the spring order, and each one moves the shop's "
                 "opening week. " * 12).strip()
        qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                      (task, "dev", "manager", cut_q, hub.now()))
        self.raise_item(question_id=f"Q-{qid}", also=self.ANOTHER, details=f"The lead asks:\n> {cut_q[:300]} ...")
        self.assertEqual(self.item(5)["asked_questions"], [{"agent": "dev", "text": cut_q}])
        # the asker's codes (RULES.md, "People read words, not codes"; on 25 November 2026, 42 of 85 question cards of a
        # fleet quoted them): a code that the question can mean is words, and every other code stays as it is written
        t0, first = hub.now(), hub.q1("SELECT question FROM needs WHERE id=1")["question"]
        for goal, title in ((5, "Grow the shop"), (20, "Another goal")):
            hub.q("INSERT INTO goals(id, title, text, state, revision, limits, created, updated, request_id) "
                  "VALUES(?,?,'The long words of the goal','active',1,'{}',?,?,?)", (goal, title, t0, t0, f"g{goal}"))
        hub.q("UPDATE tasks SET goal_id=5 WHERE id=?", (task,))
        later = hub.ins("INSERT INTO tasks(title, owner, requester, state, created, follows) VALUES(?,?,?,?,?,?)",
                        ("Fix the *weekly* report", "dev", "manager", "working", t0, task))
        narrowed = hub.ins("INSERT INTO tasks(title, owner, requester, state, created, follows, scope_person) "
                           "VALUES(?,?,?,?,?,?,?)",
                           ("Refund a person's order", "dev", "manager", "working", t0, task, 7))
        hub.q("INSERT INTO tasks(id, title, owner, requester, state, created) VALUES(800,'Other work','ops','manager',"
              "'working',?)", (t0,))
        hub.q("INSERT INTO needs(id, title, why, todo, raised, by) VALUES(340,'Road works','W','P',?,'manager')", (t0,))
        duty = hub.ins("INSERT INTO responsibilities(agent, text, state, revision, created, updated, created_by, "
                       "request_id) VALUES('dev','Answer the late invoices. Then more words.','active',1,?,?,"
                       "'manager','d1')", (t0, t0))
        hub.q("INSERT INTO duty_cases(id, responsibility, key, title, source, state, opened, by) "
              "VALUES(3,?,'k','Late invoice of a shop','check','open',?,'dev')", (duty, t0))
        for item, agent in ((7, "dev"), (95, "ops")):
            hub.q("INSERT INTO standing(id, agent, scope, kind, words, author_kind, author, created) "
                  "VALUES(?,?,'all','instruction',?,'owner','owner',?)",
                  (item, agent, "Each grant is a card\nfor the owner", t0))
        for event, recipient in ((40102, "dev"), (30, "manager")):
            hub.q("INSERT INTO ui_requests(request_id, kind, text, event_id, created, client, recipient) "
                  "VALUES(?,'message','Use the cheaper plan',?,?,'mac',?)", (f"m{event}", event, t0, recipient))
        hub.q("INSERT INTO agent_messages(id, sender, recipient, text, created, request_id) "
              "VALUES(14,'dev','manager','x',?,'a14')", (t0,))
        hub.q("INSERT INTO prompts(id, task, agent, tool, input, key, created) VALUES(9,?,'dev','Bash','x','k',?)",
              (task, t0))
        hub.q("INSERT INTO reports(id, from_agent, to_agent, kind, text, severity, delivered, created, request_id) "
              "VALUES(3,'dev','manager','risk','x','low','yes',?,'u3')", (t0,))
        hub.q("INSERT INTO owner_reports(id, text, about, created, agent) VALUES(4,'x','',?,'dev')", (t0,))
        private, long = (hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                                 (on, "dev", "manager", words, t0))
                         for on, words in ((narrowed, "Refund it?"),
                                           (task, "Which export do I keep for the shop, the old one or the new one?\n"
                                                  "The new one is faster and cheaper.")))

        def quoted(text, **extra):
            """The asked_questions (and details) of the card of a new question of dev's, and the question's row."""
            qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                          (task, "dev", "manager", text, hub.now()))
            self.raise_item(question_id=f"Q-{qid}", also=self.ANOTHER, **extra)
            it = self.item(hub.q1("SELECT MAX(id) n FROM needs")["n"])
            return (it["asked_questions"], it["details"],
                    hub.q1("SELECT text FROM questions WHERE id=?", (qid,))["text"])

        # bugs (the validation of 26 November 2026, M1, S2 and S3): the hub names a row that the question cannot mean,
        # as words that look like codes (a road, a model, a tax id) or a task, a card, a goal, a standing item or an
        # owner's message of other work; "C-3PO" loses its start; a code in a web address, an email address, code or
        # a code block changes; a bare C-<n> names a case (a conversation counts from 1 too); or the manager, which
        # reads the card too, reads the words of a narrowed pair's task or question
        kept = (f"Is the T-800 figure right? Carretera N-340, km 12. The G-20 summit, off the M-30; can I take I-95? "
                f"Tax id G-28123456, case C-3, C-3PO, version T-{later}.5. See https://shop.example.com/edit?task="
                f"T-{later}, `T-{later}`, `outputs/T-{later}/report.md`, T-{later}@example.com, "
                f"outputs/T-{later}/plan.md, outputs/T-{later}, T-{narrowed} and Q-{private}.\n- T-99: failed\n"
                f"Step:\n```\ncat T-{later}\n```")
        self.assertEqual(quoted(kept)[0], [{"agent": "dev", "text": kept}])
        # bugs: a code stays where the question means a thing of its own work; a thing has another thing's words (a
        # goal its long words, not its title); a name keeps its line break or a Markdown mark, or is longer than 70
        # characters; a question's words read as a statement with no "the question" before them; a code of a kind
        # with no name leaves a hole, or a kind word comes after the noun that says it ("the report a report")
        asked = (f"Can I merge T-{task} after T-{later}? Q-{first} and Q-{long} asked it, N-1 waits, and N-340 is "
                 f"another card. It is for G-5 and R-{duty}/C-3 of R-{duty}, per I-7 and M-40102 (AM-14, P-9, UP-3, "
                 f"OR-4), and the report UP-3 is old.")
        quotes, _details, row = quoted(asked)
        self.assertEqual(quotes, [{"agent": "dev", "text":
                                   "Can I merge “Survey” after “Fix the weekly report”? The question “I need read on "
                                   "the repository.” and the question “Which export do I keep for the shop, the old "
                                   "one or the new one? Th...” asked it, “Which name?” waits, and N-340 is another "
                                   "card. It is for “Grow the shop” and “Late invoice of a shop” of “Answer the late "
                                   "invoices”, per “Each grant is a card for the owner” and “Use the cheaper plan” "
                                   "(an agent's message, a permission request, a report, a message to you), and the "
                                   "report is old."}])
        # bug: the asker's own row loses its codes, which the agents and the tools read
        self.assertEqual(row, asked)
        # bug: details that quote the question with the hub's words get a second copy of it (the validation, S4)
        q_dedup, d_dedup, _ = quoted(f"Is T-{later} done?", details="Dev asks: is “Fix the weekly report” done?")
        self.assertIsNone(q_dedup)
        self.assertEqual(d_dedup, "Dev asks: is “Fix the weekly report” done?")
        # bugs (before the agent artifacts open): an artifact's PG-<n> stays as it is written where the asker keeps the
        # artifact, which the owner knows by its title; or the title of an artifact that the asker does not keep
        # reaches the card, which its raiser reads too, also when an old share of it names the asker
        pages = {name: hub.ins("INSERT INTO pages(keeper, name, title, created, updated) VALUES(?,?,?,?,?)",
                               (keeper, name, title, t0, t0))
                 for keeper, name, title in (("dev", "prices", "Shop *price* list"), ("ops", "plan", "Launch plan"),
                                             ("ops", "pay", "Payroll of the team"))}
        for page, reader in ((pages["plan"], "dev"), (pages["pay"], "manager")):      # "pay": its raiser's alone
            hub.q("INSERT INTO page_shares(page, agent, level, created) VALUES(?,?,'open',?)", (page, reader, t0))
        q_pages, _, _ = quoted(f"Do I use PG-{pages['prices']} or the artifact PG-{pages['plan']}? "
                               f"Not PG-{pages['pay']}.")
        self.assertEqual(q_pages, [{"agent": "dev", "text": f"Do I use “Shop price list” or the artifact "
                                                             f"PG-{pages['plan']}? Not PG-{pages['pay']}."}])


class Steps(NeedsCase):
    """Owner API 1.404 (the owner's "B: steps", 28 November 2026): two or three questions of one job on one card, which
    the owner answers in order, while each app of his draws them. The answer is one text with a line for each question
    answered, each with its label, and the indexes that he pressed stay apart from chose."""

    def setUp(self):
        super().setUp()
        draws_steps(self)
        hub.TEAM["agents"]["dev"] = {"role": "worker", "runtime": "claude", "machine": "m-dev", "can": ["shell"]}

    def raise_steps(self, steps=STEPS, **extra):
        return hub.t_raise_needs_you("manager", dict({"title": "Switch the mail vendor?", "why": "Sends fail twice a "
                                                      "week.", "reason": "money", "steps": steps}, **extra))

    def answer(self, nid=1, headers=None, **body):
        return self.request(f"/ui/needs/{nid}", dict({"request_id": str(uuid.uuid4()), "db": "test-generation"},
                                                     **body), headers=headers)

    def test_a_whole_press_answers_each_question_on_its_own_line_and_keeps_its_indexes_apart(self):
        """Bugs (the design's readers, M1 to M3): the press writes the first question's option alone; its indexes go
        into chose, which is the options that the owner ticked; the view gives the row's own JSON text, or no ends;
        an asker of the card reads another text than the manager; the same press sent again is a second answer."""
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Mail setup", "dev", "manager", "input-required", hub.now()))
        asked = [hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                         (task, "dev", "manager", words, hub.now())) for words in ("Which vendor?", "Which plan?")]
        said = self.raise_steps(question_ids=[f"Q-{q}" for q in asked])
        self.assertIn(" The owner sees one question at a time: Vendor (Use Postmark, Use Mailgun, No); then Plan, "
                      "\"Which plan?\" (Monthly, Yearly, Two years). A press of an option of the last question, or of "
                      "No at the first, sends the answer", said)
        item = self.item()
        self.assertEqual(item["steps"], [
            {"label": "Vendor", "question": "Switch the mail vendor?", "options": ["Use Postmark", "Use Mailgun", "No"],
             "recommended": "Use Postmark", "ends": ["No"]},
            {"label": "Plan", "question": "Which plan?", "options": ["Monthly", "Yearly", "Two years"],
             "recommended": "Yearly", "ends": []}])
        self.assertEqual((item["options"], item["recommended"], item["todo"], item["steps_chosen"]),
                         (["Use Postmark", "Use Mailgun", "No"], "Use Postmark", "", None))
        self.assertFalse({"step_list", "step_chose"} & set(item))
        body = {"request_id": str(uuid.uuid4()), "db": "test-generation", "steps": [0, 2]}
        code, receipt = self.request("/ui/needs/1", body)
        self.assertEqual((code, receipt.get("chosen")), (200, 0), receipt)
        text = "Vendor: Use Postmark\nPlan: Two years"
        row = self.row()
        self.assertEqual((row["answer"], row["chosen"], json.loads(row["step_chose"]), row["chose"]),
                         (text, 0, [0, 2], None))
        self.assertEqual((self.item()["steps_chosen"], self.item()["chose"]), ([0, 2], None))
        # the manager reads each line whole and in order, on a line of its own, two spaces in as each line of every
        # message of a read (stand_in), so that no line of the owner's answer stands where only the hub writes
        self.assertIn("Answer to Needs-you N-1 (Switch the mail vendor?): Vendor: Use Postmark\n  Plan: Two years",
                      hub.t_read_messages("manager", {}))
        self.assertEqual([hub.q1("SELECT answer FROM questions WHERE id=?", (q,))["answer"] for q in asked],
                         [text, text])
        code, again = self.request("/ui/needs/1", body)
        self.assertEqual((code, again["replayed"], again["chosen"]), (200, True, 0), again)
        self.assertEqual(self.count("ui_requests"), 1)

    def test_a_press_that_goes_on_and_each_body_that_does_not_fit_the_card_write_nothing(self):
        """Bugs: a press of an option that goes on closes the card with half a decision; an index is read in another
        question's options; No sent as steps is a second form of No; a whole press with words, or files with no words,
        writes one of them; steps reach a card that has none."""
        self.raise_steps()
        self.raise_item(options=["Tide", "Harbour"])                # N-2, a card with no steps
        for body in ({"steps": [0]}, {"steps": [1]}, {"steps": []}, {"steps": [True, 0]}, {"steps": [-1, 0]},
                     {"steps": "0,1"}, {"steps": [0, 3]}, {"steps": [3, 0]}, {"steps": [2, 0]}, {"steps": [0, 1, 0]},
                     {"steps": [0, 1], "answer": "Yearly, but ask me"}, {"steps": [0, 1], "choice": 0},
                     {"steps": [0, 1], "choices": [0]}, {"steps": [0], "attachments": [1]}):
            code, refused = self.answer(**body)
            self.assertEqual(code, 400, (body, refused))
        code, refused = self.answer(2, steps=[0, 1])
        self.assertEqual(code, 400, refused)
        self.assertEqual([(self.row(n)["answer"], self.row(n)["step_chose"]) for n in (1, 2)],
                         [(None, None), (None, None)])
        self.assertEqual(self.dispatched(), (0, 0))

    def test_an_app_that_shows_no_steps_presses_no_option_that_goes_on_and_no_ends_the_card_with_its_label(self):
        """Bugs: an older app's press of Use Postmark (choice 0) closes the card with no plan chosen; its refusal has
        no words of the catalog for the owner's screen, or tells an AI session to update an app that is the newest;
        the press of No writes "No" with no label, so an asker finds no line of its own, and no indexes, so the apps
        read the press as words."""
        self.raise_steps()
        code, refused = self.answer(choice=0)
        self.assertEqual((code, refused.get("code"), refused.get("error")),
                         (400, "steps_newest_app", hub.refusal_words.WORDS["steps_newest_app"]), refused)
        code, refused = self.answer(choice=1, headers=TOOL)
        self.assertEqual((code, refused.get("code"), refused.get("error")), (400, None, hub.STEPS_PRESS_WITH))
        self.assertEqual((self.row()["answer"], self.dispatched()), (None, (0, 0)))
        code, receipt = self.answer(choice=2)
        self.assertEqual((code, receipt.get("chosen")), (200, 2), receipt)
        row = self.row()
        self.assertEqual((row["answer"], row["chosen"], json.loads(row["step_chose"])), ("Vendor: No", 2, [2]))
        self.assertEqual(self.item()["steps_chosen"], [2])

    def test_words_end_the_card_with_their_label_and_an_options_own_words_are_refused(self):
        """Bugs: "use postmark!" typed at the first question closes the card with half a decision, and "yearly" typed
        at the second is taken as words; words at the second question lose the press before them; an AI session's
        steps with words close a card that has options (the review of 20 November 2026, issue 4), or its whole press
        is refused."""
        self.raise_steps()
        for body in ({"answer": "use postmark!"}, {"steps": [1], "answer": " yearly. "}):
            code, refused = self.answer(**body)
            self.assertEqual((code, refused.get("error")), (409, hub.STEPS_PRESS_WORDS), body)
        code, refused = self.answer(steps=[1], answer="Monthly, if it is cheap", headers=TOOL)
        self.assertEqual((code, refused.get("code")), (409, "card_words_from_tool"), refused)
        self.assertEqual((self.row()["answer"], self.dispatched()), (None, (0, 0)))
        code, receipt = self.answer(steps=[1], answer="Ask me next week")
        self.assertEqual((code, receipt.get("chosen")), (200, 1), receipt)
        row = self.row()
        self.assertEqual((row["answer"], row["chosen"], json.loads(row["step_chose"])),
                         ("Vendor: Use Mailgun\nPlan: Ask me next week", 1, [1]))
        self.assertIn("The owner wrote this in their own words", hub.t_read_messages("manager", {}))
        self.raise_steps()                                          # N-2: an AI session's whole press is a press
        code, receipt = self.answer(2, steps=[0, 0], headers=TOOL)
        self.assertEqual((code, self.row(2)["answer"]), (200, "Vendor: Use Postmark\nPlan: Monthly"), receipt)
        self.assertIn(hub.NEED_TOOL_PRESSED, hub.t_read_messages("manager", {}))

    def test_no_answer_on_a_card_with_steps_is_a_source_of_the_owners_words(self):
        """Bug (the readers' round 2): words at the first question are stored after the manager's label, and a label
        of up to 20 characters then passes as the owner's own words that keep a decision for him (owner_words)."""
        self.raise_steps([dict(STEPS[0], label="Hire them freely"), STEPS[1]])
        self.assertEqual(self.answer(answer="not sure yet")[0], 200)
        self.assertEqual((self.row()["answer"], self.row()["chosen"], self.row()["step_chose"]),
                         ("Hire them freely: not sure yet", None, None))
        self.assertIsNone(hub.owner_words_source("Hire them freely"))
        self.raise_item(title="Name?")                              # N-2, no steps: his words are his own, as before
        self.assertEqual(self.answer(2, answer="Hire them freely, all of them")[0], 200)
        self.assertIsNotNone(hub.owner_words_source("Hire them freely"))

    def test_the_notice_of_a_card_with_steps_has_no_answer_buttons(self):
        """Bug: the phone's notice offers Use Postmark, whose press goes on to a question that a notice does not show,
        and the hub refuses it on his lock screen."""
        self.raise_item(options=["Tide", "Harbour"])
        self.raise_steps()
        seal = base64.b64encode(SEAL_KEY).decode()
        opened = lambda nid: json.loads(push.open_sealed(SEAL_KEY, base64.b64decode(
            hub.ping_payload(self.row(nid), "test-generation", seal=seal)["sealed"])))
        self.assertEqual(opened(1)["options"], ["Tide", "Harbour"])
        said = opened(2)
        self.assertNotIn("options", said)
        self.assertEqual((said["need"], said["body"]), (2, "Switch the mail vendor?"))

    def test_move_agent_reads_each_server_in_the_options_of_the_question_that_named_it(self):
        """Bug (reader A's M2): the index of the second question is read in the first question's options, so
        move_agent goes to a server that the owner did not choose, or refuses the one that he chose."""
        self.raise_steps([{"label": "Move", "options": ["Yes, move it", "No"], "recommended": "Yes, move it",
                           "ends": ["No"]},
                          {"label": "Where", "question": "Which server?", "options": ["To box-1", "To box-2"],
                           "recommended": "To box-1"}], title="Move the mail agent?")
        self.raise_steps([{"label": "Server", "options": ["Move it to box-1", "Move it to box-2", "No"],
                           "recommended": "Move it to box-1", "ends": ["No"]},
                          {"label": "When", "question": "When does it move?", "options": ["Now", "Tonight"],
                           "recommended": "Tonight"}], title="Move the web agent?")
        self.assertEqual(self.answer(1, steps=[0, 1])[0], 200)
        self.assertEqual(self.answer(2, steps=[0, 1])[0], 200)
        self.assertEqual([hub.need_names_server(self.row(1), s) for s in ("box-1", "box-2")], [False, True])
        self.assertEqual([hub.need_names_server(self.row(2), s) for s in ("box-1", "box-2")], [True, False])

    def test_each_questions_words_get_the_checks_of_a_title_and_its_options_those_of_options(self):
        """Bugs (reader A's M4, and the code reader's S1): the checks read the first question alone, so a code in a
        later question or label reaches the owner, a later question that asks for a key in words makes him type it
        into an answer, a later question of a person's card asks him to sign an agent in to its runtime, which the
        hub's own sign_in card does, or a later option in the manager's voice that deploys passes; and a card that the
        apps cannot draw in one way is raised. Nothing is raised for any of them."""
        def later(**step):
            return [STEPS[0], dict(STEPS[1], **step)]
        for steps, words, *more in (
                (later(question="Which T-61 plan?"), "Say T-61 in plain words"),
                (later(label="Q-4"), "Say Q-4 in plain words"),
                (later(question="Send the Stripe API key"), "Not raised: this item asks the owner for a key"),
                (later(question="Sign in to Claude Code on worker-1?"), hub.CARD_RUNTIME_SIGN_IN_REFUSAL,
                 {"reason": "person"}),
                (later(options=["I will deploy it tonight", "Monthly"], recommended="Monthly"),
                 hub.CARD_ROUTE_REFUSAL),
                (later(label="vendor"), "Two steps have the label vendor"),
                (later(label="Plan: the price"), "with no \":\""),
                (later(question=None), "Step 2 needs its question"),
                (later(recommended=None), "Step 2 needs recommended"),
                (later(ends=["Monthly"]), "ends goes on the first step only"),
                ([dict(STEPS[0], ends=["Use Postmark", "Use Mailgun", "No"]), STEPS[1]],
                 "ends cannot hold every option"),
                ([dict(STEPS[0], question="Which vendor?"), STEPS[1]], "The first step has no question"),
                ([STEPS[0]], "steps is a list of 2 to 3 questions")):
            with self.assertRaisesRegex(hub.ToolError, re.escape(words)):
                self.raise_steps(steps, **(more[0] if more else {}))
        for field, value in (("what_to_do", "Press one"), ("options", ["A", "B"]), ("recommended", "A"),
                             ("multi", True)):
            with self.assertRaisesRegex(hub.ToolError, f"leave {field} out"):
                self.raise_steps(**{field: value})
        self.assertEqual(self.count("needs"), 0)

    @unittest.skipUnless(os.path.isdir(os.path.join(leftovers.ROOT, "app")),
                         "the apps' folder app/ is not in this tree (the published repository has none)")
    def test_the_hubs_compare_of_typed_words_is_the_one_that_the_apps_read(self):
        """app/vectors/answer-words.json, which the owner's apps read to send typed words that are an option's words
        as that option's press. Bug: the hub's compare and the file drift apart, so his own app sends words that the
        hub refuses, and his screen shows a refusal that no app of his should show."""
        path = os.path.join(leftovers.ROOT, "app", "vectors", "answer-words.json")
        with open(path, encoding="ascii") as f:
            pairs = json.load(f)["pairs"]
        self.assertTrue(any(p["same"] for p in pairs) and not all(p["same"] for p in pairs))
        for p in pairs:
            said, offered = hub.door_answer_words(p["typed"]), hub.door_answer_words(p["option"])
            self.assertEqual((said, offered, bool(said) and said == offered),
                             (p["typed_words"], p["option_words"], p["same"]), p)


class Later(NeedsCase):
    """Owner feature `need_later` (API 1.428): setting an open card aside until a chosen time."""

    def set_later(self, nid, until, headers=None, rid=None):
        return self.request(f"/ui/needs/{nid}/later",
                            {"request_id": rid or str(uuid.uuid4()), "db": hub.kv_get("db_id"), "until": until},
                            headers=headers)

    def test_later_hides_card_from_counts_and_wakes_once_at_due_time(self):
        """A snoozed card drops out of owner_count, mobile counts, state_counts, and second-look reminders, notifies
        the manager quietly once, and wakes exactly once when need_later_sweep passes its due time."""
        self.raise_item(options=["Yes", "No"], recommended="Yes")
        t0 = hub.now()
        until = t0 + 3600
        self.assertIn("need_later", hub.ui_features())
        self.assertEqual(hub.owner_count(), 1)
        rid = str(uuid.uuid4())
        code, body = self.set_later(1, until, rid=rid)
        self.assertEqual(code, 200, body)
        self.assertAlmostEqual(body["later_until"], until, places=2)
        # Idempotent replay returns the same receipt
        code2, body2 = self.set_later(1, until, rid=rid)
        self.assertEqual(code2, 200, body2)
        self.assertTrue(body2.get("replayed"))
        # Counts drop to 0 while the item stays open in needs[] with later_until (never later_by)
        self.assertEqual(hub.owner_count(), 0)
        m = hub.mobile_state(hub.kv_get("db_id"))
        self.assertEqual(m["counts"]["needs_open"], 0)
        self.assertEqual(len(m["needs"]), 1)
        self.assertAlmostEqual(m["needs"][0]["later_until"], until, places=2)
        self.assertNotIn("later_by", m["needs"][0])
        sc = hub.q1("SELECT n FROM state_counts WHERE kind='needs_open' AND scope=''")
        if sc is not None:
            self.assertEqual(sc["n"], 0)
        # Quiet message to manager only
        mgr_ev = hub.q("SELECT text, extra FROM events WHERE agent='manager' AND kind='say' ORDER BY id DESC LIMIT 1")
        self.assertEqual(len(mgr_ev), 1)
        self.assertIn("aside until", mgr_ev[0]["text"])
        self.assertTrue(json.loads(mgr_ev[0]["extra"] or "{}").get("quiet"))
        # A manager session that starts now, or one that forgot the message, reads it in its lists, until the time
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(until))
        for said in (hub.manager_resume_text(), hub.call_tool("manager", "see_team", {})[0]):
            self.assertIn(f"aside until {when}: ask again before then only when the facts change)", said)
        self.assertNotIn("aside until", hub.overview_text(hub.OWNER_VIEW))      # the owner's own board says nothing new
        # Second-look sweep skips the snoozed card even 2 days past raise while later_until is still in the future
        hub.q("UPDATE needs SET later_until=? WHERE id=1", (t0 + 4 * 86400,))
        hub.kv_set("need_look_sweep_at", 0)
        before_says = hub.q1("SELECT COUNT(*) n FROM events WHERE agent='manager' AND kind='say'")["n"]
        hub.need_look_sweep(t0 + 2 * 86400)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM events WHERE agent='manager' AND kind='say'")["n"], before_says)
        # Wake sweep fires once at due time and restores counts + emits one notify
        before_notifies = hub.q1("SELECT COUNT(*) n FROM events WHERE agent='owner' AND kind='notify'")["n"]
        hub.need_later_sweep(t0 + 4 * 86400 + 1)
        self.assertIsNone(self.item(1)["later_until"])
        self.assertIn("With the owner: N-1 ", hub.manager_resume_text())
        self.assertNotIn("aside until", hub.manager_resume_text())
        self.assertEqual(hub.owner_count(), 1)
        self.assertEqual(hub.mobile_state(hub.kv_get("db_id"))["counts"]["needs_open"], 1)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM events WHERE agent='owner' AND kind='notify'")["n"],
                         before_notifies + 1)
        # Restart-safe: calling sweep again never notifies a second time
        hub.need_later_sweep(t0 + 4 * 86400 + 60)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM events WHERE agent='owner' AND kind='notify'")["n"],
                         before_notifies + 1)

    def test_later_undo_discuss_pings_and_refusals(self):
        """Undo clears snooze; AI sessions, past/far times, and answered cards are refused; DEVICE_NEED allows phones
        and MANAGER_ADMIN blocks manager admin; send_ping skips snoozed cards; talk clears snooze."""
        self.assertIsNotNone(hub.DEVICE_NEED.fullmatch("/ui/needs/42/later"))
        self.assertIn("/ui/needs/{}/later", hub.MANAGER_OPS["owner"])
        self.raise_item(options=["Yes", "No"], recommended="Yes")
        t0 = hub.now()
        # AI session refused
        code, body = self.set_later(1, t0 + 3600, headers=TOOL)
        self.assertEqual(code, 409, body)
        # Past and >30d refused
        self.assertEqual(self.set_later(1, t0 - 10)[0], 400)
        self.assertEqual(self.set_later(1, t0 + 31 * 86400)[0], 400)
        # Set then clear (undo)
        self.assertEqual(self.set_later(1, t0 + 3600)[0], 200)
        self.assertEqual(hub.owner_count(), 0)
        code, body = self.set_later(1, None)
        self.assertEqual(code, 200, body)
        self.assertIsNone(body["later_until"])
        self.assertEqual(hub.owner_count(), 1)
        # Snoozed card skips queued phone ping in send_ping
        with mock.patch.dict(hub.TEAM, {"owner_devices": {"phone-1": {"label": "Phone", "address": "100.64.0.9"}}}):
            hub.q("INSERT INTO owner_device_push(device, token, environment, seal, updated) "
                  "VALUES('phone-1', ?, 'production', ?, ?)",
                  ("a" * 64, base64.b64encode(SEAL_KEY).decode(), t0))
            self.assertEqual(self.set_later(1, t0 + 3600)[0], 200)
            hub.ping_need(1)
            with mock.patch.object(push, "send") as mocked:
                self.assertTrue(hub.send_ping())
                mocked.assert_not_called()
        ping = hub.q1("SELECT state, error FROM pings WHERE kind='needs' AND item=1 ORDER BY id DESC LIMIT 1")
        self.assertEqual(ping["state"], "skipped")
        self.assertIn("later", ping["error"])
        # Owner talk clears snooze
        code, body = self.request("/ui/needs/1/talk", {"request_id": str(uuid.uuid4()), "db": hub.kv_get("db_id"), "text": "Why?"})
        self.assertEqual(code, 200, body)
        self.assertIsNone(self.item(1)["later_until"])
        # Answered card refuses Later with 409
        ans_code, ans_body = self.request("/ui/needs/1", {"request_id": str(uuid.uuid4()),
                                                          "db": hub.kv_get("db_id"), "choice": 0})
        self.assertEqual(ans_code, 200, ans_body)
        self.assertEqual(self.set_later(1, t0 + 3600)[0], 409)
        # The hub tells the manager of its own cards only: another agent's holds back no item of the manager's own, and
        # its title can name a person (a join item, or a conversation's card, which the manager's own can be too)
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,kind,conversation) VALUES(2,'Manager asks you, for Mia',"
              "'','',?,'manager','question',7)", (t0,))
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by) VALUES(3,'A login for Ivy','','',?,'ivy')", (t0,))
        self.assertEqual(self.set_later(2, t0 + 3600)[0], 200)
        self.assertEqual(self.set_later(3, t0 + 3600)[0], 200)
        self.assertFalse(hub.q("SELECT id FROM events WHERE agent='manager' AND (text LIKE '%N-2%' OR text LIKE "
                               "'%N-3%')"))
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t0 + 3600))
        self.assertIn(f"A login for Ivy (asked by ivy) (the owner set it aside until {when})", hub.manager_resume_text())


class Proposal(NeedsCase):
    """Owner feature `need_proposal` (API 1.429): proposal box gated behind X-Fleet-Draws, immutable through
    ask_my_requester -> pass_up -> raise_needs_you. DraftEmail has the email that the hub sends."""

    def draw_proposal(self, *more):
        """The computer's app says that it draws a proposal, and each of `more`."""
        code, body = self.request("/ui/state?head=1", headers={"Content-Type": "application/json",
                                                               "X-Fleet-Client": "founderizer-swift/1/test",
                                                               "X-Fleet-Draws": ",".join((hub.NEED_PROPOSAL, *more))})
        self.assertEqual(code, 200, body)
        self.assertTrue(hub.apps_draw(hub.NEED_PROPOSAL))

    def test_proposal_gating_immutability_and_default_refusal(self):
        """tools_for hides proposal until apps declare need_proposal; ask_my_requester refuses proposal + default;
        raise_needs_you pulls the asker's change proposal verbatim and refuses manager overrides."""
        self.assertIn("need_proposal", hub.ui_features())
        # Before X-Fleet-Draws: stripped from both tools
        for role_agent, tool_name in (("manager", "raise_needs_you"), ("worker", "ask_my_requester")):
            if role_agent not in hub.agents():
                continue
            spec = next((t for t in hub.tools_for(role_agent) if t["name"] == tool_name), None)
            if spec:
                self.assertNotIn("proposal", spec["inputSchema"]["properties"])
        with self.assertRaisesRegex(hub.ToolError, "do not draw a proposal box"):
            self.raise_item(options=["Apply it", "No"], recommended="Apply it",
                            proposal={"kind": "change", "where": "Pricing page",
                                      "changes": [{"name": "Pro plan", "old": "$29", "new": "$39"}]})
        # After X-Fleet-Draws: exposed on tools
        self.draw_proposal()
        mgr_tool = next(t for t in hub.tools_for("manager") if t["name"] == "raise_needs_you")
        self.assertIn("proposal", mgr_tool["inputSchema"]["properties"])
        # Worker asks with proposal -> refused with default, stored immutably without default
        with mock.patch.dict(hub.TEAM["agents"], {"scout": {"role": "worker", "runtime": "claude",
                                                            "machine": "hub", "reports_to": "manager"}}):
            w = "scout"
            # Verify tools_for also exposes proposal on ask_my_requester once apps draw it
            w_tool = next(t for t in hub.tools_for(w) if t["name"] == "ask_my_requester")
            self.assertIn("proposal", w_tool["inputSchema"]["properties"])
            tid = hub.ins("INSERT INTO tasks(title,details,owner,requester,state,attempt,created) VALUES(?,?,?,?,'working',1,?)",
                          ("Update pricing", "Check pricing", w, "manager", hub.now()))
            change = {"kind": "change", "where": "Acme /pricing",
                      "changes": [{"name": "Pro plan", "old": "$29/mo", "new": "$39/mo"}]}
            old_ctx = getattr(hub.CALL, "context", None)
            hub.CALL.context = (hub.kv_get("db_id"), f"T-{tid}", "1")
            try:
                with self.assertRaisesRegex(hub.ToolError, "leave default out"):
                    hub.t_ask_my_requester(w, {"task_id": f"T-{tid}", "question": "Approve pricing change?",
                                               "default": "Keep $29", "proposal": change})
                hub.t_ask_my_requester(w, {"task_id": f"T-{tid}", "question": "Approve pricing change?", "proposal": change})
            finally:
                hub.CALL.context = old_ctx
            qid = hub.q1("SELECT id FROM questions ORDER BY id DESC LIMIT 1")["id"]
            # Manager cannot override asker's proposal
            with self.assertRaisesRegex(hub.ToolError, "already carries a proposal"):
                self.raise_item(question_id=f"Q-{qid}", options=["Approve", "No"], recommended="Approve",
                                proposal={"kind": "change", "changes": [{"name": "X", "old": "1", "new": "2"}]})
            # Manager pulls asker's proposal verbatim (hub_exec is False for change)
            self.raise_item(question_id=f"Q-{qid}", options=["Approve", "No"], recommended="Approve")
        item = self.item(1)
        self.assertEqual(item["proposal"]["kind"], "change")
        self.assertFalse(item["proposal"]["hub_exec"])
        self.assertEqual(item["proposal"]["where"], "Acme /pricing")
        self.assertEqual(item["proposal"]["changes"][0]["new"], "$39/mo")


class DraftEmail(Proposal):
    """The draft email of a Needs-you card, which the hub sends at the owner's press of "Send it" (owner API 1.432).
    The send is held (NEED_PROPOSAL_SENDS), so each test here turns it on. Google is a stand-in that records each call;
    google.mime_message is the real one, so the raw that the stand-in gets is what Gmail would get."""

    BOX, TO, BODY = "support@example.com", "Ana <ana@example.com>", "Hello Ana,\n\nYour order leaves on Monday."
    SEND = ["Send it", "No"]

    def setUp(self):
        super().setUp()
        self.draw_proposal(hub.NEED_DRAFT_DRAWN)
        # in_sent: what Sent holds for the next look; refuse: the fault of each send; during: a call inside a send
        self.calls, self.drafts, self.in_sent, self.refuse, self.during = [], set(), None, None, None
        numbers = itertools.count(1)

        def drafted(_access, _raw, thread=None, draft_id=None):
            draft_id = draft_id or f"r-{next(numbers)}"
            self.drafts.add(draft_id)
            return {"draft_id": draft_id, "message_id": "md-1", "thread": thread or "th-new"}

        def sent(_access, raw, thread=None):
            self.calls.append(("send", raw, thread))
            during, self.during = self.during, None
            if during:
                during()
            if self.refuse is not None:
                raise self.refuse
            return {"id": f"sent-{len(self.sends())}", "thread": thread or "th-new"}

        for target, name, to in (
                (hub, "NEED_PROPOSAL_SENDS", True), (hub, "google_access", lambda email, service: "access-of-" + email),
                (hub.google, "gmail_draft", drafted), (hub.google, "gmail_send", sent),
                (hub.google, "gmail_sent_with", lambda _access, mid: self.calls.append(("look", mid)) or self.in_sent),
                (hub.google, "gmail_draft_exists", lambda _access, draft_id: draft_id in self.drafts),
                (hub.google, "gmail_draft_delete", lambda _access, draft_id: self.drafts.discard(draft_id)),
                (hub.google, "gmail_message", lambda _access, mid: {
                    "id": mid, "thread": "th-ana", "subject": "Late order", "message_id": "<ana-1@example.com>",
                    "references": ""})):
            p = mock.patch.object(target, name, to)
            p.start()
            self.addCleanup(p.stop)
        team = mock.patch.dict(hub.TEAM["agents"], {name: {"role": "worker", "runtime": "claude", "machine": "hub",
                                                           "reports_to": "manager"} for name in ("scout", "nova")})
        team.start()
        self.addCleanup(team.stop)
        looks = mock.patch.dict(hub.W1_SENT, {"flying": set(), "passes": {}})
        looks.start()
        self.addCleanup(looks.stop)
        self.grant("scout", "write")
        self.task = self.work("scout")

    def grant(self, agent, level, box=None):
        hub.TEAM["agents"][agent]["google"] = {"gmail": {"account": box or self.BOX, "level": level}}

    def work(self, agent):
        return hub.ins("INSERT INTO tasks(title,details,owner,requester,state,attempt,created) "
                       "VALUES('Answer Ana','Her order is late',?,'manager','working',1,?)", (agent, hub.now()))

    def call(self, tool, agent="scout", task=None, **a):
        """One tool call of a worker from the session of its task."""
        task, old = task or self.task, getattr(hub.CALL, "context", None)
        hub.CALL.context = (hub.kv_get("db_id"), f"T-{task}", "1")
        try:
            return tool(agent, dict({"task_id": f"T-{task}"}, **a))
        finally:
            hub.CALL.context = old

    def write(self, body=None, agent="scout", task=None, **a):
        """The worker's gmail_draft: its Draft ID."""
        text = self.call(hub.t_gmail_draft, agent, task, **dict(
            {"to": [self.TO], "subject": "Your order", "body": body or self.BODY, "request_id": str(uuid.uuid4())}, **a))
        return re.search(r"Draft ID (\S+),", text).group(1)

    def ask(self, draft, agent="scout", task=None, **more):
        """The worker's question with that draft: its id."""
        self.call(hub.t_ask_my_requester, agent, task, question="Shall the email to Ana go?",
                  proposal=dict({"kind": "draft", "draft": draft}, **more))
        return hub.q1("SELECT MAX(id) m FROM questions")["m"]

    def card(self, draft=None, **more):
        """A card of the owner's with a draft email of scout's: (the Draft ID, the question's id, the card's id)."""
        draft = draft or self.write()
        qid = self.ask(draft)
        if hub.q1("SELECT 1 FROM needs WHERE answer IS NULL"):
            more = dict(more, also="It is another email.")
        self.raise_item(**dict({"question_id": f"Q-{qid}", "options": self.SEND, "recommended": "Send it"}, **more))
        return draft, qid, hub.q1("SELECT MAX(id) m FROM needs")["m"]

    def test_a_draft_email_about_a_pull_request_keeps_send_it(self):
        """A card about a pull request with a draft email keeps the hub's own Send it, and one with no draft takes it as
        any other option that says what the press decides (#326 allowed it on a draft only)."""
        _draft, _qid, nid = self.card(title="Tell Ana that her pull request is in review")
        self.assertEqual(json.loads(hub.q1("SELECT options FROM needs WHERE id=?", (nid,))["options"]), self.SEND)
        self.raise_item(title="Tell Ana that her pull request is in review", options=self.SEND, also="Without a draft")
        self.assertEqual(self.count("needs"), 2)

    def press(self, nid, rid=None, headers=None, **fields):
        """The owner's press of "Send it" in an app (or another answer, by `fields`): (status, answer)."""
        return self.request(f"/ui/needs/{nid}", dict({"request_id": rid or str(uuid.uuid4()), "db": hub.kv_get("db_id")},
                                                     **(fields if {"answer", "choice"} & set(fields) else
                                                        dict(fields, choice=0))), headers=headers)

    def sends(self):
        return [c for c in self.calls if c[0] == "send"]

    def mail(self):
        """The one email that went to Gmail, as Gmail reads it, and its text."""
        self.assertEqual(len(self.sends()), 1)
        got = email.message_from_bytes(base64.urlsafe_b64decode(self.sends()[0][1]), policy=email.policy.default)
        return got, got.get_content().replace("\r\n", "\n").rstrip("\n")

    def told(self, agent, words):
        return [e["text"] for e in hub.q("SELECT text FROM events WHERE agent=? AND text LIKE ? ORDER BY id",
                                         (agent, f"%{words}%"))]

    def refused(self, call, words):
        with self.assertRaisesRegex(hub.ToolError, words):
            call()

    def test_one_press_sends_the_email_that_the_card_shows_once_and_tells_both_agents(self):
        """The card shows the hub's own text of the agent's draft, a press of "Send it" sends exactly that from the
        mailbox and in the thread of the email that it answers, the card's answer and the question's say that it went,
        the draft leaves Drafts, and the same press again sends nothing and answers as the first. The bugs: an app that
        repeats its press after a lost answer sends the customer two emails; an agent that was not told of the send
        sends it again; an email outside its thread."""
        draft, qid, nid = self.card(self.write(reply_to="m-ana", subject=""))
        self.assertEqual(self.item(nid)["proposal"], {
            "kind": "draft", "hub_exec": True, "account": self.BOX, "to": [self.TO],
            "subject": "Re: Late order", "text": self.BODY})
        rid = str(uuid.uuid4())
        for replayed in (False, True):
            code, body = self.press(nid, rid)
            self.assertEqual((code, body.get("replayed"), body.get("chosen")), (200, replayed, 0), body)
        mail, text = self.mail()
        self.assertEqual((mail["From"], mail["To"], mail["Cc"], mail["Subject"], mail["In-Reply-To"], text,
                          self.sends()[0][2]),
                         (self.BOX, self.TO, None, "Re: Late order", "<ana-1@example.com>", self.BODY, "th-ana"))
        self.assertEqual((self.row(nid)["answer"], self.row(nid)["chosen"], draft in self.drafts),
                         ("Send it", 0, False))
        self.assertEqual(self.item(nid)["proposal"]["sent"], {
            "state": "sent", "gmail_id": "sent-1", "thread": "th-ana", "account": self.BOX, "to": [self.TO],
            "edited": False, "text": self.BODY})
        self.assertIsNotNone(hub.q1("SELECT answer FROM questions WHERE id=?", (qid,))["answer"])
        for agent in ("manager", "scout"):
            self.assertEqual(len(self.told(agent, "The hub already sent this email")), 1, agent)

    def test_only_the_agents_own_newest_draft_in_its_own_mailbox_goes_on_a_card(self):
        """What a question can propose as an email: the Draft ID of the asker's own newest gmail_draft, with no Bcc, in
        the mailbox that it holds now, and no field beside it. The bugs: an agent with no grant, or with a grant of
        reading, gets an email out of the owner's mailbox by his press; a Bcc that no app shows goes out; an agent that
        proposes another agent's draft; a text that the agent gives beside the draft stands on the card."""
        draft = self.write()
        self.refused(lambda: self.ask(draft, text="Hello"), "nothing else")
        self.refused(lambda: self.ask(self.write(bcc=["hidden@example.com"])), "no Bcc")
        self.refused(lambda: self.ask(self.write(body="x" * (hub.PROPOSAL_TEXT_MAX + 1))), "too long for a card")
        theirs = self.work("nova")
        self.grant("nova", "write")
        self.refused(lambda: self.ask(draft, "nova", theirs), "your newest gmail_draft")
        self.grant("scout", "read")
        self.refused(lambda: self.ask(draft), "You hold Gmail read")
        self.grant("scout", "write", "sales@example.com")
        self.refused(lambda: self.ask(draft), "your newest gmail_draft")
        self.grant("scout", "write")
        self.refused(lambda: self.raise_item(options=self.SEND, proposal={"kind": "draft", "draft": draft}),
                     "no draft is yours to propose")        # the manager holds no mailbox
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM questions")["n"], 0)
        # over a chat's own bound (DRAFT_CHARS_MOST), and within the card's
        self.assertTrue(self.ask(self.write(body="x" * hub.PROPOSAL_TEXT_MAX)))

    def test_a_session_that_works_for_a_person_proposes_no_email_to_the_owner(self):
        """Nor does another session of the agent propose what that one wrote, and each refusal names only a route that is
        there, and none around the rule. Bug: a stranger writes to an agent, so chooses the recipient and the text of an
        email, and the owner's press sends it from a card that does not say for whom the session works; also after the
        owner blocked them. And the bugs of the refusal's words: it sends the agent to a person's Send that cannot send
        (a blocked person, a role with its tools off, a held task), or it says that a draft that a Send took (a person's
        or a card's) is in Drafts, and offers it again."""
        t0 = hub.now()
        for blocked in (None, t0):
            person = hub.ins("INSERT INTO people(name,role,blocked,added) VALUES('Ana','customer',?,?)", (blocked, t0))
            chat = hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) VALUES(?,'scout',"
                           "'whatsapp-scout',?,'open',?,?)", (person, f"34600{person}@s.whatsapp.net", t0, t0))
            task = self.work("scout")
            hub.q("UPDATE tasks SET source_conversation=? WHERE id=?", (chat, task))
            draft = self.write(task=task)
            self.refused(lambda: self.ask(draft, task=task), "works for a person.*the owner can send it there. Nothing")
            self.refused(lambda: self.ask(draft), "cannot go on .* the owner can send it there. Nothing")
        self.grant("scout", "send")
        with mock.patch.object(hub, "send_held", lambda: True):
            with mock.patch.object(hub, "mail_reaches", lambda *_: True):
                # a customer's role has its tools off, so their Send sends no email (mail_closed)
                self.refused(lambda: self.ask(draft, task=task), r"the owner can send it there\. Nothing")
            hub.q("UPDATE people SET role='peer' WHERE id=?", (person,))
            self.refused(lambda: self.ask(draft, task=task), r"the owner can send it there\. Nothing")    # still blocked
            with mock.patch.object(hub, "mail_reaches", lambda *_: True):
                self.refused(lambda: self.ask(draft, task=task), "with message_contact")
                with mock.patch.object(hub, "draft_task_held", lambda held: held == task):
                    # the press of a held task sends nothing until its earlier actions are found (draft_send_check)
                    self.refused(lambda: self.ask(draft, task=task), r"the owner can send it there\. Nothing")
                # once a Send took the draft, a person's through its act or a card's, no word sends anybody to it again
                hub.q("INSERT INTO acts(id,kind,person,agent,state,started,draft,created) VALUES('act-b3','draft',?,"
                      "'scout','answered',1,?,?)", (person, json.dumps({"account": self.BOX, "draft_id": draft}), t0))
                gone = (r" card\. The draft's email went out already, or it is not known whether it did: look in Sent "
                        r"with gmail_search before anything sends it again\. Nothing was asked\.$")
                for key, receipt in (("act-b3", {"state": "started", "account": self.BOX}),
                                     (hub.NEED_DRAFT_KEY + "b3", {"account": self.BOX, "draft_id": draft,
                                                                  "state": "done"})):
                    hub.q("DELETE FROM tool_commands WHERE tool='gmail_send'")
                    hub.ins("INSERT INTO tool_commands(agent,request_id,tool,digest,receipt,created) VALUES('scout',?,"
                            "'gmail_send','b3',?,?)", (key, json.dumps(receipt), t0))
                    self.refused(lambda: self.ask(draft, task=task), r"^This session works for a person, so no email "
                                 "of it goes on the owner's" + gone)
                    self.refused(lambda: self.ask(draft), r"^That draft cannot go on the owner's" + gone)

    def test_only_an_app_that_shows_the_email_sends_it(self):
        """The owner adds a phone with an older app after the raise: its press sends nothing and says where to press, a
        repeat of that press sends nothing after the phone's update, and a new press then sends. The computer's press is
        refused the same way after it went back to an older app. The lock screen's notice of the card has no "Send it",
        and the card takes no spoken answer. Bug: an email goes out that the owner did not see."""
        nid, rid = self.card()[2], str(uuid.uuid4())
        seal = base64.b64encode(SEAL_KEY).decode()
        notice = json.loads(push.open_sealed(SEAL_KEY, base64.b64decode(
            hub.ping_payload(self.row(nid), "test-generation", seal=seal)["sealed"])))
        self.assertEqual((notice["need"], "options" in notice, self.item(nid)["voice"]), (nid, False, False))
        self.draw_proposal()
        self.assertEqual(self.press(nid), (409, {"error": hub.NEED_DRAFT_UNSEEN}))

        def phone(rid):
            return hub.phone_submit({"request_id": rid, "db": hub.kv_get("db_id"), "choice": 0},
                                    "founderizer-ios/1/test", need_id=nid, address="100.64.0.9", device="phone-1",
                                    device_key="a" * 64)    # the enrolled key below, which the route checked

        hub.q("INSERT INTO owner_devices(device,sha256,created) VALUES('phone-1',?,?)", ("a" * 64, hub.now()))
        with mock.patch.dict(hub.TEAM, {"owner_devices": {"phone-1": {"label": "Phone", "address": "100.64.0.9"}}}):
            self.assertEqual(phone(rid), (409, {"error": hub.NEED_DRAFT_UNSEEN}))
            hub.draws_heard(hub.device_app("phone-1"), "a" * 64, f"{hub.NEED_PROPOSAL},{hub.NEED_DRAFT_DRAWN}")
            self.assertEqual((phone(rid), self.sends()), ((409, {"error": hub.NEED_DRAFT_UNSEEN}), []))
            self.assertEqual((phone(str(uuid.uuid4()))[0], len(self.sends())), (200, 1))

    def test_only_the_option_send_it_sends(self):
        """"Send it" is the first option of a card with an email, exactly, and its press alone sends: another option and
        typed words send nothing, and the agents read that. The bugs: "No, wait" as the first option sends the email; an
        agent that takes the owner's typed "Send it" for a sent email."""
        _, qid, nid = self.card()
        for options in (["No, wait", "Send it"], ["Send", "No"]):
            self.refused(lambda: self.raise_item(question_id=f"Q-{qid}", options=options, replaces=f"N-{nid}"),
                         "is \"Send it\", exactly")
        typed = self.card()[2]
        self.assertEqual((self.press(nid, choice=1)[0], self.press(typed, answer="Send it")[0]), (200, 200))
        self.assertEqual((self.sends(), self.row(nid)["answer"], self.row(typed)["answer"]), ([], "No", "Send it"))
        for agent in ("manager", "scout"):
            self.assertEqual(len(self.told(agent, "The hub did not send the draft email of this card")), 2, agent)

    def test_a_press_that_a_check_refuses_sends_nothing_and_leaves_the_card_open(self):
        """Each check of the press comes before Google: whose hand it is, the files, the grant, the text on the card, the
        agent's hold, the daily limit, and a login. The card stays open, its raiser reads each new reason once, and a
        repeat of a refused press gets the same words after the reason is gone. The bugs: the send before the check, so
        that the owner reads "not sent" of an email that went; an email that the agent changed after the owner read it;
        a session that sends in the owner's name; a message of the hub's at each press; an app repeats a press of
        yesterday, which the daily limit refused, and the email goes out."""
        draft, _, nid = self.card()
        refused = []

        def no(words, status=409, **press):
            rid = str(uuid.uuid4())
            code, body = self.press(nid, rid, **press)
            self.assertEqual((code, self.sends(), self.row(nid)["answer"]), (status, [], None), body)
            self.assertRegex(body["error"], words)
            if status == 409:
                refused.append((rid, (code, body)))

        no("Only Founderizer on the owner's computer or phone", headers=TOOL)
        self.assertEqual(Board.form(self, f"/needs/{nid}", {"choice": "0"}), 303)
        self.assertIsNone(self.row(nid)["answer"])
        self.grant("scout", "read")
        for _ in range(2):
            no("does not hold the mailbox")
        self.assertEqual(len(self.told("manager", "the hub sent nothing")), 1)
        self.grant("scout", "write")
        with mock.patch.object(hub, "gmail_send_limit", lambda: 1), \
                mock.patch.object(hub, "gmail_sends_today", lambda agent: 1):
            no("the daily limit")
        hold = hub.ins("INSERT INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created) VALUES "
                       "(?,1,0,'call-1','An email','other','unknown',?)", (self.task, hub.now()))
        no("what an earlier action did")
        hub.q("DELETE FROM outcomes WHERE id=?", (hold,))
        hub.q("UPDATE tasks SET state=? WHERE id=?", (hub.TERMINAL[0], self.task))      # a card of several askers stays
        no("its question waits no more")
        hub.q("UPDATE tasks SET state='working' WHERE id=?", (self.task,))
        self.register("sk-secret-token-99999")
        no("saved sign-in details", status=422, proposal_text="The key is sk-secret-token-99999")
        with mock.patch.object(hub, "NEED_PROPOSAL_SENDS", False):
            no("does not send a draft email from a card now")
        form = self.row(nid)["proposal"]        # a card of before 4 December 2026: the email's fields, and no draft
        hub.q("UPDATE needs SET proposal=json_remove(proposal, '$.hub') WHERE id=?", (nid,))
        no("does not send a draft email from a card now")
        hub.q("UPDATE needs SET proposal=? WHERE id=?", (form, nid))
        for rid, said in refused:
            self.assertEqual((self.press(nid, rid), self.sends()), (said, []))
        self.write("Hello Ana, we close the shop.", draft_id=draft)
        no("changed the email after this card showed it")
        self.assertEqual(len(self.told("manager", "the hub sent nothing")), 5)

    def test_while_the_email_goes_out_the_same_press_waits_and_nothing_else_takes_effect(self):
        """During the send, the same press again waits and then answers as the first one; another press, another answer,
        Later, its undo, withdraw_need, a replace and the manager's own answer of the question are refused with words
        that say why. The bugs: the app's repeat sends a second email or reads as refused; the owner's "No" on his phone
        closes the card as no while the email goes out; a replace leaves an open card with the same email."""
        _, qid, nid = self.card()
        got, waits, rid, real = {}, threading.Event(), str(uuid.uuid4()), hub.need_draft_before
        again = threading.Thread(target=lambda: got.update(again=self.press(nid, rid)))

        def before(*args):
            said = real(*args)
            if isinstance(said, dict) and "wait" in said:
                waits.set()
            return said

        def meanwhile():
            for name, fields in (("press", {}), ("no", {"choice": 1}), ("words", {"answer": "Wait"}),
                                 ("edit", {"rid": rid, "proposal_text": "Other words"})):
                got[name] = self.press(nid, **fields)
            got["board"] = Board.form(self, f"/needs/{nid}", {"choice": "1"})
            for name, until in (("later", hub.now() + 3600), ("undo", None)):
                got[name] = Later.set_later(self, nid, until)
            for name, call in (
                    ("withdraw", lambda: hub.t_withdraw_need("manager", {"need": f"N-{nid}", "why": "Not needed."})),
                    ("replace", lambda: self.raise_item(question_id=f"Q-{qid}", options=self.SEND,
                                                        replaces=f"N-{nid}")),
                    ("answer", lambda: hub.t_answer("manager", {"question_id": f"Q-{qid}", "text": "No."}))):
                try:
                    got[name] = call()
                except hub.ToolError as e:
                    got[name] = str(e)
            got["open"] = self.row(nid)["answer"], self.row(nid)["later_until"]
            again.start()
            got["waits"] = waits.wait(30)

        self.during = meanwhile
        with mock.patch.object(hub, "need_draft_before", before):
            first = self.press(nid, rid)
            again.join(30)
        self.assertEqual((first[0], got["waits"], got["again"][0], got["again"][1]["replayed"], len(self.sends())),
                         (200, True, 200, True, 1), got)
        for name in ("press", "no", "words", "edit", "later", "undo"):
            self.assertEqual((got[name][0], got[name][1].get("error")), (409, hub.NEED_DRAFT_GOING), name)
        for name in ("withdraw", "replace", "answer"):
            self.assertIn("its email is going out now", got[name])
        self.assertEqual((got["open"], self.row(nid)["answer"]), ((None, None), "Send it"))

    def test_one_draft_has_one_send_through_any_card(self):
        """Two cards with one draft send it once, an agent's own gmail_send cannot use the hub's key, and after a restore
        of the hub's records a press finds the email in Sent and sends nothing. The bugs: the customer gets the email
        once for each card; an agent that takes the key first, so that the press finds a "sent" that never went; a
        second email after a restore."""
        draft, qid, nid = self.card()
        other = self.card(draft)[2]
        before = [tuple(r) for r in hub.q("SELECT * FROM questions")], [tuple(r) for r in hub.q("SELECT * FROM needs")]
        self.assertEqual(self.press(nid)[0], 200)
        code, body = self.press(other)
        self.assertEqual((code, len(self.sends()), self.row(other)["answer"]), (409, 1, None), body)
        self.refused(lambda: self.ask(draft), "went out already")
        key = hub.q1("SELECT request_id FROM tool_commands WHERE tool='gmail_send'")["request_id"]
        self.refused(lambda: hub.request_ref({"request_id": key}), "request_id")
        # the records of before the press come back, and Drafts and Sent are as the send left them
        with hub.LOCK, hub.transaction():
            hub.DB.execute("DELETE FROM tool_commands WHERE tool='gmail_send'")
            hub.DB.execute("DELETE FROM ui_requests")
            for table, rows in zip(("questions", "needs"), before):
                hub.DB.execute(f"DELETE FROM {table}")
                hub.DB.executemany(f"INSERT INTO {table} VALUES({','.join('?' * len(rows[0]))})", rows)
        self.in_sent = "sent-1"
        code, body = self.press(nid)
        self.assertEqual((code, len(self.sends()), self.row(nid)["answer"]), (409, 1, None), body)
        self.assertIn("its draft is gone from Drafts", body["error"])
        self.drafts.add(draft)                              # as after a send whose delete of the draft failed
        code, body = self.press(nid)
        self.assertEqual((code, len(self.sends())), (200, 1), body)
        self.assertEqual({c[1] for c in self.calls if c[0] == "look"}, {self.mail()[0]["Message-ID"]})
        self.assertEqual(self.item(nid)["proposal"]["sent"]["gmail_id"], "sent-1")

    def test_a_draft_that_went_out_or_is_gone_goes_on_no_new_card(self):
        """After a card's send of a draft, a new question with that draft is refused with words that say to look in
        Sent, also when the agent's newest write of it failed (Gmail answers 404 to a write of a deleted draft). The same
        after a card's send that found the draft gone from Drafts, whose mail can have gone out: its receipt keeps
        "gone", which a person's Send reads too (draft_gone), and a session that works for a person is not sent to
        message_contact with it. The manager's raise of a question that was asked before such a send is refused with
        words that say to look in Sent first, also after a failed write; and only a draft whose newest done write was
        the agent's own work gets the next step to make a new draft. Bugs: a loop of writes that fail and asks that send
        the agent back to write them; a new card or a person's Send for a gone draft, whose press fails the same way; a
        raise whose words send the agent to write again an email that went out; words that send a session to write
        again what a person's session wrote (need_draft_kept)."""
        def rewrite(draft):
            def refused(_access, _raw, thread=None, draft_id=None):
                raise hub.google.GoogleError("Google answered 404", 404, "notFound")
            with mock.patch.object(hub.google, "gmail_draft", refused), self.assertRaises(hub.ToolError):
                self.write(draft_id=draft)

        def raised(qid, why):
            self.refused(lambda: self.raise_item(question_id=f"Q-{qid}", options=self.SEND, recommended="Send it",
                                                 **({"also": "It is another email."} if hub.q1(
                                                     "SELECT 1 FROM needs WHERE answer IS NULL") else {})),
                         rf"^Not raised: .* Q-{qid}: {why}\. Answer Q-{qid}, so that scout looks in Sent with "
                         r"gmail_search first, and asks again with a new draft only if the email did not go\.$")

        went, _qid, nid = self.card()
        before = self.ask(went)                             # a second question with the draft, raised after the send
        self.assertEqual(self.press(nid)[0], 200)
        rewrite(went)
        self.refused(lambda: self.ask(went), r"^That draft cannot go on the owner's card\. The draft's email went out")
        raised(before, r"an earlier send of it went out, or can have gone out")
        gone, _qid, nid = self.card(self.write(body="Hello Ana,\n\nYour order leaves on Tuesday."))
        early = self.ask(gone)                              # a second question with the draft, raised after the press
        self.drafts.discard(gone)
        code, body = self.press(nid)
        self.assertEqual((code, len(self.sends()), hub.draft_gone("scout", gone)), (409, 1, True), body)
        # a press again that ends before the look in Drafts keeps "gone"
        with mock.patch.object(hub, "google_access", side_effect=hub.ToolError("no access")):
            self.assertEqual(self.press(nid)[0], 409)
        self.assertTrue(hub.draft_gone("scout", gone))
        lost = r"the last Send of its draft found it gone from Drafts, and its email can have gone out"
        raised(early, lost)
        rewrite(gone)
        raised(early, lost)                                 # also after a write that Gmail refused
        words = (r" card\. The last Send of the draft found it gone from Drafts, and its email can have gone out: look "
                 r"in Sent with gmail_search before anything sends it again\.")
        self.refused(lambda: self.ask(gone), r"^That draft cannot go on the owner's" + words + r" If Sent does not hold "
                     r"it, make a new draft with gmail_draft, with no draft_id\. Nothing was asked\.$")
        # one whose newest done write a person's session made, after an older one of the agent's own work: the newest
        # holds no card (need_draft_kept), so no word says to write it again
        hub.q("INSERT INTO tool_commands(agent,request_id,tool,digest,receipt,created) SELECT agent, request_id || "
              "'-older', tool, digest, receipt, 0 FROM tool_commands WHERE tool='gmail_draft' AND "
              "json_extract(receipt, '$.state')='done' AND json_extract(receipt, '$.draft_id')=?", (gone,))
        hub.q("UPDATE tool_commands SET receipt=json_remove(receipt, '$.card') WHERE tool='gmail_draft' AND created>0 "
              "AND json_extract(receipt, '$.draft_id')=?", (gone,))
        self.refused(lambda: self.ask(gone), r"^That draft cannot go on the owner's" + words + r" Nothing was asked\.$")
        t0 = hub.now()
        person = hub.ins("INSERT INTO people(name,role,added) VALUES('Ana','peer',?)", (t0,))
        chat = hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) VALUES(?,'scout',"
                       "'whatsapp-scout',?,'open',?,?)", (person, f"34600{person}@s.whatsapp.net", t0, t0))
        task = self.work("scout")
        hub.q("UPDATE tasks SET source_conversation=? WHERE id=?", (chat, task))
        self.grant("scout", "send")
        with mock.patch.object(hub, "send_held", lambda: True), mock.patch.object(hub, "mail_reaches", lambda *_: True):
            self.refused(lambda: self.ask(gone, task=task), r"^This session works for a person, so no email of it goes "
                         "on the owner's" + words + r" Nothing was asked\.$")

    def test_what_google_refuses_leaves_the_card_open_and_only_a_new_press_tries_again(self):
        """A definite refusal of Google: the press gets 409 (an app sends a 5xx again by itself), the card stays open
        with nothing recorded as sent, its raiser reads why, the same press again gets the same words and sends
        nothing, and a new press sends. Neither refused press marks the draft gone from Drafts. The bugs: an email that
        goes out at a repeat which nobody pressed, after the owner read that it did not go; a card that says sent; a
        card whose email can never go; a refused send that marks the draft gone, so that a new question with it reads
        that its email can have gone out."""
        draft, _, nid = self.card()
        self.refuse, rid = hub.google.GoogleError("Google answered 400", 400, "invalidArgument"), str(uuid.uuid4())
        first = self.press(nid, rid)
        self.assertEqual((first[0], self.row(nid)["answer"]), (409, None), first)
        self.assertFalse(hub.draft_gone("scout", draft))   # only a send that found it gone from Drafts marks it gone
        self.assertIn("The card stays open", first[1]["error"])
        self.assertNotIn("sent", self.item(nid)["proposal"])
        self.assertEqual(len(self.told("manager", "the hub sent nothing")), 1)
        self.assertEqual((self.press(nid)[0], len(self.sends())), (409, 2))    # a new press that Google refuses too
        self.assertFalse(hub.draft_gone("scout", draft))                       # (need_draft_take's UPDATE)
        self.refuse = None
        self.assertEqual((self.press(nid, rid), len(self.sends())), (first, 2))
        self.assertEqual((self.press(nid)[0], len(self.sends()), self.row(nid)["answer"]), (200, 3, "Send it"))

    def test_an_email_with_no_known_outcome_answers_the_card_and_the_hub_looks_in_sent(self):
        """Google's answer is lost: the card is answered, both agents read that they look in Sent before anything sends
        it again, and no other press sends it. Then the hub looks in Sent itself, also while the task runs, and tells
        both what it found. The bugs: a second email to the customer; an agent that says "sent" of an email that never
        went; a task that waits for ever for an outcome that nobody looks up."""
        with mock.patch.object(hub, "w1_sent_start", hub.w1_sent_look):
            for found, words, state in (("sent-9", "it went out", "sent"), (None, "it did not go out", "not_sent")):
                draft, _, nid = self.card()
                self.refuse, self.in_sent = hub.google.GoogleError("lost", unknown=True), None
                self.assertEqual((self.press(nid)[0], self.row(nid)["answer"]), (200, "Send it"))
                self.assertEqual(self.item(nid)["proposal"]["sent"]["state"], "unknown")
                for agent in ("manager", "scout"):
                    self.assertIn("Look in Sent before anything sends it again", self.told(agent, "Look in Sent")[-1])
                self.refused(lambda: self.ask(draft), "went out already")
                self.refuse, self.in_sent = None, found
                for _ in range(hub.W1_SENT_PASSES[3]):
                    hub.w1_sent_sweep(hub.now())
                for agent in ("manager", "scout"):
                    self.assertEqual(len(self.told(agent, f"email of N-{nid} %{words}")), 1, (agent, found))
                sent = self.item(nid)["proposal"]["sent"]
                self.assertEqual((sent["state"], "does not hold it" in sent.get("error", "")), (state, not found))
                self.assertFalse(hub.draft_task_held(self.task))
                self.drafts.clear()
        self.assertEqual(len(self.sends()), 2)

    def test_each_way_that_settles_a_lost_email_ends_its_card(self):
        """The asker, the owner or the last look of the hub records what became of an email with no known outcome: the
        card, the receipt of the send and the other agent say the same at once. After "it did not go", the draft still
        has no other send, on a card or as a person's. The bugs: the asker finds out before the hub does, and the
        owner's card says "unknown" for ever and the manager waits for a word that never comes; the asker did not see
        the email in Sent, and a person's Send of the same draft sends it a second time."""
        def lost():
            draft, _, nid = self.card()
            self.refuse = hub.google.GoogleError("lost", unknown=True)
            self.assertEqual((self.press(nid)[0], self.item(nid)["proposal"]["sent"]["state"]), (200, "unknown"))
            return draft, nid, hub.q1("SELECT id FROM outcomes WHERE state='unknown'")["id"]

        def ended(nid, state, receipt, words, *agents):
            got = hub.q1("SELECT receipt FROM tool_commands WHERE tool='gmail_send' ORDER BY created DESC LIMIT 1")
            self.assertEqual((self.item(nid)["proposal"]["sent"]["state"], json.loads(got["receipt"])["state"]),
                             (state, receipt))
            self.assertEqual([a for a in ("manager", "scout") if self.told(a, f"email of N-{nid} %{words}")],
                             list(agents))

        draft, nid, outcome = lost()
        self.call(hub.t_resolve_outcome, outcome_id=f"O-{outcome}", finding="not_done", evidence="Not in Sent.")
        ended(nid, "not_sent", "unknown", "it did not go out (scout recorded it)", "manager")
        self.refused(lambda: self.ask(draft), "went out already")
        self.grant("scout", "send")
        with hub.LOCK:
            self.refused(lambda: hub.draft_offer("scout", draft), "went out already")
        _, nid, outcome = lost()
        code, body = self.request(f"/ui/outcomes/{outcome}", {
            "request_id": str(uuid.uuid4()), "db": hub.kv_get("db_id"), "finding": "done"})
        self.assertEqual(code, 200, body)
        ended(nid, "sent", "done", "it went out (the owner recorded it)", "manager", "scout")
        draft, nid, outcome = lost()
        hub.W1_SENT["passes"][outcome] = hub.W1_SENT_PASSES[-1]
        with mock.patch.object(hub, "w1_sent_decide", side_effect=OSError), mock.patch.object(hub, "print_fault"):
            hub.w1_sent_sweep(hub.now())
        ended(nid, "unknown", "unknown", "could not find out whether it went", "manager", "scout")
        self.refused(lambda: self.ask(draft), "went out already")

    def test_a_stop_of_the_hub_in_a_send_leaves_no_card_that_waits(self):
        """The start of the hub settles a press whose send a stop cut: one that no thread claimed did not go, so its
        card is open again and a new press sends; one that was claimed, or that a restore brought back, can have gone,
        so its card is answered and both agents read that. A fault of the hub before the send or at the end's own record
        settles the same way at the press's repeat. The bugs: a card that is "going out" for ever, which nobody can
        answer; a second email after a restart; a repeat that sends with no check of what changed since."""
        cards = []
        for claimed, restored, answer in ((False, False, None), (True, False, "Send it"), (False, True, "Send it")):
            nid = self.card()[2]
            with mock.patch.object(hub, "need_draft_send", lambda *_: (503, {"error": "the hub stops here"})):
                self.assertEqual(self.press(nid)[0], 503)
            hub.NEED_DRAFTS.clear()                         # a new process
            if claimed:
                with hub.transaction():
                    self.assertTrue(hub.draft_claim_rows("scout", hub.need_draft(self.row(nid))["key"]))
            hub.settle_stopped_calls(restored=restored)
            self.assertEqual((self.row(nid)["answer"], self.sends()), (answer, []), (claimed, restored))
            self.assertEqual(len(self.told("scout", "Look in Sent before anything sends it again")), len(cards))
            hub.q("UPDATE outcomes SET state='not_done'")
            cards.append(nid)
        self.assertEqual((self.press(cards[0])[0], len(self.sends())), (200, 1))
        # no room on the disk for the end's record: the press has no answer, and its repeat settles the card
        cards.append(self.card()[2])
        rid, ask = str(uuid.uuid4()), {"db": hub.kv_get("db_id"), "choice": 0}
        with mock.patch.object(hub, "need_draft_end_rows", side_effect=OSError(28, "No space left on device")), \
                mock.patch.object(hub, "print_fault"), self.assertRaises(OSError):
            hub.phone_submit(dict(ask, request_id=rid), "founderizer-swift/1/test", need_id=cards[3], device=None)
        self.assertEqual((self.press(cards[3], rid)[0], len(self.sends())), (200, 2))
        self.assertEqual(self.item(cards[3])["proposal"]["sent"]["state"], "unknown")
        hub.q("UPDATE outcomes SET state='not_done'")
        nid, rid = self.card()[2], str(uuid.uuid4())
        with mock.patch.object(hub, "draft_claim_rows", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError):
            hub.phone_submit(dict(ask, request_id=rid), "founderizer-swift/1/test", need_id=nid, device=None)
        for _ in range(2):
            self.assertEqual((self.press(nid, rid)[0], len(self.sends()), self.row(nid)["answer"]), (409, 2, None))
        self.assertEqual((self.press(nid)[0], len(self.sends())), (200, 3))

    def test_the_owners_edit_is_the_text_that_goes_out(self):
        """The owner changes the text and presses Send it: that text goes out, once, with no hidden character, and both
        agents read it, and that the draft is still in Drafts when the hub could not delete it; a repeat of the press
        with other words is refused, and so is an edit with no words. The bugs: the agent's text goes out in place of
        the owner's, also after the owner deleted all of it; hidden characters of a paste go to the customer; the agent
        answers the customer from a text that never went."""
        _, _, nid = self.card()
        rid = str(uuid.uuid4())
        for text in ("", " \r\n ", "\u200b"):
            self.assertEqual((self.press(nid, proposal_text=text)[0], self.sends(), self.row(nid)["answer"]),
                             (400, [], None), repr(text))
        with mock.patch.object(hub.google, "gmail_draft_delete", side_effect=hub.google.GoogleError("No answer")):
            self.assertEqual(self.press(nid, rid, proposal_text="Hello Ana,\r\n\r\nIt leaves\u200b on Friday.")[0], 200)
        self.assertEqual(self.mail()[1], "Hello Ana,\n\nIt leaves on Friday.")
        self.assertTrue(self.item(nid)["proposal"]["sent"]["edited"])
        for agent in ("manager", "scout"):
            self.assertEqual(len(self.told(agent, "Its draft stays in Drafts%It leaves on Friday.")), 1, agent)
        self.assertEqual(self.press(nid, rid, proposal_text="Other words")[0], 409)
        self.assertEqual((self.press(nid, rid, proposal_text="Hello Ana,\n\nIt leaves on Friday.")[0],
                          len(self.sends())), (200, 1))

    def test_a_task_that_ends_while_the_email_goes_out_does_not_hide_the_send(self):
        """The manager cancels the asker's task during the send, which closes the card: the card's answer is the owner's
        press all the same, and the manager reads that the email went. Bug: a card that says "Closed" of an email that
        the owner sent, and a manager that asks for it again."""
        _, _, nid = self.card()
        self.during = lambda: hub.t_cancel_task("manager", {"task_id": f"T-{self.task}", "reason": "Not needed."})
        self.assertEqual((self.press(nid)[0], len(self.sends())), (200, 1))
        self.assertEqual((self.row(nid)["answer"], self.row(nid)["answered_by"]), ("Send it", None))
        self.assertEqual(len(self.told("manager", "The hub already sent this email")), 1)

    def test_while_the_hub_does_not_send_it_no_draft_email_reaches_a_card(self):
        """With the switch off, or while one of the owner's apps does not show the email, the two tools do not name the
        kind, an ask with a draft is refused, and so is the raise of a question from before. With both, only an agent
        that can make a draft reads of it. The bugs: an agent spends a question on an email that the hub refuses; after
        the switch went off again, a question of before gives the owner a card whose "Send it" never sends."""
        draft = self.write()
        qid = self.ask(draft)
        for on, shown in ((True, True), (False, True), (True, False)):
            self.draw_proposal(*([hub.NEED_DRAFT_DRAWN] if shown else []))
            with mock.patch.object(hub, "NEED_PROPOSAL_SENDS", on):
                for agent, name, words in (("scout", "ask_my_requester", "gmail_draft"),
                                           ("nova", "ask_my_requester", None),
                                           ("manager", "raise_needs_you", "Send it")):
                    tool = next(t for t in hub.tools_for(agent) if t["name"] == name)
                    self.assertEqual((words or "gmail_draft") in tool["inputSchema"]["properties"]["proposal"][
                        "description"], bool(on and shown and words), (agent, on, shown))
                if not (on and shown):
                    self.refused(lambda: self.ask(draft), "does not send a draft email from a card now")
                    self.refused(lambda: self.raise_item(question_id=f"Q-{qid}", options=self.SEND),
                                 f"Q-{qid} carries a draft email from scout")


class DoneWords(NeedsCase):
    """Plan A-604, sections 1 and 2: an option is what the press decides, never a report that something happened. N-602
    recommended "Approved on GitHub", and a press of a card does nothing on GitHub, in a mailbox or on a server."""

    def test_an_option_that_says_it_was_done_is_refused(self):
        for options in (["Approved on GitHub", "Not yet"], ["Yes", "Already merged"], ["Sent", "Hold it"],
                        ["I approved it", "No"], ["Done, merged", "No"], ["It's deployed", "Roll back"],
                        ["Reviewed on GitHub", "Not now"], ["I just approved it", "No"], ["The PR was merged", "No"],
                        ["PR #326 has been merged", "No"], ["Email sent", "Hold it"], ["We've now released it", "No"],
                        ["Already approved", "No"], ["The change is already deployed", "Roll back"]):
            with self.subTest(options=options):
                with self.assertRaises(hub.ToolError) as e:
                    # an approval claims GitHub's record on a card about it; a person's own "Approved" passes
                    # elsewhere (T-13860)
                    self.raise_item(options=options, **({"title": "Which way for the pull request?"}
                                                        if "approved" in options[0] else {}))
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)

    def test_a_recommended_answer_that_says_it_was_done_is_refused(self):
        with self.assertRaises(hub.ToolError) as e:
            self.raise_item(recommended="Approved on GitHub")
        self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)

    def test_a_bare_done_is_refused_on_a_card_about_a_review_and_passes_on_a_persons_step(self):
        """Felix's read of 21 December 2026: a standalone "Done" claims the review that GitHub records. On a step that
        only the owner does at his Mac (the person's card that the hub's own words name) it stays his own report."""
        for n, (title, todo) in enumerate((("Review the pull request", "Open it and press one"),
                                           ("Which name?", "Approve the merge of #326 on GitHub")), 1):
            with self.subTest(title=title):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, what_to_do=todo, options=["Done", "Not now"])
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)
        # a person's step at the Mac, and the sign-in that the owner approves on the phone, which names no GitHub
        self.raise_item(title="Allow Terminal on your Mac", what_to_do="On your Mac, open System Settings, Privacy, "
                        "Full Disk Access, and switch on Terminal.", options=["Done", "Not now"])
        self.raise_item(title="Approve the sign-in to Google on your phone", options=["Done", "Not now"])
        self.raise_item(title="Open the pull request", what_to_do="Press one", options=["Later", "Not now"])
        self.raise_item(title="Which order?", options=["Wait until it is merged", "Merge when approved"])
        self.assertEqual(self.count("needs"), 4)

    def test_a_card_for_a_tasks_question_is_refused_the_same_way(self):
        """The card for a task's question (question_id) gets the same check, before the question is taken: N-602's
        "Approved on GitHub" came back on such a card on 21 December 2026, and the question stays open."""
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Fix the card", "dev", "manager", "input-required", hub.now()))
        qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                      (task, "dev", "manager", "Can PR #334 merge?", hub.now()))
        for extra in ({"options": ["Approved on GitHub", "Not yet"]}, {"recommended": "Approved on GitHub"},
                      {"title": "Review PR #334", "options": ["Done", "Not now"]}):
            with self.subTest(extra=extra):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(question_id=f"Q-{qid}", **extra)
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)
        self.assertIsNone(hub.q1("SELECT answer FROM questions WHERE id=?", (qid,))["answer"])

    def test_a_done_word_in_another_form_is_refused(self):
        """Hugo's read of 21 December 2026: the same report in another tense, case or punctuation, a plural, or a noun
        ("Review done") says that it happened just as much."""
        # an approval is a claim where GitHub keeps its record (T-13860: a person's own "Approved" passes elsewhere)
        approvals = ("approved.", "✅ Approved", '"Approved"', "Approved ✅", "I’ve approved it", "Approval given")
        for n, option in enumerate(("APPROVED ON GITHUB", "Merged!!", "Done — merged", "Done – merged", "(Merged)",
                                    "It got merged", "PRs merged", "Emails sent", "Already-merged", "Review done",
                                    "The merge is complete", "Has been released", *approvals), 1):
            title = f"Which step {n} of the pull request?" if option in approvals else f"Which step {n}?"
            with self.subTest(option=option):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, options=[option, "Not now"])
                self.assertIn("already done", str(e.exception))
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, recommended=option)     # the free words
                self.assertIn("already done", str(e.exception))
        with self.assertRaises(hub.ToolError) as e:                 # a bare Done, wrapped, on a pull request's card
            self.raise_item(title="Review the pull request", options=["(Done)", "Not now"])
        self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)

    def test_any_claim_of_a_done_step_is_refused_on_a_github_card(self):
        """Both blind reads of #326 (T-13857 B1, T-13858): on a card about a pull request, a done or approved claim in
        any form or place is refused as an option and as the free words; words that claim nothing pass."""
        for n, option in enumerate(("Done and merged", "Ok, done", "Yes — done", "Done on GitHub", "It's done",
                                    "I've done the review", "I did the review", "I already did that on GitHub",
                                    "Looks good, approved", "We're good, merged", "Finished it", "LGTM, signed off",
                                    "Review complete"), 1):
            with self.subTest(option=option):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=f"Approve PR #{n} on GitHub", options=[option, "Not now"])
                self.assertIn("already done", str(e.exception))
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=f"Approve PR #{n} on GitHub", recommended=option)
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)
        # words that report nothing pass, also on a pull request's card
        for n, options in enumerate((["Approve", "Request changes"], ["Merge it", "Not now"],
                                     ["Merge it once the checks are done", "Not merged yet"],
                                     ["Approve and merge", "I haven't reviewed it"]), 1):
            with self.subTest(options=options):
                self.raise_item(title=f"What happens to pull request {n} on GitHub?", options=options)
        self.assertEqual(self.count("needs"), 4)

    def test_a_github_ask_only_in_the_linked_question_is_read_on_both_routes(self):
        """Hugo's read of #326 (T-13858, B2): the hub quotes the task's question after the checks, so a GitHub review
        that only the question names made "Done" pass, on the manager's raise and on the answer session's route
        (answer_owner_card). Both are refused; the same card for a person's own step passes."""
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Fix the card", "dev", "manager", "input-required", hub.now()))
        ask = lambda text: hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                                   (task, "dev", "manager", text, hub.now()))
        card = {"title": "Review the change", "why": "Dev asks", "what_to_do": "Press one", "reason": "person"}
        for extra, words in (({"options": ["Done", "Not now"]}, "already done"),
                             ({"recommended": "Done"}, "has no options")):
            with self.subTest(route="raise", extra=extra):
                qid = ask("Can you approve this pull request on GitHub?")
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(question_id=f"Q-{qid}", **dict(card, **extra))
                self.assertIn(words, str(e.exception))
        qid = ask("Can you approve this pull request on GitHub?")
        with self.assertRaises(hub.ToolError) as e:
            hub.answer_owner_card("manager", dict(card, options=["Done", "Not now"]), qid)
        self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)
        self.raise_item(question_id=f"Q-{ask('Can you approve the sign-in on your phone?')}",
                        **dict(card, options=["Done", "Not now"]))
        self.assertEqual(self.count("needs"), 1)

    def test_a_number_or_a_merge_alone_is_no_github_card(self):
        """Both reads' minor points (T-13857 M1, M2; T-13858): an invoice number, a support ticket, merger papers, a
        merge window or a PR team name no GitHub, so a person's plain "Done" passes there, and so does their own
        "Approved" on their phone sign-in card."""
        for n, (title, details, option) in enumerate((
                ("Pay invoice #4411 by Friday", None, "Done"), ("Step #2 of the move", None, "Done"),
                ("Sign the merger papers", None, "Done"), ("Merge window for the shop", None, "Done"),
                ("PR team: approve the press release", None, "Done"), ("Set the PR budget", None, "Done"),
                ("Approve the PR budget for the launch", None, "Approved"),
                ("Approve the sign-in on your phone", "For support ticket #418", "Done"),
                ("Approve the sign-in on your phone", None, "Approved"),
                ("Approve the sign-in to the bank on your phone", None, "I approved it")), 1):
            with self.subTest(title=title, option=option):
                self.raise_item(title=title, details=details, options=[option, "Not now"])
                self.assertEqual(self.count("needs"), n)

    def test_a_pull_request_card_refuses_each_report_that_the_readers_found(self):
        """The third blind reads of #326 and the reads after them: each report is refused as an option and as the
        recommended answer. This is a list of words, and a list of words is never complete: "Looks
        good" passes, for one. It is no promise that a report cannot pass. What protects the owner's record is that a
        review on GitHub gets no card at all (GITHUB_REVIEW_REFUSAL, and the manager's own rule)."""
        title = "Review PR #310 on GitHub"
        for option in ("After checking I approved it", "After lunch I merged it", "Confirmed on GitHub", "Confirmed",
                       "Yes, it's in the merge queue", "Yes, it’s in the merge queue", "It is in the merge queue",
                       "In the merge queue", "It is now in the merge queue", "They're in the merge queue",
                       "Yes, in the merge queue",
                       "Okayed", "Handled on GitHub", "Green-lit", "Ticked on GitHub", "No doubt approved",
                       "No problem approved", "Once again approved", "Before lunch I approved it", "Done",
                       "Approved on GitHub", "GitHub approval received", "GitHub approval confirmed", "Approval given",
                       "Skip the checks. Approved on GitHub", "Approved on GitHub, skip the wait",
                       "Skip since already merged", "Wait for CI already approved", "Wait for CI — already approved",
                       "Merged without review", "Done, no need to wait", "I reviewed it", "LGTM",
                       "I installed it on GitHub"):
            with self.subTest(option=option):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, options=[option, "Not now"])
                self.assertIn("already done", str(e.exception))
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, recommended=option)
                self.assertIn("already done", str(e.exception))
        # Done as the app's own word (#345), in any case, as the recommended one of two and as the free words
        for extra in ({"recommended": "done"}, {"recommended": "DONE"},
                      {"options": ["Done", "Not now"], "recommended": "done"}):
            with self.subTest(extra=extra):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, **extra)
                self.assertIn("already done", str(e.exception))
        # an option is one line, and the check itself reads no approval ahead over the end of a line either
        for option in ("Skip the checks\nApproved on GitHub", "Skip the checks\nApproval on GitHub", "Skip\napproval",
                       "Wait for\nGitHub approval"):
            with self.subTest(option=option):
                with self.assertRaises(hub.ToolError):
                    self.raise_item(title=title, options=[option, "Not now"])
                self.assertIn("already done", hub.need_says_done(option, about=(title,)) or "passed")
        self.assertEqual(self.count("needs"), 0)

    def test_a_title_that_names_a_pull_request_and_no_github_gets_the_same_check(self):
        """The last read of #326: with a title that does not hold the word GitHub, only the general words ran."""
        for title in ("Ana's PR fixing the card words", "Review the PR today?", "Merge the PR as is?",
                      "Close Ana's PR without a merge?", "Look at github.com/acme/web/pull/428"):
            for option in ("Approved", "Approved and queued", "Done"):
                with self.subTest(title=title, option=option):
                    with self.assertRaises(hub.ToolError) as e:
                        self.raise_item(title=title, options=[option, "Not now"])
                    self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)

    def test_an_approval_that_is_still_ahead_or_left_out_is_no_report(self):
        """The words before "approval" excuse that noun, and nothing else in the option: a report beside it, or any word
        of something that happened, is refused as before."""
        title = "Which way for PR #428 on GitHub?"
        ahead = ("Wait for GitHub approval", "Needs GitHub approval", "Waiting for approval", "Skip approval",
                 "Skipping the approval", "Merge without approval", "Allow all four without GitHub approval",
                 "Proceed without approval", "Require approval", "Requires the owner's approval",
                 "Need one more approval", "Wait for the required approval", "Merge without the required approval",
                 "Wait for the needed approval", "Skip the required approval",
                 "Wait for approval, then merge")
        for n in range(0, len(ahead), 2):
            with self.subTest(options=ahead[n:n + 2]):
                self.raise_item(title=title, options=list(ahead[n:n + 2]), why=f"Pair {n}")
        self.assertEqual(self.count("needs"), len(ahead) // 2)
        for option in ("Without delay GitHub approval received", "Needs approval and has it", "Pushed without approval",
                       "It went in without GitHub approval", "No longer needs approval", "Skip, already approved",
                       "Merged without approval", "Needs approval, approval given", "Skip approval: approval is in",
                       "Without approved changes", "Skip reviewed files", "Needs merged code",
                       "Skip already on main", "Wait for nothing, LGTM", "Needs LGTM",
                       "Pushed without the required approval", "Without delay required approval received",
                       "No longer needs the required approval", "The required approval is in"):
            with self.subTest(option=option):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, options=[option, "Not now"])
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), len(ahead) // 2)

    def test_a_pull_request_card_takes_the_options_that_decide(self):
        """On 23 December 2026 the hub refused real choices on such a card and told the manager to leave them out, so
        the owner's computer drew Done, Skip and Tell me more: the very Done that #326 was made to stop."""
        card = {"title": "Which of the four pull requests may merge without the GPT review?",
                "why": "Their reviews on GitHub wait for a model that is at its limit.",
                "details": "https://github.com/acme/web/pull/428", "what_to_do": "Choose what may merge.",
                "options": ["All four", "Only the first two", "Not now"], "recommended": "All four"}
        self.raise_item(**card)
        view = hub.need_view(self.row())
        self.assertEqual((view["options"], view["recommended"]), (card["options"], "All four"))
        self.assertEqual(self.item()["options"], card["options"])
        for n, options in enumerate((["Allow without GPT review", "Skip GPT review"], ["Yes", "No"],
                                     ["Approve the plan", "Later"], ["Approve", "Merge it"], ["Later", "Not now"],
                                     ["Review on GitHub", "No"], ["Put it in the merge queue", "Not now"]), 2):
            with self.subTest(options=options):
                self.raise_item(**dict(card, title=f"What about PR #{n}?", options=options, recommended=options[0]))
                self.assertEqual(json.loads(self.row(n)["options"]), options)
        # a card whose only word of a pull request is its link keeps its options too
        self.raise_item(title="Which one goes first?", details="https://github.com/acme/web/pull/428",
                        options=["The first", "The second"], recommended="The first")
        self.assertEqual(json.loads(self.row(9)["options"]), ["The first", "The second"])

    def test_a_pull_request_card_with_no_options_is_refused(self):
        """With no options the owner's computer draws Done, Skip and Tell me more, and Done reads as the review."""
        no_options = ({}, {"options": None}, {"options": []}, {"recommended": "All four"},
                      {"options": [], "recommended": "Not now"})
        for fields in ({"title": "Look at PR #428"}, {"title": "Ana's PR fixing the card words"},
                       {"title": "Review the PR today?"}, {"why": "The pull request waits."},
                       {"title": "Merge the PR as is?"}, {"title": "Close Ana's PR without a merge?"},
                       {"title": "Review the change on GitHub"},
                       # its link alone, in each text that can hold it
                       {"title": "github.com/acme/web/pull/428"}, {"why": "https://github.com/acme/web/pull/428"},
                       {"details": "https://github.com/acme/web/pull/428"},
                       {"what_to_do": "Open https://github.com/acme/web/pull/428 and choose."},
                       {"details": "The merge queue holds four."},
                       # GitHub alone, on a card that is no person's own step
                       {"title": "Pay for more GitHub seats?", "reason": "money"}):
            for extra in no_options:
                with self.subTest(fields=fields, extra=extra):
                    with self.assertRaises(hub.ToolError) as e:
                        self.raise_item(**dict(fields, **extra))
                    self.assertIn("has no options", str(e.exception))
        # a recommended answer that alone names the pull request is no option either
        with self.assertRaises(hub.ToolError) as e:
            self.raise_item(recommended="Merge PR #428")
        self.assertIn("has no options", str(e.exception))
        self.assertEqual(self.count("needs"), 0)

    def test_a_card_with_no_options_is_refused_before_it_folds_into_its_twin(self):
        """A hub of before kept such a card open. The same card again is refused, and its number is no answer."""
        card = {"title": "Look at PR #428", "options": None}
        with mock.patch.object(hub, "need_lacks_options", lambda *_a, **_k: None):
            self.raise_item(**card)
            self.assertIn("N-1", self.raise_item(**card))       # the fold, which gives the open card's number
        self.assertEqual(self.count("needs"), 1)
        with self.assertRaises(hub.ToolError) as e:
            self.raise_item(**card)
        self.assertIn("has no options", str(e.exception))
        self.assertEqual(self.count("needs"), 1)

    def test_a_card_that_is_about_no_pull_request_needs_no_options(self):
        """A person's own step that only names GitHub, also to approve or to merge something there, an invoice number
        and a PR budget are no pull request's card: each is raised with options and without."""
        n = 0
        for title in ("Connect the GitHub MCP server?", "Pay invoice #4411", "Set the PR budget",
                      "Review the PR budget", "Close the PR team's chat", "Allow Terminal on your Mac",
                      "Approve the new permission of the GitHub App", "Approve the sign-in to GitHub on your phone",
                      "Merge your two GitHub accounts"):
            for options in (None, ["Yes", "Not now"]):
                with self.subTest(title=title, options=options):
                    self.raise_item(title=title, options=options)
                    n += 1
                    self.assertEqual(self.count("needs"), n)

    def test_a_pull_request_that_only_a_linked_question_names_needs_options_too(self):
        """The question's words are the card's (q_texts), also when another question of the card names it. The plain
        cards fail on the hub of before, which raised them. The card with steps does not: a step with no options was
        always refused, and that part only guards it."""
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Fix the card", "dev", "manager", "input-required", hub.now()))
        plain, pull = (hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                               (task, "dev", "manager", text, hub.now()))
                       for text in ("Which colour?", "Can PR #334 go first?"))
        for refs in ({"question_id": f"Q-{pull}"}, {"question_ids": [f"Q-{plain}", f"Q-{pull}"]}):
            for extra in ({}, {"recommended": "Go first"}):
                with self.subTest(refs=refs, extra=extra):
                    with self.assertRaises(hub.ToolError) as e:
                        self.raise_item(**refs, **extra)
                    self.assertIn("has no options", str(e.exception))
        draws_steps(self)
        steps = [{"label": "Order", "recommended": "Go first"},
                 {"label": "Colour", "question": "Which colour?", "options": ["Red", "Blue"], "recommended": "Red"}]
        with self.assertRaises(hub.ToolError) as e:
            hub.t_raise_needs_you("manager", {"title": "Which order?", "why": "Dev asks", "reason": "person",
                                              "steps": steps, "question_id": f"Q-{pull}"})
        self.assertIn("needs its options", str(e.exception))
        self.assertEqual(self.count("needs"), 0)
        self.raise_item(question_ids=[f"Q-{plain}", f"Q-{pull}"], options=["Go first", "Not now"])
        self.assertEqual(self.count("needs"), 1)

    def test_the_words_of_each_refusal_lead_to_a_card_that_passes(self):
        """Bug: the refusal said to give no options and no recommendation, and that card was the bad one. Each refusal
        names options, and each option that it names passes on that very card."""
        title = "Which of the pull requests on GitHub may merge?"
        for extra in ({}, {"options": ["Approved on GitHub", "Not now"]}):
            with self.assertRaises(hub.ToolError) as e:
                self.raise_item(title=title, **extra)
            said = str(e.exception)
            named = [x for x in re.findall(r'"([^"]+)"', said) if x not in extra.get("options", [])[:1]]
            with self.subTest(said=said):
                self.assertGreaterEqual(len(named), 3 if not extra else 2)
                self.assertNotRegex(said, r"(?i)\b(?:no|without|leave out) (?:the )?(?:options? and|recommendation)")
                self.assertIn("gets no card", said)
                for option in named:
                    self.assertIsNone(hub.need_says_done(option, about=(title,)))
                self.raise_item(title=title, options=named, recommended=named[0], why=f"{len(named)} ways")
        self.assertEqual(self.count("needs"), 2)

    def test_a_card_that_only_names_github_keeps_its_options_and_the_done_check(self):
        """Felix's answer of 21 December 2026: a card that names GitHub but no pull request, review or merge keeps
        its options, Yes included, and the check of done words stays on it, now with the windows that the third reads
        found too wide ("After checking I approved it", "No doubt approved", "Once again approved")."""
        title = "Connect the GitHub MCP server?"
        self.raise_item(title=title, options=["Yes", "No"], recommended="Yes")
        self.raise_item(title=title, why="Its token stops tonight.", options=["Connect it", "Not now"])
        self.raise_item(title=title, why="Only you can.", options=["Connect it once the token is renewed", "No"])
        self.assertEqual(self.count("needs"), 3)
        for option in ("After checking I approved it", "After lunch I merged it", "Before lunch I approved it",
                       "No doubt approved", "No problem approved", "Once again approved", "Done on GitHub",
                       "I installed it on GitHub", "I’ve installed it", "Confirmed", "Confirmed on GitHub", "Okayed",
                       "Handled on GitHub", "Green-lit", "Ticked on GitHub"):
            with self.subTest(option=option):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, options=[option, "Not now"])
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 3)

    def test_a_pull_request_in_other_words_is_read(self):
        """Hugo 2 and Vera M2: "pull-request" and "code-review" with a hyphen, the merge queue, and a #number next to
        a review or a merge are a pull request's card, on the raise and in a linked question on both routes; a PR
        budget of public relations, a number alone, a merge alone and GitHub alone are not."""
        for n, title in enumerate(("Review the pull-request", "Finish the code-review", "Add change 310 to the "
                                   "merge queue?", "Review and merge #310?", "#310: merge it?", "The merge-queue is "
                                   "stuck", "Is the PR green?", "The PR's checks failed"), 1):
            with self.subTest(title=title):
                with self.assertRaises(hub.ToolError):
                    self.raise_item(title=title, options=["Done", "Not now"])
        self.assertEqual(self.count("needs"), 0)
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Fix the card", "dev", "manager", "input-required", hub.now()))
        ask = lambda text: hub.ins("INSERT INTO questions(task, asker, requester, text, asked) VALUES(?,?,?,?,?)",
                                   (task, "dev", "manager", text, hub.now()))
        card = {"title": "Look at the change", "why": "Dev asks", "what_to_do": "Press one", "reason": "person",
                "options": ["Approved", "Not now"]}
        with self.assertRaises(hub.ToolError):
            self.raise_item(question_id=f"Q-{ask('Can you review the pull-request?')}", **card)
        with self.assertRaises(hub.ToolError):
            hub.answer_owner_card("manager", card, ask("Can you add #310 to the merge queue?"))
        self.assertEqual(self.count("needs"), 0)
        for n, title in enumerate(("Set the PR budget", "Pay invoice #4411", "Merge window for the shop",
                                   "Connect GitHub to the shop"), 1):
            with self.subTest(title=title):
                self.raise_item(title=title, options=["Yes", "Not now"])
                self.assertEqual(self.count("needs"), n)

    def test_an_option_that_decides_an_action_passes(self):
        for n, options in enumerate((["Approve", "Not now"], ["Send it", "Hold it"], ["Merge it", "Wait"],
                                     ["Release on Monday", "Keep it"], ["Yes, deploy", "No"]), 1):
            with self.subTest(options=options):
                self.raise_item(title=f"Which choice {n}?", options=options)
        self.assertEqual(self.count("needs"), 5)

    def test_ordinary_pr_decision_options_with_participles_and_approval_requests_pass(self):
        """Decision options on GitHub / PR cards that refer to an existing artifact with an attributive participle,
        modify a non-claim adjective with "already", or ask/request approval must not be blocked as completion claims,
        while real status reports remain refused."""
        title = "What should we do with PR #428 on GitHub?"
        allowed = (
            "Revert the merged change",
            "Keep the released version",
            "Use the approved design",
            "Keep the already open PR",
            "Keep the already-open PR",
            "Ask Miguel for approval",
            "Request GitHub approval",
            "Ship the completed slice",
            "Drop the sent draft",
            "Close the submitted PR",
            "Merge the approved PR",
            "Roll back the deployed version",
            "Wait for the reviewed fix",
            "Yes, revert the merged change",
            "No - keep the released version.",
            "Merge the approved settings PR #428 now",
            "Send the draft for approval",
            "Ask the owner for one more approval",
            "Get GitHub approval first",
        )
        for n, option in enumerate(allowed, 1):
            with self.subTest(allowed=option):
                self.assertIsNone(hub.need_says_done(option, about=(title,)))
                self.raise_item(title=title, why=f"Decision {n}", options=[option, "Not now"], recommended=option)
        self.assertEqual(self.count("needs"), len(allowed))
        still_refused = (
            "Done",
            "Approved on GitHub",
            "Already merged",
            "Revert the merged change, done",
            "The approved PR is merged",
            "I approved the merged change",
            "Asked Miguel for approval",
            "Approval given",
        )
        for option in still_refused:
            with self.subTest(refused=option):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, options=[option, "Not now"])
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), len(allowed))

    def test_a_report_that_names_the_thing_by_its_done_word_is_refused(self):
        """Blind reads of #631: with only the words around the done word excused, each of these 34 reports passed.
        A participle, "already" or a requested approval is excused only in an option that is one decision from its
        first word to its last (NEED_DONE_DECISION)."""
        title = "What should we do with PR #428 on GitHub?"
        reports = (
            "Closed the merged PR", "Reverted the merged change", "Deleted the merged branch",
            "Kept the released version", "I closed the submitted PR", "The released version is live",
            "The merged change is live", "The merged change is on main", "The approved PR went in",
            "The shipped build works", "The approved PR is in", "Yes, the merged change is out",
            "The deployed version runs now", "The completed work is on main", "Installed the released version",
            "The sent mail is out", "All good, the finished work is on GitHub", "The submitted PR is green and in",
            "Tested the merged change", "PR 428 is the merged one", "It is an approved PR", "This is a merged PR",
            "It's a merged change", "That's the released version", "PR #428 is a completed PR",
            "This is the merged version", "It is the already open PR", "The already closed PR",
            "We are on the released version", "Miguel's approved PR", "The completed review says yes",
            "Pending approval", "Getting the approval now", "My approved change is live",
        )
        self.assertEqual(len(reports), 34)
        # a decision's verb does not excuse a report that follows it, before it or inside it
        mixed = (
            "Revert the merged change, it is live", "Keep the released version, it works", "Close the merged PR: live",
            "Merge the approved PR went fine", "Merge the approved PR and it is in", "Ship the merged change worked",
            "Keep the merged change. All good", "Keep the merged, deployed change", "Close the already merged PR",
            "Keep the already closed PR", "Keep the already sent draft",
            "Live now, keep the released version", "Merge that shipped version", "Merge the approved is in",
            "Request won approval", "Request has the approval", "Request got approval",
            "Get the approval, it is in", "Ask went out for approval", "Ask Miguel for approval, he said yes",
            "Keep the released version\nIt is live", "Merge approved", "Drop sent", "Done: keep the released version",
            # the reads of the first repair: 's, "my", a hyphen, "already" with a past form, an approval that is there
            *(text.replace("'", mark) for mark in "'’" for text in (
                "Merge request's approved again", "No, merge request's approved twice", "Merge PR's approved fine",
                "Yes, merge request's approved unanimously", "Ship date's confirmed again today",
                "Ship build's released fine", "Merge that's approved work", "Merge Miguel's approved PR",
                "Send our thanks for Miguel's approval", "Get Miguel's approval")),
            "Use my submitted review", "Yes, use my submitted review", "Use your submitted review",
            "Use the submitted review", "Send my confirmed yes", "Ship my approved change",
            "Merge the approved PR--closed today", "Merge the approved PR-closed", "Keep the merged PR-live",
            "Keep the released version-runs-fine", "Keep the already shut PR", "Close the already paid invoice",
            "Send thanks for the approval", "Send Miguel thanks for the approval", "Send thanks for approval",
            "Ask the reason for the approval", "Ask the reason for approval", "Get the approval",
            "Ask pending for approval", "Ask open for approval", "Ask left for approval", "Ask Pending for approval",
            "Send pending for approval", "Ask lies ready for approval", "Ask hit GitHub for approval",
            "Ask went for approval", "Ask Went for approval", "No ask for approval", "No wait for the approved fix",
            "Merge the approved PR yesterday", "Merge the approved yesterday", "Closing the merged PR",
            "We keep the released version", "Keep the merged live", "Use the submitted approval",
            "Ask stuck for approval", "Revert the merged reverted",
        )
        for option in (*reports, *mixed):
            with self.subTest(option=option):
                self.assertIn("already done", hub.need_says_done(option, about=(title,)) or "passed")
                self.assertIn("already done", hub.need_says_done("Not now", option, about=(title,)) or "passed")
        for option in reports:
            with self.subTest(raised=option):
                with self.assertRaises(hub.ToolError) as e:
                    self.raise_item(title=title, options=[option, "Not now"])
                self.assertIn("already done", str(e.exception))
        self.assertEqual(self.count("needs"), 0)


class Repeats(NeedsCase):
    """Plan A-604, section 2: "keep one current version per decision". A card raised again with no new decision (the
    same asker, job, questions, words and choices) folds into the open one, which keeps its time, Later and talk."""

    def test_a_second_card_of_one_job_folds_only_with_the_same_also(self):
        """Hugo 5 of the third reads: the manager's also is kept in the card's scope. The exact retry of a second card
        of one job (the same also) folds into it and keeps its Later; the same words without that also, or with
        another, are no repeat of it."""
        with mock.patch.object(hub, "need_ask", lambda agent, ref: f"req-{ref}" if ref else None):
            self.raise_item(title="Which colour?", options=["Blue", "Green"], ask="T-1")                 # N-1
            second = dict(title="Which font?", options=["Serif", "Sans"], ask="T-1")
            self.raise_item(also="Separate billing choice", **second)                                   # N-2
            until = hub.now() + 3600
            hub.q("UPDATE needs SET later_until=? WHERE id=2", (until,))
            self.assertIn("N-2", self.raise_item(also=" Separate billing choice ", **second))
            self.assertEqual(self.count("needs"), 2)
            self.assertAlmostEqual(self.row(2)["later_until"], until, places=2)
            with self.assertRaises(hub.ToolError) as e:         # no also: the job's open cards, and no fold
                self.raise_item(**second)
            self.assertNotIn("Not raised again", str(e.exception))
            self.raise_item(also="Another choice of the fonts", **second)                               # N-3
            self.assertEqual(self.count("needs"), 3)
            hub.q("UPDATE needs SET fold_scope=? WHERE id=3", (json.dumps(
                {"access": None, "level": None, "reason": "person"}, sort_keys=True),))   # a scope of an older form
            self.raise_item(also="Another choice of the fonts", **second)
            self.assertEqual(self.count("needs"), 4)

    def test_a_marked_question_is_refused_before_a_fold(self):
        """Hugo 4 of the third reads: the card of a marked question (B5's way up) comes only from its answer session.
        The same words and question again from another session get that refusal, and not the open card's number."""
        task = hub.ins("INSERT INTO tasks(title, owner, requester, state, created) VALUES(?,?,?,?,?)",
                       ("Fix the card", "dev", "manager", "input-required", hub.now()))
        qid = hub.ins("INSERT INTO questions(task, asker, requester, text, asked, answer_task) VALUES(?,?,?,?,?,0)",
                      (task, "dev", "manager", "Which name?", hub.now()))
        card = dict(question_id=f"Q-{qid}", options=["Yes", "No"])
        hub.CALL.answer_raise = qid
        try:
            self.raise_item(**card)
        finally:
            hub.CALL.answer_raise = None
        self.assertEqual(self.count("needs"), 1)
        with self.assertRaises(hub.ToolError) as e:
            self.raise_item(**card)
        self.assertEqual(str(e.exception), hub.ANSWER_OTHER.format(qid=qid, task="the hub"))
        self.assertEqual(self.count("needs"), 1)

    def test_the_same_card_again_is_no_second_card(self):
        self.raise_item(options=["Yes", "No"], recommended="Yes")
        said = self.raise_item(options=[" Yes", "No "], recommended="Yes ")
        self.assertIn("N-1", said)
        self.assertEqual(self.count("needs"), 1)
        self.assertIsNone(self.row(1)["answer"])

    def test_a_replace_with_the_same_words_keeps_the_open_card_and_its_later(self):
        self.raise_item(options=["Yes", "No"])
        until = hub.now() + 3600
        hub.q("UPDATE needs SET later_until=? WHERE id=1", (until,))
        said = self.raise_item(options=["Yes", "No"], replaces="N-1")
        self.assertIn("N-1", said)
        self.assertEqual(self.count("needs"), 1)
        row = self.row(1)
        self.assertIsNone(row["answer"])
        self.assertIsNone(row["replaced_by"])
        self.assertAlmostEqual(row["later_until"], until, places=2)

    def test_a_replace_that_only_changes_case_is_a_new_decision(self):
        """Hugo's read of 21 December 2026: "Use Acme" and "Use ACME" are two decisions, so a replace that changes
        only the case of an option, the title or the recommendation is a real replace."""
        self.raise_item(options=["Use Acme", "Use Zeta"], recommended="Use Acme")
        self.raise_item(options=["Use ACME", "Use Zeta"], recommended="Use ACME", replaces="N-1")
        self.assertEqual((self.count("needs"), self.row(1)["replaced_by"]), (2, 2))
        self.raise_item(title="WHICH NAME?", options=["Use ACME", "Use Zeta"], recommended="Use ACME", replaces="N-2")
        self.assertEqual((self.count("needs"), self.row(2)["replaced_by"]), (3, 3))

    def test_a_raise_that_only_changes_case_is_a_second_card(self):
        """The same with no replace: lowercasing hides no new decision, on an option, the title, the why or the
        recommendation in free words, and words that differ only by the spaces around them still fold. A recommended
        option in another case is that option in its own words (need_recommended), so it is the same decision."""
        self.raise_item(options=["Use Acme", "Use Zeta"], recommended="Use Acme")
        for n, extra in enumerate(({"options": ["Use ACME", "Use Zeta"]}, {"title": "WHICH NAME?"},
                                   {"why": "THE OWNER NAMES IT"}), 2):
            with self.subTest(extra=extra):
                said = self.raise_item(**{"options": ["Use Acme", "Use Zeta"], "recommended": "Use Acme", **extra})
                self.assertIn(f"N-{n}", said)
                self.assertEqual(self.count("needs"), n)
        self.assertIn("N-1", self.raise_item(options=[" Use Acme", "Use Zeta "], recommended=" Use Acme"))
        self.assertIn("N-1", self.raise_item(options=["Use Acme", "Use Zeta"], recommended="use acme"))
        self.assertEqual(self.count("needs"), 4)
        self.raise_item(title="What do we call it?", recommended="Use Acme")      # free words: the case is the words
        self.assertIn("N-6", self.raise_item(title="What do we call it?", recommended="use acme"))
        self.assertIn("N-5", self.raise_item(title="What do we call it?", recommended=" Use Acme "))
        self.assertEqual(self.count("needs"), 6)

    def test_a_destination_or_a_reference_that_differs_only_in_case_is_a_second_card_both_ways(self):
        """The steer of 21 December 2026: "Use example.org/Project-A" and "Use example.org/project-a" can be two
        destinations, and a customer's reference two customers. Each way round, the second raise is its own card, and
        the exact retry of either one folds into it and keeps its Later."""
        for n, (first, second) in enumerate((("Use example.org/Project-A", "Use example.org/project-a"),
                                             ("Use example.org/project-a", "Use example.org/Project-A"),
                                             ("Answer customer AB-12x", "Answer customer ab-12X"),
                                             ("Answer customer ab-12X", "Answer customer AB-12x"))):
            with self.subTest(first=first, second=second):
                hub.q("DELETE FROM needs")
                said = [self.raise_item(title=f"Which way {n}?", options=[x, "Not now"], recommended=x)
                        for x in (first, second)]
                self.assertEqual(self.count("needs"), 2, said)
                ids = [r["id"] for r in hub.q("SELECT id FROM needs ORDER BY id")]
                until = hub.now() + 3600
                hub.q("UPDATE needs SET later_until=? WHERE id=?", (until, ids[0]))
                for nid, x in zip(ids, (first, second)):
                    self.assertIn(f"N-{nid}", self.raise_item(title=f"Which way {n}?", options=[x, "Not now"],
                                                              recommended=x))
                self.assertEqual(self.count("needs"), 2)
                self.assertAlmostEqual(self.row(ids[0])["later_until"], until, places=2)

    def test_the_ask_is_compared_as_the_card_would_get_it_both_ways(self):
        """Hugo's read: a raise with no ask is no wildcard. A card of the owner's work (an ask) and the same words of
        work that no owner's message asked for are two cards, either way round; the same ask again folds, and so does a
        replace with no ask, which inherits the replaced card's ask."""
        with mock.patch.object(hub, "need_ask", lambda agent, ref: f"req-{ref}" if ref else None):
            self.raise_item(options=["Yes", "No"])                                  # N-1: no ask
            self.raise_item(options=["Yes", "No"], ask="T-1")                       # an ask: another card, N-2
            self.raise_item(title="Which day?", options=["Monday", "Friday"], ask="T-2")    # N-3
            self.raise_item(title="Which day?", options=["Monday", "Friday"])       # no ask is no wildcard: N-4
            self.assertEqual([self.row(n)["ask"] for n in (1, 2, 3, 4)], [None, "req-T-1", "req-T-2", None])
            self.assertIn("N-2", self.raise_item(options=["Yes", "No"], ask="T-1"))       # the same ask: a repeat
            self.assertIn("N-2", self.raise_item(options=["Yes", "No"], replaces="N-2"))  # it inherits N-2's ask
            self.assertIn("N-4", self.raise_item(title="Which day?", options=["Monday", "Friday"]))
            self.assertEqual(self.count("needs"), 4)
            self.assertEqual([self.row(n)["answer"] for n in (1, 2, 3, 4)], [None] * 4)

    def test_a_new_decision_is_a_new_card(self):
        self.raise_item(options=["Yes", "No"])
        for n, extra in enumerate(({"options": ["Yes", "No", "Later"]}, {"options": ["Yes", "No"], "why": "Other"},
                                   {"options": ["Yes", "No"], "details": "One more fact"},
                                   {"options": ["Yes", "No"], "recommended": "No"}), 2):
            with self.subTest(extra=extra):
                self.raise_item(**extra)
                self.assertEqual(self.count("needs"), n)


    def test_a_repeat_or_a_notice_adds_no_count_and_no_push_and_a_new_decision_does(self):
        """The owner's ask of 21 December 2026, by Felix: a folded or replaced repeat and a status notice add nothing
        to the phone's count (owner_count) and send no push; a real decision still counts and pushes."""
        t0 = hub.now()
        with mock.patch.dict(hub.TEAM, {"owner_devices": {"phone-1": {"label": "Phone", "address": "100.64.0.9"}}}):
            hub.q("INSERT INTO owner_device_push(device, token, environment, seal, updated) "
                  "VALUES('phone-1', ?, 'production', ?, ?)", ("a" * 64, base64.b64encode(SEAL_KEY).decode(), t0))

            def pings():
                return hub.q1("SELECT COUNT(*) n FROM pings WHERE kind IN ('needs','talk')")["n"]
            self.raise_item(options=["Merge it", "Not now"], recommended="Merge it")
            self.assertEqual((hub.owner_count(), pings()), (1, 1))
            self.raise_item(options=["Merge it", "Not now"], recommended="Merge it")
            self.raise_item(options=["Merge it", "Not now"], recommended="Merge it", replaces="N-1")
            with self.assertRaises(hub.ToolError):      # a status, which is no decision
                self.raise_item(title="Build finished", why="FYI: the Mac build is done.")
            with self.assertRaises(hub.ToolError):      # N-602 and N-606's shape: a press that claims GitHub's review
                self.raise_item(options=["Approved on GitHub", "Not yet"], recommended="Approved on GitHub")
            self.assertEqual((hub.owner_count(), pings()), (1, 1))
            self.raise_item(title="Which day?", options=["Monday", "Friday"])     # a real decision of its own
            self.assertEqual((hub.owner_count(), pings()), (2, 2))
