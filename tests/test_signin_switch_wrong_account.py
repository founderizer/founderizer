"""A Claude account is switched while sessions wait for the right account, because an earlier approval was given with the
wrong one: that account gets no work.

The switch, the machine and the stand-ins are those of test_signin_switch.py and test_signin_renew.py, whose words hold
here too: these tests stop and end processes, and only their own.
"""
import itertools
import unittest
from unittest.mock import patch

import fleet
from leftovers import scratch_home
from test_signin_renew import ENDS, GOOD, PAT, SAM, NothingElse, Stopped, own_classes
from test_signin_switch import KIM, LATER, Switching


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet or ~/.claude (leftovers.scratch_home)


class NothingElseHere(NothingElse):
    """The same guard, first in this file too."""


class AfterAWrongApproval(Switching):
    """The sessions wait for PAT's account, and SAM's wrong one is there. Only a new account that stayed ends that wait: no
    work runs on SAM's."""

    def waits_on(self, pid, body):
        """The switch failed, and nothing changed for the session that waits."""
        self.assertEqual((body["state"], body["signed_in"]), ("failed", True), body)
        hold = fleet.held_sign_in()
        self.assertEqual((hold["expect"], bool(hold.get("chosen"))), (PAT, False))
        fleet.hold_look(self.new_helper(agent="iris"))          # and no other helper lets it go on
        self.assertTrue(self.still(pid))
        self.sam(codes={GOOD: dict(KIM, ends=LATER)})
        self.assertEqual(self.switch()["state"], "done")        # the next approval ends the wait
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.assertEqual(self.ended(T_1=pid), {"T_1": [PAT["email"], KIM["email"]]})

    def test_the_wrong_account_that_came_back_gets_no_work(self):
        """After the save, before or after the first look at the new account."""
        for name in ("before", "after"):
            with self.subTest(name):
                self.again()
                pid, back = self.waits_for_pat(), lambda: self.store(SAM, ENDS)
                with self.after_the_save(lambda code: back() or code) if name == "before" else \
                        self.between_the_looks(back):
                    body = self.switch()
                self.assertIn("came back", body["detail"])
                self.waits_on(pid, body)

    def test_a_helper_that_stops_between_the_two_looks_leaves_the_wait_as_it_was(self):
        """Started again, it looks twice again."""
        pid = self.waits_for_pat()

        def stop():
            raise Stopped
        with self.between_the_looks(stop), self.assertRaises(Stopped):
            self.switch()
        self.assertEqual(self.stored()[0], KIM["email"])
        self.store(SAM, ENDS)
        fleet.hold_look(self.new_helper(agent="iris"))
        self.assertTrue(self.still(pid))
        self.assertEqual(self.log("login")[1:], [])
        self.hub.state = "signing_in"
        helper = self.new_helper()
        self.assertTrue(helper.begin_signin(7))
        helper.signin_thread({"login": 7, "runtime": "claude", "another": True, "switch": True, "unit": "example",
                              "started": 1, "found": dict(SAM)})
        self.assertEqual(self.log("login")[1:], [])
        self.waits_on(pid, self.hub.posts[-1])

    def test_a_no_is_no_choice_of_the_account_that_is_there(self):
        """Claude Code did not save the approval. Meanwhile somebody signed in at the machine: with a later end of the
        wrong account, or with another one that nobody waits for."""
        for who in (SAM, dict(KIM, email="lee@example.com")):
            with self.subTest(who["email"]):
                self.again()
                pid = self.waits_for_pat()
                self.sam(codes={})
                with self.after_the_save(lambda code: self.store(who, LATER) or code):
                    body = self.switch()
                self.assertIn("did not take the approval", body["detail"])
                self.waits_on(pid, body)

    def test_nobody_goes_on_before_the_new_account_is_read_again(self):
        """The second look gets no answer at first; then the wrong account is back."""
        real, silent = fleet.claude_account_now, []

        def read():
            now = real()
            return {"signed_in": None, "email": None, "org": None, "ends": None, "verified": False} \
                if silent and silent.pop() else now
        pid = self.waits_for_pat()
        with self.between_the_looks(lambda: (silent.extend([True] * 4), self.store(SAM, ENDS))), \
                patch.object(fleet, "claude_account_now", read):
            body = self.switch()
        self.assertEqual(silent, [])
        self.assertIn("came back", body["detail"])
        self.waits_on(pid, body)

    def test_a_wrong_account_without_a_name_that_came_back_gets_no_work(self):
        """Claude Code gives the wrong account no name, no organization and no end, so nothing is there to compare. That
        the new one had a name says enough."""
        real, pid = fleet.claude_account_now, self.waits_for_pat()

        def read():
            now = real()
            return dict(now, email=None, org=None, ends=None, verified=False) if now["email"] == SAM["email"] else now
        with patch.object(fleet, "claude_account_now", read), self.between_the_looks(lambda: self.store(SAM, ENDS)):
            body = self.switch()
        self.assertIn("came back", body["detail"])
        self.waits_on(pid, body)

    def test_a_wrong_account_that_came_back_without_its_end_gets_no_work(self):
        """Claude Code names it and says no end, so nothing shows that the owner chose it again. The new one had no name
        at the first look, or the wrong one was back before that; its end is missing after the save, or always."""
        real = fleet.claude_account_now
        for back, always in itertools.product(("before", "after"), (False, True)):
            with self.subTest(back=back, always=always):
                self.again()
                pid, saved = self.waits_for_pat(), []
                self.sam(codes={GOOD: dict(KIM, org=SAM["org"], ends=LATER)})

                def read():
                    now = real()
                    if now["email"] == KIM["email"]:
                        saved.append(True)
                        return dict(now, email=None, verified=False)
                    return dict(now, ends=None) if saved or always else now

                def returned(code=None):
                    saved.append(True)
                    self.store(SAM, ENDS)
                    return code
                with patch.object(fleet, "claude_account_now", read), \
                        self.after_the_save(returned) if back == "before" else self.between_the_looks(returned):
                    body = self.switch()
                self.assertIn("came back", body["detail"])
                self.waits_on(pid, body)

    def test_a_wrong_account_that_came_back_gets_no_work_whatever_a_reading_leaves_out(self):
        """What Claude Code does not say at the start, at the first look and at the second one. The wrong account is back
        between the two looks, and what is left still tells it from the new one."""
        real, same, other = fleet.claude_account_now, SAM["org"], KIM["org"]
        for name, org, *missing in (
                ("no end at the start", same, ["ends"], ["email"], []),
                ("its old end, and no name", same, [], ["email"], ["email"]),
                ("two names", same, ["email"], [], ["ends"]),
                ("two names, and no end at the start", same, ["email", "ends"], [], []),
                ("two organizations", other, [], ["email"], ["email", "ends"])):
            with self.subTest(name):
                self.again()
                pid, look = self.waits_for_pat(), [0]
                self.sam(codes={GOOD: dict(KIM, org=org, ends=LATER)})

                def read():
                    now = dict(real(), **dict.fromkeys(missing[look[0]]))
                    return dict(now, verified=now["verified"] and bool(now["email"]))

                def back():
                    look[0] = 2
                    self.store(SAM, ENDS)
                with patch.object(fleet, "claude_account_now", read), self.between_the_looks(back), \
                        self.after_the_save(lambda code: look.__setitem__(0, 1) or code):
                    body = self.switch()
                self.assertIn("came back", body["detail"])
                self.waits_on(pid, body)

    def test_the_wrong_account_chosen_again_ends_the_wait_by_its_later_end(self):
        """The owner wants it after all: its later end says so, also when the first look finds no name."""
        real = fleet.claude_account_now
        for nameless in (False, True):
            with self.subTest(nameless=nameless):
                self.again()
                pid, looks = self.waits_for_pat(), []
                self.sam()

                def read():
                    now = real()
                    if nameless and now["ends"] == LATER and not looks:
                        return dict(now, email=None, verified=False)
                    return now
                with patch.object(fleet, "claude_account_now", read), self.between_the_looks(lambda: looks.append(True)):
                    body = self.switch()
                self.assertEqual((body["state"], body["account"]["email"]), ("done", SAM["email"]))
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))
                self.assertEqual(self.ended(T_1=pid), {"T_1": [PAT["email"], SAM["email"]]})

    def test_a_new_account_ends_the_wait_also_when_nobody_saw_the_exit_code(self):
        """The helper did not see how Claude Code's sign-in ended, which is no refusal. Another account is in at both
        looks."""
        pid = self.waits_for_pat()
        with self.after_the_save(lambda code: None):
            body = self.switch()
        self.assertEqual((body["state"], body["account"]["email"]), ("done", KIM["email"]))
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.assertEqual(self.ended(T_1=pid), {"T_1": [PAT["email"], KIM["email"]]})

    def test_a_lost_exit_code_with_the_wrong_account_still_there_ends_no_wait(self):
        """The same, but Claude Code saved nothing: the wrong account is there as before."""
        pid = self.waits_for_pat()
        self.sam(codes={})
        with self.after_the_save(lambda code: None):
            body = self.switch()
        self.assertIn("did not save", body["detail"])
        self.waits_on(pid, body)


def load_tests(loader, _tests, _pattern):
    return own_classes(loader, globals(), NothingElseHere)


if __name__ == "__main__":
    unittest.main()
