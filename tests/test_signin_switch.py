"""A Claude account is switched while its sessions work (helper feature signin_switch, fleet.Switch): the old account stays
until the new one is in.

The machine, the hub and the stand-ins for Claude Code and Claude's servers are those of test_signin_renew.py, whose
words hold here too: these tests stop and end processes, and only their own.
"""
import contextlib
import json
import os
import threading
import time
import unittest
import urllib.parse
from unittest.mock import Mock, patch

import fleet
import lifecycle
from leftovers import scratch_home
from test_signin_renew import CODE, ENDS, GOOD, MARK, OTHER_ORG, PAT, SAM, Machine, NothingElse, Stopped, own_classes

KIM = {"email": "kim@example.com", "org": OTHER_ORG}
LATER = ENDS + 86400


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet or ~/.claude (leftovers.scratch_home)


class NothingElseHere(NothingElse):
    """The same guard, first in this file too."""


def pastes(links):
    """The owner approves and pastes what Claude's page shows. Its second part is not in the short link."""
    return {"code": f"{GOOD}#{MARK}state"}


class Switching(Machine):
    """The same machine; the owner approves SAM's account in place of PAT's."""

    def setUp(self):
        super().setUp()
        again = patch.object(fleet.Switch, "AGAIN", 0.1)
        again.start()
        self.addCleanup(again.stop)
        self.sam()
        self.hub.owner = pastes

    def sam(self, **plan):
        self.plan(**dict({"codes": {GOOD: dict(SAM, ends=LATER)}}, **plan))

    def again(self, **plan):
        super().again()
        self.sam(**plan)
        self.said.clear()
        self.hub.owner = pastes

    def switch(self, helper=None, **more):
        """One switch, from the hub's event on. Its last report."""
        self.hub.state, self.hub.says = "starting", {}
        helper = helper or self.helper
        extra = dict({"login": 7, "runtime": "claude", "replace": False, "another": True, "switch": True,
                      "unit": "example", "expect": {"email": PAT["email"]}}, **more)
        self.assertTrue(helper.begin_signin(7))
        helper.signin_thread(extra)
        self.assertEqual((helper.logins, helper.outside), (set(), 0))
        return self.hub.posts[-1] if self.hub.posts else None

    def after_the_save(self, change):
        """Do `change` between the end of Claude Code's sign-in and the first reading after it."""
        real = fleet.Switch.saved

        def saved(switch):
            code = real(switch)
            return change(code)
        return patch.object(fleet.Switch, "saved", saved)

    def between_the_looks(self, change):
        """Do `change` once, after the first look at the new account and before the second one."""
        real, left = fleet.Switch.account, [change]

        def account(switch):
            now = real(switch)
            if left:
                left.pop()()
            return now
        return patch.object(fleet.Switch, "account", account)

    def waits_for_pat(self):
        """A session that waits for PAT's account, because a renewal was approved with SAM's. Its process."""
        pid = self.work("T-1")
        self.held(SAM, ENDS)
        self.sam(codes={GOOD: dict(KIM, ends=LATER)})
        return pid

    def held(self, wrong, ends):
        """The hold after a renewal for PAT that was approved with `wrong`, whose sign-in comes behind the pause."""
        fleet.hold_change(begin=True, login=6, agent="studio", expect=PAT, ends_before=ENDS, since=int(time.time()),
                          found=wrong)
        self.until(lambda: not any(fleet.hold_round()))
        self.store(wrong, ends)

    def signed_out(self):
        """Every use of Claude Code beside its sign-in, its status and the sessions: a sign-out would be one."""
        return [row["words"] for row in self.log("other")]

    def ended(self, **pids):
        """End the sessions {window: its process}: each is the process that began, and got the answer of each request
        once and in its order. The accounts that they asked with, each run of one account once."""
        with open(self.at("stand-in", "end-work"), "w"):
            pass
        accounts = {}
        for window, pid in pids.items():
            name = window.replace("_", "-")
            rows = lambda what: [row for row in self.log(what) if row["session"] == name]
            self.until(lambda: rows("result"))
            self.assertEqual([[row["pid"] for row in rows(what)] for what in ("begins", "result")], [[pid], [pid]], name)
            numbers = [row["n"] for row in rows("answer")]
            self.assertEqual(numbers, list(range(1, len(numbers) + 1)), name)
            self.assertEqual([n for _, n, _ in self.sent(name)], numbers, name)
            used = [email for _, _, email in self.sent(name)]
            accounts[window] = [email for at, email in enumerate(used) if at == 0 or used[at - 1] != email]
        return accounts

    def old_stays(self, body, **pids):
        """It ended without the new account: the machine and its sessions are where they were."""
        self.assertEqual((body["state"], body["signed_in"]), ("failed", True), body)
        self.assertEqual({"reason", "held", "account"} & set(body), set())      # words of a renewal, which the hub refuses
        self.assertTrue(body["detail"])
        self.same_as_before(**pids)

    def same_as_before(self, **pids):
        self.assertEqual(self.stored(), (*PAT.values(), ENDS))
        self.assertEqual((self.signed_out(), self.order.count("restart")), ([], 0))
        self.nothing_open()
        self.nothing_paused()
        for window in pids:
            self.assertTrue(self.goes_on(window.replace("_", "-")))
        self.assertEqual(self.ended(**pids), {window: [PAT["email"]] for window in pids})


class NewAccount(Switching):
    def test_the_sessions_work_on_with_the_new_account_in_the_same_process(self):
        """Nobody is signed out, no session ends or asks anything during the save, and each goes on in its process."""
        pids = {f"T_{n}": self.work(f"T-{n}", kind) for n, kind in enumerate(("stream", "slow", "refresh", "tool"), 1)}
        seen = {}
        self.hub.at_post = lambda body: seen.update({body.get("phase") or body["state"]: self.stored()})
        body = self.switch()
        self.assertEqual(self.stored(), (*SAM.values(), LATER))
        self.assertEqual(body, {"state": "done", "detail": "Claude Code is signed in on this machine.",
                                "account": {"email": SAM["email"], "verified": True}})
        self.assertEqual(self.order, ["needs_owner", "signing_in/saving", "restart", "status", "done"])
        self.assertEqual(seen["saving"][0], PAT["email"])           # the old account up to the approval itself
        self.assertEqual(self.signed_out(), [])
        self.assertEqual([row["words"] for row in self.log("login")], [["auth", "login", "--claudeai"]])
        saved = self.log("saved")[-1]["at"]
        named = next(row["at"] for row in self.log("status") if row["at"] > saved and row["email"] == SAM["email"])
        self.assertEqual([asked for asked in self.claude.asked if saved - 0.05 < asked[0] < named], [])
        self.nothing_open()
        self.nothing_paused()
        for window in pids:
            self.assertTrue(self.goes_on(window.replace("_", "-")))
        self.assertEqual(self.ended(**pids), {window: [PAT["email"], SAM["email"]] for window in pids})

    def test_the_short_link_of_the_window_goes_to_the_owner(self):
        """Without an organization Claude Code shows no state and no place that it returns to. Only this link goes to the
        hub: each version of the owner's apps can open it and take the code."""
        self.switch()
        self.assertEqual(self.hub.posts[0], {
            "state": "needs_owner", "url": "https://claude.ai/oauth/authorize?z-MARKEDchallenge", "shows_code": None,
            "wants_code": True, "return_url": None})

    def test_an_account_of_another_organization_and_the_same_one_again(self):
        for who, ends in ((KIM, LATER), (PAT, LATER), (PAT, ENDS)):
            with self.subTest(who=who["email"], ends=ends):
                self.again(codes={GOOD: dict(who, ends=ends)})
                pid = self.work("T-1")
                body = self.switch()
                self.assertEqual((body["state"], body["account"]["email"]), ("done", who["email"]))
                self.assertEqual(self.stored(), (*who.values(), ends))
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))
                self.assertEqual(self.ended(T_1=pid)["T_1"][-1], who["email"])

    def test_an_account_that_claude_code_does_not_name_is_said_so(self):
        """Its exit code says that the sign-in is saved: the sessions go on, and the hub hears no account. A refused code is
        no switch here either."""
        for codes, state in (({GOOD: dict(SAM, ends=LATER)}, "done"), ({}, "failed")):
            with self.subTest(state):
                self.again(codes=codes, nameless=99)
                pid = self.work("T-1")
                body = self.switch()
                self.assertEqual((body["state"], body.get("account")),
                                 (state, {"email": None, "verified": False} if state == "done" else None))
                self.assertEqual("did not say with which account" in body["detail"], state == "done")
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))
                self.ended(T_1=pid)

    def test_sessions_that_wait_for_another_account_go_on_with_the_new_one(self):
        """After a renewal with a wrong account they wait for PAT's; the owner's switch to KIM's ends that wait."""
        pid = self.work("T-1")
        self.held(SAM, LATER)
        self.sam(codes={"other": dict(KIM, ends=LATER)})
        self.assertEqual(self.switch()["state"], "failed")              # a refused code: they wait on
        self.assertTrue(self.still(pid))
        self.assertEqual(fleet.held_sign_in()["expect"], PAT)
        self.sam(codes={GOOD: dict(KIM, ends=LATER)})
        self.assertEqual(self.switch()["state"], "done")
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.assertNotIn(SAM["email"], self.ended(T_1=pid)["T_1"])


class OldAccount(Switching):
    def test_a_switch_without_the_new_account_changes_nothing(self):
        """Refused by Claude, not saved, a code that is none, and no approval in time."""
        for name, plan, owner, words in (
                ("refused", {"codes": {}}, pastes, "did not take the approval"),
                ("not saved", {"save": "closed"}, pastes, "did not take the approval"),
                ("no code", {}, lambda _: {"code": "x"}, "did not take the code"),
                ("late", {}, None, "No code came back in"),
                ("no link", {"stops": True}, pastes, "stopped before it showed a link"),
                ("another link", {"link_more": "#x"}, pastes, "a form that Founderizer does not know")):
            with self.subTest(name):
                self.again(**plan)
                self.hub.owner = owner
                pids = {"T_1": self.work("T-1"), "T_2": self.work("T-2", "slow")}
                with patch.object(fleet.Switch, "left", lambda _: 1.5) if name == "late" else contextlib.nullcontext():
                    body = self.switch()
                self.assertIn(words, body["detail"])
                self.assertEqual(body["timed_out"], name == "late")
                self.old_stays(body, **pids)

    def test_a_cancel_wins_until_the_approval_is_used(self):
        """At the link, and also with the code on its way: the hub's no to `saving` comes before Claude Code gets it."""
        for name in ("link", "code"):
            with self.subTest(name):
                self.again()
                pid = self.work("T-1")
                if name == "link":
                    self.hub.owner = lambda _: {"stop": True, "why": "canceled"}
                else:
                    self.hub.at_post = lambda body: 409 if body.get("phase") == "saving" else None
                self.switch()
                self.assertEqual((self.order, self.log("saved", "not saved")), (["needs_owner", "status"], []))
                self.same_as_before(T_1=pid)

    def test_a_save_that_lost_both_accounts_is_told(self):
        """The one end with nobody signed in: the hub hears it, and the sessions wait for the next sign-in."""
        pid = self.work("T-1")
        self.sam(save="lost")
        body = self.switch()
        self.assertEqual((body["state"], body["signed_in"], self.stored()), ("failed", False, None))
        self.assertIn("could not save the new sign-in, and the old one is gone", body["detail"])
        self.assertTrue(self.still(pid))
        self.store(SAM, LATER)
        fleet.hold_look(self.helper)
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.assertEqual(self.ended(T_1=pid), {"T_1": [PAT["email"], SAM["email"]]})

    def test_an_old_account_that_came_back_is_no_switch(self):
        """A process that renewed it in the same second wrote it back."""
        def back(real=fleet.release_hold):
            real()
            self.store(PAT, ENDS)
        pid = self.work("T-1")
        with patch.object(fleet, "release_hold", back):
            body = self.switch()
        self.assertIn("came back", body["detail"])
        self.old_stays(body)
        self.assertEqual(self.ended(T_1=pid)["T_1"][-1], PAT["email"])

    def test_a_new_account_that_went_again_is_no_switch(self):
        """Signed out between the two looks, also where the sessions waited since a wrong approval."""
        for waited in (False, True):
            with self.subTest(waited=waited):
                self.again()
                pid = self.waits_for_pat() if waited else self.work("T-1")
                with self.between_the_looks(lambda: os.unlink(self.at(".claude", "store"))):
                    body = self.switch()
                self.assertEqual((body["state"], body["signed_in"], body.get("account")), ("failed", False, None))
                self.assertIn("could not save the new sign-in, and the old one is gone", body["detail"])
                self.assertEqual(self.order.count("restart"), 0)
                self.assertEqual(self.still(pid), waited)
                self.store(PAT, ENDS)
                fleet.hold_look(self.helper)
                self.assertTrue(self.goes_on("T-1"))
                self.ended(T_1=pid)

    def test_a_no_with_a_later_end_of_the_same_account_is_no_switch(self):
        """Claude Code did not save the approval, and the same account was signed in anew at the machine meanwhile."""
        pid = self.work("T-1")
        self.sam(codes={})
        with self.after_the_save(lambda code: self.store(PAT, LATER) or code):
            body = self.switch()
        self.assertEqual((body["state"], body["signed_in"]), ("failed", True))
        self.assertIn("did not take the approval", body["detail"])
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.assertEqual(self.ended(T_1=pid), {"T_1": [PAT["email"]]})

    def test_who_is_signed_in_must_be_known_first(self):
        with patch.object(fleet, "claude_account_now", return_value={"signed_in": None, "email": None, "org": None,
                                                                     "ends": None, "verified": False}):
            body = self.switch()
        self.assertEqual((body["state"], self.log("login")), ("failed", []))
        self.assertIn("did not say who is signed in", body["detail"])


class WhoIsNotSaid(Switching):
    """Claude Code says "signed in" and names no account, or cannot be asked: no session stays paused for that, and no end
    says more than was read."""

    def test_a_pause_that_failed_on_an_account_without_a_name(self):
        """The approval is not used after the pause: the old account is unchanged, so its sessions go on."""
        self.again(nameless=99)
        pid = self.work("T-1")
        with patch.object(fleet.Switch, "still_so", side_effect=[None, fleet.RenewalFailed("refused", "not used")]):
            self.assertEqual(self.switch()["state"], "failed")
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.ended(T_1=pid)

    def test_any_helper_ends_the_pause_on_an_account_without_a_name(self):
        self.again(nameless=99)
        pid = self.work("T-1")
        with patch.object(fleet.Switch, "prove", side_effect=Stopped), self.assertRaises(Stopped):
            self.switch()
        self.assertTrue(self.still(pid))
        fleet.hold_look(self.new_helper(agent="iris"))
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.ended(T_1=pid)

    def test_from_an_account_with_a_name_to_one_without(self):
        """It is saved, by the exit code. Also where the sessions waited for another account before (after a renewal with
        a wrong one): the owner chose this one."""
        for waited in (False, True):
            with self.subTest(waited=waited):
                self.again()
                pid = self.work("T-1")
                if waited:
                    self.held(KIM, ENDS)
                with self.after_the_save(lambda code: self.sam(nameless=99) or code), \
                        patch.object(fleet, "RENEW_UNREAD_MOST", 1):
                    body = self.switch()
                self.assertEqual(self.stored(), (*SAM.values(), LATER))
                self.nothing_paused()
                self.assertEqual((body["state"], body.get("account")), ("done", {"email": None, "verified": False}))
                self.assertTrue(self.goes_on("T-1"))
                self.ended(T_1=pid)

    def test_with_nothing_to_compare_no_end_says_that_nothing_changed(self):
        """The helper did not see how Claude Code's sign-in ended, and no reading names an email or an end. The sessions go
        on with the account that is there; the owner hears that nobody knows which one that is."""
        real = fleet.claude_account_now
        for name, plan in (("saved", {}), ("not saved", {"codes": {}})):
            with self.subTest(name):
                self.again(**plan)
                pid = self.work("T-1")
                with self.after_the_save(lambda code: None), \
                        patch.object(fleet, "claude_account_now",
                                     lambda: dict(real(), email=None, ends=None, verified=False)):
                    body = self.switch()
                self.assertEqual((body["state"], body["signed_in"]), ("failed", True))
                self.assertEqual(body["detail"], "Claude Code did not say who is signed in after the approval.")
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))
                self.ended(T_1=pid)

    def test_the_hub_hears_that_it_still_waits_for_a_reading(self):
        """A keychain can stay locked for a while. Without a word the hub ends the attempt after 15 minutes."""
        real, silent = fleet.claude_account_now, []

        def read():
            now = real()
            if silent and silent.pop():
                now = {"signed_in": None, "email": None, "org": None, "ends": None, "verified": False}
            return now
        pid = self.work("T-1")
        with self.after_the_save(lambda code: silent.extend([True] * 5) or code), \
                patch.multiple(fleet, claude_account_now=read, RENEW_TELL=0):
            body = self.switch()
        self.assertEqual((body["state"], body["account"]["email"]), ("done", SAM["email"]))
        self.assertGreater(self.order.count("signing_in/saving"), 2)
        self.assertEqual([more for more in self.hub.posts if more["state"] == "signing_in" and
                          more != {"state": "signing_in", "phase": "saving"}], [])      # the hub refuses other fields
        self.nothing_paused()
        self.ended(T_1=pid)

    def test_a_settings_file_that_cannot_be_read_safely_ends_in_a_word_to_the_owner(self):
        """~/.claude.json is a link: Claude Code is not asked then (_claude_json_env_keys). At the start nothing changed;
        after the save the sessions wait until it can be asked again."""
        linked = lambda: (self.write("settings.json", "{}"), os.symlink(self.at("settings.json"), self.at(".claude.json")))
        pid = self.work("T-1")
        linked()
        body = self.switch()
        os.unlink(self.at(".claude.json"))
        self.assertEqual((body["state"], body.get("signed_in"), self.log("login")), ("failed", None, []))
        self.assertIn(".claude.json", body["detail"])
        self.same_as_before(T_1=pid)
        self.again()
        pid = self.work("T-1")
        with self.after_the_save(lambda code: linked() and code):
            body = self.switch()
        self.assertEqual((body["state"], body.get("signed_in")), ("failed", None))
        self.assertIn(".claude.json", body["detail"])
        self.assertTrue(self.still(pid))
        os.unlink(self.at(".claude.json"))
        fleet.hold_look(self.helper)
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))
        self.assertEqual(self.ended(T_1=pid), {"T_1": [PAT["email"], SAM["email"]]})


class Restart(Switching):
    """The helper stops in the middle of a switch, as at each update of its machine, and the next one goes on."""

    def stopped(self, at_post=None, at_look=None):
        def once(hook):
            def stop(*args):
                if hook(*args):
                    self.hub.at_post = self.hub.at_look = None
                    raise Stopped()
            return stop
        self.hub.at_post, self.hub.at_look = at_post and once(at_post), at_look and once(at_look)
        with self.assertRaises(Stopped):
            self.switch()

    def goes_on_after(self):
        fleet.resume_renewals(self.new_helper())
        for thread in threading.enumerate():
            if thread.name == "runtime-login":
                thread.join(40)
        return self.hub.posts[-1]

    def test_before_the_approval_the_same_window_goes_on(self):
        pid = self.work("T-1")
        self.hub.owner = None
        self.stopped(at_look=lambda: self.hub.state == "needs_owner")
        self.assertEqual(self.stored(), (*PAT.values(), ENDS))
        self.assertTrue(self.goes_on("T-1"))
        self.hub.says = pastes(None)
        self.assertEqual(self.goes_on_after()["account"]["email"], SAM["email"])
        self.assertEqual(len(self.log("login")), 1)
        self.nothing_open()
        self.nothing_paused()
        self.assertEqual(self.ended(T_1=pid), {"T_1": [PAT["email"], SAM["email"]]})

    def test_after_the_approval_it_ends_with_what_was_saved(self):
        for name, plan, state in (("saved", {}, "done"), ("not saved", {"codes": {}}, "failed")):
            with self.subTest(name):
                self.again(**plan)
                pid = self.work("T-1")
                with patch.object(fleet.Switch, "prove", side_effect=Stopped), self.assertRaises(Stopped):
                    self.switch()
                self.assertTrue(self.still(pid))
                self.assertEqual(self.goes_on_after()["state"], state)
                self.assertEqual([row["what"] for row in self.log("login", "saved", "not saved")], ["login", name])
                self.nothing_open()
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))
                self.ended(T_1=pid)

    def test_any_helper_ends_the_pause_of_one_that_never_came_back(self):
        pid = self.work("T-1")
        with patch.object(fleet.Switch, "prove", side_effect=Stopped), self.assertRaises(Stopped):
            self.switch()
        self.assertTrue(self.still(pid))
        fleet.hold_look(self.new_helper(agent="iris"))
        self.nothing_paused()
        self.assertTrue(self.goes_on("T-1"))


class TheHelper(Switching):
    def test_which_sign_in_the_hub_s_event_starts(self):
        """Without `switch` (an older hub, Codex, an ordinary sign-in), and with nobody signed in, it is the one that was
        there before."""
        event = {"login": 7, "runtime": "claude", "another": True}
        ran = []
        with patch.object(fleet.Helper, "runtime_login", lambda *_: ran.append("ordinary")), \
                patch.object(fleet.Switch, "run", lambda *_: ran.append("switch")):
            for extra in (dict(event, replace=True), dict(event, runtime="codex", replace=True), dict(event, switch=True)):
                self.helper.begin_signin(7)
                self.helper.signin_thread(extra)
            os.unlink(self.at(".claude", "store"))
            for extra in (dict(event, switch=True), dict(event, switch=True, started=1)):
                self.helper.begin_signin(7)
                self.helper.signin_thread(extra)
        self.assertEqual(ran, ["ordinary", "ordinary", "switch", "ordinary", "switch"])
        self.assertIn("signin_switch", lifecycle.FEATURES)

    def test_the_manager_s_session_starts_again_only_between_two_turns(self):
        """In the middle of its work it goes on in its process, as the session of a task does. An agent on another runtime
        keeps its session: this account is not the one it works with."""
        for conf, background, between, restarts in (
                ({"role": "manager"}, False, True, 1), ({"role": "manager"}, False, False, 0),
                ({"role": "manager"}, True, True, 0), ({"role": "manager", "runtime": "codex"}, False, True, 0),
                ({"role": "worker"}, True, False, 1)):
            with self.subTest(**conf, background=background, between=between):
                helper = self.new_helper(**conf)
                helper.restart_after_login = Mock()
                helper.background_open, helper.between_turns = Mock(return_value=background), Mock(return_value=between)
                helper.chat_started = 5.0
                fleet.Switch(helper, {"login": 7}).start_again()
                self.assertEqual(helper.restart_after_login.call_count, restarts)
                if conf.get("runtime") != "codex" and not restarts:
                    self.assertIsNone(helper.chat_started)      # a chat whose starts kept ending may start again

    def test_no_line_reaches_the_manager_s_session_between_the_look_and_its_close(self):
        """The loop gives the session its lines from the window's own queue (dispatch_window). The look and the close wait
        in that queue: a line before them has begun its turn, and the session goes on; a line after them finds it gone."""
        for line, kept in ((True, True), (False, False)):
            with self.subTest(line=line):
                helper = self.new_helper(role="manager")
                helper.workers_running, state, order = True, {"idle": True}, []
                typing, typed = threading.Event(), threading.Event()
                helper.background_open = Mock(return_value=False)
                helper.between_turns = lambda _: state["idle"]
                helper.restart_after_login = lambda: order.append(("closed", state["idle"]))

                def tell():                         # a line on its way: its turn begins at its end
                    typing.set()
                    self.assertTrue(typed.wait(10))
                    state["idle"] = not line
                    order.append(("told", state["idle"]))
                helper.dispatch_window("manager", tell)
                self.assertTrue(typing.wait(10))
                fleet.Switch(helper, {"login": 7}).start_again()
                self.assertEqual(order, [])
                typed.set()
                self.until(lambda: not helper.window_busy("manager"))
                self.assertEqual(order, [("told", False)] if kept else [("told", True), ("closed", True)])

    def test_which_short_links_are_claude_code_s_own(self):
        link = "https://claude.ai/oauth/authorize?z-abc_DEF"
        self.assertEqual(fleet.renew_link(link, None, back=False), {"url": link, "state": None, "port": None})
        for url in (link.replace("https", "http"), link.replace("claude.ai", "claude.ai.example.com"),
                    link.replace("claude.ai", "a@claude.ai"), link.replace("authorize", "other"), link + "#x", "", None):
            with self.subTest(url=url):
                self.assertIsNone(fleet.renew_link(url, None, back=False))
        # a renewal is bound to its organization, which this form does not name
        self.assertIsNone(fleet.renew_link(link, PAT["org"], back=False))

    def test_the_code_is_in_no_file_and_in_no_line_of_the_log(self):
        """At each report and right after Claude Code got it (test_signin_renew_stops.NothingSteers has the same)."""
        found = []

        def look(*_):
            for folder, _, names in os.walk(self.tmp):
                for path in (os.path.join(folder, name) for name in names):
                    if folder == self.at("stand-in") or os.path.basename(path) == "stand_in.py" or os.path.islink(path):
                        continue
                    with contextlib.suppress(FileNotFoundError), open(path, "rb") as f:
                        if CODE.encode() in f.read():
                            found.append(path)
        for plan in ({}, {"codes": {}}):
            with self.subTest(**plan):
                self.again(**plan)
                self.hub.at_post, real, looked = look, fleet.Switch.give, []

                def give(one, *args, real=real, looked=looked):
                    real(one, *args)
                    look()
                    looked.append(one.record)
                with patch.object(fleet.Switch, "give", give):
                    self.switch()
                self.assertEqual((found, len(looked)), ([], 1))
                words = json.dumps([self.said, looked, self.hub.posts[1:]])
                self.assertNotIn(urllib.parse.quote(CODE), words)
                self.assertNotIn(MARK, words)


def load_tests(loader, _tests, _pattern):
    return own_classes(loader, globals(), NothingElseHere)


if __name__ == "__main__":
    unittest.main()
