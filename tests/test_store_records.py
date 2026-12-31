"""Closed gaps of the record of a key in a cluster's store: who keeps a
record when an agent leaves, the letters of a repository's name, a null field, and the repeat of an open that was taken
back. In-process hub and temporary Git repositories. All names, ids and keys are made up."""
import copy
import json
import unittest
import uuid
from unittest.mock import patch

import hub
import test_server_access


def load_tests(_loader, _tests, _pattern):
    return unittest.TestSuite(StoreRecords(n) for n in StoreRecords.__dict__ if n.startswith("test_"))


class StoreRecords(test_server_access.StoreKeys):
    def made(self, **store):
        """A made record of the fixture's agent: its Needs-you item."""
        need = self.ask(**store)
        self.assertEqual(self.step(need, "open", open_id=self.OPEN)[0], 200)
        self.assertEqual(self.make(need)[0], 200)
        return need

    def test_an_agent_that_leaves_by_a_hand_edit_leaves_no_record_to_its_name(self):
        """A team.json without the agent, applied by a reload, and a later one that has the name again: the new agent
        finds no record of the owner's for the earlier one. An agent that stays keeps its record."""
        self.assertEqual(hub.AGENT_REMOVAL[("store_keys", "agent")], "team")
        self.gitops()
        need = self.made()
        self.assertEqual(len(self.listed()), 1)
        team = copy.deepcopy(hub.TEAM)
        hub.apply_team(copy.deepcopy(team))
        self.assertIsNotNone(self.row(need))
        left = copy.deepcopy(team)
        del left["agents"]["vps"]
        left["door"]["gitops"]["acme/gitops"]["agents"] = []
        hub.apply_team(left)
        self.assertIsNone(self.row(need))
        hub.apply_team(team)
        self.assertEqual(self.listed(), [])

    def test_a_start_forgets_the_records_of_names_that_the_team_lacks(self):
        """An older hub knows no store_keys: an agent that it renamed or deleted leaves its row, whose place then read
        taken for good. A file with no map of agents forgets nothing, and stops no start."""
        need = self.made()
        for broken in ({}, None, ["vps"]):
            with patch.dict(hub.TEAM, {"agents": broken}):
                hub.settle_store_keys()
            self.assertIsNotNone(self.row(need), broken)
        hub.settle_store_keys()
        self.assertIsNotNone(self.row(need))
        with hub.LOCK, hub.transaction():       # what the older hub left: the row under a name of before
            hub.DB.execute("UPDATE store_keys SET agent='gone' WHERE need=?", (need,))
        again = self.ask()
        self.assertEqual(self.step(again, "open", open_id=self.OPEN)[0], 200)
        self.refused("taken", self.make(again))
        hub.settle_store_keys()
        self.assertIsNone(self.row(need))
        self.assertEqual(self.make(again)[0], 200)

    def test_a_repository_is_one_in_any_letter_case(self):
        """GitHub reads Acme/GitOps as acme/gitops. The row takes the spelling of the door's target, which the door
        compares letter by letter, and one place in a store has one record in any spelling."""
        self.gitops()
        need = self.ask(repo="Acme/GitOps")
        self.assertEqual(self.step(need, "open", open_id=self.OPEN)[0], 200)
        self.assertEqual(self.row(need)["repo"], "acme/gitops")
        self.assertEqual(self.make(need)[0], 200)
        self.assertEqual([r["repo"] for r in self.listed()], ["acme/gitops"])
        with patch.dict(hub.TEAM["door"], {"gitops": {}}):      # no target now: the request's own spelling
            other = self.ask(repo="ACME/gitops")
            self.assertEqual(self.step(other, "open", open_id=self.OPEN)[0], 200)
        self.assertEqual(self.row(other)["repo"], "ACME/gitops")
        elsewhere = "11111111-2222-4333-8444-666666666666"
        self.refused("taken", self.make(other, self.said(other, repo="ACME/gitops", remote=elsewhere),
                                        remote=elsewhere))

    def test_a_target_written_in_another_letter_case_keeps_its_records(self):
        """The owner's record of a Save stays in the list for the Mac, in the spelling that was signed, and counts
        toward the most records of that repository."""
        self.gitops()
        self.made()
        target = hub.TEAM["door"]["gitops"]["acme/gitops"]
        with patch.dict(hub.TEAM["door"], {"gitops": {"Acme/GitOps": target}}):
            self.assertEqual([r["repo"] for r in self.listed()], ["acme/gitops"])
            place = {"name": "stripe-key-d4e5f6", "repo": "Acme/GitOps"}
            other, elsewhere = self.ask(**place), "11111111-2222-4333-8444-666666666666"
            self.assertEqual(self.step(other, "open", open_id=self.OPEN)[0], 200)
            made = dict(statement=self.said(other, remote=elsewhere, **place), secret=self.SPARE, remote=elsewhere)
            with patch.object(hub, "STORE_KEYS_TARGET", 1):
                self.refused("full", self.make(other, **made))
            self.assertEqual(self.make(other, **made)[0], 200)
            self.assertEqual(sorted(r["repo"] for r in self.listed()), ["Acme/GitOps", "acme/gitops"])
        with patch.dict(hub.TEAM["door"], {"gitops": {"Acme/GitOps": dict(target, agents=[])}}):
            self.assertEqual(self.listed(), [])

    def test_a_null_is_a_field_that_was_given(self):
        need = self.made()
        before = self.row(need)
        for body in ({"statement": None}, {"signature": None}, {"statement": None, "signature": None},
                     {"statement": self.said(need), "signature": None}, {"statement": None, "signature": "c2ln"}):
            with self.subTest(body=body):
                self.assertEqual(self.step(need, "updated", **body)[0], 400)
        self.assertEqual(self.row(need), before)
        self.assertEqual(self.step(need, "updated")[0], 200)

    def test_the_repeat_of_an_open_that_was_taken_back_is_no_first(self):
        """The receipt of an open says first for good. After its none there is no row, so the repeat is refused; a new
        command opens again; and the repeat of an open whose row stands gets its receipt's answer, also once made."""
        need, rid = self.ask(), str(uuid.uuid4())
        for _ in range(2):
            self.assertEqual(self.step(need, "open", open_id=self.OPEN, request_id=rid),
                             (200, {"need": need, "state": "first", "project": self.STORE["project"]}))
        self.assertEqual(self.step(need, "none", open_id=self.OPEN)[1]["deleted"], True)
        self.refused("not_open", self.step(need, "open", open_id=self.OPEN, request_id=rid))
        self.refused("not_open", self.step(need, "open", open_id=self.OPEN, request_id=rid.upper()))
        self.assertIsNone(self.row(need))
        new, second = "aaaaaaaa-0000-4000-8000-000000000002", str(uuid.uuid4())
        self.assertEqual(self.step(need, "open", open_id=new, request_id=second)[1]["state"], "first")
        self.refused("not_open", self.step(need, "open", open_id=self.OPEN, request_id=rid))
        self.assertEqual(self.make(need)[0], 200)
        self.assertEqual(self.step(need, "open", open_id=new, request_id=second)[1]["state"], "first")
        self.assertEqual(self.step(need, "open", open_id=new)[1]["state"], "made")

    def test_a_none_after_its_card_went_deletes_the_row(self):
        """The task ended while the Save was at work, and its card went with it: the Mac's none still takes the open
        back, and does not fail at each try."""
        need = self.ask()
        self.assertEqual(self.step(need, "open", open_id=self.OPEN)[1]["state"], "first")
        hub.q("DELETE FROM needs WHERE id=?", (need,))
        for deleted in (True, False):       # and a second one finds nothing
            self.assertEqual(self.step(need, "none", open_id=self.OPEN), (200, {"need": need, "deleted": deleted}))
        self.assertIsNone(self.row(need))

    def test_a_none_that_lands_beside_the_repeat_of_an_open_leaves_it_no_first(self):
        """Two calls of one open: the second one's body is read while the row stands, and the none of a third lands
        before its receipt is read. It gets no first, for there is no row that the step made would find."""
        need, rid, real, raced = self.ask(), str(uuid.uuid4()), hub.command_run, []
        self.assertEqual(self.step(need, "open", open_id=self.OPEN, request_id=rid)[1]["state"], "first")

        def between(route, request_id, *a, **k):
            if request_id == rid and not raced:
                raced.append(self.step(need, "none", open_id=self.OPEN))
            return real(route, request_id, *a, **k)
        with patch.object(hub, "command_run", between):
            got = self.step(need, "open", open_id=self.OPEN, request_id=rid)
        self.assertEqual(raced, [(200, {"need": need, "deleted": True})])
        self.refused("not_open", got)
        # another command under the same request_id is told that, whatever became of the row
        status, answer = self.step(self.ask(), "open", open_id=self.OPEN, request_id=rid)
        self.assertEqual((status, answer.get("store_key")), (409, None), answer)

    def test_one_reference_of_the_list_is_the_key_of_one_record(self):
        """Two records of one reference: a new value would reach the store's item of one of them only."""
        self.made()
        name, remote = "stripe-key-d4e5f6", "11111111-2222-4333-8444-666666666666"
        other = self.ask(name=name)
        self.assertEqual(self.step(other, "open", open_id=self.OPEN)[0], 200)
        self.refused("taken", self.make(other, self.said(other, name=name, remote=remote), remote=remote))
        self.assertEqual(self.row(other)["state"], "creating")

    def test_a_name_that_the_list_would_refuse_opens_no_save(self):
        """The Mac writes the store before the list: a second key of one variable name would be in the store, and the
        list then takes no entry for it."""
        first, second = self.ask(), self.ask(name="stripe-key-d4e5f6")
        env = hub.need_secret(hub.q1("SELECT * FROM needs WHERE id=?", (first,)))["env"]
        hub.q("UPDATE needs SET secret=json_set(secret, '$.env', ?) WHERE id=?", (env, second))
        self.assertEqual(self.step(first, "open", open_id=self.OPEN)[1]["state"], "first")
        got = self.step(second, "open", open_id=self.OPEN)      # the other Save is at work
        self.refused("taken", got)
        self.assertNotIn(f"N-{first}", got[1]["error"])
        self.assertIsNone(self.row(second))
        self.assertEqual(self.step(first, "none", open_id=self.OPEN)[1]["deleted"], True)
        self.assertEqual(self.step(second, "open", open_id=self.OPEN)[1]["state"], "first")
        # a Save that stopped halfway holds its name only while its request is open
        self.refused("taken", self.step(first, "open", open_id=self.OPEN))
        hub.q("UPDATE needs SET answer='Not given.', answered=? WHERE id=?", (hub.now(), second))
        self.assertEqual(self.step(first, "open", open_id=self.OPEN)[1]["state"], "first")
        # and a name that the list has already
        listed = self.ask(name="stripe-key-e5f6g7")
        hub.q("UPDATE needs SET secret=json_set(secret, '$.env', 'STRIPE_SECRET_KEY') WHERE id=?", (listed,))
        self.refused("taken", self.step(listed, "open", open_id=self.OPEN))


if __name__ == "__main__":
    unittest.main()
