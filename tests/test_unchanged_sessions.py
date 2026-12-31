"""A usage report writes only the sessions that it changes.

Each helper reports its newest 500 sessions every 30 seconds, and nearly all of them are as they were in the report
before. The hub wrote each of them again (record_session_tokens), and then the window share of each session of the
account's week (window_shares), also where it stayed the same. Each of those writes marked the goal of its session as
changed in the journal of the owner's apps (state_changes): the same few goals again and again, until an app that read
its next changes got the whole state in their place. Now a row is written when one of its values changes, and a write of
only a share marks no goal, because no goal shows one.

In-process hub on its real HTTP routes, with a temporary database: no helper, no AI call.

    python3 -m unittest -v test_unchanged_sessions
"""
import json
import unittest

import hub
import usage
from test_costs import CLAUDE, SOURCE, Base, report, session


def load_tests(loader, _tests, _pattern):
    """Only this file's cases, not the inherited OwnerAPI ones."""
    return unittest.TestSuite(UnchangedSessions(n) for n in UnchangedSessions.__dict__ if n.startswith("test_"))


class UnchangedSessions(Base):
    """`hand` has a session in each of two goals, and one in none. A TEMP trigger counts each write of a row."""

    def setUp(self):
        super().setUp()
        self.goals = {}
        for name, sid in (("Photos", "photos"), ("Mail", "mail")):
            self.goals[sid] = str(hub.ins(
                "INSERT INTO goals(title,text,state,revision,limits,created,updated,request_id) "
                "VALUES(?,'Sort them all','active',1,'{}',?,?,?)", (name, self.t0, self.t0, name)))
            self.link(self.new_task("hand", goal_id=int(self.goals[sid])), sid)
        with hub.DB:
            hub.DB.execute("CREATE TEMP TABLE written(session_id TEXT)")
            for event in ("INSERT", "UPDATE"):
                hub.DB.execute(f"CREATE TEMP TRIGGER written_{event} AFTER {event} ON session_tokens "
                               f"BEGIN INSERT INTO written VALUES(NEW.session_id); END")

    def writes(self, call):
        """What one call wrote: the session of each write of a row, and the marks that it added to the apps' journal."""
        def last(table, column):
            return hub.DB.execute(f"SELECT COALESCE(MAX({column}),0) FROM {table}").fetchone()[0]
        row, seq = last("written", "rowid"), last("state_changes", "seq")
        call()
        return ([r[0] for r in hub.DB.execute("SELECT session_id FROM written WHERE rowid>? ORDER BY rowid", (row,))],
                [tuple(r) for r in hub.DB.execute("SELECT entity_kind, entity_key FROM state_changes WHERE seq>? "
                                                  "ORDER BY seq", (seq,))])

    def rows(self):
        return {r["session_id"]: dict(r) for r in hub.q("SELECT * FROM session_tokens WHERE agent='hand'")}

    def goal_views(self, state):
        return {str(g["id"]): (g["tokens_used"], g["tokens_measured_at"]) for g in state["goals"]}

    def sessions(self, photos=1000):
        """The three sessions of a report: a third one in no goal, whose share is less than a row keeps."""
        return [session(sid, self.t0 - 60, input=tokens, cache_read=0, output=0)
                for sid, tokens in (("photos", photos), ("mail", 3000), ("chat", 1))]

    def test_the_same_sessions_again_write_no_row_and_mark_no_goal(self):
        first = self.writes(lambda: self.usage("hand", self.sessions(), at=self.t0, used=40.0))
        self.assertEqual(sorted(first[0]), ["chat", "chat", "mail", "mail", "photos", "photos"])   # each and its share
        stored = self.rows()
        self.assertEqual({sid: r["window_share"] for sid, r in stored.items()},
                         {"photos": 9.9975, "mail": 29.9925, "chat": 0.01})
        # the same report again, as a helper sends one whose answer was lost
        self.assertEqual(self.writes(lambda: self.usage("hand", self.sessions(), at=self.t0, used=40.0)), ([], []))
        # the report of 30 seconds later: a new reading of the account, which the agent's own row shows
        self.assertEqual(self.writes(lambda: self.usage("hand", self.sessions(), at=self.t0 + 30, used=40.0)),
                         ([], [("agents", "hand")]))
        # and one of an older helper, which sends the totals only: what is stored stays, as it was
        plain = usage.plain_sessions(report(self.sessions(), at=self.t0 + 60, used=40.0))
        self.assertEqual(self.writes(lambda: self.request("/helper/usage/hand", plain, source=SOURCE["hand"])),
                         ([], [("agents", "hand")]))
        self.assertEqual(self.rows(), stored)

    def test_a_session_that_spends_marks_only_its_own_goal(self):
        """photos spends, so the share of mail goes down. Both shares are written, and only the goal of photos is
        marked: a delta has that goal with its new tokens, and what it leaves out is as it was."""
        self.usage("hand", self.sessions(), used=40.0)
        before = self.request("/ui/state")[1]
        wrote, marks = self.writes(lambda: self.usage("hand", self.sessions(photos=5000), used=40.0))
        photos, mail = self.goals["photos"], self.goals["mail"]
        self.assertEqual((sorted(wrote), sorted(marks)),
                         (["chat", "mail", "photos", "photos"],
                          [("agents", "hand"), ("goals", photos), ("goals", photos)]))
        self.assertEqual({sid: r["window_share"] for sid, r in self.rows().items()},
                         {"photos": 24.9969, "mail": 14.9981, "chat": 0.005})
        delta = self.request(f"/ui/state?since={before['seq']}&db=test-generation")[1]
        self.assertFalse(delta["reset"])
        changed = {c["key"]: (c["value"]["tokens_used"], c["value"]["tokens_measured_at"])
                   for c in delta["changes"] if c["kind"] == "goals"}
        after = self.goal_views(self.request("/ui/state")[1])
        self.assertEqual((set(changed), changed[photos][0]), ({photos}, 5000))
        self.assertEqual({**self.goal_views(before), **changed}, after)
        self.assertEqual(after[mail][0], 3000)

    def test_a_moved_used_percent_writes_the_shares_that_move_and_marks_no_goal(self):
        """The account's reading goes from 40 to 40.01 percent, and no session spent: the shares that differ in the
        four places that a row keeps are written, and the one that does not differ is not."""
        self.usage("hand", self.sessions(), used=40.0)
        self.assertEqual(self.writes(lambda: self.usage("hand", self.sessions(), used=40.01)),
                         (["photos", "mail"], [("agents", "hand")]))
        self.assertEqual({sid: r["window_share"] for sid, r in self.rows().items()},
                         {"photos": 10.0, "mail": 30.0, "chat": 0.01})

    def test_each_value_that_a_report_can_change_is_written_for_its_own_session_only(self):
        """photos changes in one value, and mail stands still beside it in the same report. The first is written once,
        with the time of the report, and its goal is marked; the second is not, nor its goal. A value that no write
        notices would stay old for ever: the costs, a goal's tokens and the slots of what was spent read these rows."""
        old = self.t0 - 60
        whole = dict(session("photos", old), models=[["claude-opus-5-5", 100, 900, 0, 50, 4]])
        kinds, plain = {k: v for k, v in whole.items() if k != "models"}, dict(session_id="photos", total=1050,
                                                                              last_activity=old)
        cases = {
            "total": (plain, dict(plain, total=1051)),
            "last_activity": (whole, dict(whole, last_activity=old + 1)),
            "input": (kinds, dict(kinds, input=101, output=49)),
            "cache_read": (kinds, dict(kinds, cache_read=901, output=49)),
            "cache_write": (kinds, dict(kinds, cache_write=1, output=49)),
            "output": (kinds, dict(kinds, output=51, input=99)),
            "calls": (kinds, dict(kinds, calls=5)),
            "model": (dict(kinds, model=None), kinds),
            "first_cache_share": (dict(kinds, first_cache_share=None), kinds),
            "models": (kinds, whole)}
        still, seen, marks = session("mail", old), [], [("goals", self.goals["photos"])] * 2 + [("agents", "hand")]
        for column, (before, after) in cases.items():
            with self.subTest(column):
                hub.q("DELETE FROM session_tokens")
                self.usage("hand", [before, still], windows=[])
                stored = self.rows()
                self.assertEqual(self.writes(lambda: self.usage("hand", [after, still], windows=[])),
                                 (["photos"], marks))
                want = json.dumps(after[column]) if column == "models" else after[column]
                self.assertEqual(self.rows()["photos"][column], want)
                self.assertGreater(self.rows()["photos"]["reported"], stored["photos"]["reported"])
                self.assertEqual(self.rows()["mail"], stored["mail"])
                seen.append(column)
        self.assertEqual(seen, list(cases))

    def test_what_the_hub_adds_to_a_session_is_written_when_it_becomes_known(self):
        """The account, the runtime and the task of a session can come after its tokens: from the first clean reading of
        its account, for a row of a hub from before the column, and with the thread records of its task."""
        rows = [session("late", self.t0 - 60), session("still", self.t0 - 60)]
        self.usage("hand", rows, key=None, windows=[])
        self.assertIsNone(self.stored("hand", "late")["account"])
        hub.q("UPDATE session_tokens SET account=? WHERE session_id='still'", (CLAUDE,))
        self.assertEqual(self.writes(lambda: self.usage("hand", rows, windows=[]))[0], ["late"])
        self.assertEqual(self.stored("hand", "late")["account"], CLAUDE)
        hub.q("UPDATE session_tokens SET runtime=NULL WHERE session_id='late'")
        self.assertEqual(self.writes(lambda: self.usage("hand", rows, windows=[]))[0], ["late"])
        self.assertEqual(self.stored("hand", "late")["runtime"], "claude")
        self.assertEqual(self.stored("hand", "late")["kind"], "standing")
        self.link(self.new_task("hand", goal_id=int(self.goals["mail"])), "late")
        goal = self.goals["mail"]
        self.assertEqual(self.writes(lambda: self.usage("hand", rows, windows=[])),
                         (["late"], [("goals", goal), ("goals", goal), ("agents", "hand")]))
        self.assertEqual((self.stored("hand", "late")["kind"], self.stored("hand", "late")["task_kind"]),
                         ("task", f"G-{goal}"))

    def test_a_kind_that_alone_changes_is_written(self):
        """A row of a hub from before the kinds has none. The first report after them finds a standing session, whose
        task kind stays empty, so its kind is the one value that differs: it is written, once."""
        rows = [session("chat", self.t0 - 60), session("still", self.t0 - 60)]
        self.usage("hand", rows, windows=[])
        hub.q("UPDATE session_tokens SET kind=NULL, reported=reported-30 WHERE session_id='chat'")
        before = self.rows()
        self.assertEqual((before["chat"]["kind"], before["chat"]["task_kind"]), (None, None))
        self.assertEqual(self.writes(lambda: self.usage("hand", rows, windows=[])), (["chat"], [("agents", "hand")]))
        after = self.rows()
        self.assertEqual({k for k in after["chat"] if after["chat"][k] != before["chat"][k]}, {"kind", "reported"})
        self.assertEqual((after["chat"]["kind"], after["still"]), ("standing", before["still"]))
        self.assertEqual(self.writes(lambda: self.usage("hand", rows, windows=[]))[0], [])


if __name__ == "__main__":
    unittest.main()
