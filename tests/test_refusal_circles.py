"""The check for one session that asks for the same refused thing again and again (section 4 of hub.circles) reads the
refused calls of the open tasks alone while these are few (hub.refused_again), and says what it always said. Until
26 December 2026 each pass, every quarter of an hour and under the lock of the hub's records, grouped every refused call
that the fleet ever had, almost all of them of tasks that ended long ago. An in-process hub; no fleet, no network and no
AI call.

SameNotices holds what the check says against the statement and the loop of before, which stand here word for word: it
passes on the code of before too. LessWork holds which statements the check runs, and under which hold of the lock."""
import re
import threading
import time
import unittest
from unittest.mock import patch

import hub
from test_report_up import Base

MOST = 256                          # open tasks, and refused calls of theirs, up to which the short read decides
COUNTS = (0, 1, MOST, MOST + 1)
SAME = "The vault refused this login for this session and names it x"        # 60 characters
# The statement of section 4 before refused_again, word for word, but for the page tools: their refusals are one group
# for each tool, whatever their words (refusal_said). It still decides wherever the short read does not.
FULL = ("SELECT task, agent, name, detail, COUNT(*) n FROM calls WHERE ok=0 AND task IS NOT NULL AND "
        f"scope_person IS NULL AND {hub.CALLS_NOT_ANSWER} GROUP BY task, agent, name, CASE WHEN name IN "
        f"({','.join('?' * len(hub.PAGE_TOOLS))}) THEN '' ELSE SUBSTR(detail,1,?) END HAVING n>=? ORDER BY task")
ARGS = (*hub.PAGE_TOOLS, hub.HISTORY_DETAIL, hub.CIRCLE_REFUSALS)
# Which statement of the check a text is: the ids of the open tasks, whether their refused calls are too many, and
# their groups alone.
OPEN, PROBE, SHORT, WHOLE = "open tasks", "too many?", "their refusals", "every refusal"


def load_tests(_loader, _tests, _pattern):
    return unittest.TestSuite(case(name) for case in (SameNotices, LessWork) for name in case.__dict__
                              if name.startswith("test_"))


def refusals_of_before():
    """What section 4 of circles() found before refused_again: its statement and its loop, word for word."""
    found = []
    for r in hub.q(FULL, ARGS):
        t = hub.q1(f"SELECT * FROM tasks WHERE id=? AND {hub.OPEN_TASK}", (r["task"],))
        if not t or hub.narrowed_from(t, None):
            continue
        found.append((f"refusals:{r['task']}:{r['name']}:{r['n'] // hub.CIRCLE_REFUSALS}",
                      f"{r['agent']} called {r['name']} on {hub.tref(r['task'])} {r['n']} times and was refused every "
                      f"time: {hub.refusal_said(r['agent'], r['name'], r['detail'], 160, hub.w1_run_task(t))}"))
    return found


class Refusals(Base):
    """One open task (self.task, of vps) and the records that a test adds to it."""

    def refuse(self, task, words=SAME, times=hub.CIRCLE_REFUSALS, agent="vps", name="sign_in", ok=0, person=None):
        """Calls of one task: `times` with the same words, or one for each of a list of words."""
        with hub.transaction():
            for detail in words if isinstance(words, (list, tuple)) else [words] * times:
                hub.ins("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail,scope_person) "
                        "VALUES(?,?,?,1,?,'{}',?,?,?)", (self.clock, agent, task, name, ok, detail, person))

    def before(self, found):
        """`found`, an answer of circles(), with section 4 as it was before, at its place among the other sections."""
        others = [c for c in found if not c[0].startswith("refusals:")]
        place = next((i for i, (sig, _) in enumerate(others) if sig.startswith(("times:", "waits:"))), len(others))
        return others[:place] + refusals_of_before() + others[place:]

    def same(self):
        """The notices of section 4, after the look that circles() gives exactly what it gave before, in its order."""
        found = hub.circles(self.clock)
        self.assertEqual(found, self.before(found))
        return [c for c in found if c[0].startswith("refusals:")]

    def of(self, found):
        """The task and the tool of each notice, in their order."""
        return [(int(sig.split(":")[1]), sig.split(":")[2]) for sig, _ in found]

    def way(self):
        """The statements that one check runs on the calls and for the ids of the open tasks, in their order."""
        ran, real = [], hub.q

        def q(sql, args=()):
            kind = self.kind(sql, args)
            if kind:
                ran.append(kind)
            return real(sql, args)
        with patch.object(hub, "q", q):
            hub.circles(self.clock)
        return ran

    def kind(self, sql, args):
        if sql == FULL and tuple(args) == ARGS:
            return WHOLE
        if sql.startswith("SELECT id FROM tasks WHERE ") and sql.endswith(f" LIMIT {MOST + 1}"):
            return OPEN
        if " FROM calls " not in sql:
            return None
        if "task IN (" not in sql:
            return sql              # a read of the calls that nobody expects, by its own words
        return PROBE if sql.endswith(f" LIMIT 1 OFFSET {MOST}") else SHORT

    # ---- the records of the tests below

    def tied(self):
        """Words that agree in their first 60 characters and differ after them are one group. Of its words SQLite
        shows any one: here the first, the last, the least and the greatest are four different ones. Characters count,
        not bytes, and words that differ in the 60th are two groups."""
        accents, short = self.new_task(), self.new_task()
        self.refuse(accents, ["é" * 60 + tail for tail in "maztb"])
        self.refuse(self.task, [SAME + tail for tail in "maztb"])
        self.refuse(short, [SAME[:59] + tail for tail in "mmmmb"])
        return [(self.task, "sign_in"), (accents, "sign_in")]

    def mixed(self):
        """One group with different words between two whose words are the same."""
        middle, last = self.new_task(), self.new_task()
        self.refuse(last, "You hold no such grant.", 7)
        self.refuse(middle, [f"{SAME} {word}" for word in ("lead", "admin", "zone", "shop", "mail", "blog")])
        self.refuse(self.task, "Give a short note.", 5)
        return [(self.task, "sign_in"), (middle, "sign_in"), (last, "sign_in")]

    def several(self):
        """Tasks with more than one group: of two tools, of two agents, of two texts, and of four at once."""
        tools, agents, texts, all_four = (self.new_task() for _ in range(4))
        self.refuse(tools, name="web_open")
        self.refuse(tools, name="mail_send")
        self.refuse(agents, agent="vps", name="read_page")
        self.refuse(agents, agent="hand", name="read_page")
        self.refuse(texts, "You hold no such grant.")
        self.refuse(texts, "Give a short note.")
        for name, agent in (("b", "vps"), ("a", "studio"), ("c", "hand"), ("a", "hand")):
            self.refuse(all_four, name=name, agent=agent)
        self.refuse(self.task)
        return {self.task: 1, tools: 2, agents: 2, texts: 2, all_four: 4}

    def empty_columns(self):
        """Refused calls with no words, no tool, no agent; and calls with no answer or of no task, which count for
        nobody."""
        tool, agent, not_ok = self.new_task(), self.new_task(), self.new_task()
        self.refuse(self.task, None)
        self.refuse(tool, name=None)
        self.refuse(agent, agent=None)
        self.refuse(not_ok, ok=None)
        self.refuse(None)
        return [(self.task, "sign_in"), (tool, "None"), (agent, "sign_in")]

    def left_out(self):
        """{what it is: its task} of each group that the manager reads nothing of, or no words of. Every other task
        here is one that it reads."""
        hub.TEAM["agents"]["desk"] = {"role": "worker", "runtime": "claude", "machine": "hub", "can": []}
        kinds = {"a call with a person's mark": self.new_task(), "a person's task": self.new_task(scope_person=7),
                 "an answer task": self.new_task(),
                 "a person's run": self.new_task(trigger_id=3, source_conversation=4),
                 "a Shell box that is off": self.new_task(owner="desk")}
        for kind, task in kinds.items():
            self.refuse(task, f"{kind}, in its own words", agent="desk" if "Shell" in kind else "vps",
                        person=7 if "mark" in kind else None)
        hub.kv_set(f"{hub.ANSWER_KEY}{kinds['an answer task']}", 5)
        return kinds

    def many(self, n=12):
        """n open tasks with a group each, the newest task's calls first."""
        tasks = [self.task] + [self.new_task(title=f"Task {i}") for i in range(n - 1)]
        for i, task in reversed(list(enumerate(tasks))):
            self.refuse(task, f"Refusal number {i}.", 5 + i)
        return tasks

    def counts(self):
        """Makes the records of each pair of COUNTS in turn and gives the pair: so many open tasks, and so many refused
        calls of them, five on each task as far as they go (with no open task, as many of one that ended). Beside them
        stand 512 refused calls of an ended task and 300 calls of an open one that were not refused, which count for
        nothing."""
        tasks = [self.task] + [self.new_task(title=f"Task {n}") for n in range(MOST)]
        over = self.new_task(state="completed")
        self.refuse(over, times=2 * MOST)
        self.refuse(self.task, times=300, ok=1)
        for running in COUNTS:
            with hub.transaction():
                for n, task in enumerate(tasks):
                    hub.q("UPDATE tasks SET state=? WHERE id=?", ("working" if n < running else "completed", task))
            for refused in COUNTS:
                hub.q("DELETE FROM calls WHERE ok=0 AND task<>?", (over,))
                on = tasks[:max(running, 1)]
                for first in reversed(range(0, refused, 5)):
                    self.refuse(on[min(first // 5, len(on) - 1)], times=min(5, refused - first))
                self.assertEqual(hub.q1(f"SELECT COUNT(*) n FROM tasks WHERE {hub.OPEN_TASK}")["n"], running)
                self.assertEqual(hub.q1("SELECT COUNT(*) n FROM calls WHERE ok=0 AND task<>?", (over,))["n"], refused)
                yield running, refused


class SameNotices(Refusals):
    def sweep(self):
        """The messages of one pass of the check, as if none had run before it."""
        for key in ("circle_sweep_at", "circle_watch", "circle_sweep_sig"):
            hub.kv_set(key, None)
        hub.q("DELETE FROM events")
        hub.circle_sweep(self.clock)
        return self.said()

    def sweep_of_before(self):
        found = self.before(hub.circles(self.clock))
        with patch.object(hub, "circles", lambda t0: found):
            return self.sweep()

    def test_words_that_agree_in_their_first_sixty_characters(self):
        """The bug: the notice shows other words than before, or a group is lost or cut in two."""
        self.assertEqual(len(SAME), hub.HISTORY_DETAIL)
        self.assertEqual(self.of(self.same()), [])
        expected = self.tied()
        self.assertEqual(self.of(self.same()), expected)

    def test_a_group_whose_words_are_not_all_the_same(self):
        expected = self.mixed()
        found = self.same()
        self.assertEqual(self.of(found), expected)
        self.assertIn("vps called sign_in on", found[1][1])
        self.assertRegex(found[1][1], f"6 times and was refused every time: {SAME} (lead|admin|zone|shop|mail|blog)$")

    def test_two_groups_of_one_task(self):
        """ORDER BY task leaves their order open: what the whole statement gives is what the manager read before."""
        expected = self.several()
        found = self.of(self.same())
        self.assertEqual([task for task, _ in found], [task for task in expected for _ in range(expected[task])])

    def test_empty_columns(self):
        expected = self.empty_columns()
        found = self.same()
        self.assertEqual(self.of(found), expected)
        self.assertEqual([line.rpartition("every time: ")[2] for _, line in found], ["", SAME, SAME])
        self.refuse(self.task, "")                  # no words and empty words are two groups of one task
        self.assertEqual(self.of(self.same()), [expected[0]] + expected)

    def test_each_group_that_the_manager_reads_nothing_of_or_no_words_of(self):
        """The bug: a refusal of a person's window, of an answer task or of a run for a person goes to the manager."""
        self.refuse(self.task)
        kinds = self.left_out()
        found = self.same()
        lines = {task: line for (task, _), (_, line) in zip(self.of(found), found)}
        self.assertEqual(sorted(lines), sorted([self.task, kinds["a person's run"], kinds["a Shell box that is off"]]))
        self.assertIn("it is work for one person", lines[kinds["a person's run"]])
        self.assertIn("its Shell box is off", lines[kinds["a Shell box that is off"]])
        self.assertNotIn("in its own words", " ".join(lines.values()))
        for kind, task in kinds.items():            # and each of them alone
            with self.subTest(kind=kind):
                hub.q("UPDATE tasks SET state=CASE id WHEN ? THEN 'working' ELSE 'completed' END", (task,))
                self.assertEqual([t for t, _ in self.of(self.same())], [task] if task in lines else [])

    def test_a_task_that_ends_and_opens_again(self):
        self.refuse(self.task)
        other = self.new_task()
        self.refuse(other)
        both = self.same()
        self.assertEqual(self.of(both), [(self.task, "sign_in"), (other, "sign_in")])
        for state in hub.TERMINAL:
            with self.subTest(state=state):
                hub.q("UPDATE tasks SET state=? WHERE id=?", (state, self.task))
                self.assertEqual(self.same(), both[1:])
                hub.q("UPDATE tasks SET state=? WHERE id=?", (state, other))
                self.assertEqual(self.same(), [])
                hub.q("UPDATE tasks SET state='working'")
                self.assertEqual(self.same(), both)

    def test_more_than_ten_notices_and_the_managers_message(self):
        """All twelve are found, among the notices of the other sections, and the message shows the first ten things
        and counts the rest."""
        tasks = self.many()
        hub.q("UPDATE tasks SET restarts=3 WHERE id=?", (tasks[-1],))
        with patch.object(hub, "case_reminder_circles", lambda: [("times:1:a:5", "One case came back.")]):
            self.assertEqual(self.of(self.same()), [(task, "sign_in") for task in tasks])
            self.assertEqual([sig.split(":")[0] for sig, _ in hub.circles(self.clock)],
                             ["restarts"] + ["refusals"] * 12 + ["times"])
            said = self.sweep()
            self.assertEqual(said, self.sweep_of_before())
        self.assertEqual(len(said), 1)
        self.assertIn("[hub] 14 thing(s) look like running in circles:", said[0])
        self.assertIn("\n  and 4 more.", said[0])
        self.assertEqual(re.findall(r"Refusal number (\d+)\.", said[0]), [str(n) for n in range(9)])

    def test_no_or_one_or_256_or_257_open_tasks_and_refused_calls(self):
        for running, refused in self.counts():
            with self.subTest(open_tasks=running, refused_calls=refused):
                groups = 0 if not running or refused < 5 else 1 if running == 1 else refused // 5
                self.assertEqual(len(self.same()), groups)

    def test_a_notice_shows_no_more_words_to_anybody_than_before(self):
        """Each group has words of its own, and the pass of the check leaves in the whole database, beside the calls
        themselves, only those that it left there before: in the manager's message and in the check's own record of what
        it saw. First where the short read decides, then where it is thrown away for a group with different words."""
        def marks(text):
            return set(re.findall(r"mark-\d{3}", text))

        def left():
            """The (table, mark) of each word that the database holds outside of the calls."""
            rows = [(re.match(r'INSERT INTO "?(\w+)', line), line) for line in hub.DB.iterdump() if marks(line)]
            return {(row[1], mark) for row, line in rows if row[1] != "calls" for mark in marks(line)}

        self.refuse(self.task, f"{SAME} mark-001 {'and more ' * 20}mark-002")       # the notice ends before mark-002
        self.refuse(self.new_task(), f"{SAME} mark-003", 4)
        self.refuse(self.new_task(state="completed"), f"{SAME} mark-004")
        self.refuse(self.new_task(), f"{SAME} mark-005", ok=1)
        self.refuse(None, f"{SAME} mark-006")
        for n, task in enumerate(self.left_out().values(), 7):
            hub.q("UPDATE calls SET detail=? WHERE task=?", (f"{SAME} mark-{n:03d}", task))
        different = self.new_task()
        for words in ([], [f"{SAME} mark-{n:03d}" for n in (23, 21, 25, 24, 22)]):
            with self.subTest(different_words=bool(words)):
                self.refuse(different, words)
                said, kept = self.sweep(), left()
                self.assertEqual(hub.q("SELECT 1 FROM events WHERE agent<>'manager' OR agent IS NULL"), [])
                self.assertEqual((said, kept), (self.sweep_of_before(), left()))
                shown = marks(" ".join(said))
                self.assertEqual(kept, {(table, mark) for table in ("events", "kv") for mark in shown})
                self.assertEqual(shown - marks(" ".join(words)), {"mark-001"})
                self.assertEqual(len(shown), 2 if words else 1)


class LessWork(Refusals):
    def test_no_open_task_reads_no_call(self):
        self.refuse(self.task)
        hub.q("UPDATE tasks SET state='completed'")
        self.assertEqual(self.way(), [OPEN])

    def test_the_short_read_alone_decides_where_it_can_say_it_no_other_way(self):
        """A group that is below the count, or that nobody reads, sends no pass back to the whole statement."""
        self.many()
        self.refuse(self.new_task(), [SAME + tail for tail in "mazt"])
        self.assertEqual(self.way(), [OPEN, PROBE, SHORT])
        self.empty_columns()
        self.assertEqual(self.way(), [OPEN, PROBE, SHORT, WHOLE])       # self.task has two groups now
        hub.q("DELETE FROM calls WHERE detail IS NOT NULL AND task=?", (self.task,))
        self.assertEqual(self.way(), [OPEN, PROBE, SHORT])
        self.left_out()
        self.assertEqual(self.way(), [OPEN, PROBE, SHORT])

    def test_the_whole_statement_decides_after_a_group_with_different_words_or_two_groups_of_one_task(self):
        for records in (self.tied, self.mixed, self.several):
            with self.subTest(records=records.__name__):
                hub.q("DELETE FROM calls")
                records()
                self.assertEqual(self.way(), [OPEN, PROBE, SHORT, WHOLE])

    def test_the_whole_statement_decides_over_256_open_tasks_or_refused_calls(self):
        for running, refused in self.counts():
            with self.subTest(open_tasks=running, refused_calls=refused):
                self.assertEqual(self.way(), [OPEN] if not running else [OPEN, WHOLE] if running > MOST else
                                 [OPEN, PROBE, WHOLE] if refused > MOST else [OPEN, PROBE, SHORT])

    def test_the_refusals_of_ended_tasks_cost_a_check_nothing(self):
        """2,000 refused calls more of tasks that ended take SQLite no step more, with an open task and with none."""
        def check():
            """The answer of one check, and the steps of SQLite's machine that it takes."""
            steps = [0]
            hub.DB.set_progress_handler(lambda: steps.__setitem__(0, steps[0] + 1), 1)
            try:
                return hub.circles(self.clock), steps[0]
            finally:
                hub.DB.set_progress_handler(None, 1)

        ended = [self.new_task(state="completed") for _ in range(20)]
        self.refuse(self.task)
        for state, notices in (("working", 1), ("completed", 0)):
            with self.subTest(state=state):
                hub.q("UPDATE tasks SET state=? WHERE id=?", (state, self.task))
                found, few = check()
                self.assertEqual(len(found), notices)
                for task in ended:
                    self.refuse(task, times=100)
                again, many = check()
                self.assertEqual(again, found)
                self.assertLess(many - few, 50)

    def test_one_hold_of_the_lock_spans_every_statement_of_the_check(self):
        """In the timers' own pass, with a group that takes all four statements. Another thread wants to end the task
        from the moment that its id was read: it gets the lock after the last statement of the check, not between two.
        The bug: the statements see different moments, and the check misses a circle or reads one of a changed task."""
        self.refuse(self.task, [SAME + tail for tail in "maztb"])
        ran, holds, checking, real, real_circles = [], [], [], hub.q, hub.circles
        me = threading.current_thread()

        def end_it():
            with hub.LOCK:
                ran.append("the other thread")
                real("UPDATE tasks SET state='completed' WHERE id=?", (self.task,))
        other = threading.Thread(target=end_it, daemon=True)

        def q(sql, args=()):
            if not checking or threading.current_thread() is not me:
                return real(sql, args)
            rows = real(sql, args)
            ran.append(self.kind(sql, args) or "another table")
            holds.append((hub.LOCK._is_owned(), hub.LOCK.freed))
            if other.ident is None and "SELECT id FROM tasks WHERE " in sql:
                other.start()
                until = time.monotonic() + 30
                while other.is_alive() and not hub.LOCK.waiting and time.monotonic() < until:
                    time.sleep(0.001)
            return rows

        def circles(t0):
            checking.append(True)
            try:
                return real_circles(t0)
            finally:
                checking.clear()

        with patch.object(hub, "q", q), patch.object(hub, "circles", circles):
            hub.tick()
        if other.ident is not None:
            other.join(30)
        self.assertEqual([one for one in ran if one in (OPEN, PROBE, SHORT, WHOLE)], [OPEN, PROBE, SHORT, WHOLE])
        self.assertEqual(ran.index("the other thread"), len(ran) - 1)
        self.assertEqual(set(holds), {(True, holds[0][1])})             # held at each statement, let go before none
        self.assertIn(f"vps called sign_in on {hub.tref(self.task)} 5 times", " ".join(self.said()))
        self.assertEqual(hub.q1("SELECT state FROM tasks WHERE id=?", (self.task,))["state"], "completed")


if __name__ == "__main__":
    unittest.main()
