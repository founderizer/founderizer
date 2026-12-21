"""A line check whose task names a goal that is no longer active (T-12987: trigger 240's goal was closed, and its run
held its lines for a day, with the rule still showing active). No refusal of a wake may hold a run: it ends the run,
its lines stay new, its holder is told once for each reason, and the one who closes the goal hears which rules name it."""
import json, unittest, uuid
import hub
import test_checks_v2 as base


class GoalHold(base.Lines):
    def goal(self, state="active"):
        return hub.ins("INSERT INTO goals(title,text,state,revision,limits,created,updated,request_id) "
                       "VALUES(?,?,?,1,?,?,?,?)", ("Impact", "Watch it.", state, json.dumps(
                           {"money": None, "tokens": None, "deadline": None, "not_to_do": []}), self.clock, self.clock,
                           str(uuid.uuid4())))

    def duty(self, agent="vps"):
        return hub.ins("INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,request_id) "
                       "VALUES(?,?,'active',1,?,?,'manager',?)", (agent, "Vps answers for new tickets.", self.clock,
                                                                   self.clock, str(uuid.uuid4())))

    def setup_rule(self, duty=False):
        g = self.goal()
        t = self.save("vps", "req-goal-01", task=dict(base.TASK, goal_id=g))
        if duty:            # the duty's watch that the agent attached itself: no key of its own (duty_key None)
            hub.q("UPDATE triggers SET responsibility=?, watch='own' WHERE id=?", (self.duty(), t["id"]))
        a, r = self.once(t, ["c-1 first"])
        self.assertEqual(a["decision"], "started")
        self.assertEqual(hub.q1("SELECT goal_id FROM tasks WHERE id=?", (a["task"],))["goal_id"], g)
        self.end(r["task"])
        hub.q("UPDATE goals SET state='done' WHERE id=?", (g,))      # the manager closes the goal
        return g, t

    def notices(self, t):
        return [x for x in self.new_tasks() if x["trigger_id"] == t["id"] and "cannot wake" in x["title"]]

    def test_a_done_goal_ends_the_run_and_the_next_due_time_runs_the_check_again(self):
        """The repro of T-12987, flipped: on main 2f92d5078 the run waited with its lines through 50 due times."""
        g, t = self.setup_rule()
        a, run = self.once(t, ["c-2 second"])
        self.assertEqual(a["decision"], "not_started")       # a closed goal is no hold with an end
        row = hub.q1("SELECT * FROM trigger_runs WHERE id=?", (run["id"],))
        self.assertEqual(row["reason"], f"No new task for G-{g}: it is done.")
        self.assertIsNotNone(row["finished"])
        for notice in self.notices(t):
            self.end(notice["id"])
        a, later = self.once(t, ["c-2 second"])             # the next due time runs the check again
        self.assertGreater(later["id"], run["id"])
        self.assertEqual(a["decision"], "not_started")       # and its line is still new: it was never accepted
        self.assertEqual(hub.trigger_row(t["id"])["state"], "active")
        self.assertEqual(hub.q("SELECT state FROM trigger_runs WHERE trigger_id=? AND state IN ('waiting','sent')",
                               (t["id"],)), [])
        self.assertEqual([x["goal_id"] for x in self.new_tasks() if x["trigger_id"] == t["id"]
                          and x not in self.notices(t)], [g])                  # no task for the closed goal

    def test_a_duty_watch_whose_goal_is_done_wakes_with_no_goal(self):
        g, t = self.setup_rule(duty=True)
        a, run = self.once(t, ["c-2 second"])
        self.assertEqual(a["decision"], "started")
        task = hub.q1("SELECT * FROM tasks WHERE id=?", (a["task"],))
        self.assertEqual((task["goal_id"], task["trigger_id"], task["owner"]), (None, t["id"], "vps"))
        self.assertEqual(self.notices(t), [])

    def test_a_lasting_refusal_tells_the_holder_once_and_a_new_reason_once_more(self):
        g, t = self.setup_rule()
        for n in range(3):
            a, run = self.once(t, ["c-2 second"])
            self.assertEqual(a["decision"], "not_started")
            for notice in self.notices(t):               # an open notice would take the lines (join): end it
                self.end(notice["id"])
        told = self.notices(t)
        self.assertEqual(len(told), 1)
        self.assertEqual(told[0]["owner"], "vps")
        self.assertIn(f"No new task for G-{g}: it is done.", told[0]["details"])
        self.assertIn(f"trigger {t['id']}", told[0]["details"])
        self.assertIsNone(told[0]["goal_id"])
        hub.q("UPDATE goals SET state='dropped' WHERE id=?", (g,))       # another reason
        for n in range(2):
            self.assertEqual(self.once(t, ["c-2 second"])[0]["decision"], "not_started")
            for notice in self.notices(t):
                self.end(notice["id"])
        self.assertEqual(len(self.notices(t)), 2)
        self.assertIn("the owner dropped it", self.notices(t)[-1]["details"])

    def test_the_managers_close_names_the_active_rules_whose_task_names_it(self):
        g = self.goal()
        t = self.save("vps", "req-goal-02", task=dict(base.TASK, goal_id=g))
        other = self.save("seo", "req-goal-03", task=dict(base.TASK, goal_id=None))
        text, error = self.tool("manager", "update_goal", {"goal": f"G-{g}", "result": "It works."})
        self.assertFalse(error, text)
        self.assertIn(f"trigger {t['id']}", text)
        self.assertNotIn(f"trigger {other['id']}", text)

    def test_the_owners_close_drop_or_pause_names_the_rules_in_the_managers_message(self):
        """The owner API's answer stays as it is (Felix, Q-2027): the manager hears which rules name the goal."""
        for action in ("pause", "drop", "done"):
            g2 = self.goal()
            t2 = self.save("vps", f"req-goal-{action}", task=dict(base.TASK, goal_id=g2))
            hub.goal_state_change(hub.goal_row(g2), action, "")
            said = hub.q1("SELECT text FROM events WHERE agent='manager' AND kind='say' ORDER BY id DESC LIMIT 1")
            self.assertIn(f"trigger {t2['id']}", said["text"])
        self.assertEqual(hub.goal_rules(g2), [t2["id"]])

    def test_see_triggers_shows_the_goal_and_a_run_open_for_more_than_3_intervals(self):
        g, t = self.setup_rule(duty=True)
        text, error = self.tool("vps", "see_triggers", {})
        self.assertFalse(error, text)
        self.assertIn(f"Goal: G-{g}, done", text)
        duty = hub.duty_row(hub.trigger_row(t["id"])["responsibility"])
        self.assertEqual(hub.duty_marker(duty, self.clock), (None, None))
        t = hub.trigger_row(t["id"])
        self.tick(t["next_due"])                 # the run goes to its helper, which never answers
        run = hub.q1("SELECT * FROM trigger_runs WHERE trigger_id=? ORDER BY id DESC LIMIT 1", (t["id"],))
        self.assertEqual(run["state"], "sent")
        step = base.EVERY["minutes"] * 60
        self.assertEqual(hub.duty_marker(duty, run["created"] + 3 * step), (None, None))
        kind, said = hub.duty_marker(duty, run["created"] + 3 * step + 1)
        self.assertEqual(kind, "watch_broken")
        self.assertIn(f"Watch rule {t['id']} has had a run open since", said)
        self.clock = run["created"] + 3 * step + 1
        text, _ = self.tool("vps", "see_triggers", {"trigger_id": t["id"]})
        self.assertIn("Open run since", text)

    def test_a_busy_desktop_keeps_the_run_waiting_and_it_starts_when_the_desktop_is_free(self):
        """A busy desktop is a hold with a known end (the other task ends), not a lasting refusal (Felix's read of
        #277): the run waits with its lines, tells nobody, and starts once the desktop is free."""
        hub.TEAM["agents"]["vps"]["can"] = ["shell", "screen"]
        base.helper_reports("vps", *base.FEATURES, "agent_key")     # a helper that confirms a closed session (1.12)
        t = self.save("vps", "req-desk-01", task=dict(base.TASK, needs="screen"))
        with hub.transaction():
            busy = hub.admit_task("manager", {
                "owner": "vps", "title": "Another screen task", "details": "", "done_when": "It ends.",
                "needs": "screen", "goal": None, "goal_id": None, "parent": None, "follows": None, "case_id": None,
                "why": "It holds the desktop."})
        events = hub.q1("SELECT COALESCE(MAX(id), 0) m FROM events")["m"]
        tasks = hub.q1("SELECT COALESCE(MAX(id), 0) m FROM tasks")["m"]
        a, run = self.once(t, ["c-1 first"])
        self.assertEqual(a["decision"], "waiting")
        row = hub.q1("SELECT * FROM trigger_runs WHERE id=?", (run["id"],))
        self.assertEqual(row["state"], "waiting")
        self.assertIn("is busy with", row["reason"])
        self.assertIsNone(row["finished"])
        self.assertEqual(hub.q("SELECT id FROM tasks WHERE id>?", (tasks,)), [])           # no notice, no wake
        self.assertEqual(hub.q("SELECT kind FROM events WHERE id>? AND kind<>'trigger_check'", (events,)), [])
        self.assertEqual(hub.q("SELECT k FROM kv WHERE k LIKE ?", (f"{hub.WAKE_REFUSED}{t['id']}:%",)), [])
        self.end(busy)          # it ends, and its session is confirmed closed: the desktop is free
        hub.q("INSERT INTO events(agent,kind,task,text,created,extra,helper_ack) VALUES(?,?,?,?,?,?,?)",
              ("vps", "stop", busy, "stop", self.clock, "{}", self.clock))
        hub.q("UPDATE agents SET alive='', alive_ts=? WHERE name='vps'", (self.clock + 1,))
        self.tick(hub.trigger_row(t["id"])["next_due"])     # the run is decided again with its lines
        row = hub.q1("SELECT * FROM trigger_runs WHERE id=?", (run["id"],))
        self.assertEqual(row["state"], "started")
        woke = hub.q1("SELECT * FROM tasks WHERE id=?", (row["task"],))
        self.assertEqual((woke["owner"], woke["trigger_id"], woke["needs"]), ("vps", t["id"], "screen"))
        self.assertIn("c-1 first", woke["details"])
        self.assertEqual(self.notices(t), [])


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(GoalHold(n) for n in GoalHold.__dict__ if n.startswith("test_"))
