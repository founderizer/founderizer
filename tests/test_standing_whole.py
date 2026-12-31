"""Every lasting instruction stands in words at the start of an agent's own work.

A start gave at most 8,000 characters of them, the oldest first, and the newest ones only as numbers, which a session
seldom looked up: on 22 December 2026 the fleet manager's brief gave 37 of its 62 so, and 292 of the newest 307 task
starts gave some so. In-process hub, a temporary database and made-up items; no helper, no fleet and no AI call.

    python3 -m unittest -v test_standing_whole
"""
import json
import unittest

import hub
from test_standing import Base


def load_tests(loader, _tests, _pattern):
    """Only this file's cases, not the inherited ones."""
    return unittest.TestSuite(WholeItems(name) for name in WholeItems.__dict__ if name.startswith("test_"))


class WholeItems(Base):
    def setUp(self):
        super().setUp()
        for agent in ("hand", "solo"):      # helpers whose task sessions start with their stable text, as each does now
            hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)",
                  (agent, json.dumps({"features": ["stable_start", "stable_skills"]}), hub.now()))

    def keep(self, agent, count, scope):
        """`agent` keeps `count` more instructions of about 580 characters. Returns their words."""
        text = "answer each ticket in full and in the customer's own language, " * 10
        words = [f"Rule {n} of {agent}: {text}"[:580] for n in range(1, count + 1)]
        for said in words:
            self.assertIn("every new session starts with it",
                          self.ok(agent, "keep_instruction", words=said, scope=scope, can_wait=False))
        return words

    def given(self, owner):
        """A new task of `owner`. Returns (its id, the text that its session starts with)."""
        self.ok(hub.reports_to(owner), "create_task", owner=owner, title="Answer the refund ticket",
                done_when="it has a reply", why="Its expertise.")
        tid = hub.q1("SELECT MAX(id) n FROM tasks")["n"]
        return tid, hub.q1("SELECT text FROM events WHERE kind='task' AND task=?", (tid,))["text"]

    def rpc(self, agent, session, method, **params):
        """What the hub's MCP route answers the session of a task (its id), of a conversation (("conversation", its
        id)), or for None the manager's standing one."""
        context = ("test-generation", hub.tref(session), 1) if isinstance(session, int) else \
            ("test-generation", *session) if session else None
        return hub.rpc(agent, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, {}, context)["result"]

    def allowed(self, agent, session):
        """{tool: the most characters of its answer that this session's program gives its model}, for each tool whose
        entry in tools/list says it. For each other tool it is 50,000 (LONG_ANSWER)."""
        return {t["name"]: t["_meta"]["anthropic/maxResultSizeChars"]
                for t in self.rpc(agent, session, "tools/list")["tools"] if "_meta" in t}

    def test_a_task_s_start_and_the_manager_s_brief_give_every_item_in_words(self):
        """The believable bug: the items that steer an agent pass some length, and its next session gets the newest
        ones as numbers, although keep_instruction said that every new session starts with it."""
        fleet_wide, own = self.keep("manager", 20, "team"), self.keep("hand", 20, "agent")

        def lost(text, words):
            return [line.split(":")[0] for line in words if line not in text]
        first, second = self.given("hand")[1], self.given("solo")[1]
        again = hub.start_text("hand", self.tasks["hand"], resume=True)      # the next attempt of a task that ran
        for name, text, words in (("the manager's brief", hub.manager_resume_text(), fleet_wide),
                                  ("a task's start", first, own + fleet_wide),
                                  ("another runtime's start", second, fleet_wide),
                                  ("a new attempt's start", again, own + fleet_wide)):
            with self.subTest(name):
                self.assertEqual(lost(text, words), [], "the start does not give these in words")
                self.assertNotIn("do not fit here", text)

    def test_a_start_of_very_many_items_reaches_its_session_whole(self):
        """A Claude session gets its task in its first read_messages answer, and its program shows the model only the
        first 2 KB of an answer above 50,000 characters, unless the tool's entry allows more. The believable bugs: an
        agent with very many items starts with neither its items nor its task; or each long answer of another tool
        fills the session's context; or a session that gets its start in another way has that entry too."""
        words = self.keep("manager", 100, "team")
        tid, _ = self.given("hand")
        allowed = self.allowed("hand", tid)
        read = self.rpc("hand", tid, "tools/call", name="read_messages", arguments={"task_id": hub.tref(tid)})
        text = read["content"][0]["text"]
        self.assertFalse(read["isError"], text)
        self.assertEqual([line.split(":")[0] for line in words if line not in text], [],
                         "the session's first read does not give these in words")
        self.assertGreater(len(text), 50_000)
        self.assertEqual(set(allowed), {"read_messages", "enable_capabilities"}, "the session's program cuts its start")
        self.assertGreaterEqual(allowed["read_messages"], len(text), "the session's program cuts its start")
        self.assertEqual([set(self.allowed("solo", self.given("solo")[0])), set(self.allowed("manager", None)),
                          set(self.allowed("hand", ("conversation", str(self.window("hand")))))],
                         [set(), {"enable_capabilities"}, set()])

    def test_the_rules_of_each_pack_reach_the_session_that_turns_them_on(self):
        """enable_capabilities answers with the rules and the schemas of each pack that it turns on, and a session
        turns on several at once, most of all after a summary of its conversation. The believable bug: such an answer
        passes 50,000 characters, and the session goes on with the tools of its packs and the first lines of the first
        pack's rules (17 answers of 55 to 68 KB in three days of a live fleet)."""
        for agent, session in (("manager", None), ("hand", self.given("hand")[0])):
            with self.subTest(agent):
                tool = {t["name"]: t for t in self.rpc(agent, session, "tools/list")["tools"]}["enable_capabilities"]
                packs = tool["inputSchema"]["properties"]["packs"]["items"]["enum"]
                answer = self.rpc(agent, session, "tools/call", name="enable_capabilities", arguments={"packs": packs})
                text = answer["content"][0]["text"]
                self.assertFalse(answer["isError"], text[:500])
                self.assertEqual([p for p in packs if f"PACK {p}: " not in text or hub.pack_rules_text(p) not in text],
                                 [])
                self.assertGreater(len(text), 50_000)
                self.assertGreaterEqual(self.allowed(agent, session).get("enable_capabilities", 50_000), len(text),
                                        "the session's program cuts the rules of its packs")

    def test_packs_through_call_capability_turn_nothing_on(self):
        """The entry of enable_capabilities in tools/list lets its long answer through, and call_capability has no such
        entry. The believable bugs: through call_capability the packs go on and their rules reach the session cut; or
        a program whose list has no such entry (solo's) no longer gets its packs by the direct call."""
        for agent, session in (("manager", None), ("hand", self.given("hand")[0]), ("solo", self.given("solo")[0])):
            with self.subTest(agent):
                tool = {t["name"]: t for t in self.rpc(agent, session, "tools/list")["tools"]}["enable_capabilities"]
                packs = tool["inputSchema"]["properties"]["packs"]["items"]["enum"]
                kept = f"packs:{agent}:{hub.tref(session) if session else 'manager'}"
                before = hub.kv_get(kept)
                said = self.rpc(agent, session, "tools/call", name="call_capability",
                                arguments={"name": "enable_capabilities", "arguments": {"packs": packs}})
                text = said["content"][0]["text"]
                self.assertTrue(said["isError"], text[:500])
                self.assertIn("Call enable_capabilities itself", text)
                self.assertIn("No pack was turned on.", text)
                self.assertEqual(hub.kv_get(kept), before, "the refused call turned packs on")
                answer = self.rpc(agent, session, "tools/call", name="enable_capabilities", arguments={"packs": packs})
                text = answer["content"][0]["text"]
                self.assertFalse(answer["isError"], text[:500])
                self.assertEqual(json.loads(hub.kv_get(kept))["p"], sorted(packs))
                self.assertEqual([p for p in packs if hub.pack_rules_text(p) not in text], [])
