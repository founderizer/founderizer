"""Bounded write receipts of four owner commands (SPEC-V34 3.A2.2, Owner MCP Release A, hub piece H9): POST
/ui/needs/<id>/talk, POST /ui/triggers/<id>/state, POST /ui/responsibilities/<id>/state and POST /ui/goals/<id>/state
with compact_receipt=0|1 and (on the three with a base_revision) base_revision_auto=0|1. An in-process hub with the
owner API's harness and a set clock; no fleet, no network and no AI call.

Each A/B check runs one command twice on the same records: A with the route's Receipt off (the hub as it was before
these receipts), B with it on, and compares the raw bytes of the answers."""
import contextlib
import hashlib
import json
import unittest
import urllib.error
import urllib.request
import uuid
from unittest.mock import patch

import hub
from test_ui_api import OwnerAPI, PATIENCE

MAC = "founderizer-swift/1/test"            # the Mac app's screen: hand "app"
TOOL = "founderizer-mcp/1/test"             # the owner tools' MCP adapter: hand "tool"
WIDE = "\u00ff" * 128                       # the widest X-Fleet-Client: 128 characters, each 6 bytes in ASCII JSON
CLOCK = 1_797_000_000.25
KEPT_NEVER = ("applied", "committed_base_revision")
STAR = "\U0001F31F"                         # a four-byte character: 12 bytes in the hub's ASCII JSON


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: the harness comes from OwnerAPI, its own tests stay in its own file."""
    suite = unittest.TestSuite()
    for cls in (Flags, Talk, TriggerState, DutyState, GoalState):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()) \
        .hexdigest()


def text_digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Receipts(OwnerAPI):
    receipt = None          # the name of the route's Receipt in hub, which an A run turns off

    def setUp(self):
        super().setUp()
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        hub.CFG.update(silence=180, question_wait=120, manager_silence=120, stop_after=60, offline_after=90)
        clock = patch.object(hub, "now", lambda: CLOCK)
        clock.start()
        self.addCleanup(clock.stop)

    def post(self, path, body, client=MAC, query="", session=None):
        """(status, raw bytes of the answer): what the hub wrote, byte for byte (urllib asks for no gzip)."""
        headers = {"Content-Type": "application/json", "X-Fleet-Client": client}
        if session:
            headers["X-Fleet-Session"] = session
        req = urllib.request.Request(self.base + path + query, data=json.dumps(body).encode(), headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=PATIENCE) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as response:
            with response:
                return response.code, response.read()

    def kept(self, request_id):
        """What ui_controls keeps of the command: its result, read back."""
        row = hub.q1("SELECT result FROM ui_controls WHERE request_id=?", (request_id,))
        return json.loads(row["result"]) if row and row["result"] else None

    def kept_bytes(self, request_id):
        return len(hub.q1("SELECT result FROM ui_controls WHERE request_id=?", (request_id,))["result"].encode())

    def ab(self, path, body, between=None, client=MAC):
        """((first, repeat) of A, (first, repeat) of B): the same command on the same records, A with the route's
        Receipt off, B with it on; between() runs after each first answer."""
        again, runs = super().kept(), []
        for off in (True, False):
            again()
            with patch.object(hub, self.receipt, None) if off else contextlib.nullcontext():
                first = self.post(path, body, client)
                if between:
                    between()
                runs.append((first, self.post(path, body, client)))
        return runs

    def assert_same_bytes(self, runs):
        (a_first, a_repeat), (b_first, b_repeat) = runs
        self.assertEqual(a_first[0], 200, a_first[1][:400])
        self.assertEqual(b_first, a_first)
        self.assertEqual(b_repeat, a_repeat)
        self.assertIn(b'"replayed": true', b_repeat[1])

    def assert_never_kept(self, request_id):
        """applied and committed_base_revision are the answer's alone (SPEC-V34 3.A2.2): never in ui_controls."""
        kept = self.kept(request_id)
        self.assertIsNotNone(kept)
        for key in KEPT_NEVER:
            self.assertNotIn(key, json.dumps(kept))

    def assert_command_read(self, compact, revision=None):
        """A lookup projects the stored receipt like a compact repeat. Only the outer read gives the revision."""
        rid = compact["request_id"]
        expected = {key: value for key, value in compact.items() if key not in KEPT_NEVER}
        for suffix in ("", "&clean_hidden=1"):
            code, page = self.request(f"/ui/commands/{rid}?db=test-generation{suffix}",
                                      headers={"X-Fleet-Client": TOOL})
            self.assertEqual((code, page["state"], page["client_matches"], page["committed_base_revision"]),
                             (200, "committed", True, revision))
            self.assertEqual(page["receipt"], dict(expected, replayed=True))
            self.assertLessEqual(len(json.dumps(page)), 12288)
            text = json.dumps(page, ensure_ascii=False, separators=(",", ":"))
            self.assertLessEqual(len(json.dumps(text, ensure_ascii=False).encode()), 12288)


class Flags(Receipts):
    receipt = "TRIGGER_RECEIPT"

    def test_bad_flags_are_checked_after_authorization_and_before_the_body(self):
        path = "/ui/triggers/1/state?base_revision_auto=bad"
        self.assertEqual(self.request(path, {}, source="192.0.2.1")[0], 403)
        code, raw = self.post(path, {}, TOOL)
        self.assertEqual((code, json.loads(raw)["error"]), (400, "base_revision_auto must be 0 or 1"))
        self.assertEqual(self.count("ui_controls"), 0)

    def test_a_value_other_than_0_or_1_is_refused_before_any_claim(self):
        """compact_receipt and base_revision_auto take 0 or 1; another value is 400 and writes no claim, on each of
        the four routes (the talk takes compact_receipt alone, and ignores the other as any route ignores a parameter
        it does not take). Bug: a typo such as compact_receipt=true runs the command with the full answer."""
        tid = new_trigger()
        gid = hub.ins("INSERT INTO goals(title,text,state,revision,limits,created,updated,request_id) "
                      "VALUES('Sale','Sell.','active',1,?,?,?,?)", (json.dumps({}), CLOCK, CLOCK, str(uuid.uuid4())))
        did = new_duty()
        routes = ((f"/ui/triggers/{tid}/state", {"base_revision": 1, "action": "pause"}),
                  (f"/ui/goals/{gid}/state", {"base_revision": 1, "action": "pause", "note": ""}),
                  (f"/ui/responsibilities/{did}/state", {"base_revision": 1, "action": "pause", "note": ""}))
        for path, body in routes:
            for query in ("?compact_receipt=2", "?compact_receipt=", "?base_revision_auto=yes",
                          "?compact_receipt=1&base_revision_auto=true"):
                with self.subTest(path=path, query=query):
                    rid = str(uuid.uuid4())
                    code, raw = self.post(path, dict(body, request_id=rid, db="test-generation"), TOOL, query)
                    self.assertEqual(code, 400, raw)
                    self.assertIn(b"must be 0 or 1", raw)
                    self.assertIsNone(hub.q1("SELECT 1 FROM ui_controls WHERE request_id=?", (rid,)))
        nid = new_card()
        code, raw = self.post(f"/ui/needs/{nid}/talk", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                        "text": "Which?"}, TOOL, "?compact_receipt=yes")
        self.assertEqual((code, b"compact_receipt must be 0 or 1" in raw), (400, True))
        code, raw = self.post(f"/ui/needs/{nid}/talk", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                        "text": "Which?"}, TOOL, "?base_revision_auto=yes")
        self.assertEqual(code, 200, raw)
        self.assertNotIn(b"applied", raw)
        # 0 is the same as no parameter: the answer of a call without them, byte for byte
        rid = str(uuid.uuid4())
        plain = self.post(f"/ui/triggers/{tid}/state", {"request_id": rid, "db": "test-generation",
                                                        "base_revision": 1, "action": "pause"}, TOOL)
        zero = self.post(f"/ui/triggers/{tid}/state", {"request_id": rid, "db": "test-generation",
                                                       "base_revision": 1, "action": "pause"}, TOOL,
                         "?compact_receipt=0&base_revision_auto=0")
        self.assertEqual(zero[1], plain[1].replace(b'"replayed": false', b'"replayed": true'))


# ---------------------------------------------------------------- fixtures

def new_card(title="Which name?"):
    hub.t_raise_needs_you("manager", {"title": title, "why": "The owner names it", "what_to_do": "Press one",
                                      "reason": "person", "options": ["Tide", "Harbour"]})
    return hub.q1("SELECT MAX(id) n FROM needs")["n"]


def new_trigger(reason=None):
    """An owner's prompt trigger of vps (test_triggers.make), with one finished run whose reason is `reason` (none
    without it)."""
    fields = {"agent": "vps", "schedule": {"kind": "every", "minutes": 60},
              "task": {"title": "Sum the sales", "details": "Use the export.", "done_when": "Summed.",
                       "needs": "none", "goal_id": None}}
    with hub.LOCK:
        tid = hub.trigger_create(dict(hub.trigger_fields(fields, create=True), request_id=str(uuid.uuid4())),
                                 "owner", CLOCK, created_by="owner")["id"]
    if reason is not None:
        hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,reason,created) "
                "VALUES(?,1,?,0,'skipped',?,?)", (tid, CLOCK - 60, reason, CLOCK - 60))
    return tid


def new_duty(cases=0, title="Answer each refund request within a day.", case_title="Refund request"):
    did = hub.ins("INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,request_id) "
                  "VALUES('vps',?,'active',1,?,?,'manager',?)", (title, CLOCK, CLOCK, str(uuid.uuid4())))
    with hub.transaction():
        hub.DB.executemany("INSERT INTO duty_cases(responsibility,key,title,source,state,opened,by) "
                           "VALUES(?,?,?,'mail','open',?,'vps')",
                           [(did, f"case-{n}", f"{case_title} {n}", CLOCK - 10) for n in range(cases)])
    return did


def new_goal(steps=0, parts=0, part_title="Part", open_tasks=0):
    """A goal with a plan of `steps` steps of `parts` finished parts each, and `open_tasks` open tasks."""
    gid = hub.ins("INSERT INTO goals(title,text,state,revision,limits,created,updated,request_id) "
                  "VALUES('Launch the spring sale','Sell the spring range.','active',1,?,?,?,?)",
                  (json.dumps({"money": None, "tokens": None, "deadline": None, "not_to_do": []}), CLOCK, CLOCK,
                   str(uuid.uuid4())))
    with hub.transaction():
        for n in range(1, steps + 1):
            sid = hub.DB.execute("INSERT INTO goal_steps(goal,n,text,state,created,updated) "
                                 "VALUES(?,?,?,'done',?,?)", (gid, n, f"Step {n}", CLOCK, CLOCK)).lastrowid
            hub.DB.executemany("INSERT INTO tasks(title,owner,requester,state,created,goal_id,step) "
                               "VALUES(?,'vps','manager','completed',?,?,?)",
                               [(f"{part_title} {n}.{p}", CLOCK, gid, sid) for p in range(parts)])
    for n in range(open_tasks):
        hub.ins("INSERT INTO tasks(title,owner,requester,state,created,goal_id) VALUES(?,'vps','manager','queued',?,?)",
                (f"Open task {n}", CLOCK, gid))
    return gid


class Talk(Receipts):
    receipt = "TALK_RECEIPT"

    def talk(self, nid, text, request_id=None, client=MAC, query=""):
        return self.post(f"/ui/needs/{nid}/talk", {"request_id": request_id or str(uuid.uuid4()),
                                                   "db": "test-generation", "text": text}, client, query)

    def reply(self, nid, text):
        hub.t_read_messages("manager", {})      # a reply that names no message answers only one that its agent has read
        with patch.object(hub, "ping_reply", lambda _reply: None):
            hub.t_discuss_need("manager", {"need": f"N-{nid}", "text": text})

    def test_the_first_answer_and_its_repeat_are_byte_identical_and_the_claim_keeps_one_entry(self):
        """A call without compact_receipt=1 answers {need, talk, ok, request_id, client, replayed} as before, and its
        repeat gives the same talk again, byte for byte. Its claim keeps only the owner's entry, in the first
        answer's key order, with the digests that prove the rest. Bug: the claim kept the whole talk (8.4 MB at 350
        entries of 2,000 four-byte characters)."""
        nid = new_card()
        self.assertEqual(self.talk(nid, "Which one costs less?")[0], 200)
        self.reply(nid, "Harbour, by 4 euros a month.")
        rid = str(uuid.uuid4())
        body = {"request_id": rid, "db": "test-generation", "text": "And the setup?"}
        runs = self.ab(f"/ui/needs/{nid}/talk", body)
        self.assert_same_bytes(runs)
        first = json.loads(runs[1][0][1])
        self.assertEqual(list(first), ["need", "talk", "ok", "request_id", "client", "replayed"])
        self.assertEqual(len(first["talk"]), 3)
        kept = self.kept(rid)
        entry = hub.q1("SELECT id FROM need_talk WHERE text='And the setup?'")["id"]
        self.assertEqual(list(kept), ["need", "talk", "ok", "request_id", "client", "replayed", "entry_id",
                                      "talk_count", "text_chars", "text_sha256", "talk_sha256"])
        self.assertEqual(kept, dict(first, talk=[first["talk"][-1]], entry_id=entry, talk_count=3,
                                    text_chars=len("And the setup?"), text_sha256=text_digest("And the setup?"),
                                    talk_sha256=digest(first["talk"])))
        self.assert_never_kept(rid)

    def test_compact_receipt_is_bounded_on_a_discussion_of_8_mb_and_the_claim_stays_small(self):
        """compact_receipt=1: {ok, db, need, request_id, client, replayed, entry, talk_count, applied}, at most 2 KiB
        for the widest X-Fleet-Client and 1 KiB for an ASCII label, first answer and repeat, while the talk holds
        349 entries of 2,000 four-byte characters (8.4 MB in the hub's JSON). Bug: the answer echoes the talk."""
        nid = new_card()
        with hub.transaction():
            hub.DB.executemany("INSERT INTO need_talk(need, ts, who, text) VALUES(?,?,?,?)",
                               [(nid, CLOCK - 1000 + n, "owner" if n % 2 else "manager", STAR * 2000)
                                for n in range(349)])
        for client, most in ((WIDE, 2048), (TOOL, 1024)):
            rid = str(uuid.uuid4())
            code, raw = self.talk(nid, "Which one?", rid, client, "?compact_receipt=1")
            self.assertEqual(code, 200, raw[:400])
            self.assertLessEqual(len(raw), most, client)
            answer = json.loads(raw)
            row = hub.q1("SELECT * FROM need_talk WHERE text='Which one?' ORDER BY id DESC")
            self.assertEqual(answer, {"ok": True, "db": "test-generation", "need": nid, "request_id": rid,
                                      "client": client, "replayed": False,
                                      "entry": {"id": row["id"], "who": "owner", "ts": CLOCK,
                                                "hand": "tool" if client == TOOL else "other", "runtime": None,
                                                "text_chars": 10, "text_sha256": text_digest("Which one?")},
                                      "talk_count": answer["talk_count"], "applied": ["compact_receipt"]})
            self.assertEqual(answer["talk_count"], hub.q1("SELECT COUNT(*) n FROM need_talk WHERE need=?",
                                                          (nid,))["n"])
            self.assertLess(self.kept_bytes(rid), 4096)
            if client == TOOL:
                self.assert_command_read(answer)
            code, again = self.talk(nid, "Which one?", rid, client, "?compact_receipt=1")
            self.assertEqual(json.loads(again), dict(answer, replayed=True))
            self.assertLessEqual(len(again), most)
            self.assert_never_kept(rid)
        # the call without the parameter still answers the whole talk, as before
        code, raw = self.talk(nid, "And now?", client=TOOL)
        self.assertEqual((code, len(json.loads(raw)["talk"])), (200, 352))
        self.assertGreater(len(raw), 8_000_000)

    def test_a_compact_repeat_of_a_claim_that_an_older_hub_kept_names_its_last_entry_of_the_owner(self):
        """A claim kept before these receipts holds the whole talk and no entry_id: compact_receipt=1 gives its last
        entry of the owner's, with id null and talk_count of the kept talk."""
        nid = new_card()
        rid = str(uuid.uuid4())
        talk = [{"who": "owner", "text": "First?", "ts": CLOCK - 9, "hand": None, "runtime": None},
                {"who": "manager", "text": "Yes.", "ts": CLOCK - 8, "hand": None, "runtime": None},
                {"who": "owner", "text": "Second?", "ts": CLOCK - 7, "hand": "tool", "runtime": "codex"}]
        old = {"need": nid, "talk": talk, "ok": True, "request_id": rid, "client": TOOL, "replayed": False}
        hub.ins("INSERT INTO ui_controls(request_id,route,body,client,created,result,hand) VALUES(?,?,?,?,?,?,?)",
                (rid, f"needs/{nid}/talk", json.dumps({"need": nid, "text": "Second?"}, sort_keys=True), TOOL,
                 CLOCK, json.dumps(old), "tool"))
        code, raw = self.talk(nid, "Second?", rid, TOOL, "?compact_receipt=1")
        self.assertEqual(code, 200, raw)
        self.assertEqual(json.loads(raw)["entry"], {"id": None, "who": "owner", "ts": CLOCK - 7, "hand": "tool",
                                                    "runtime": "codex", "text_chars": 7,
                                                    "text_sha256": text_digest("Second?")})
        self.assertEqual(json.loads(raw)["talk_count"], 3)
        # and without the parameter it answers as an older hub does
        self.assertEqual(json.loads(self.talk(nid, "Second?", rid, TOOL)[1]), dict(old, replayed=True))

    def test_a_repeat_follows_the_card_that_replaced_it_byte_for_byte(self):
        """A raise that replaces the card moves its talk to the new card (cards.py): the repeat reads the talk by its
        entry's card now and answers the first answer again, byte for byte (need: the card of the command)."""
        nid = new_card()
        self.assertEqual(self.talk(nid, "Which one costs less?")[0], 200)
        self.reply(nid, "Harbour.")
        rid = str(uuid.uuid4())

        def replace():
            hub.t_raise_needs_you("manager", {"title": "Which name now?", "why": "The owner names it",
                                              "what_to_do": "Press one", "reason": "person",
                                              "options": ["Tide", "Harbour", "Cove"], "replaces": f"N-{nid}"})
            self.assertNotEqual(hub.q1("SELECT need FROM need_talk WHERE text='And the setup?'")["need"], nid)
        self.assert_same_bytes(self.ab(f"/ui/needs/{nid}/talk",
                                       {"request_id": rid, "db": "test-generation", "text": "And the setup?"},
                                       replace))

    def test_a_repeat_after_a_change_of_an_earlier_entry_gives_the_kept_entry(self):
        """A rename of an agent changes the who of its replies (server_keys.AGENT_COLUMNS): the talk is no longer the
        one that the first answer gave, so the repeat gives the kept record, which the apps decode and whose
        talk_count says that entries are left out. So does a deleted entry whose id came back to another row.
        Bug: a repeat without the digest check gives a talk that the first answer never gave."""
        nid = new_card()
        self.assertEqual(self.talk(nid, "Which one costs less?")[0], 200)
        self.reply(nid, "Harbour.")
        rid = str(uuid.uuid4())
        code, first = self.talk(nid, "And the setup?", rid)
        self.assertEqual(code, 200)
        hub.q("UPDATE need_talk SET who='helper' WHERE who='manager'")
        code, raw = self.talk(nid, "And the setup?", rid)
        kept = self.kept(rid)
        self.assertEqual((code, json.loads(raw)), (200, dict(kept, replayed=True)))
        self.assertEqual([(t["who"], t["text"]) for t in json.loads(raw)["talk"]], [("owner", "And the setup?")])
        self.assertEqual(json.loads(raw)["talk_count"], 3)
        hub.q("UPDATE need_talk SET who='manager' WHERE who='helper'")
        self.assertEqual(self.talk(nid, "And the setup?", rid)[1],
                         first.replace(b'"replayed": false', b'"replayed": true'))
        # the owner's row deleted, and its id taken by a row of other words (INTEGER PRIMARY KEY takes a freed
        # largest id again): the kept record, and the talk is not read at all. Bug: a repeat without the check of
        # the row reads a whole talk (of MB) that it then cannot give.
        entry = kept["entry_id"]
        hub.q("DELETE FROM need_talk WHERE id=?", (entry,))
        hub.q("INSERT INTO need_talk(need, ts, who, text) VALUES(?,?,?,?)", (nid, CLOCK, "owner", "Other words"))
        self.assertEqual(hub.q1("SELECT MAX(id) n FROM need_talk")["n"], entry)
        with patch.object(hub, "need_talk_entry", side_effect=AssertionError("the talk was read")):
            self.assertEqual(json.loads(self.talk(nid, "And the setup?", rid)[1]), dict(kept, replayed=True))


class TriggerState(Receipts):
    receipt = "TRIGGER_RECEIPT"

    def state(self, tid, base, action, request_id=None, client=MAC, query="", session=None):
        return self.post(f"/ui/triggers/{tid}/state", {"request_id": request_id or str(uuid.uuid4()),
                                                       "db": "test-generation", "base_revision": base,
                                                       "action": action}, client, query, session)

    def test_a_pause_below_the_clamp_answers_and_repeats_byte_for_byte_and_keeps_the_result_unchanged(self):
        tid = new_trigger(reason="The check found 3 new orders.")
        rid = str(uuid.uuid4())
        runs = self.ab(f"/ui/triggers/{tid}/state", {"request_id": rid, "db": "test-generation", "base_revision": 1,
                                                     "action": "pause"})
        self.assert_same_bytes(runs)
        first = json.loads(runs[1][0][1])
        self.assertEqual(self.kept(rid), first)
        self.assertEqual(first["trigger"]["last_run"]["reason"], "The check found 3 new orders.")

    def test_a_reason_above_the_clamp_is_kept_clamped_and_a_repeat_gives_it_again_byte_for_byte(self):
        """A last run's reason above 4,000 bytes is kept as reason null with reason_preview, reason_chars,
        reason_sha256 and reason_truncated (Triggers.swift reads reason as optional). A repeat on this hub reads it
        again from its run when its scrubbed text has the kept digest, and gives the first answer byte for byte.
        Bug: the claim kept the reason whole (8.4 MB for a check of 138,000 KPIs)."""
        reason = "KPI " + " ".join(f"k{n}=1.5" for n in range(1200))
        tid = new_trigger(reason=reason)
        rid = str(uuid.uuid4())
        runs = self.ab(f"/ui/triggers/{tid}/state", {"request_id": rid, "db": "test-generation", "base_revision": 1,
                                                     "action": "pause"})
        self.assert_same_bytes(runs)
        kept = self.kept(rid)
        last = kept["trigger"]["last_run"]
        self.assertEqual(list(last)[-4:], ["reason_preview", "reason_chars", "reason_sha256", "reason_truncated"])
        self.assertEqual((last["reason"], last["reason_chars"], last["reason_sha256"], last["reason_truncated"]),
                         (None, len(reason), text_digest(reason), True))
        self.assertTrue(reason.startswith(last["reason_preview"]))
        self.assertLessEqual(len(json.dumps(last["reason_preview"])), 1500)
        self.assertIsNone(kept["run"])
        # The scrub of a long reason runs before LOCK, for the keep and for the repeat's check of the kept digest: 8 MB
        # of one run of characters took 48 s with 20 logins registered, and LOCK holds every caller of the hub.
        # Bug: trigger_run_kept scrubs the reason in the keep, under LOCK.
        scrubs, real = [], hub.scrub

        def spy(value):
            if isinstance(value, str) and len(value) > 4000:
                scrubs.append(hub.LOCK._is_owned())
            return real(value)
        tid2, rid2 = new_trigger(reason=reason), str(uuid.uuid4())
        with patch.object(hub, "scrub", spy):
            self.assertEqual(self.state(tid2, 1, "pause", rid2, TOOL, "?compact_receipt=1")[0], 200)
            self.assertEqual(self.state(tid2, 1, "pause", rid2, TOOL)[0], 200)
        self.assertEqual(self.kept(rid2)["trigger"]["last_run"]["reason_truncated"], True)
        self.assertTrue(scrubs)
        self.assertNotIn(True, scrubs)
        # a run whose reason changed, or is gone: the kept record, which the apps decode
        hub.q("UPDATE trigger_runs SET reason='other words' WHERE trigger_id=?", (tid,))
        code, raw = self.state(tid, 1, "pause", rid)
        self.assertEqual((code, json.loads(raw)), (200, dict(kept, replayed=True)))
        hub.q("DELETE FROM trigger_runs WHERE trigger_id=?", (tid,))
        self.assertEqual(json.loads(self.state(tid, 1, "pause", rid)[1]), dict(kept, replayed=True))

    def test_compact_receipt_is_bounded_on_a_reason_of_8_mb(self):
        """compact_receipt=1 on a trigger whose last run's reason is 8,418,058 bytes (a check of 138,000 KPIs):
        at most 8 KiB for the widest X-Fleet-Client and 4 KiB for an ASCII label, with the reason's preview, length
        and digest; the claim holds no reason. The scrub of that reason runs before LOCK (trigger_receipt_prepare)."""
        reason = "".join(f"kpi_{n:06d}=12345.6789; " for n in range(400_000))[:8_418_058]
        for client, most, session in ((WIDE, 8192, "claude-code/1"), (TOOL, 4096, None)):     # both of hand tool
            tid = new_trigger(reason=reason)
            rid = str(uuid.uuid4())
            code, raw = self.state(tid, 1, "pause", rid, client, "?compact_receipt=1&base_revision_auto=1", session)
            self.assertEqual(code, 200, raw[:400])
            self.assertLessEqual(len(raw), most)
            answer = json.loads(raw)
            run = hub.q1("SELECT id FROM trigger_runs WHERE trigger_id=?", (tid,))["id"]
            self.assertEqual(list(answer), ["ok", "db", "request_id", "client", "replayed", "trigger", "run",
                                            "committed_base_revision", "applied"])
            self.assertEqual(answer["trigger"], {"id": tid, "agent": "vps", "state": "paused", "revision": 2,
                                                 "paused_by": "owner", "paused_reason": None,
                                                 "next_due": None, "failures": 0, "updated": CLOCK,
                                                 "last_run_id": run})
            self.assertEqual((answer["run"], answer["committed_base_revision"], answer["applied"]),
                             (None, 1, ["compact_receipt", "base_revision_auto"]))
            self.assertLess(self.kept_bytes(rid), 16_000)
            self.assertEqual(self.kept(rid)["trigger"]["last_run"]["reason_sha256"], text_digest(reason))
            if client == TOOL:
                self.assert_command_read(answer, 1)
            self.assert_never_kept(rid)
            # the repeat, also after a further revision (base_revision_auto=1)
            code, again = self.state(tid, 2, "pause", rid, client, "?compact_receipt=1&base_revision_auto=1",
                                     session)
            self.assertEqual((code, json.loads(again)), (200, dict(answer, replayed=True)))
            # and the repeat without the parameters gives the whole reason again, read from its run
            code, whole = self.state(tid, 1, "pause", rid, client, session=session)
            self.assertEqual(json.loads(whole)["trigger"]["last_run"]["reason"], reason)
            self.assertNotIn(b"reason_truncated", whole)

    def test_a_run_now_keeps_one_clamped_run_for_its_trigger_and_its_run(self):
        """A run now answers the trigger whose last_run is its run (Runtime.swift checks trigger.last_run == run): a
        reason above the clamp is clamped the same way in both, so an older hub's repeat still passes that check; the
        compact run gives the preview, length and digest of its reason."""
        reason = "Started by hand. " + '" ' * 600 + STAR * 1000
        tid = new_trigger()
        real = hub.trigger_state_act

        def act(trigger_id, body):          # a run whose reason is long, as a finished check's can be
            result = real(trigger_id, body)
            hub.q("UPDATE trigger_runs SET reason=? WHERE id=?", (reason, result["run"]["id"]))
            t = hub.trigger_row(trigger_id)
            run = hub.q1("SELECT * FROM trigger_runs WHERE id=?", (result["run"]["id"],))
            return {"trigger": hub.owner_trigger_view(t, CLOCK), "run": hub.run_view(run)}
        rid = str(uuid.uuid4())
        with patch.object(hub, "trigger_state_act", act):
            code, raw = self.state(tid, 1, "run_now", rid, TOOL, "?compact_receipt=1")
        self.assertEqual(code, 200, raw[:600])
        kept = self.kept(rid)
        self.assertEqual(kept["trigger"]["last_run"], kept["run"])
        self.assertEqual((kept["run"]["reason"], kept["run"]["reason_truncated"], kept["run"]["reason_chars"]),
                         (None, True, len(reason)))
        answer = json.loads(raw)
        self.assertEqual({k: answer["run"][k] for k in ("reason_chars", "reason_sha256", "reason_truncated")},
                         {"reason_chars": len(reason), "reason_sha256": text_digest(reason),
                          "reason_truncated": True})
        self.assertNotIn("reason", answer["run"])
        self.assertLessEqual(len(json.dumps(answer["run"]["reason_preview"])), 1500)
        self.assertEqual(answer["trigger"]["last_run_id"], answer["run"]["id"])
        self.assertLessEqual(len(raw), 4096)
        self.assert_command_read(answer, 1)

    def test_base_revision_auto_replays_a_tools_command_across_its_own_revision_and_nothing_else(self):
        """base_revision_auto=1: the owner tools read the revision before each try, so the try after a lost answer
        sends the revision that the first try made. Such a body that differs in base_revision alone, from the same
        client, both of hand tool, replays the first answer with committed_base_revision (the first body's); any
        other difference, a call without the parameter, a claim with no receipt, a removed person's command and
        an app's call are refused as before. Every 200 with it names it in applied, and neither key is kept."""
        tid = new_trigger()
        rid = str(uuid.uuid4())
        code, first = self.state(tid, 1, "pause", rid, TOOL, "?base_revision_auto=1")
        self.assertEqual(code, 200, first)
        first = json.loads(first)
        self.assertEqual((first["committed_base_revision"], first["applied"]), (1, ["base_revision_auto"]))
        self.assertEqual(list(first)[-2:], ["committed_base_revision", "applied"])
        self.assertEqual(self.kept(rid), {k: v for k, v in first.items() if k not in KEPT_NEVER})
        code, again = self.state(tid, 2, "pause", rid, TOOL, "?base_revision_auto=1")
        self.assertEqual((code, json.loads(again)), (200, dict(first, replayed=True)))
        self.assertEqual(hub.trigger_row(tid)["revision"], 2)            # it ran once
        # the same revision again: also with the committed one
        self.assertEqual(json.loads(self.state(tid, 1, "pause", rid, TOOL, "?base_revision_auto=1")[1]),
                         dict(first, replayed=True))
        for why, call in (("without the parameter", lambda: self.state(tid, 2, "pause", rid, TOOL)),
                          ("another action", lambda: self.state(tid, 2, "resume", rid, TOOL, "?base_revision_auto=1")),
                          ("another client", lambda: self.state(tid, 2, "pause", rid, TOOL + "-2",
                                                                "?base_revision_auto=1")),
                          ("an app's hand", lambda: self.state(tid, 2, "pause", rid, MAC, "?base_revision_auto=1"))):
            with self.subTest(why):
                code, raw = call()
                self.assertEqual((code, json.loads(raw).get("code")), (409, "command_reused"), raw)
        # a session's label is a tool's hand too (request_hand)
        rid2 = str(uuid.uuid4())
        self.assertEqual(self.state(tid, 2, "resume", rid2, MAC, "?base_revision_auto=1", "codex/1")[0], 200)
        code, raw = self.state(tid, 3, "resume", rid2, MAC, "?base_revision_auto=1", "codex/1")
        self.assertEqual((code, json.loads(raw)["committed_base_revision"]), (200, 2))
        # an app's own first command is no tool's: its repeat at a new revision stays refused
        rid3 = str(uuid.uuid4())
        self.assertEqual(self.state(tid, 3, "pause", rid3, MAC)[0], 200)
        hub.q("UPDATE ui_controls SET client=? WHERE request_id=?", (TOOL, rid3))
        code, raw = self.state(tid, 4, "pause", rid3, TOOL, "?base_revision_auto=1")
        self.assertEqual((code, json.loads(raw).get("code")), (409, "command_reused"))
        # a claim with no receipt (cut off before it was kept): its outcome is not known
        hub.q("UPDATE ui_controls SET result='' WHERE request_id=?", (rid,))
        code, raw = self.state(tid, 4, "pause", rid, TOOL, "?base_revision_auto=1")
        self.assertEqual((code, json.loads(raw).get("code")), (409, "command_interrupted"))
        # a removed person's command (conversations.REMOVED_COMMAND): no body to compare
        hub.q("UPDATE ui_controls SET body=?, result=? WHERE request_id=?",
              (json.dumps({"removed": True}), json.dumps({"removed": True}), rid))
        code, raw = self.state(tid, 4, "pause", rid, TOOL, "?base_revision_auto=1")
        self.assertEqual((code, json.loads(raw).get("code")), (409, "command_reused"))
        for request_id in (rid2, rid3):
            self.assert_never_kept(request_id)


class DutyState(Receipts):
    receipt = "DUTY_RECEIPT"

    def state(self, did, base, action, request_id=None, client=MAC, query="", note=""):
        return self.post(f"/ui/responsibilities/{did}/state",
                         {"request_id": request_id or str(uuid.uuid4()), "db": "test-generation",
                          "base_revision": base, "action": action, "note": note}, client, query)

    def test_a_pause_below_the_clamps_answers_and_repeats_byte_for_byte(self):
        did = new_duty(cases=3)
        rid = str(uuid.uuid4())
        runs = self.ab(f"/ui/responsibilities/{did}/state", {"request_id": rid, "db": "test-generation",
                                                             "base_revision": 1, "action": "pause", "note": ""})
        self.assert_same_bytes(runs)
        self.assertEqual(self.kept(rid), json.loads(runs[1][0][1]))
        self.assertEqual(len(json.loads(runs[1][0][1])["open_cases"]), 3)

    def test_a_duty_of_many_open_cases_is_kept_bounded_and_answers_compact_in_4_kib(self):
        """More than 500 open cases keep the first 500 with open_cases_count and open_cases_truncated; a duty_view
        above 512 KiB keeps responsibility null (DutyReceipt's optional) and responsibility_summary. The call
        without the parameter still answers the whole duty; compact_receipt=1 answers at most 4 KiB for the widest
        label and 2.5 KiB for an ASCII one, with the first 20 ids. Bug: the claim kept every case."""
        did = new_duty(cases=700, title=STAR * 80 + ". Answer each refund.", case_title="R" * 900)
        rid = str(uuid.uuid4())
        code, raw = self.state(did, 1, "pause", rid)
        self.assertEqual(code, 200)
        full = json.loads(raw)
        self.assertEqual((len(full["open_cases"]), full["responsibility"]["open_cases"]), (700, 700))
        self.assertGreater(len(json.dumps(full["responsibility"])), 512 * 1024)
        kept = self.kept(rid)
        ids = full["open_cases"]
        self.assertEqual(list(kept), ["open_cases", "responsibility", "ok", "request_id", "client", "replayed",
                                      "open_cases_count", "open_cases_truncated", "responsibility_summary"])
        self.assertEqual((kept["open_cases"], kept["open_cases_count"], kept["open_cases_truncated"],
                          kept["responsibility"]), (ids[:500], 700, True, None))
        view = full["responsibility"]
        self.assertEqual(view["title"], STAR * 80)
        self.assertEqual(kept["responsibility_summary"], {
            "id": did, "agent": "vps", "title": view["title"], "state": "paused", "revision": 2, "open_cases": 700,
            "watch_count": 0, "updated": CLOCK})
        self.assertLess(self.kept_bytes(rid), 40_000)
        self.assertEqual(json.loads(self.state(did, 1, "pause", rid)[1]), dict(kept, replayed=True))
        for client, most in ((WIDE, 4096), (TOOL, 2560)):
            rid2 = str(uuid.uuid4())
            base = 2 if client == WIDE else 3
            action = "resume" if client == WIDE else "pause"
            code, raw = self.state(did, base, action, rid2, client, "?compact_receipt=1&base_revision_auto=1")
            self.assertEqual(code, 200, raw)
            self.assertLessEqual(len(raw), most, client)
            answer = json.loads(raw)
            self.assertEqual(list(answer), ["ok", "db", "request_id", "client", "replayed", "responsibility",
                                            "open_cases_count", "open_cases_sample", "open_cases_truncated",
                                            "committed_base_revision", "applied"])
            self.assertEqual((answer["open_cases_count"], answer["open_cases_sample"], answer["open_cases_truncated"],
                              answer["responsibility"]["open_cases"], answer["committed_base_revision"]),
                             (700, ids[:20], True, 700, base))
            if client == TOOL:
                self.assert_command_read(answer, base)
            self.assert_never_kept(rid2)
        # a compact repeat of the first, clamped claim
        code, raw = self.state(did, 1, "pause", rid, MAC, "?compact_receipt=1")
        answer = json.loads(raw)
        self.assertEqual((answer["replayed"], answer["responsibility"], answer["open_cases_count"],
                          answer["open_cases_sample"]), (True, kept["responsibility_summary"], 700, ids[:20]))

    def test_base_revision_auto_refuses_another_note(self):
        did = new_duty(cases=1)
        rid = str(uuid.uuid4())
        code, raw = self.state(did, 1, "pause", rid, TOOL, "?base_revision_auto=1", note="For the holidays.")
        self.assertEqual(code, 200, raw)
        code, raw = self.state(did, 2, "pause", rid, TOOL, "?base_revision_auto=1", note="For the holidays.")
        self.assertEqual((code, json.loads(raw)["replayed"], json.loads(raw)["committed_base_revision"]),
                         (200, True, 1))
        code, raw = self.state(did, 2, "pause", rid, TOOL, "?base_revision_auto=1", note="Another note.")
        self.assertEqual((code, json.loads(raw).get("code")), (409, "command_reused"))
        self.assert_never_kept(rid)


class GoalState(Receipts):
    receipt = "GOAL_RECEIPT"

    def state(self, gid, base, action, request_id=None, client=MAC, query=""):
        return self.post(f"/ui/goals/{gid}/state", {"request_id": request_id or str(uuid.uuid4()),
                                                    "db": "test-generation", "base_revision": base,
                                                    "action": action, "note": ""}, client, query)

    def test_a_pause_of_a_goal_with_no_task_and_no_plan_answers_and_repeats_byte_for_byte(self):
        gid = new_goal()
        rid = str(uuid.uuid4())
        runs = self.ab(f"/ui/goals/{gid}/state", {"request_id": rid, "db": "test-generation", "base_revision": 1,
                                                  "action": "pause", "note": ""})
        self.assert_same_bytes(runs)
        self.assertEqual(self.kept(rid), json.loads(runs[1][0][1]))

    def test_a_plan_below_128_kib_is_kept_whole(self):
        gid = new_goal(steps=3, parts=4)
        rid = str(uuid.uuid4())
        runs = self.ab(f"/ui/goals/{gid}/state", {"request_id": rid, "db": "test-generation", "base_revision": 1,
                                                  "action": "pause", "note": ""})
        self.assert_same_bytes(runs)
        self.assertEqual(len(self.kept(rid)["goal"]["plan"]), 3)
        self.assertNotIn("plan_omitted", self.kept(rid))

    def test_a_plan_above_128_kib_is_kept_without_its_steps_and_answers_compact_in_4_kib(self):
        """A goal_view above 128 KiB with a plan keeps plan [] (every key that Goals.swift reads stays) with
        plan_omitted, plan_count and plan_parts_count; the call without the parameter still answers the whole goal,
        and compact_receipt=1 answers at most 4 KiB for the widest label and 2 KiB for an ASCII one."""
        gid = new_goal(steps=10, parts=30, part_title=STAR * 50)
        rid = str(uuid.uuid4())
        runs = self.ab(f"/ui/goals/{gid}/state", {"request_id": rid, "db": "test-generation", "base_revision": 1,
                                                  "action": "pause", "note": ""})
        (a_first, a_repeat), (b_first, b_repeat) = runs
        self.assertEqual(b_first, a_first)                       # the first answer, byte for byte
        full = json.loads(b_first[1])
        self.assertGreater(len(json.dumps(full["goal"])), 128 * 1024)
        kept = self.kept(rid)
        self.assertEqual(kept, dict(full, goal=dict(full["goal"], plan=[]), plan_omitted=True, plan_count=10,
                                    plan_parts_count=300))
        self.assertEqual(json.loads(b_repeat[1]), dict(kept, replayed=True))
        self.assertLess(self.kept_bytes(rid), 8192)
        for client, most in ((WIDE, 4096), (TOOL, 2048)):
            code, raw = self.state(gid, 1, "pause", rid, MAC, "?compact_receipt=1")
            self.assertEqual(code, 200, raw)
            answer = json.loads(raw)
            self.assertEqual(answer, {"ok": True, "db": "test-generation", "request_id": rid, "client": MAC,
                                      "replayed": True, "goal": {"id": gid, "state": "paused", "paused_by": "owner",
                                                                 "revision": 2, "updated": CLOCK},
                                      "holds_count": 0, "holds_sample": [], "holds_truncated": False,
                                      "applied": ["compact_receipt"]})
            rid2 = str(uuid.uuid4())
            base, action = (2, "resume") if client == WIDE else (3, "pause")
            code, raw = self.state(gid, base, action, rid2, client, "?compact_receipt=1&base_revision_auto=1")
            self.assertEqual(code, 200, raw)
            self.assertLessEqual(len(raw), most)
            answer = json.loads(raw)
            lists = ("resumed", "still_held") if action == "resume" else ("holds",)
            self.assertEqual([k for k in answer if k.endswith(("_count", "_sample", "_truncated"))],
                             [f"{name}_{part}" for name in lists for part in ("count", "sample", "truncated")])
            self.assertEqual(answer["committed_base_revision"], base)
            if client == TOOL:
                self.assert_command_read(answer, base)
            self.assert_never_kept(rid2)

    def test_more_than_500_held_tasks_keep_500_ids_and_answer_20(self):
        """A pause of a goal with 510 open tasks holds each: the claim keeps the first 500 ids with holds_count
        and holds_truncated, and compact_receipt=1 answers the first 20."""
        gid = new_goal(open_tasks=510)
        rid = str(uuid.uuid4())
        code, raw = self.state(gid, 1, "pause", rid, TOOL, "?compact_receipt=1")
        self.assertEqual(code, 200, raw)
        holds = [r["id"] for r in hub.q("SELECT id FROM holds ORDER BY id")]
        self.assertEqual(len(holds), 510)
        answer = json.loads(raw)
        self.assertEqual((answer["holds_count"], answer["holds_sample"], answer["holds_truncated"]),
                         (510, holds[:20], True))
        kept = self.kept(rid)
        self.assertEqual((kept["holds"], kept["holds_count"], kept["holds_truncated"]), (holds[:500], 510, True))
        self.assert_command_read(answer, 1)
        self.assertEqual(json.loads(self.state(gid, 1, "pause", rid, TOOL)[1]), dict(kept, replayed=True))


if __name__ == "__main__":
    unittest.main()
