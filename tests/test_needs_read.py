"""Owner-only Needs-you reads (SPEC-V34 3.A3). Exercise the HTTP wire with an isolated hub."""
import hashlib
import json
import unittest
import urllib.parse
import urllib.request
from unittest.mock import patch

import hidden
import hub
from leftovers import scratch_home
from test_ui_api import OwnerAPI


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(NeedsRead(name) for name in NeedsRead.__dict__ if name.startswith("test_"))


DB = "test-generation"
MAX_ID = 2**63 - 1
FACE = "\U0001f600"
HEAVY = '\u2028\u2029\x01"\\' + FACE


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compact(value):
    return canonical(value).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def double(value):
    return len(compact(compact(value)).encode())


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class NeedsRead(OwnerAPI):
    def card(self, **kw):
        values = dict(dict(title="Choose", why="Two options", raised=42, by="manager", kind="work"), **kw)
        return hub.ins("INSERT INTO needs (" + ",".join(values) + ") VALUES (" + ",".join("?" * len(values)) + ")",
                       tuple(values.values()))

    def talk(self, nid, text, entry=None):
        return hub.ins("INSERT INTO need_talk(id,need,who,text,ts) VALUES(?,?,'manager',?,43)", (entry, nid, text))

    def read_path(self, nid=None, **query):
        path = "/ui/needs" if nid is None else f"/ui/needs/{nid}"
        return path + "?" + urllib.parse.urlencode(query)

    def read(self, nid=None, **query):
        req = urllib.request.Request(self.base + self.read_path(nid, **query),
                                     headers={"Accept-Encoding": "identity", "X-Fleet-Client": "founderizer-swift/1/test"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as response:
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            raw = response.read()
        answer = json.loads(raw)
        self.assertEqual(answer["db"], DB)
        self.assertEqual(answer["applied"], sorted(set(query) - {"db"}))
        if query.get("clean_hidden") == 1:
            cap = 40000 if nid is None else 44000 if query.get("section") in ("talk", "versions") else 48000
            self.assertLessEqual(len(raw), cap)
            self.assertLessEqual(double(answer), cap)
            self.assertEqual(answer["_mcp_meta"]["boot"], hub.CHANGE["boot"])
        else:
            self.assertNotIn("_mcp_meta", answer)
        return answer

    def refused(self, status, code, nid=None, **query):
        got, body = self.request(self.read_path(nid, **query))
        self.assertEqual((got, body.get("code")), (status, code), body)

    def test_open_deferred_answered_and_former_agent(self):
        first = self.card()
        old = self.card(later_until=hub.now() - 1, by="former")
        later = self.card(later_until=hub.now() + 3600, by="former")
        done = self.card(answer="", answered=44, later_until=hub.now() + 3600)
        for state, ids in (("open", [old, first]), ("deferred", [later]), ("all_open", [later, old, first]),
                           ("answered", [done]), ("all", [done, later, old, first])):
            page = self.read(state=state, clean_hidden=1)
            self.assertEqual(page["state"], state)
            self.assertEqual([n["id"] for n in page["needs"]], ids)
            self.assertFalse(page["more"])
            self.assertIsNone(page["next_before"])
        self.assertEqual(self.read()["state"], "open")
        self.assertEqual([n["id"] for n in self.read(agent="former", state="all")["needs"]], [later, old])
        empty = self.read(agent="former", state="answered", clean_hidden=1)
        self.assertEqual((empty["needs"], empty["more"], empty["next_before"]), ([], False, None))

    def test_list_defaults_card_eleven_and_signed_64_bit_cursor(self):
        for i in range(22):
            self.card(id=MAX_ID - i)
        page = self.read()
        self.assertEqual(len(page["needs"]), 20)
        self.assertEqual(page["needs"][10]["id"], MAX_ID - 10)
        self.assertEqual(page["next_before"], MAX_ID - 19)
        for before in (MAX_ID, page["next_before"]):
            part = self.read(state="all", agent="manager", limit=1, before=before, db=DB, clean_hidden=1)
            self.assertEqual(part["next_before"], before - 1)
        self.assertEqual(self.read(MAX_ID)["id"], MAX_ID)

    def test_discovery_packs_whole_headers_and_advances_under_both_byte_caps(self):
        options = [FACE * 50] * 6
        for i in range(50):
            self.card(title=FACE * 70, why="\u2028\u2029" * 70, recommended=FACE * 50,
                      details=FACE * 10, options=json.dumps(options))
        shell = self.read(limit=50, clean_hidden=0)
        self.assertEqual(len(shell["needs"]), 50)
        self.assertGreater(double(shell), 40000)
        self.assertEqual(shell["needs"][-1]["options"], options)
        self.assertEqual(shell["needs"][0]["details_bytes"], 40)
        ids, params = [], {}
        while True:
            page = self.read(limit=50, clean_hidden=1, **params)
            self.assertTrue(page["needs"])
            for item in page["needs"]:
                self.assertLessEqual(double(item), 2000)
                self.assertTrue(item["options_truncated"])
                self.assertTrue(item["has_details"])
                self.assertNotIn("details", item)
                ids.append(item["id"])
            if not page["more"]:
                self.assertIsNone(page["next_before"])
                break
            self.assertEqual(page["next_before"], ids[-1])
            self.assertLess(ids[-1], params.get("before", 51))
            params = dict(db=DB, before=ids[-1])
        self.assertEqual(ids, list(range(50, 0, -1)))

    def test_core_keys_are_the_public_view_plus_only_the_route_fields(self):
        nid = self.card(approval="private", team_plan="private", person=13, sign_in_agent="private",
                        run_command="echo ok", run_on="mac", run_status=0, run_output="\x01" * 2000)
        view = hub.need_view(hub.q1("SELECT * FROM needs WHERE id=?", (nid,)))
        card = self.read(nid, clean_hidden=1)
        extra = {"db", "applied", "_mcp_meta", "card_sha256", "details_is_door_script", "door_script_sha256",
                 "door_script_masked", "talk_count", "talk_more", "next_talk_before", "versions_count", "omitted_fields"}
        self.assertEqual(set(card), (set(view) - {"versions"}) | extra)
        self.assertEqual({k: card[k] for k in card.keys() - extra}, {k: v for k, v in view.items() if k != "versions"})
        self.assertNotIn("private", canonical(card))
        self.assertEqual(card["omitted_fields"], [])
        self.assertIsNone(card["door_script_sha256"])
        self.assertEqual(card["_mcp_meta"], {"boot": hub.CHANGE["boot"]})
        self.assertIn("owner_mcp_briefing", hub.ui_features())

    def test_door_exact_fence_and_literal_escape_survive_hidden_cleaning(self):
        script = ("echo \\u200b\n" * 519).ljust(16000, "x")
        nid = self.card(door_script=script, details=hub.door_script_details(script))
        card = self.read(nid, clean_hidden=1)
        self.assertIsNone(card["details"])
        self.assertTrue(card["details_is_door_script"])
        self.assertEqual(card["door_script"], script)
        self.assertFalse(card["door_script_masked"])
        self.assertEqual(card["door_script_sha256"], digest(script))
        self.assertNotIn("hidden_removed", card["_mcp_meta"])
        extra = r"Other words and a literal \u200b"
        hub.q("UPDATE needs SET details=? WHERE id=?", (extra, nid))
        card = self.read(nid, clean_hidden=1)
        self.assertFalse(card["details_is_door_script"])
        self.assertEqual(card["details"], extra)
        self.assertEqual(self.read(nid, db=DB, field="details", card_sha256=card["card_sha256"],
                                   clean_hidden=1)["text"], extra)

    def test_scrub_precedes_preview_slicing_hidden_filter_and_raw_escape(self):
        login = "nightdesk-west"
        text = "prefix " + login + " suffix"
        nid = self.card(door_script=text, details=hub.door_script_details(text), why=text, options=json.dumps([text]),
                        answer=text, title="Look\u200b here", question_quotes=json.dumps([dict(agent="sam", text=text)]))
        self.talk(nid, text)
        old = self.read(nid)["card_sha256"]
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
                ("sample", "nr", digest("nr" + login), len(login), ""))
        self.refused(409, "card_changed", nid, field="answer", db=DB, card_sha256=old)
        self.assertEqual(self.read(state="answered")["needs"][0]["why"], hub.MASK)
        for flags in ({}, {"clean_hidden": 1}, {"clean_hidden": 1, "raw_escaped": 1}):
            card = self.read(nid, **flags)
            self.assertTrue(card["door_script_masked"])
            self.assertIsNone(card["door_script_sha256"])
            self.assertEqual(card["asked_questions"][0]["text"], hub.MASK)
            self.assertNotIn(login, canonical(card))
            part = self.read(nid, db=DB, field="answer", card_sha256=card["card_sha256"],
                             field_offset=8, field_limit_chars=5, **flags)
            self.assertEqual(part["text"], hub.MASK[8:13])
            self.assertEqual(part["field_sha256"], digest(hub.MASK))
            if flags:
                self.assertTrue(card["_mcp_meta"]["masked"])
        self.assertEqual(self.read(nid, section="talk", clean_hidden=1)["talk"][0]["text"], hub.MASK)
        self.assertEqual(self.read(state="answered", clean_hidden=1)["needs"][0]["options"], [hub.MASK])

    def test_hidden_counts_filter_failure_and_raw_inspection(self):
        nid = self.card(title="a\u200bb", why="caf\u00e9", options=json.dumps(["x\u200by"]))
        self.assertEqual(self.read(nid)["title"], "a\u200bb")
        for page in (self.read(nid, clean_hidden=1), self.read(clean_hidden=1)):
            self.assertEqual(page["_mcp_meta"], {"boot": hub.CHANGE["boot"], "hidden_removed": 2})
            item = page["needs"][0] if "needs" in page else page
            self.assertEqual((item["title"], item["options"]), ("ab", ["xy"]))
        raw = self.read(nid, clean_hidden=1, raw_escaped=1)
        self.assertEqual((raw["title"], raw["why"]), (r"a\u200bb", r"caf\u00e9"))
        self.assertTrue(raw["_mcp_meta"]["raw_escaped"])
        pin = dict(db=DB, field="title", card_sha256=raw["card_sha256"])
        self.assertEqual(self.read(nid, clean_hidden=1, field_offset=1, **pin)["text"], "b")
        self.assertEqual(self.read(nid, clean_hidden=1, raw_escaped=1, **pin)["text"], raw["title"])
        self.assertEqual(self.read(nid, field_offset=MAX_ID, **pin)["text"], "")
        with patch.object(hub, "hidden_counted", return_value=("do not show", 0, 0, "failed")):
            card = self.read(nid, clean_hidden=1)
            self.assertEqual(card["title"], hidden.WITHHELD)
            self.assertTrue(card["_mcp_meta"]["hidden_withheld"])
            self.assertEqual(self.read(nid, clean_hidden=1, raw_escaped=1, **pin)["text"], hidden.WITHHELD)

    def test_talk_newest_first_limits_replacement_and_no_card_digest_on_continuation(self):
        nid = self.card()
        ids = [self.talk(nid, HEAVY * 300, 2**53 + i) for i in range(24)]
        shell = self.read(nid)
        self.assertEqual([r["id"] for r in shell["talk"]], ids[::-1][:20])
        self.assertGreater(double(shell), 48000)
        card = self.read(nid, clean_hidden=1, talk_limit=100)
        self.assertEqual(card["talk_count"], 24)
        self.assertTrue(card["talk_more"])
        self.assertEqual(card["next_talk_before"], card["talk"][-1]["id"])
        self.assertEqual(set(card["talk"][0]), {"id", "who", "text", "ts", "hand", "runtime"})
        none = self.read(nid, talk_limit=0)
        self.assertEqual((none["talk"], none["talk_more"], none["next_talk_before"]), ([], True, None))
        after = self.read(nid, section="talk", db=DB, talk_before=card["next_talk_before"], talk_limit=1)
        self.assertEqual(after["talk_count"], 24)
        self.assertEqual(after["talk"][0]["id"], card["next_talk_before"] - 1)
        seen, query = [], {}
        while True:
            page = self.read(nid, section="talk", talk_limit=100, clean_hidden=1, **query)
            self.assertNotIn("card_sha256", page)
            self.assertEqual(page["talk_count"], 24)
            self.assertTrue(page["talk"])
            seen.extend(t["id"] for t in page["talk"])
            if not page["talk_more"]:
                self.assertIsNone(page["next_talk_before"])
                break
            self.assertEqual(page["next_talk_before"], seen[-1])
            self.assertLess(seen[-1], query.get("talk_before", MAX_ID))
            query = dict(db=DB, talk_before=seen[-1])
        self.assertEqual(seen, ids[::-1])
        new = self.card()
        hub.q("UPDATE needs SET replaced_by=? WHERE id=?", (new, nid))
        hub.q("UPDATE need_talk SET need=? WHERE need=?", (new, nid))
        moved = self.read(nid, section="talk", db=DB, talk_before=ids[-1])
        self.assertEqual((moved["replaced_by"], moved["talk"]), (new, []))

    def test_long_legacy_clarification_advances_and_can_be_read_whole(self):
        # A previous secret request's answer can become a discussion entry (vault_sync).
        nid = self.card(kind="secret")
        older = self.talk(nid, "First")
        huge = FACE * 16000
        newest = self.talk(nid, huge)
        first = self.read(nid, section="talk", clean_hidden=1)
        self.assertTrue(first["talk"])
        entry = first["talk"][0]
        self.assertEqual(entry["id"], newest)
        self.assertTrue(entry["text_truncated"])
        self.assertLessEqual(double(entry["text"]), 1500)
        self.assertEqual(first["next_talk_before"], newest)
        last = self.read(nid, section="talk", clean_hidden=1, db=DB, talk_before=newest)
        self.assertEqual([r["id"] for r in last["talk"]], [older])
        self.assertFalse(last["talk_more"])
        self.assertEqual(self.read(nid, section="talk")["talk"][0]["text"], huge)
        card = self.read(nid, clean_hidden=1)
        query = dict(db=DB, field="talk", card_sha256=card["card_sha256"], clean_hidden=1)
        parts = []
        while True:
            part = self.read(nid, **query)
            parts.append(part["text"])
            if not part["field_more"]:
                break
            query["field_offset"] = part["next_field_offset"]
        self.assertEqual(json.loads("".join(parts))[-1]["text"], huge)

    def recover(self, nid, entry, value):
        text = value if isinstance(value, str) else canonical(value)
        self.assertEqual(set(entry), {"field", "field_encoding", "field_sha256", "chars", "fetch"})
        self.assertEqual(entry["field_encoding"], "string" if isinstance(value, str) else "canonical_json")
        self.assertEqual((entry["chars"], entry["field_sha256"]), (len(text), digest(text)))
        offset, parts = 0, []
        while True:
            part = self.read(nid, **entry["fetch"], field_offset=offset, field_limit_chars=8000)
            for key in ("field", "field_encoding", "field_sha256", "chars"):
                self.assertEqual(part[key], entry[key])
            self.assertEqual(part["field_offset"], offset)
            self.assertTrue(0 < len(part["text"]) <= 8000)
            parts.append(part["text"])
            offset += len(part["text"])
            if not part["field_more"]:
                self.assertIsNone(part["next_field_offset"])
                break
            self.assertEqual(part["next_field_offset"], offset)
        self.assertEqual("".join(parts), text)
        return parts

    def test_versions_before_is_an_id_and_version_index_is_absolute(self):
        for i in range(20):
            self.card(replaced_by=i + 2, answer="Replaced", why=str(i))
        nid = self.card(answer=FACE * 16000, answered=45)
        card = self.read(nid, clean_hidden=1)
        self.assertNotIn("versions", card)
        self.assertEqual(card["versions_count"], 20)
        self.recover(nid, card["omitted_fields"][0], FACE * 16000)
        first = self.read(nid, section="versions", clean_hidden=1)
        self.assertEqual(first["card_sha256"], card["card_sha256"])
        self.assertEqual(first["next_versions_before"], 11)
        last = self.read(nid, section="versions", versions_before=11, versions_limit=20, db=DB, clean_hidden=1)
        self.assertFalse(last["versions_more"])
        self.assertIsNone(last["next_versions_before"])
        self.assertEqual([v["id"] for v in first["versions"] + last["versions"]], list(range(20, 0, -1)))
        options = [HEAVY * 3000, "Other"]
        hub.q("UPDATE needs SET options=? WHERE id=20", (json.dumps(options),))
        page = self.read(nid, section="versions", clean_hidden=1)
        version = page["versions"][0]
        self.assertEqual(version["version_index"], 19)
        entry = version["omitted_version_fields"][0]
        self.assertEqual(entry["fetch"]["version_index"], 19)
        self.recover(nid, entry, options)
        hub.q("UPDATE needs SET why='changed' WHERE id=20")
        self.refused(409, "card_changed", nid, **entry["fetch"])

    def test_general_withholding_largest_first_and_slices_are_bound_to_the_complete_card(self):
        answer = "\u2028\u2029" * 8000
        nid = self.card(answer=answer, details="d" * 49000)
        self.talk(nid, "newest")
        card = self.read(nid, clean_hidden=1)
        self.assertEqual([e["field"] for e in card["omitted_fields"]], ["answer", "details"])
        self.assertEqual(card["talk"][0]["text"], "newest")
        entry = card["omitted_fields"][0]
        parts = self.recover(nid, entry, answer)
        self.assertLess(len(parts[0]), 8000)
        self.assertEqual(len(self.read(nid, db=DB, field="answer", card_sha256=card["card_sha256"])["text"]), 8000)
        hub.q("UPDATE needs SET todo='changed' WHERE id=?", (nid,))
        self.refused(409, "card_changed", nid, **entry["fetch"])

    def test_long_public_text_and_options_have_recoverable_previews(self):
        long = HEAVY * 3000
        nid = self.card(title=long, why=long, recommended=long, options=json.dumps([long] * 2))
        header = self.read(clean_hidden=1)["needs"][0]
        self.assertLessEqual(double(header), 2000)
        self.assertTrue(header["options_truncated"])
        self.assertEqual(header["by"], "manager")
        card = self.read(nid, clean_hidden=1)
        self.assertTrue(long.startswith(card["title"]))
        self.assertLessEqual(double(card["title"]), 1500)
        self.assertEqual({e["field"] for e in card["omitted_fields"]}, {"title", "why", "recommended", "options"})
        self.recover(nid, card["omitted_fields"][0], [long, long])
        self.recover(nid, next(e for e in card["omitted_fields"] if e["field"] == "title"), long)

    def test_structured_secret_and_proposal_and_unbounded_public_fields(self):
        secret = {"tasks": list(range(10000, 20000)), "kind": "login"}
        proposal = {"kind": "change", "changes": [{"text": FACE * 14000, "name": "new"}]}
        quotes = [{"agent": "manager", "text": "a" * 51000}]
        for values, expected in ((dict(kind="secret", secret=json.dumps(dict(secret, failed="private"))),
                                  dict(secret=secret)),
                                 (dict(proposal=json.dumps(dict(proposal, hub="private")), question_quotes=json.dumps(quotes)),
                                  dict(proposal=proposal, asked_questions=quotes))):
            nid = self.card(**values)
            plain = self.read(nid)
            self.assertEqual(plain["omitted_fields"], [])
            self.assertNotIn("private", canonical(plain))
            card = self.read(nid, clean_hidden=1)
            self.assertEqual({e["field"] for e in card["omitted_fields"]}, set(expected))
            for entry in card["omitted_fields"]:
                self.recover(nid, entry, expected[entry["field"]])

    def test_generation_is_optional_only_for_first_pages(self):
        nid = self.card()
        for which, query in ((None, {}), (nid, {}), (nid, dict(section="talk")), (nid, dict(section="versions"))):
            self.read(which, **query)
            self.refused(409, "hub_changed", which, db="other", **query)
        field = dict(field="title", card_sha256="a" * 64)
        for which, query in ((None, dict(before=1)), (nid, dict(section="talk", talk_before=1)),
                             (nid, dict(section="versions", versions_before=1)), (nid, field),
                             (nid, dict(field, section="version_field", version_index=0))):
            self.refused(409, "hub_changed", which, **query)
            self.refused(409, "hub_changed", which, db="other", **query)
        self.refused(404, "no_such_need", MAX_ID)

    def test_bad_values_and_illegal_mode_combinations_are_400(self):
        nid = self.card()
        sha = self.read(nid)["card_sha256"]
        field = dict(field="why", card_sha256=sha)
        for bad in (0, -1, MAX_ID + 1, "1" * 4500, "abc"):
            self.refused(400, None, bad)
        for bad in (dict(state="closed"), dict(agent=""), dict(agent="two words"), dict(raw_escaped=1),
                    dict(limit=0), dict(limit=51), dict(limit="1.0"), dict(before=0), dict(before=MAX_ID + 1),
                    dict(clean_hidden=2), dict(unknown=1)):
            self.refused(400, None, db=DB, **bad)
        for bad in (dict(section=""), dict(section="other"), dict(talk_limit=101), dict(talk_limit=-1),
                    dict(talk_before=1), dict(versions_limit=1), dict(versions_before=1), dict(raw_escaped="true"),
                    dict(section="talk", talk_limit=0), dict(section="talk", talk_before=MAX_ID + 1),
                    dict(section="versions", versions_limit=21), dict(section="versions", versions_before=0),
                    dict(section="versions", talk_limit=1), dict(section="talk", card_sha256=sha),
                    dict(section="versions", card_sha256=sha), dict(section="talk", **field), dict(card_sha256=sha),
                    dict(field="title"), dict(field, card_sha256="bad"), dict(field_offset=0), dict(field_limit_chars=1),
                    dict(field, field_offset=MAX_ID + 1), dict(field, field_limit_chars=8001), dict(field, talk_limit=1),
                    dict(field, version_index=0), dict(field, section="version_field"),
                    dict(field, section="version_field", version_index=0), dict(field, field="approval"),
                    dict(field, field="versions"), dict(field, field="person"), dict(field, field="card_sha256")):
            self.refused(400, None, nid, db=DB, **bad)


if __name__ == "__main__":
    unittest.main()
