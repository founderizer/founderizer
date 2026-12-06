"""Tests for Track A · Wave 2B: Hierarchical Owner Knowledge & V5-M1 customer_visible Isolation.

Covers:
- Company-wide (`visibility: "company"`) and multi-level subtree (`visibility: "subtree"`) inheritance via
  `owner_knowledge_shares` and `POST /ui/knowledge/access` (owner feature `knowledge_hierarchy`).
- Dynamic org-tree reparenting (moving an agent into/out of a lead's branch updates inherited access immediately).
- V5-M1 security boundary: inherited company/subtree docs default to `customer_visible=False` and NEVER leak into
  customer conversation windows, conversation-opened tasks, `GET /helper/knowledge/<agent>`, or
  `fleet.knowledge_texts(<agent>)` until explicitly marked `customer_visible=True`.
- Anchor demotion to worker revokes inherited access for anchor and all descendants (never widening to fleet).
- Agent rename (`rename_rows`), agent removal (`remove_rows`), file deletion (`owner_store_rows`), and `migrate()`.

python3 -m unittest -v test_knowledge_hierarchy
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import uuid

import fleet
import hub
import test_ui_api
from leftovers import scratch_home


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (KnowledgeHierarchy,):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def _profile(agent, files=()):
    listed = "".join(f"\n- {p}" for p in files) or "\nNone."
    return (
        f"# Profile: {agent}\n\nWritten by the owner.\n\n**Character.** Clear.\n\n"
        f"**Responsible for.** Help.\n\n**May do without asking.** Read.\n\n**Must ask first.** Spend.\n\n"
        f"**Knowledge files.**\n{listed}\n"
    )


class KnowledgeHierarchy(test_ui_api.OwnerAPI):
    def setUp(self):
        super().setUp()
        self.team_root = Path(tempfile.mkdtemp(prefix="fz-kh-"))
        self.addCleanup(shutil.rmtree, self.team_root, ignore_errors=True)
        # Build a multi-level org tree:
        #   manager -> lead_a -> sublead_a -> worker_a
        #                    \-> support (shell_off)
        #           -> lead_b -> worker_b
        team = {
            "hub": {"machine": "hub", "port": 8765},
            "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
            "agents": {
                "manager": {"role": "manager", "runtime": "claude", "machine": "hub", "title": "Manager", "can": ["shell"]},
                "lead_a": {"role": "lead", "runtime": "claude", "machine": "hub", "title": "Sales Lead", "reports_to": "manager", "can": ["shell"]},
                "sublead_a": {"role": "lead", "runtime": "claude", "machine": "hub", "title": "EMEA Lead", "reports_to": "lead_a", "can": ["shell"]},
                "worker_a": {"role": "worker", "runtime": "claude", "machine": "hub", "title": "AE", "reports_to": "sublead_a", "can": ["shell"]},
                "support": {"role": "worker", "runtime": "claude", "machine": "hub", "title": "Front Desk", "reports_to": "lead_a", "can": []},
                "lead_b": {"role": "lead", "runtime": "claude", "machine": "hub", "title": "Ops Lead", "reports_to": "manager", "can": ["shell"]},
                "worker_b": {"role": "worker", "runtime": "claude", "machine": "hub", "title": "Ops Specialist", "reports_to": "lead_b", "can": ["shell"]},
            }
        }
        (self.team_root / "profiles").mkdir(parents=True)
        self.profiles = {
            "manager": _profile("manager"),
            "lead_a": _profile("lead_a"),
            "sublead_a": _profile("sublead_a"),
            "worker_a": _profile("worker_a"),
            "support": _profile("support", ["knowledge/owner/public-faq.md"]),
            "lead_b": _profile("lead_b"),
            "worker_b": _profile("worker_b"),
        }
        for name, text in self.profiles.items():
            (self.team_root / "profiles" / f"{name}.md").write_text(text, encoding="utf-8")
        self.old_team = hub.TEAM
        hub.TEAM = team
        self.addCleanup(setattr, hub, "TEAM", self.old_team)

        # Avoid git dependency for profiles/catalog in this fast focused suite.
        self._patches = [
            patch.object(hub, "kit_revision", lambda fresh=False: "rev1234567"),
            patch.object(hub, "knowledge_git_entries", lambda: []),
            patch.object(hub, "profile_view", self._profile_view),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

        self.db_id = hub.kv_get("db_id")
        self.handbook = "knowledge/owner/handbook.md"
        self.playbook = "knowledge/owner/sales-playbook.md"
        self.faq = "knowledge/owner/public-faq.md"
        self._store_doc(self.handbook, "# Company Handbook\n\nSource: owner · added 2026-12-05\n\nInternal margin floor 42%.\n")
        self._store_doc(self.playbook, "# Sales Playbook\n\nSource: owner · added 2026-12-05\n\nEnterprise discount rules.\n")
        self._store_doc(self.faq, "# Public FAQ\n\nSource: owner · added 2026-12-05\n\nRefund window is 30 days.\n")

    def _profile_view(self, agent, rev, strict=False):
        text = self.profiles.get(agent, "")
        files = []
        inside = False
        for line in text.splitlines():
            if line.startswith("**Knowledge files.**"):
                inside = True
                continue
            if inside and line.startswith("- "):
                files.append(line[2:].strip())
        return {"sections": [{"key": "knowledge_files", "text": "\n".join(f"- {f}" for f in files)}]}

    def _store_doc(self, path, text):
        data = text.encode("utf-8")
        hub.blob_put(data)
        hub.owner_store_write({path: data}, "owner")
        return hashlib.sha256(data).hexdigest()

    def _set_access(self, payload, req_id=None):
        body = dict(payload, db=self.db_id, request_id=req_id or str(uuid.uuid4()))
        return self.request("/ui/knowledge/access", body)

    def test_company_subtree_inheritance_and_dynamic_reparenting(self):
        # Feature advertised in GET /ui/state and defaults are visibility="agent", customer_visible=False.
        code, state = self.request("/ui/state")
        self.assertEqual(code, 200)
        self.assertIn("knowledge_hierarchy", state["ui_features"])
        by_path = {k["path"]: k for k in state["knowledge"]}
        self.assertEqual(by_path[self.handbook]["scope"], "owner")
        self.assertEqual(by_path[self.handbook]["visibility"], "agent")
        self.assertEqual(by_path[self.handbook]["anchors"], [])
        self.assertFalse(by_path[self.handbook]["customer_visible"])

        # Initially worker_a cannot read handbook or playbook; manager can read everything.
        self.assertEqual([k["path"] for k in hub.knowledge_usable("worker_a")], [])
        self.assertIn(self.handbook, [k["path"] for k in hub.knowledge_usable("manager")])

        # Promote handbook to company-wide -> every agent inherits it (including multi-level descendants).
        rid = str(uuid.uuid4())
        code, res = self._set_access({"path": self.handbook, "visibility": "company"}, req_id=rid)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["visibility"], "company")
        self.assertEqual(res["anchors"], ["manager"])
        self.assertFalse(res["customer_visible"])
        self.assertEqual(set(res["read_by"]), set(hub.TEAM["agents"]))
        # Idempotent replay with same request_id returns replayed=True cleanly.
        code2, res2 = self._set_access({"path": self.handbook, "visibility": "company"}, req_id=rid)
        self.assertEqual(code2, 200)
        self.assertTrue(res2["replayed"])

        # Share sales-playbook with lead_a subtree -> lead_a, sublead_a, worker_a, support inherit it; lead_b/worker_b do NOT.
        code, res = self._set_access({"path": self.playbook, "visibility": "subtree", "anchors": ["lead_a"]})
        self.assertEqual(code, 200, res)
        self.assertEqual(res["visibility"], "subtree")
        self.assertEqual(res["anchors"], ["lead_a"])
        self.assertEqual(set(res["read_by"]), {"manager", "lead_a", "sublead_a", "worker_a", "support"})
        for reader in ("lead_a", "sublead_a", "worker_a", "support"):
            self.assertIn(self.playbook, [k["path"] for k in hub.knowledge_usable(reader)], reader)
            st, _data, _hdr = hub.phone_knowledge({"db": self.db_id, "path": self.playbook}, reader=reader)
            self.assertEqual(st, 200, reader)
        for outsider in ("lead_b", "worker_b"):
            self.assertNotIn(self.playbook, [k["path"] for k in hub.knowledge_usable(outsider)], outsider)
            st, _data, _hdr = hub.phone_knowledge({"db": self.db_id, "path": self.playbook}, reader=outsider)
            self.assertEqual(st, 404, outsider)

        # blob_readable also follows inheritance.
        pb_sha = hub.q1("SELECT sha256 FROM owner_knowledge WHERE path=?", (self.playbook,))["sha256"]
        self.assertTrue(hub.blob_readable("worker_a", pb_sha))
        self.assertFalse(hub.blob_readable("worker_b", pb_sha))

        # Dynamic reparenting: moving worker_b under sublead_a grants access immediately; moving back revokes it.
        hub.TEAM["agents"]["worker_b"]["reports_to"] = "sublead_a"
        self.assertIn(self.playbook, [k["path"] for k in hub.knowledge_usable("worker_b")])
        self.assertTrue(hub.blob_readable("worker_b", pb_sha))
        hub.TEAM["agents"]["worker_b"]["reports_to"] = "lead_b"
        self.assertNotIn(self.playbook, [k["path"] for k in hub.knowledge_usable("worker_b")])
        self.assertFalse(hub.blob_readable("worker_b", pb_sha))

    def test_v5_m1_customer_session_isolation_across_hub_and_fleet(self):
        # Share handbook company-wide with default customer_visible=False.
        code, res = self._set_access({"path": self.handbook, "visibility": "company"})
        self.assertEqual(code, 200, res)
        self.assertFalse(res["customer_visible"])

        # Internal session of support CAN read company handbook + profile-listed FAQ.
        internal_paths = {k["path"] for k in hub.knowledge_usable("support", customer_session=False)}
        self.assertEqual(internal_paths, {self.handbook, self.faq})

        # Customer conversation window (via CALL.context) MUST NOT see non-customer_visible handbook, only profile FAQ!
        old_ctx = getattr(hub.CALL, "context", None)
        hub.CALL.context = ("support", "conversation", "7")
        try:
            self.assertTrue(hub.is_customer_session("support"))
            conv_paths = {k["path"] for k in hub.knowledge_usable("support")}
            self.assertEqual(conv_paths, {self.faq})
        finally:
            hub.CALL.context = old_ctx

        # GET /helper/knowledge/support (used by closed customer starts) excludes handbook until customer_visible=True.
        with patch.object(hub.Handler, "helper_reader", lambda _self, _agent: True):
            code, helper_data = self.request("/helper/knowledge/support")
            self.assertEqual(code, 200, helper_data)
            self.assertEqual(set(helper_data["files"]), {self.faq})

            # fleet.knowledge_texts("support") pulling from the live hub also excludes handbook!
            with patch.object(fleet, "KIT", str(self.team_root)), \
                    patch.object(fleet, "http", lambda m, p, *a, **k: self.request(p)):
                texts = fleet.knowledge_texts("support")
                joined = "\n".join(texts)
                self.assertIn("Refund window is 30 days", joined)
                self.assertNotIn("Internal margin floor 42%", joined)

            # Now explicitly toggle customer_visible=True -> handbook flows into helper_knowledge, fleet, and conv!
            code, res = self._set_access({"path": self.handbook, "customer_visible": True})
            self.assertEqual(code, 200, res)
            self.assertTrue(res["customer_visible"])
            self.assertEqual(res["visibility"], "company")

            code, helper_data = self.request("/helper/knowledge/support")
            self.assertEqual(code, 200)
            self.assertEqual(set(helper_data["files"]), {self.faq, self.handbook})

            with patch.object(fleet, "KIT", str(self.team_root)), \
                    patch.object(fleet, "http", lambda m, p, *a, **k: self.request(p)):
                texts = fleet.knowledge_texts("support")
                joined = "\n".join(texts)
                self.assertIn("Refund window is 30 days", joined)
                self.assertIn("Internal margin floor 42%", joined)

            # Even a closed agent whose profile lists ZERO owner files receives customer_visible company docs!
            with patch.object(fleet, "KIT", str(self.team_root)), \
                    patch.object(fleet, "http", lambda m, p, *a, **k: self.request(p)):
                texts_w = fleet.knowledge_texts("worker_b")
                self.assertIn("Internal margin floor 42%", "\n".join(texts_w))

            # Turning customer_visible back to False immediately hides handbook from closed starts again.
            code, _ = self._set_access({"path": self.handbook, "customer_visible": False})
            self.assertEqual(code, 200)
            code, helper_data = self.request("/helper/knowledge/support")
            self.assertEqual(set(helper_data["files"]), {self.faq})

    def test_anchor_demotion_rename_removal_file_delete_and_validation(self):
        # Validation errors -> 400 / 404.
        for bad in (
            {"path": "knowledge/internal.md", "visibility": "company"},
            {"path": self.playbook, "visibility": "everyone"},
            {"path": self.playbook, "visibility": "company", "anchors": ["manager"]},
            {"path": self.playbook, "visibility": "subtree", "anchors": []},
            {"path": self.playbook, "visibility": "subtree", "anchors": ["manager"]},
            {"path": self.playbook, "anchors": ["worker_a"]},        # worker cannot be anchor
            {"path": self.playbook, "anchors": ["no_such_agent"]},
            {"path": self.playbook, "customer_visible": "yes"},
            {"path": self.playbook},                                 # nothing to change
        ):
            code, _ = self._set_access(bad)
            self.assertEqual(code, 400, bad)
        code, _ = self._set_access({"path": "knowledge/owner/missing.md", "visibility": "company"})
        self.assertEqual(code, 404)

        # Share playbook at lead_a.
        code, _ = self._set_access({"path": self.playbook, "visibility": "subtree", "anchors": ["lead_a"]})
        self.assertEqual(code, 200)
        self.assertIn(self.playbook, [k["path"] for k in hub.knowledge_usable("worker_a")])

        # Demoting lead_a to worker immediately revokes inherited access for lead_a and all descendants (never widens!).
        hub.TEAM["agents"]["lead_a"]["role"] = "worker"
        for who in ("lead_a", "sublead_a", "worker_a", "worker_b"):
            self.assertNotIn(self.playbook, [k["path"] for k in hub.knowledge_usable(who)], who)
        entry = next(k for k in hub.knowledge_entries() if k["path"] == self.playbook)
        self.assertEqual((entry["visibility"], entry["anchors"]), ("agent", []))

        # Restore lead_a role, then rename lead_a -> lead_x via rename_rows (even with a stale lead_x share present!).
        hub.TEAM["agents"]["lead_a"]["role"] = "lead"
        with hub.transaction():
            hub.DB.execute("INSERT INTO owner_knowledge_shares(path, anchor) VALUES(?, ?)", (self.playbook, "lead_x"))
            hub.rename_rows("lead_a", "lead_x", hub.now())
        anchors = [r["anchor"] for r in hub.q("SELECT anchor FROM owner_knowledge_shares WHERE path=?", (self.playbook,))]
        self.assertEqual(anchors, ["lead_x"])

        # Removing lead_x deletes its share rows cleanly.
        with hub.transaction():
            hub.remove_rows("lead_x", hub.now())
        anchors = [r["anchor"] for r in hub.q("SELECT anchor FROM owner_knowledge_shares WHERE path=?", (self.playbook,))]
        self.assertEqual(anchors, [])

        # Re-share handbook company-wide, then delete handbook via owner_store_write -> shares cascade-deleted!
        code, _ = self._set_access({"path": self.handbook, "visibility": "company"})
        self.assertEqual(code, 200)
        hub.owner_store_write({self.handbook: None}, "owner")
        self.assertEqual(hub.q("SELECT * FROM owner_knowledge_shares WHERE path=?", (self.handbook,)), [])

    def test_migrate_adds_customer_visible_to_legacy_owner_knowledge_table(self):
        # Simulate a pre-Wave-2B database whose owner_knowledge table lacks customer_visible.
        old_db = hub.DB
        mem = sqlite3.connect(":memory:")
        mem.row_factory = sqlite3.Row
        mem.executescript(hub.SCHEMA)
        mem.execute("DROP TABLE owner_knowledge")
        mem.execute(
            "CREATE TABLE owner_knowledge(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, "
            "oid TEXT NOT NULL, title TEXT, source TEXT, revision INTEGER NOT NULL DEFAULT 1, "
            "updated_at REAL NOT NULL, by TEXT NOT NULL DEFAULT 'owner')"
        )
        mem.execute(
            "INSERT INTO owner_knowledge VALUES('knowledge/owner/a.md', ?, 10, 'oid1', 'A', 'src', 1, 1.0, 'owner')",
            ("0" * 64,),
        )
        hub.DB = mem
        try:
            hub.migrate(schema_stepped=True)
            cols = {r["name"] for r in mem.execute("PRAGMA table_info(owner_knowledge)").fetchall()}
            self.assertIn("customer_visible", cols)
            row = mem.execute("SELECT customer_visible FROM owner_knowledge WHERE path='knowledge/owner/a.md'").fetchone()
            self.assertEqual(row["customer_visible"], 0)
        finally:
            hub.DB = old_db
            mem.close()


if __name__ == "__main__":
    unittest.main()
