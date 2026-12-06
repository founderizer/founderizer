"""Tests for Track A · Wave 4A: OpenCode ACP Session `permissions` Tool-Lock (V5-M3).

Covers:
- OpenCode.config(account, form="chat") writes default-deny `*` first, then explicit allows ONLY for exact
  `fleet_<tool>` entries in `chat_tools`, followed by the explicit deny tail (`execute`, `opencode_*`, `webfetch`,
  `websearch`), and raises ValueError if `chat_tools` is empty (fail-closed).
- OpenCode.is_locked(meta, session_folder, form="chat") validates on-disk `opencode.json` (with O_NOFOLLOW) and
  returns False if missing, unlocked (task config), symlinked, missing default-deny `*`, or allowing any tool
  outside `fleet_<chat_tools>`.
- OpenCode.permits(tool_call, "chat") permits ONLY allowed `fleet_<tool>` calls and denies shell/bash/webfetch/etc.
- OpenCode.reads_messages() recognizes `fleet_read_messages` and `fleet: read_messages`.
- Task configs (`form=None`) remain unchanged (`execute`, `opencode_*`, `webfetch` denied).

python3 -m unittest -v test_opencode_lock
"""

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import acp_programs


class OpenCodeChatLock(unittest.TestCase):
    ACCOUNT = {"provider": "google", "model": "google/gemini-2.5-pro", "key_env": "FLEET_MODEL_KEY"}
    CHAT_TOOLS = frozenset(("read_messages", "tell_owner", "message_owner", "read_knowledge", "search_knowledge"))

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="fz-oc-lock-"))
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        self.adapter = acp_programs.OpenCode(str(self.home))

    def test_chat_config_enforces_default_deny_and_exact_fleet_allowlist(self):
        # Fail-closed when chat_tools is empty.
        with self.assertRaises(ValueError):
            self.adapter.config(self.ACCOUNT, form="chat")

        self.adapter.chat_tools = self.CHAT_TOOLS
        cfg = self.adapter.config(self.ACCOUNT, form="chat")
        perms = cfg["permissions"]
        # First rule MUST be default-deny *.
        self.assertEqual(perms[0], {"action": "*", "resource": "*", "effect": "deny"})
        allows = [r["action"] for r in perms if r["effect"] == "allow"]
        self.assertEqual(allows, sorted(f"fleet_{t}" for t in self.CHAT_TOOLS))
        for tail in acp_programs.OpenCode.CHAT_DENY_TAIL:
            self.assertIn(tail, perms)

        # Task config (form=None) keeps normal full-task permissions without default-deny *.
        task_cfg = self.adapter.config(self.ACCOUNT)
        self.assertNotIn({"action": "*", "resource": "*", "effect": "deny"}, task_cfg["permissions"])
        self.assertIn({"action": "execute", "resource": "*", "effect": "deny"}, task_cfg["permissions"])

    def test_is_locked_verifies_on_disk_config_and_rejects_tampering_or_symlinks(self):
        self.adapter.chat_tools = self.CHAT_TOOLS
        folder = self.adapter.prepare("sess-chat-1", system="Chat rules", account=self.ACCOUNT, form="chat")
        self.assertTrue(self.adapter.is_locked({}, folder, "chat"))
        # Wrong form or missing folder fails closed.
        self.assertFalse(self.adapter.is_locked({}, folder, "manager"))
        self.assertFalse(self.adapter.is_locked({}, None, "chat"))
        self.assertFalse(self.adapter.is_locked({}, str(self.home / "nope"), "chat"))

        # Normal task folder (without form="chat") is NOT locked for chat.
        task_folder = self.adapter.prepare("sess-task-1", system="Task rules", account=self.ACCOUNT)
        self.assertFalse(self.adapter.is_locked({}, task_folder, "chat"))

        # Adding an unauthorized allow rule (e.g., shell) fails verification!
        cfg_path = Path(folder) / "opencode.json"
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        tampered = json.loads(json.dumps(data))
        tampered["permissions"].insert(1, {"action": "shell", "resource": "*", "effect": "allow"})
        cfg_path.write_text(json.dumps(tampered), encoding="utf-8")
        self.assertFalse(self.adapter.is_locked({}, folder, "chat"))

        # Dropping default-deny * fails verification!
        no_deny = json.loads(json.dumps(data))
        no_deny["permissions"] = no_deny["permissions"][1:]
        cfg_path.write_text(json.dumps(no_deny), encoding="utf-8")
        self.assertFalse(self.adapter.is_locked({}, folder, "chat"))

        # Replacing opencode.json with a symlink fails verification (O_NOFOLLOW)!
        outside = self.home / "outside.json"
        outside.write_text(json.dumps(data), encoding="utf-8")
        cfg_path.unlink()
        os.symlink(outside, cfg_path)
        self.assertFalse(self.adapter.is_locked({}, folder, "chat"))

    def test_permits_and_reads_messages_for_chat_policy(self):
        self.adapter.chat_tools = self.CHAT_TOOLS
        self.assertTrue(self.adapter.permits({"title": "fleet_read_messages"}, "chat"))
        self.assertTrue(self.adapter.permits({"title": "fleet: tell_owner"}, "chat"))
        for bad in ("shell", "bash", "execute", "webfetch", "websearch", "opencode_sessions",
                    "fleet_create_task", "fleet_open_work"):
            self.assertFalse(self.adapter.permits({"title": bad}, "chat"), bad)
        self.assertTrue(self.adapter.permits({"title": "shell"}, "full"))

        self.assertTrue(self.adapter.reads_messages({"title": "fleet_read_messages"}))
        self.assertTrue(self.adapter.reads_messages({"title": "fleet: read_messages"}))
        self.assertFalse(self.adapter.reads_messages({"title": "fleet_tell_owner"}))


if __name__ == "__main__":
    unittest.main()
