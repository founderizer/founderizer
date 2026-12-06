"""Tests for Track A · Wave 3A: Dynamic Capability-Filtered Multi-Runtime & Provider-Account Switching.

Covers:
- lifecycle.switch_targets() & lifecycle.switch_target_blockers() across manager, Linux/Mac, Browser, Screen, and
  Shell-off agents while preserving legacy 2-runtime switch_target().
- hub.runtime_switch_targets() exposed on GET /ui/team (owner feature runtime_switch_multi).
- End-to-end atomic cross-runtime (Claude -> Grok -> OpenCode -> Claude) and same-runtime provider switches
  (Gemini -> OpenRouter -> local Model Server `own`), vault deposit delivery gating, busy/capability/manager guards,
  and multi-runtime runtime_policies preservation across validate_team().

python3 -m unittest -v test_provider_switch
"""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import hub
import lifecycle
import test_ui_api
from leftovers import scratch_home


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (SwitchEligibility, ProviderSwitchFlow):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def _git(*args, cwd=None):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout.strip()


class SwitchEligibility(unittest.TestCase):
    def test_per_agent_capability_filtered_targets_and_blockers(self):
        # Legacy 2-runtime switch_target stays unchanged.
        self.assertEqual(lifecycle.switch_target("codex"), "claude")
        self.assertEqual(lifecycle.switch_target("claude"), "codex")
        self.assertIsNone(lifecycle.switch_target("grok"))

        # Linux shell worker on claude can reach codex, grok, and opencode.
        worker = {"role": "worker", "runtime": "claude", "can": ["shell", "web"]}
        self.assertEqual(set(lifecycle.switch_targets("claude", worker, linux=True)), {"codex", "grok", "opencode"})
        self.assertEqual(lifecycle.switch_target_blockers("grok", worker, linux=True), [])
        self.assertEqual(lifecycle.switch_target_blockers("opencode", worker, linux=True), [])

        # Mac shell worker cannot reach ACP Linux-only runtimes.
        self.assertEqual(lifecycle.switch_targets("claude", worker, linux=False), ["codex"])
        self.assertIn("linux_only", lifecycle.switch_target_blockers("grok", worker, linux=False))
        self.assertIn("linux_only", lifecycle.switch_target_blockers("opencode", worker, linux=False))

        # Linux browser worker can switch claude <-> codex, not to grok/opencode.
        browser_w = {"role": "worker", "runtime": "claude", "can": ["shell", "web", "browser"]}
        self.assertEqual(lifecycle.switch_targets("claude", browser_w, linux=True), ["codex"])
        self.assertIn("browser_not_supported", lifecycle.switch_target_blockers("grok", browser_w, linux=True))
        self.assertIn("browser_not_supported", lifecycle.switch_target_blockers("opencode", browser_w, linux=True))

        # Linux Shell-off worker on claude stays on claude (only CLOSED_OWNER_CHAT runtimes support Shell-off);
        # a Shell-off worker on codex can switch to claude!
        shell_off_claude = {"role": "worker", "runtime": "claude", "can": []}
        self.assertEqual(lifecycle.switch_targets("claude", shell_off_claude, linux=True), [])
        for rt in ("codex", "grok", "opencode"):
            self.assertIn("shell_off_not_supported", lifecycle.switch_target_blockers(rt, shell_off_claude, linux=True))
        shell_off_codex = {"role": "worker", "runtime": "codex", "can": []}
        self.assertEqual(lifecycle.switch_targets("codex", shell_off_codex, linux=True), ["claude"])

        # Manager stays on manager-capable runtimes: codex, and Grok Build on Linux since Wave 4B (its standing
        # Manager session); OpenCode runs no manager yet.
        mgr = {"role": "manager", "runtime": "claude", "can": []}
        self.assertEqual(lifecycle.switch_targets("claude", mgr, linux=True), ["codex", "grok"])
        self.assertEqual(lifecycle.switch_target_blockers("grok", mgr, linux=True), [])
        self.assertEqual(lifecycle.switch_target_blockers("grok", mgr, linux=False), ["linux_only"])
        self.assertIn("manager_not_supported", lifecycle.switch_target_blockers("opencode", mgr, linux=True))


class ProviderSwitchFlow(test_ui_api.OwnerAPI):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fz-psw-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        claude_full = dict(hub.FULL_ACCESS["claude"])
        codex_full = dict(hub.FULL_ACCESS["codex"])
        self.init_team = {
            "hub": {"machine": "hub", "port": 8765},
            "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
            "servers": {"hub": {"kind": "linux", "user": "fleet"}, "vps": {"kind": "linux", "user": "fleet"}},
            "logins": {
                "bws://11111111-1111-1111-1111-111111111111": {
                    "kind": "api_key", "title": "xAI Key", "env": "MODEL_XAI_KEY", "site": "https://api.x.ai"},
                "bws://22222222-2222-2222-2222-222222222222": {
                    "kind": "api_key", "title": "Google Key", "env": "MODEL_GOOGLE_KEY",
                    "site": "https://generativelanguage.googleapis.com"},
                "bws://33333333-3333-3333-3333-333333333333": {
                    "kind": "api_key", "title": "OpenRouter Key", "env": "MODEL_ROUTER_KEY",
                    "site": "https://openrouter.ai"},
                "bws://44444444-4444-4444-4444-444444444444": {
                    "kind": "api_key", "title": "Spark Key", "env": "MODEL_SPARK_KEY",
                    "site": "https://spark.example.com"},
            },
            "accounts": {
                "grok-key": {"kind": "key", "provider": "xai", "title": "Grok",
                             "secret": "bws://11111111-1111-1111-1111-111111111111"},
                "gemini": {"kind": "key", "provider": "google", "title": "Gemini",
                           "secret": "bws://22222222-2222-2222-2222-222222222222"},
                "router": {"kind": "key", "provider": "openrouter", "title": "OpenRouter",
                           "secret": "bws://33333333-3333-3333-3333-333333333333",
                           "model": "openrouter/model-a"},
                "spark": {"kind": "server", "provider": "own", "title": "Spark GPU",
                          "address": "http://100.64.0.7:8000/v1",
                          "secret": "bws://44444444-4444-4444-4444-444444444444", "model": "own/qwen-32b"},
            },
            "agents": {
                "manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": [],
                            **dict(hub.MANAGER_ACCESS["claude"])},
                "worker": {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell", "web"],
                           **claude_full},
                "front": {"role": "worker", "runtime": "claude", "machine": "vps", "can": [], **claude_full},
                "surf": {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell", "web", "browser"],
                         **claude_full},
                "codexw": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"], **codex_full},
            },
        }
        seed = self.root / "seed"
        seed.mkdir()
        (seed / "team.json").write_text(json.dumps(self.init_team, indent=2) + "\n", encoding="utf-8")
        _git("init", "-q", str(seed))
        _git("add", "-A", cwd=seed)
        _git("commit", "-q", "-m", "seed", cwd=seed)
        _git("checkout", "-q", "-b", hub.CONFIG_BRANCH, cwd=seed)
        origin = self.root / "origin.git"
        _git("clone", "-q", "--bare", str(seed), str(origin))
        self.kit = self.root / "kit"
        _git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(origin), str(self.kit))

        hub.CFG.update(team_path=str(self.kit / "team.json"), artifact_repo=str(self.kit))
        self.addCleanup(hub.CFG.pop, "team_path", None)
        self.addCleanup(hub.CFG.pop, "artifact_repo", None)
        hub._revision_cache.update(at=0.0, value=None)
        hub.apply_team(json.loads(json.dumps(self.init_team)))
        self.db_id = hub.kv_get("db_id")

        # Mark Linux server `vps` as supporting model_accounts and helper statuses as healthy.
        self._p = patch.object(hub, "server_features", lambda m: [hub.SERVER_MODEL_ACCOUNTS] if m == "vps" else [])
        self._p.start()
        self.addCleanup(self._p.stop)
        for name in ("worker", "front", "surf", "codexw"):
            self._report(name, self.init_team["agents"][name]["runtime"])

    def _head(self):
        return _git("rev-parse", "HEAD", cwd=self.kit)

    def _sha(self):
        return hashlib.sha256((self.kit / "team.json").read_bytes()).hexdigest()

    def _report(self, agent, runtime):
        data = {
            "revision": self._head(),
            "runtime": {"name": runtime, "version": "1.0", "signed_in": True},
            "runtimes": {
                "codex": {"version": "codex-cli 0.160.0", "signed_in": True},
                "claude": {"version": "2.1.287", "signed_in": True},
            },
            "update": {"state": None, "detail": None},
            "features": ["runtime_switch", "model_accounts", "agent_setup"],
            "settings": hub.agent_settings(agent),
            "other_runtime_windows": [],
            "owner_chat_bound": True,
        }
        t0 = hub.now()
        with hub.transaction():
            hub.DB.execute(
                "INSERT INTO machine_status(agent, data, reported) VALUES(?,?,?) "
                "ON CONFLICT(agent) DO UPDATE SET data=excluded.data, reported=excluded.reported",
                (agent, json.dumps(data), t0),
            )

    def _deliver_secret(self, login, machine="vps"):
        t0 = hub.now()
        with hub.transaction():
            hub.DB.execute(
                "INSERT INTO deposits(login, machine, agent, recipient, sha256, request_id, created, released, verified, finished, ok) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,1)",
                (login, machine, "worker", "age1example", "0" * 64, str(uuid.uuid4()), t0, t0, t0, t0),
            )

    def _switch(self, agent, runtime, **extra):
        body = {"request_id": str(uuid.uuid4()), "db": self.db_id, "base_sha256": self._sha(),
                "runtime": runtime, **extra}
        return self.request(f"/ui/team/agents/{agent}", body)

    def test_cross_runtime_and_same_runtime_provider_switches_with_vault_gating(self):
        self.assertIn("runtime_switch_multi", hub.UI_FEATURES)
        code, team_view = self.request(f"/ui/team?db={self.db_id}")
        self.assertEqual(code, 200)
        lines = {line["agent"]: line for line in team_view["lines"]}
        self.assertEqual(set(lines["worker"]["switch_targets"]), {"codex", "grok", "opencode"})
        self.assertTrue(lines["worker"]["switch_targets"]["grok"]["requires_account"])
        # The manager (on a Linux server) may switch to Grok Build since Wave 4B, not to OpenCode (no manager yet).
        self.assertEqual(lines["manager"]["switch_targets"]["grok"]["blockers"], [])
        self.assertTrue(lines["manager"]["switch_targets"]["grok"]["requires_account"])
        self.assertIn("manager_not_supported", lines["manager"]["switch_targets"]["opencode"]["blockers"])

        # Switching worker -> grok without an account fails with 409 account_required.
        code, err = self._switch("worker", "grok")
        self.assertEqual(code, 409)
        self.assertIn("account_required", err["missing"])

        # Switching worker -> grok with mismatched account runtime fails cleanly.
        code, err = self._switch("worker", "grok", account="gemini")
        self.assertEqual(code, 409)
        self.assertIn("account_runtime_mismatch", err["missing"])

        # Before vault key delivery, switching worker -> grok fails with account_key_not_delivered.
        code, err = self._switch("worker", "grok", account="grok-key")
        self.assertEqual(code, 409)
        self.assertIn("account_key_not_delivered", err["missing"])

        # Deliver xai secret to vps -> worker switches claude -> grok cleanly!
        self._deliver_secret("bws://11111111-1111-1111-1111-111111111111")
        code, res = self._switch("worker", "grok", account="grok-key")
        self.assertEqual(code, 200, res)
        cur = json.loads((self.kit / "team.json").read_text())["agents"]["worker"]
        self.assertEqual((cur["runtime"], cur["account"]), ("grok", "grok-key"))
        self.assertIn("claude", cur["runtime_policies"])

        # Report helper caught up on grok, deliver google secret -> switch grok -> opencode (gemini)!
        self._report("worker", "grok")
        self._deliver_secret("bws://22222222-2222-2222-2222-222222222222")
        code, res = self._switch("worker", "opencode", account="gemini")
        self.assertEqual(code, 200, res)
        cur = json.loads((self.kit / "team.json").read_text())["agents"]["worker"]
        self.assertEqual((cur["runtime"], cur["account"]), ("opencode", "gemini"))
        self.assertEqual(set(cur["runtime_policies"]), {"claude", "grok"})

        # Same-runtime provider switch: opencode/gemini -> opencode/router (OpenRouter)!
        self._report("worker", "opencode")
        self._deliver_secret("bws://33333333-3333-3333-3333-333333333333")
        code, res = self._switch("worker", "opencode", account="router", model="openrouter/model-a")
        self.assertEqual(code, 200, res)
        cur = json.loads((self.kit / "team.json").read_text())["agents"]["worker"]
        self.assertEqual((cur["runtime"], cur["account"], cur["model"]), ("opencode", "router", "openrouter/model-a"))

        # Same-runtime switch to local Model Server (`own` / spark)!
        self._report("worker", "opencode")
        self._deliver_secret("bws://44444444-4444-4444-4444-444444444444")
        code, res = self._switch("worker", "opencode", account="spark", model="own/qwen-32b")
        self.assertEqual(code, 200, res)
        cur = json.loads((self.kit / "team.json").read_text())["agents"]["worker"]
        self.assertEqual((cur["runtime"], cur["account"], cur["model"]), ("opencode", "spark", "own/qwen-32b"))

        # Switch back opencode -> claude restores stored claude policy and clears model account!
        self._report("worker", "opencode")
        code, res = self._switch("worker", "claude")
        self.assertEqual(code, 200, res)
        cur = json.loads((self.kit / "team.json").read_text())["agents"]["worker"]
        self.assertEqual(cur["runtime"], "claude")
        self.assertIsNone(cur.get("account"))
        self.assertIsNone(cur.get("model"))
        self.assertIn("opencode", cur["runtime_policies"])

    def test_guards_block_shell_off_browser_and_manager_acp_switches(self):
        """A Shell-off or Browser worker cannot go to an ACP runtime, and the manager cannot go to one that runs no
        manager (OpenCode). Since Wave 4B the manager may go to Grok Build: what stops it is only its readiness (its
        helper, its server's model accounts, its account's key on its machine), never a structural refusal."""
        self._deliver_secret("bws://11111111-1111-1111-1111-111111111111")
        for agent, to, account, expected in (("front", "grok", "grok-key", "capability_not_supported"),
                                             ("surf", "grok", "grok-key", "capability_not_supported"),
                                             ("manager", "opencode", "gemini", "runtime_not_supported")):
            code, err = self._switch(agent, to, account=account)
            self.assertEqual(code, 409, (agent, err))
            self.assertIn(expected, err["missing"], (agent, err))
        code, err = self._switch("manager", "grok", account="grok-key")
        self.assertEqual(code, 409, err)
        self.assertIn("account_key_not_delivered", err["missing"], err)       # the key went to vps, not to hub
        self.assertFalse({"runtime_not_supported", "capability_not_supported", "access_not_equivalent",
                          "manager_not_supported"} & set(err["missing"]), err)


if __name__ == "__main__":
    unittest.main()
