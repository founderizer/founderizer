"""Tests for Wave 1D fast provisioning: two-state+running `os_updates` patch gate and background updates.

Covers:
- `lifecycle.os_updates_state()` reporting running / done / pending on Linux and omitted on macOS.
- `hub.check_status()` validating and preserving `security.os_updates` (and gracefully ignoring malformed shapes)
  plus `hub.server_troubles()` alerting past `UPDATES_STALLED` while staying calm during fresh background patching.
- `join.sh` and `hub.sh` with `FLEET_UPDATES_BACKGROUND=1`: writes `20auto-upgrades` & `52fleet-unattended-upgrades`,
  starts `apt-daily.service apt-daily-upgrade.service` non-blockingly, skips blocking `apt_daily` wait loop, and
  in `join.sh` runs `updates` after `egress` so `vault_broker` never contends with dpkg locks.

python3 -m unittest -v test_fast_provision
"""

from pathlib import Path
import shutil
import tempfile
import time
import unittest

import hub
import lifecycle
from test_join_install import KIT, SCRIPT, run_shell, shell_function


class OSUpdatesGateTests(unittest.TestCase):
    def test_lifecycle_os_updates_state_reports_running_done_and_pending(self):
        # Active systemd job -> running (even before upgrade-stamp exists).
        running = lifecycle.os_updates_state(lambda _cmd: (0, "71 apt-daily-upgrade.service start running\n", ""), None)
        self.assertEqual(running, {"state": "running", "at": None})
        # No active job + upgrade-stamp -> done.
        done = lifecycle.os_updates_state(lambda _cmd: (0, "", ""), 1700000000.0)
        self.assertEqual(done, {"state": "done", "at": 1700000000.0})
        # No active job + no stamp -> pending.
        pending = lifecycle.os_updates_state(lambda _cmd: (0, "", ""), None)
        self.assertEqual(pending, {"state": "pending", "at": None})

    def test_hub_status_validation_feature_and_server_troubles(self):
        self.assertIn("os_updates_gate", hub.UI_FEATURES)
        base = {
            "revision": "a" * 40,
            "os": {"name": "Ubuntu 24.04", "kernel": "6.8", "boot": "2026-12-05"},
            "security": {
                "unattended_upgrades": True,
                "upgraded_at": None,
                "os_updates": {"state": "running", "at": None},
                "firewall": "active",
                "tailscale": True,
            },
            "runtime": {"name": "claude", "version": "1.0", "signed_in": True},
            "update": {"state": None, "detail": None},
            "access": {"ssh": True, "screen_sharing": False, "user": "worker"},
        }
        parsed = hub.validate_status(base)
        self.assertEqual(parsed["security"]["os_updates"], {"state": "running", "at": None})

        # Malformed os_updates degrades to None rather than rejecting the whole server report.
        bad = dict(base, security=dict(base["security"], os_updates={"state": "bogus", "at": "nope"}))
        self.assertIsNone(hub.validate_status(bad)["security"]["os_updates"])

        # Fresh background run produces zero troubles; stalled past UPDATES_STALLED (> 3 days) still fires 'updates'.
        t0 = 1700500000.0
        self.assertEqual(hub.server_troubles(parsed, joined=t0 - 120, restart_since=None, t0=t0), [])
        self.assertIn("updates", hub.server_troubles(parsed, joined=t0 - hub.UPDATES_STALLED - 60, restart_since=None, t0=t0))

        # Once done with a recent `os_updates.at`, troubles clear.
        done = dict(base, security=dict(base["security"], upgraded_at=t0 - 60, os_updates={"state": "done", "at": t0 - 60}))
        self.assertEqual(hub.server_troubles(hub.validate_status(done), joined=t0 - 10 * 86400, restart_since=None, t0=t0), [])


class BackgroundUpdatesScriptTests(unittest.TestCase):
    def test_join_and_hub_background_mode_starts_non_blocking_without_waiting(self):
        # join.sh defers updates after egress when FLEET_UPDATES_BACKGROUND=1 so vault_broker never hits dpkg lock.
        linux_fn = shell_function(SCRIPT, "linux")
        self.assertLess(linux_fn.index('egress "$ROOT_KIT"'), linux_fn.index('[ "${FLEET_UPDATES_BACKGROUND:-}" != 1 ] || updates'))

        for script in (SCRIPT, KIT / "hub.sh"):
            tmp = Path(tempfile.mkdtemp(prefix="fz-bg-upd-"))
            self.addCleanup(shutil.rmtree, str(tmp), True)
            ran, tools = tmp / "ran", tmp / "bin"
            tools.mkdir()
            (tools / "apt-config").write_text("#!/bin/sh\necho \"AUTO_REBOOT='false'\"\n")
            (tools / "apt-config").chmod(0o755)
            text = shell_function(script, "updates").replace("/etc/apt/apt.conf.d/20auto-upgrades", str(tmp / "auto"))
            stubs = (
                f'PATH="{tools}:$PATH"\n'
                f'FLEET_UPDATES_BACKGROUND=1\n'
                f'REBOOT_TIME=\n'
                f'check=no\n'
                f'heading() {{ :; }}\n'
                f'systemctl() {{ printf "%s\\n" "$*" >> "{ran}"; }}\n'
                f'apt_daily() {{ echo "BLOCKED_APT_DAILY" >> "{ran}"; return 1; }}\n'
            )
            code, out = run_shell(text + "\nupdates\n", extra=stubs)
            self.assertEqual(code, 0, f"{script.name}: {out}")
            calls = ran.read_text().splitlines()
            self.assertIn("enable --now unattended-upgrades", calls, script.name)
            self.assertIn("start --no-block apt-daily.service apt-daily-upgrade.service", calls, script.name)
            self.assertNotIn("BLOCKED_APT_DAILY", calls, f"{script.name}: background mode must not block in apt_daily")
            self.assertTrue((tmp / "auto").exists(), script.name)


if __name__ == "__main__":
    unittest.main()
