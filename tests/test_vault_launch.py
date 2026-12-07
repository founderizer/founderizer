"""Break-first tests for Track B · B2a: 1-hour owner-signed `launch` statements and `launch_pin`."""
import hashlib
import json
import os
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import leftovers
import test_vault_central as tvc
import vault


def launch_stmt(machines, at, ttl=3600, fleet=tvc.FLEET):
    joined = ",".join(sorted(set(machines)))
    return vault.canonical({"v": 1, "kind": "launch", "fleet": fleet,
                            "machines": joined, "at": at, "expires": at + ttl})


class VaultLaunchTests(tvc.CentralFixture, unittest.TestCase):
    """Security invariants for 1-hour owner-signed launch statements."""

    def sign_launch(self, machines, at, ttl=3600, fleet=tvc.FLEET):
        stmt = launch_stmt(machines, at, ttl=ttl, fleet=fleet)
        return stmt, tvc.owner_sign(stmt)

    def test_valid_launch_pins_brand_new_machines_once_and_preserves_state_schema(self):
        now = 1_790_000_000
        stmt, sig = self.sign_launch(["app-2", "app-1"], now, ttl=3600)
        with patch.object(vault.time, "time", return_value=now + 10):
            first = self.signed("launch", stmt, sig)
            self.assertTrue(first["ok"])
            self.assertEqual(first["saved"], "new")
            self.assertEqual(first["machines"], ["app-1", "app-2"])
            self.assertEqual(first["expires"], now + 3600)
            # Idempotent retry returns "same"
            again = self.signed("launch", stmt, sig)
            self.assertEqual(again["saved"], "same")
            self.assertEqual(again["launch"], first["launch"])

            # Pin app-1 and app-2 with distinct recipients
            p1 = self.ask("launch_pin", machine="app-1", recipient=tvc.R1)
            self.assertEqual((p1["saved"], p1["machine"], p1["recipient"]), ("new", "app-1", tvc.R1))
            # Idempotent retry with exact same recipient succeeds as "same"
            p1_same = self.ask("launch_pin", machine="app-1", recipient=tvc.R1)
            self.assertEqual(p1_same["saved"], "same")

            p2 = self.ask("launch_pin", machine="app-2", recipient=tvc.R2)
            self.assertEqual((p2["saved"], p2["machine"], p2["recipient"]), ("new", "app-2", tvc.R2))

        # Unlisted machine is refused
        with patch.object(vault.time, "time", return_value=now + 20):
            self.assertIn("no active, unexpired", self.refused("launch_pin", machine="app-3", recipient=tvc.RR))

        # state.json preserves exact backward-compatible schema (launches live beside it)
        state = self.state()
        self.assertNotIn("launches", state)
        self.assertEqual(state["pins"]["app-1"], {"recipient": tvc.R1, "at": now})
        self.assertEqual(state["pins"]["app-2"], {"recipient": tvc.R2, "at": now})
        self.assertTrue(self.beside(vault.LAUNCHES).is_file())

        # Signers file recorded the owner key that authorized the pin
        signers = json.loads(self.beside(vault.SIGNERS).read_text())
        self.assertEqual(signers["pins"]["app-1"]["by"], vault.key_hash(tvc.OWNER_C))
        self.assertEqual(signers["pins"]["app-1"]["at"], now)

        # Launch-pinned machine receives ONLY pooled/granted secrets, never unpooled secrets
        self.intake()
        self.assertIn("no grant", self.refused("seal", login=tvc.REF, machine="app-1"))
        pool_s = vault.canonical({"v": 1, "kind": "pool", "fleet": tvc.FLEET, "login": tvc.REF, "at": now + 30})
        self.granted(pool_s)
        with patch.object(vault.time, "time", return_value=now + 31):
            sealed = self.ask("seal", login=tvc.REF, machine="app-1")
            self.assertTrue(sealed["ok"])
            self.assertIsNotNone(self.opened(sealed["ciphertext"], tvc.R1))

    def test_expiry_and_clock_skew_are_strictly_enforced(self):
        now = 1_790_000_000
        # TTL > 3600s refused
        s_long, sig_long = self.sign_launch(["app-1"], now, ttl=3601)
        with patch.object(vault.time, "time", return_value=now):
            self.assertIn("not a valid launch", self.refused("launch", statement=s_long, signature=sig_long))

        # TTL <= 0 refused
        s_zero, sig_zero = self.sign_launch(["app-1"], now, ttl=0)
        with patch.object(vault.time, "time", return_value=now):
            self.assertIn("not a valid launch", self.refused("launch", statement=s_zero, signature=sig_zero))

        # Future-dated `at` beyond 300s clock skew refused (cannot stretch 1h window into 25h!)
        s_future, sig_future = self.sign_launch(["app-1"], now + 301, ttl=3600)
        with patch.object(vault.time, "time", return_value=now):
            self.assertIn("too far after", self.refused("launch", statement=s_future, signature=sig_future))

        # Already-expired statement refused at intake
        s_old, sig_old = self.sign_launch(["app-1"], now - 4000, ttl=3600)
        with patch.object(vault.time, "time", return_value=now):
            self.assertIn("expired", self.refused("launch", statement=s_old, signature=sig_old))

        # Valid launch becomes unusable the instant the clock reaches `expires`
        s_ok, sig_ok = self.sign_launch(["app-1"], now, ttl=3600)
        with patch.object(vault.time, "time", return_value=now + 5):
            self.signed("launch", s_ok, sig_ok)
        with patch.object(vault.time, "time", return_value=now + 3600):
            self.assertIn("no active, unexpired", self.refused("launch_pin", machine="app-1", recipient=tvc.R1))

    def test_door_unsorted_duplicate_and_oversized_machine_lists_are_refused(self):
        now = 1_790_000_000
        bad_raws = [
            "door",
            "app-1,door",
            "app-2,app-1",          # unsorted
            "app-1,app-1",          # duplicate
            "",                     # empty
            ",".join(f"m-{i:02d}" for i in range(vault.LAUNCH_MACHINES + 1)),  # > 32
        ]
        with patch.object(vault.time, "time", return_value=now):
            for raw in bad_raws:
                stmt = vault.canonical({"v": 1, "kind": "launch", "fleet": tvc.FLEET,
                                        "machines": raw, "at": now, "expires": now + 600})
                sig = tvc.owner_sign(stmt)
                self.assertIn("not a valid launch", self.refused("launch", statement=stmt, signature=sig), raw)
            # launch_pin itself also refuses "door" directly
            self.assertIn("never the door", self.refused("launch_pin", machine="door", recipient=tvc.R1))

    def test_never_overwrites_existing_pin_or_unpin_and_rejects_duplicate_recipient(self):
        now = 1_790_000_000
        # Pre-existing pin blocks launch intake for that machine
        pre_pin = vault.canonical({"v": 1, "kind": "pin", "fleet": tvc.FLEET,
                                   "machine": "app-0", "recipient": tvc.RR, "at": now - 10})
        with patch.object(vault.time, "time", return_value=now):
            self.granted(pre_pin)
            s_pre, sig_pre = self.sign_launch(["app-0"], now, ttl=600)
            self.assertIn("already have a pin record", self.refused("launch", statement=s_pre, signature=sig_pre))

            # Launch app-1 and app-2
            s1, sig1 = self.sign_launch(["app-1", "app-2"], now, ttl=1800)
            self.signed("launch", s1, sig1)

            # Owner explicitly unpins app-2 BEFORE app-2 joins -> launch_pin MUST refuse!
            unpin2 = vault.canonical({"v": 1, "kind": "unpin", "fleet": tvc.FLEET, "machine": "app-2", "at": now + 1})
            self.granted(unpin2)
            self.assertIn("already has a pin record", self.refused("launch_pin", machine="app-2", recipient=tvc.R2))

            # Pin app-1 to R1
            self.ask("launch_pin", machine="app-1", recipient=tvc.R1)
            # Re-pinning app-1 to a different key R2 MUST fail
            self.assertIn("already has a pin record", self.refused("launch_pin", machine="app-1", recipient=tvc.R2))

            # Owner unpins app-1 AFTER launch_pin -> retrying even original R1 MUST fail!
            unpin1 = vault.canonical({"v": 1, "kind": "unpin", "fleet": tvc.FLEET, "machine": "app-1", "at": now + 5})
            self.granted(unpin1)
            self.assertIn("changed after launch", self.refused("launch_pin", machine="app-1", recipient=tvc.R1))

            # Duplicate recipient: app-3 cannot reuse RR (already pinned to app-0)
            s3, sig3 = self.sign_launch(["app-3"], now + 10, ttl=1800)
            self.signed("launch", s3, sig3)
            self.assertIn("already pinned to another live machine",
                          self.refused("launch_pin", machine="app-3", recipient=tvc.RR))

    def test_revoking_signing_key_immediately_invalidates_active_launch(self):
        now = 1_790_000_000
        s, sig = self.sign_launch(["app-1"], now, ttl=3600)
        with patch.object(vault.time, "time", return_value=now + 5):
            self.signed("launch", s, sig)
            # Remove OWNER_C (who signed the launch) from decision_keys
            self.conf["owner_keys"] = [tvc.OWNER_A, tvc.OWNER_B]
            self.assertIn("no active, unexpired", self.refused("launch_pin", machine="app-1", recipient=tvc.R1))

    def test_crash_recovery_and_corrupt_launches_file_fail_closed(self):
        now = 1_790_000_000
        s, sig = self.sign_launch(["app-1", "app-2"], now, ttl=3600)
        with patch.object(vault.time, "time", return_value=now + 5):
            res = self.signed("launch", s, sig)
            # Simulate a crash after launches.json recorded claimed[app-1] = R1 (and pins[app-1]) before state.json wrote
            path = self.beside(vault.LAUNCHES)
            data = json.loads(path.read_text())
            data["launches"][res["launch"]]["claimed"]["app-1"] = {
                "recipient": tvc.R1, "pin_at": now, "when": now + 6
            }
            data["pins"]["app-1"] = {"recipient": tvc.R1, "pin_at": now, "launch": res["launch"]}
            path.write_text(json.dumps(data))

            # Intervening launch_pin on app-2 prunes app-1's unpersisted pin marker (N-1 regression test)
            p2 = self.ask("launch_pin", machine="app-2", recipient=tvc.R2)
            self.assertEqual(p2["saved"], "new")

            # Different recipient for app-1 MUST still be refused
            self.assertIn("already pinned", self.refused("launch_pin", machine="app-1", recipient=tvc.RR))
            # Exact same recipient recovers cleanly, writes state.json, AND restores app-1 in launch_pins!
            rec = self.ask("launch_pin", machine="app-1", recipient=tvc.R1)
            self.assertEqual(rec["saved"], "new")
            self.assertEqual(self.state()["pins"]["app-1"]["recipient"], tvc.R1)
            self.assertEqual(self.ask("status")["launch_pins"], ["app-1", "app-2"])

            # Corrupt launches.json MUST fail closed on launch_pin while central_status stays resilient
            path.write_text("{corrupt")
            self.assertIn("cannot be read", self.refused("launch_pin", machine="app-1", recipient=tvc.R1))
            status = self.ask("status")
            self.assertIsNone(status["launch_pins"])

    def test_wall_clock_rollback_monotonic_expiry_and_reboot_close_launch_window(self):
        """MF-1: moving wall clock backward, holding wall clock frozen past monotonic budget, or rebooting the host
        all close the launch window so an attacker cannot extend the 1-hour limit."""
        now = 1_790_000_000
        s, sig = self.sign_launch(["app-1", "app-2"], now, ttl=3600)
        with patch.object(vault, "launch_clock", return_value=("boot-a", 1000)), \
                patch.object(vault.time, "time", return_value=now):
            self.signed("launch", s, sig)
        with patch.object(vault, "launch_clock", return_value=("boot-a", 1100)), \
                patch.object(vault.time, "time", return_value=now + 100):
            self.ask("launch_pin", machine="app-1", recipient=tvc.R1)
        # 1. Wall clock rolled back to at - 200 -> refused by high_water rollback check
        with patch.object(vault, "launch_clock", return_value=("boot-a", 1150)), \
                patch.object(vault.time, "time", return_value=now - 200):
            self.assertIn("moved backward", self.refused("launch_pin", machine="app-2", recipient=tvc.R2))
        # 2. Wall clock frozen at now + 100 while monotonic clock exceeds budget -> refused
        with patch.object(vault, "launch_clock", return_value=("boot-a", 1000 + 3600)), \
                patch.object(vault.time, "time", return_value=now + 100):
            self.assertIn("no active, unexpired", self.refused("launch_pin", machine="app-2", recipient=tvc.R2))
        # 3. Vault rebooted (boot_id changed) even while wall clock is still inside window -> refused
        with patch.object(vault, "launch_clock", return_value=("boot-b", 50)), \
                patch.object(vault.time, "time", return_value=now + 200):
            self.assertIn("no active, unexpired", self.refused("launch_pin", machine="app-2", recipient=tvc.R2))

    def test_strict_60m_cap_immediate_unpin_under_skew_and_status_launch_pins(self):
        """Nits 1, 2, 4, 7: expires - now strictly <= 3600, pin_at clamped to int(now) so unpin works immediately,
        and central_status reports launch_pins even after launch expiry until owner explicitly confirms or unpins."""
        now = 1_790_000_000
        # Nit 1: at = now + 120, ttl = 3600 -> expires - now = 3720 > 3600 -> refused
        s_over, sig_over = self.sign_launch(["app-1"], now + 120, ttl=3600)
        with patch.object(vault.time, "time", return_value=now):
            self.assertIn("more than an hour", self.refused("launch", statement=s_over, signature=sig_over))

        # Nit 2: at = now + 120, ttl = 3400 (expires - now = 3520 <= 3600) -> accepted, pin_at clamped to int(now)
        s_ok, sig_ok = self.sign_launch(["app-1", "app-2"], now + 120, ttl=3400)
        with patch.object(vault, "launch_clock", return_value=("boot-a", 1000)), \
                patch.object(vault.time, "time", return_value=now):
            self.signed("launch", s_ok, sig_ok)
            self.ask("launch_pin", machine="app-1", recipient=tvc.R1)
            self.ask("launch_pin", machine="app-2", recipient=tvc.R2)
            self.assertEqual(self.state()["pins"]["app-1"]["at"], now)
            self.assertEqual(self.ask("status")["launch_pins"], ["app-1", "app-2"])

        # Another device with accurate clock signs unpin at now + 1 -> succeeds immediately!
        with patch.object(vault.time, "time", return_value=now + 1):
            unpin1 = vault.canonical({"v": 1, "kind": "unpin", "fleet": tvc.FLEET, "machine": "app-1", "at": now + 1})
            self.granted(unpin1)
            self.assertEqual(self.ask("status")["launch_pins"], ["app-2"])

        # Even after launch expires (now + 5000), unconfirmed app-2 stays reported in status["launch_pins"]
        with patch.object(vault.time, "time", return_value=now + 5000):
            self.assertEqual(self.ask("status")["launch_pins"], ["app-2"])
            # Explicit owner pin replaces launch marker cleanly
            explicit2 = vault.canonical({"v": 1, "kind": "pin", "fleet": tvc.FLEET,
                                         "machine": "app-2", "recipient": tvc.R2, "at": now + 5000})
            self.granted(explicit2)
            self.assertEqual(self.ask("status")["launch_pins"], [])

        # Nit 7: clear message on launch_pin retry after newer explicit owner pin while launch is still active
        s_n7, sig_n7 = self.sign_launch(["app-3"], now + 6000, ttl=3600)
        with patch.object(vault, "launch_clock", return_value=("boot-a", 7000)), \
                patch.object(vault.time, "time", return_value=now + 6000):
            self.signed("launch", s_n7, sig_n7)
            self.ask("launch_pin", machine="app-3", recipient=tvc.RR)
            explicit3 = vault.canonical({"v": 1, "kind": "pin", "fleet": tvc.FLEET,
                                         "machine": "app-3", "recipient": tvc.RR, "at": now + 6010})
            self.granted(explicit3)
            self.assertIn("newer explicit owner pin", self.refused("launch_pin", machine="app-3", recipient=tvc.RR))

    @unittest.skipUnless((Path(leftovers.ROOT) / "app").is_dir(), "this clone has no app folder")
    def test_shared_vector_owner_launch_matches_vault_canonical_and_signature(self):
        path = Path(leftovers.ROOT) / "app" / "vectors" / "owner-launch.json"
        vec = json.loads(path.read_text(encoding="utf-8"))
        fields = vec["fields"]
        self.assertEqual(set(fields), vault.STATEMENTS["launch"])
        self.assertEqual(vault.canonical(fields), vec["statement"])
        self.assertTrue(vault.owner_signed({"owner_keys": [vec["public_key"]]}, vec["statement"], vec["signature"]))


if __name__ == "__main__":
    unittest.main()
