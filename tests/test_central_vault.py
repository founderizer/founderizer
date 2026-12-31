"""The central vault, the hub's half (owner feature central_vault).

A fake central vault serves the socket protocol (one JSON line in, one line out) on a temporary Unix socket, and
`hub.CFG["central_vault"]` points at it. The hub reads its status, serves `central_vault` only while that read is ok
and fresh, passes the owner's own commands through, delivers to each pinned machine only what its agents hold, takes
back what nobody there holds any more, and carries the vault's sealed store in a copy of the fleet. The fake looks,
at every request, whether a thread keeps the hub's LOCK (for 2 seconds): none may. `hubsetup.py central-vault` is run
against a stand-in machine that writes into a temporary root and runs nothing.
"""
import base64
import contextlib
import ctypes
import errno
import functools
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sqlite3
import sys
import stat
import tempfile
import threading
import time
import unittest
import uuid
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fleet
import hub
import hubsetup
import vault
import lifecycle
import releases
import test_vault
from test_backup_restore import Fixture, Restore
from test_ui_api import OwnerAPI
from leftovers import ROOT, scratch_home

LOGIN_A = "bws://11111111-2222-4333-8444-55555555555b"      # an API key: vps reads it, studio uses it
LOGIN_B = "bws://21111111-2222-4333-8444-55555555555b"      # a login: vps uses it
LOGIN_C = "bws://31111111-2222-4333-8444-55555555555b"      # an API key the central vault does not hold
LOGIN_D = "bws://41111111-2222-4333-8444-55555555555b"      # a secret the central vault holds, out of the catalog
LOGIN_M = "bws://51111111-2222-4333-8444-55555555555b"      # a key that the central vault made itself (make)
LOGIN_N = "bws://61111111-2222-4333-8444-55555555555b"      # one more, made after the hub's read of its status
LOGIN_E = "bws://71111111-2222-4333-8444-55555555555b"      # another out of the catalog, that no restore kept
STORE_A, STORE_B, OTHER = "age1" + "q" * 58, "age1" + "r" * 58, "age1" + "s" * 58
CENTRAL_KEY, STORE_KEY, RECOVERY = "age1" + "c" * 58, "age1" + "d" * 58, "age1" + "e" * 58
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3", "w4": "127.0.0.4",
                      "studio": "127.0.0.5"},
        "vault_stores": {"vps": STORE_A, "studio": STORE_B},
        "logins": {LOGIN_A: {"title": "OPENAI_API_KEY", "kind": "api_key", "env": "OPENAI_API_KEY"},
                   LOGIN_B: {"title": "shop.example.com · ops", "kind": "login"},
                   LOGIN_C: {"title": "STRIPE_KEY", "kind": "api_key", "env": "STRIPE_KEY"}},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"],
                           "vault": "broker", "vault_recipient": STORE_A,
                           "secrets": {LOGIN_A: "read", LOGIN_B: "use", LOGIN_C: "read"}},
                   "worker4": {"role": "worker", "runtime": "codex", "machine": "w4", "can": ["shell"]},
                   "studio": {"role": "worker", "runtime": "claude", "machine": "studio", "can": ["shell"],
                              "vault": "broker", "vault_recipient": STORE_B, "secrets": {LOGIN_A: "use"}}}}
KIT = ROOT


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real home folder (leftovers.scratch_home)


def armored(payload=b"x" * 40):
    """An armored age file of the shape the hub takes (hub.sealed_copy): it checks the header and opens nothing."""
    blob = b"age-encryption.org/v1\n-> X25519 " + base64.b64encode(payload) + b"\n--- " + base64.b64encode(payload) \
        + b"\n" + payload
    text = base64.b64encode(blob).decode()
    return "-----BEGIN AGE ENCRYPTED FILE-----\n" + "".join(text[at:at + 64] + "\n" for at in range(0, len(text), 64)) \
        + "-----END AGE ENCRYPTED FILE-----\n"


def statement(**fields):
    """One of the owner's statements, in the canonical form the app signs (sorted keys, no spaces)."""
    return json.dumps(dict({"v": 1, "at": 1761300000}, **fields), sort_keys=True, separators=(",", ":"))


SIGNATURE = base64.b64encode(bytes(range(70))).decode()      # the shape of a DER signature: the hub reads no more


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (Central, CentralCopy, CentralRestore, HelperWithdraw, Install, KitClone):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class FakeCentral:
    """A central vault that speaks the socket protocol on a temporary socket. It keeps every request it was sent, and
    while it answers one it looks whether a thread keeps hub.LOCK, which none may (hub.central_call)."""

    def __init__(self, path, fleet):
        self.path, self.fleet = path, fleet
        self.requests, self.locked, self.refuse, self.sealed = [], [], {}, 0
        self.pins, self.recovery, self.items = {}, None, {}
        self.grants, self.pool = [], []         # what the owner signed: {login, agent, machine}, and pooled logins
        self.removes = True                     # its status says that it serves remove; an older program's does not
        self.replaces = True                    # and that it takes the owner's signed replace of a value
        self.lists = True                       # and the statements of the list of the owner's devices
        self.clients = None                     # that list, {"entries", "ended"}, or none yet
        self.values = {}                        # the checksum of the copy of the newest replace of each login
        self.made = None                        # the keys that it made: a set says `makes`, `made` and `stored`
        self.prints = None                      # the fingerprints that it names for the value of an intake
        self.default_pools = False              # it takes the app's statements of the pool's default (pool_default)
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(8)
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(5)
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                request = json.loads(data)
                # a wait, not one look: a web request sends its answer just before it lets LOCK go, and the test may be
                # here by then. A caller that holds LOCK while it asks is still seen: it waits for this answer
                if hub.LOCK.acquire(timeout=2):
                    hub.LOCK.release()
                else:
                    self.locked.append(request.get("op"))
                self.requests.append(request)
                conn.sendall((json.dumps(self.answer(request)) + "\n").encode())

    def close(self):
        if not self.stop.is_set():
            self.stop.set()
            self.thread.join(5)
            self.sock.close()

    def ops(self, op):
        return [r for r in self.requests if r.get("op") == op]

    @staticmethod
    def no(error):
        return {"ok": False, "v": 2, "error": error}

    def answer(self, r):
        op = r.get("op")
        if r.get("v") != 2:
            return self.no("this vault speaks protocol 2")
        if op in self.refuse:
            return self.no(self.refuse[op])
        if op == "status":
            return {"ok": True, "v": 2, "central": True, "recipient": CENTRAL_KEY, "store_recipient": STORE_KEY,
                    "fleet": self.fleet, "owner_keys": 1,
                    "pins": {m: {"recipient": k, "at": 1761300000} for m, k in self.pins.items()},
                    "recovery": self.recovery, "grants": list(self.grants), "pool": list(self.pool),
                    "items": len(self.items), "source": "0" * 64, **({"removes": True} if self.removes else {}),
                    **({"replaces": True, "values": dict(self.values)} if self.replaces else {}),
                    **({"lists": True, "clients": self.clients} if self.lists else {}),
                    **({"makes": True, "stored": sorted(self.items),
                        "made": {ref: {"hash": "{SHA}" + "A" * 27 + "=", "request_id": str(uuid.uuid4())}
                                 for ref in sorted(self.made)}} if self.made is not None else {}),
                    **({"default_pools": True, "unpooled": [], "stored": sorted(self.items)}
                       if self.default_pools else {})}
        if op in ("client-add", "client-end"):
            said = json.loads(r["statement"])
            if said["kind"] != op:
                return self.no("this statement is not of this kind")
            again = sum(1 for x in self.requests if x == r) > 1
            return dict({"ok": True, "v": 2, "kind": op, "saved": "same" if again else "new" if op == "client-add" else
                         "ended"}, **({"device": said["device"]} if op == "client-add" else
                                      {"devices": ["pc"], "left_out": 0}))
        if op == "intake":
            saved = "new" if r["login"] not in self.items else "replaced" if "statement" in r else "same"
            self.items[r["login"]] = r["title"]
            if "statement" in r:
                self.values[r["login"]] = json.loads(r["statement"])["sha256"]
            return dict({"ok": True, "v": 2, "login": r["login"], "saved": saved},
                        **({"fingerprints": self.prints} if self.prints is not None else {}))
        if op in ("pin", "unpin", "recovery"):
            said = json.loads(r["statement"])
            if said["kind"] != op:
                return self.no("this statement is not of this kind")
            if op == "pin":
                self.pins[said["machine"]] = said["recipient"]
                return {"ok": True, "v": 2, "kind": op, "machine": said["machine"], "recipient": said["recipient"],
                        "saved": "new"}
            if op == "unpin":
                self.pins.pop(said["machine"], None)
                return {"ok": True, "v": 2, "kind": op, "machine": said["machine"], "saved": "removed"}
            self.recovery = said["recipient"]
            return {"ok": True, "v": 2, "kind": op, "recipient": said["recipient"], "saved": "new"}
        if op in ("grant", "ungrant", "pool", "unpool", "model_grant"):
            said = json.loads(r["statement"])
            if said["kind"] != op:
                return self.no("this statement is not of this kind")
            if op in ("grant", "ungrant", "model_grant"):
                self.grants = [g for g in self.grants if (g["login"], g["agent"]) != (said["login"], said["agent"])]
                if op in ("grant", "model_grant"):
                    self.grants.append({"login": said["login"], "agent": said["agent"], "machine": said["machine"]})
            else:
                self.pool = sorted(set(self.pool) - {said["login"]} | ({said["login"]} if op == "pool" else set()))
            return dict({"ok": True, "v": 2, "kind": op, "saved": "removed" if op.startswith("un") else "new"},
                        **{k: said[k] for k in ("login", "agent", "machine") if k in said})
        if op == "seal":
            if r["machine"] not in self.pins or r["login"] not in self.items:
                return self.no("this machine has no pin, or the store has no such item")
            if r["login"] not in self.pool and not any(g["login"] == r["login"] and g["machine"] == r["machine"]
                                                       for g in self.grants):
                return self.no("the owner has signed no grant of this secret to an agent of this machine")
            self.sealed += 1
            text = armored(f"{r['login']} for {r['machine']}, copy {self.sealed}".encode())
            return {"ok": True, "v": 2, "login": r["login"], "machine": r["machine"],
                    "recipient": self.pins[r["machine"]], "title": self.items[r["login"]], "ciphertext": text,
                    "sha256": hashlib.sha256(text.encode()).hexdigest()}
        if op == "inventory":
            return {"ok": True, "v": 2, "logins": sorted(self.items)}
        if op == "remove" and self.removes:
            if r["login"] in self.pool or any(g["login"] == r["login"] for g in self.grants):
                return self.no("a grant or the pool that the owner signed still names this login, so it is not removed")
            held = self.items.pop(r["login"], None) is not None
            return {"ok": True, "v": 2, "login": r["login"], "removed": "removed" if held else "absent"}
        if op == "export":
            if not self.recovery:
                return self.no("no recovery key is stored")
            return {"ok": True, "v": 1, "made_at": 1761300000.5, "items": len(self.items),
                    "store_recipient": STORE_KEY, "recovery": self.recovery, "store": armored(b"the whole store"),
                    "key": armored(b"the store key, sealed")}
        return self.no("unknown op")


class WithCentral:
    """A fake central vault for one test, with the hub's own central state put back afterwards."""

    def start_central(self):
        folder = tempfile.mkdtemp(prefix="fleet-central-")
        if len(folder) > 80:                    # a Unix socket's path is short (104 bytes on a Mac)
            shutil.rmtree(folder, ignore_errors=True)
            folder = tempfile.mkdtemp(prefix="fc-", dir="/tmp")
        self.addCleanup(shutil.rmtree, folder, True)
        self.vault = FakeCentral(os.path.join(folder, "vault.sock"), hub.fleet_id())
        self.addCleanup(self.vault.close)
        state = patch.dict(hub.CENTRAL, hub.CENTRAL_START, clear=True)
        state.start()
        self.addCleanup(state.stop)
        hub.CFG["central_vault"] = self.vault.path
        self.addCleanup(hub.CFG.pop, "central_vault", None)

    def a_pass(self):
        """What the owner's app and the hub do by themselves: the app signs each unpool that the hub owes for a secret
        out of the catalog, and the reconciler makes a pass. Returns the references that left the central vault."""
        hub.central_read()
        with hub.LOCK:
            due = {d["login"] for d in hub.central_pool_due(hub.CENTRAL["status"]) if d["in"] is False}
        self.vault.pool = [ref for ref in self.vault.pool if ref not in due]
        hub.central_read()
        return hub.central_reconcile()["removed"]

    def remove_from_founderizer(self, ref):
        """The owner's own Remove: POST /ui/team/logins with delete, as the app sends it."""
        code, said = self.request("/ui/team/logins", {
            "request_id": str(uuid.uuid4()), "db": hub.kv_get("db_id"), "login": ref, "delete": True,
            "base_sha256": hashlib.sha256(Path(hub.CFG["team_path"]).read_bytes()).hexdigest()})
        self.assertEqual((code, said.get("deleted")), (200, True), said)

    def no_agent_gets(self, ref, deliveries):
        """`ref` is in no catalog, no grant and no pool, no machine holds it, and the hub made no delivery of it but the
        `deliveries` of before."""
        self.assertNotIn(ref, hub.logins())
        self.assertEqual([n for n in hub.agents() if ref in hub.granted_logins(n, strict=True)], [])
        self.assertNotIn(ref, [g["login"] for g in self.vault.grants] + self.vault.pool)
        self.assertNotIn(ref, [held for refs in hub.central_held().values() for held in refs])
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM deposits WHERE login=?", (ref,))["n"], deliveries)


class Central(WithCentral, OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))
        hub.CFG["attachment_dir"] = os.path.join(self.tmp.name, "attachments")       # nothing here sweeps ~/.fleet
        self.addCleanup(hub.CFG.pop, "attachment_dir", None)
        allowed = patch.object(hub.Handler, "allowed", lambda handler, who, broker=False: True)
        allowed.start()
        self.addCleanup(allowed.stop)
        for agent in ("vps", "studio"):
            hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,?)",
                  (agent, hashlib.sha256(agent.encode()).hexdigest(), hub.now(), "test"))
            self.report(agent)
        self.start_central()
        self.vault.items = {LOGIN_A: "OPENAI_API_KEY", LOGIN_B: "shop.example.com · ops"}
        self.vault.grants = self.signed_grants()            # the owner signed every grant of TEAM (DevOps plan V1)

    # ---- helpers
    @staticmethod
    def signed_grants():
        """Every grant of team.json now, as the owner's app signed them: {login, agent, machine}."""
        return [{"login": ref, "agent": name, "machine": a["machine"]} for name, a in sorted(hub.TEAM["agents"].items())
                for ref in sorted(a.get("secrets") or {})]

    def report(self, agent, key=None, features=("secret_deposits", "secret_withdrawals"), withdrawals=True,
               replaces=True, made_keys=None):
        """One helper status, as a machine reports its vault (hub.broker_report). made_keys: the vault's word that it
        keeps a key that the fleet made out of sessions; None, as a vault program from before that word."""
        key = key or {"vps": STORE_A, "studio": STORE_B}[agent]
        data = {"features": list(features),
                "security": {"vault": dict({"broker_recipient": key, "callers": True, "deposits": True,
                                            "withdrawals": withdrawals, "replaces": replaces,
                                            "broker_read_at": hub.now(), "mode": "broker"},
                                           **({"made_keys": made_keys} if made_keys is not None else {}))}}
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?) ON CONFLICT(agent) DO UPDATE SET "
              "data=excluded.data, reported=excluded.reported", (agent, json.dumps(data), hub.now()))

    def view(self):
        code, body = self.request("/ui/vault?db=test-generation")
        self.assertEqual(code, 200, body)
        return body

    def machines(self):
        return {m["machine"]: m for m in self.view()["machines"]}

    def deposits(self, machine=None):
        return hub.q("SELECT * FROM deposits" + (" WHERE machine=?" if machine else "") + " ORDER BY id",
                     (machine,) if machine else ())

    def deliver_and_keep(self):
        """vps is pinned, gets LOGIN_A and LOGIN_B, and its vault reports both saved."""
        self.vault.pins = {"vps": STORE_A}
        hub.central_read()
        made = hub.central_reconcile()["delivered"]
        self.assertEqual(len(made), 2)
        for did in made:
            hub.finish_deposit(hub.q1("SELECT * FROM deposits WHERE id=?", (did,)), True, "Saved.")
        return made

    def said(self):
        return hub.q1("SELECT text, extra FROM events WHERE agent='manager' AND kind='say' ORDER BY id DESC")

    def intake(self, **changes):
        body = self.command(login=LOGIN_A, ciphertext=armored(b"the value, sealed to the central vault"))
        body.pop("text")
        return self.request("/ui/vault/intake", dict(body, **changes))

    def signed(self, route, said, **changes):
        body = self.command(statement=said, signature=SIGNATURE)
        body.pop("text")
        return self.request(route, dict(body, **changes))

    # ---- the feature, and the read behind it
    def test_the_feature_is_served_only_while_the_last_read_is_ok_and_fresh(self):
        self.assertNotIn("central_vault", self.request()[1]["ui_features"])       # never read yet
        hub.central_sweep()
        offered = self.request()[1]["ui_features"]
        self.assertIn("chat_stop_tool", offered)
        self.assertEqual(offered, hub.UI_FEATURES + ["central_vault", "secret_replace"])   # this vault replaces too
        with hub.LOCK:
            self.assertEqual(hub.mobile_state("test-generation")["ui_features"], offered)     # the phone: one list
        read_at = hub.CENTRAL["read_at"]
        self.assertTrue(hub.central_ok(read_at + hub.CENTRAL_FRESH - 1))
        self.assertFalse(hub.central_ok(read_at + hub.CENTRAL_FRESH + 1))           # five minutes with no read
        # A read that is not ok turns it off at once, and the last ok answer stays with its own time.
        self.vault.refuse["status"] = "the store does not open"
        hub.central_read()
        self.assertNotIn("central_vault", self.request()[1]["ui_features"])
        view = self.view()
        self.assertEqual((view["central"]["recipient"], view["read_at"]), (CENTRAL_KEY, read_at))
        self.assertEqual(view["error"], "the central vault refused: the store does not open")
        self.vault.refuse.clear()
        hub.central_read()
        self.assertIn("central_vault", self.request()[1]["ui_features"])
        self.assertIsNone(self.view()["error"])
        # A central vault of another fleet is not this hub's, and a socket that is gone is no vault at all.
        self.vault.fleet = "0123456789abcdef"
        hub.central_read()
        self.assertNotIn("central_vault", hub.ui_features())
        self.assertIn("another fleet", hub.CENTRAL["error"])
        self.vault.close()
        hub.central_read()
        self.assertNotIn("central_vault", hub.ui_features())
        self.assertEqual(hub.CENTRAL["error"], "no central vault answers on this hub")

    def test_the_status_is_read_at_most_once_a_minute_unless_something_asks(self):
        t0 = hub.now()
        hub.central_sweep(t0)
        hub.central_sweep(t0 + 30)
        self.assertEqual(len(self.vault.ops("status")), 1)
        hub.central_due()                                   # a command changed the vault: read it again now
        hub.central_sweep(t0 + 31)
        self.assertEqual(len(self.vault.ops("status")), 2)
        hub.central_sweep(t0 + 31 + hub.CENTRAL_READ_EVERY)
        self.assertEqual(len(self.vault.ops("status")), 3)

    # ---- GET /ui/vault
    def test_the_vault_page_names_the_fleet_and_no_path_before_any_central_vault_answers(self):
        """The page gives the fleet's id, which the owner signs with, and no folder: the app installs the vault from
        the root-owned clone at its one fixed place, never from a path that the hub names (DevOps plan V2)."""
        view = self.view()
        self.assertEqual(set(view), {"db", "fleet", "central", "read_at", "error", "machines", "held", "program",
                                     "hub", "standing"})
        self.assertEqual(view["fleet"], hub.fleet_id())
        self.assertRegex(view["fleet"], r"\A[0-9a-f]{16}\Z")
        self.assertNotIn("/", json.dumps({k: v for k, v in view.items() if k != "machines"}))
        self.assertEqual((view["central"], view["read_at"], view["error"]), (None, None, None))
        machines = {m["machine"]: m for m in view["machines"]}
        self.assertEqual(sorted(machines), ["studio", "vps", "w4"])
        for m in machines.values():
            self.assertEqual(set(m), {"machine", "carrier", "broker_recipient", "pinned", "matches", "missing",
                                      "kept_pin_at"})
        self.assertEqual(machines["vps"], {"machine": "vps", "carrier": "vps", "broker_recipient": STORE_A,
                                           "pinned": None, "matches": False, "missing": [], "kept_pin_at": None})
        self.assertEqual(machines["w4"]["missing"], ["no_broker_access"])
        self.assertEqual(view["held"], {"studio": [], "vps": [], "w4": []})
        self.assertEqual(self.request("/ui/vault?db=other")[0], 409)
        self.assertEqual(self.request("/ui/vault")[0], 409)
        self.assertEqual(self.vault.requests, [])           # a read of the page asks the central vault nothing

    def test_the_vault_page_says_when_the_kept_pin_of_each_machine_was_signed(self):
        """kept_pin_at: the time of the pin that the hub keeps of a machine (owner_pin), which the owner's app signs
        again when it is missing or 7 days old (feature kept_pins). None while it keeps none."""
        fleet = hub.fleet_id()
        pin = statement(kind="pin", fleet=fleet, machine="vps", recipient=STORE_A)
        self.assertEqual(self.signed("/ui/vault/pin", pin)[0], 200)
        machines = {m["machine"]: m for m in self.view()["machines"]}
        self.assertEqual(machines["vps"]["kept_pin_at"], json.loads(pin)["at"])
        self.assertIsNone(machines["studio"]["kept_pin_at"])
        for damaged in (json.dumps({"statement": "not json", "signature": SIGNATURE}), "not json at all", "[]"):
            hub.kv_set("owner_pin:vps", damaged)                   # a damaged row is no pin and stops no page
            self.assertIsNone({m["machine"]: m for m in self.view()["machines"]}["vps"]["kept_pin_at"])
        self.assertIn("kept_pins", hub.ui_features())

    def test_the_hub_warns_30_days_before_the_trust_in_a_vault_ends(self):
        """Package 4 of the vault's gates (C5): a warning for each machine of the vault page whose kept pin ends within 30
        days, or has ended, while its vault takes copies, named by the agent of its carrier; and a quiet message to the
        fleet manager when it starts, again each 7 days while it holds, and at once when the trust has ended. A machine
        whose vault does not report now has no warning, a vault that is silent for a while makes no second message, and a
        pin that the owner's app signed again ends the record."""
        t0, day, fleet = hub.now(), 86400, hub.fleet_id()
        self.addCleanup(hub.PIN_SWEPT.update, at=0.0)

        def kept(machine, age):
            hub.kv_set(f"owner_pin:{machine}", json.dumps({"statement": statement(
                kind="pin", fleet=fleet, machine=machine, recipient=STORE_A, at=int(t0 - age)), "signature": SIGNATURE}))

        def warned():
            return [(w["kind"], w.get("agent"), w["detail"]) for w in hub.health_view()["warnings"]
                    if w["kind"].startswith("vault_pin")]

        def said():
            return [r["text"] for r in hub.q("SELECT text FROM events WHERE agent=? AND kind='say' ORDER BY id",
                                             (hub.manager_name(),)) if "trust in the vault of" in r["text"]]

        def sweep():
            hub.PIN_SWEPT["at"] = 0.0
            hub.pin_end_sweep(hub.now())

        kept("vps", 59 * day)
        self.assertEqual(warned(), [])
        sweep()
        self.assertEqual(said(), [])
        kept("vps", 61 * day)
        signed, ends = hub.owner_day(int(t0 - 61 * day)), hub.owner_day(int(t0 - 61 * day) + 90 * day)
        self.assertEqual(warned(), [("vault_pin_ends", "vps", f"It ends on {ends}. From that day, no agent can hand a "
                                                              f"login over to an agent on vps.")])
        [warning] = [w for w in hub.health_view()["warnings"] if w["kind"] == "vault_pin_ends"]
        self.assertEqual(warning["fix"], "Open Founderizer on your Mac. It signs the trust again by itself. If this "
                                         "warning stays, look at the server's row in Settings › Secrets.")
        sweep()
        self.assertEqual(said(), [f"[hub] The owner's trust in the vault of vps ends on {ends}: Founderizer on the "
                                  f"owner's Mac has not signed it again since {signed}. From that day, no login can be "
                                  f"handed over to the agents of vps. Raise a Needs-you item: the owner must open "
                                  f"Founderizer on the Mac."])
        sweep()
        self.assertEqual(len(said()), 1)                        # told once in each 7 days
        hub.q("UPDATE machine_status SET reported=? WHERE agent='vps'", (hub.now() - 3600,))   # its vault is silent a while
        self.assertEqual(warned(), [])
        sweep()
        self.report("vps")                                      # and reports again: no second message
        sweep()
        self.assertEqual(len(said()), 1)
        for told_ago, count in ((6 * day, 1), (7 * day, 2)):
            hub.kv_set("pin_told", json.dumps({"vps": {"at": hub.now() - told_ago, "ended": False,
                                                       "pin": int(t0 - 61 * day)}}))
            sweep()
            self.assertEqual(len(said()), count)
        kept("vps", 91 * day)                                   # the trust has ended: told at once, in its own words
        ended = hub.owner_day(int(t0 - 91 * day) + 90 * day)
        self.assertEqual(warned(), [("vault_pin_ended", "vps", f"It ended on {ended}. Since that day, no agent can hand "
                                                               f"a login over to an agent on vps.")])
        sweep()
        self.assertEqual(len(said()), 3)
        self.assertIn(f"the vault of vps ended on {ended}", said()[-1])
        self.assertIn("Since that day, no login can be handed over to the agents of vps.", said()[-1])
        kept("vps", day)                                        # the owner's app signed it again
        self.assertEqual(warned(), [])
        sweep()
        self.assertIsNone(hub.kv_get("pin_told"))
        kept("studio", 70 * day)
        self.assertEqual([w[:2] for w in warned()], [("vault_pin_ends", "studio")])
        hub.q("UPDATE machine_status SET reported=? WHERE agent='studio'", (hub.now() - 3600,))   # its vault is silent
        self.assertEqual(warned(), [])
        sweep()
        self.assertEqual(len(said()), 3)
        self.assertIsNone(hub.kv_get("pin_told"))

    def test_one_message_of_a_sweep_names_each_machine_whose_trust_ends(self):
        """The manager's follow-up of package 4: when the trust ends in several vaults at once (the owner's Mac is off, so
        all pins age together), one quiet message names each machine with its day, so the manager raises one Needs-you
        item. A machine that is due again makes one message that names each of them again, on one schedule."""
        t0, day, fleet = hub.now(), 86400, hub.fleet_id()
        self.addCleanup(hub.PIN_SWEPT.update, at=0.0)

        def kept(machine, age):
            hub.kv_set(f"owner_pin:{machine}", json.dumps({"statement": statement(
                kind="pin", fleet=fleet, machine=machine, recipient=STORE_A, at=int(t0 - age)), "signature": SIGNATURE}))

        def said():
            return [r["text"] for r in hub.q("SELECT text FROM events WHERE agent=? AND kind='say' ORDER BY id",
                                             (hub.manager_name(),)) if "[hub] The owner's trust" in r["text"]]

        def sweep():
            hub.PIN_SWEPT["at"] = 0.0
            hub.pin_end_sweep(hub.now())

        def ends(age):
            return hub.owner_day(int(t0 - age) + 90 * day)
        kept("vps", 61 * day)
        kept("studio", 65 * day)
        sweep()
        self.assertEqual(said(), [f"[hub] The owner's trust ends in the vaults of 2 servers: studio (it ends on "
                                  f"{ends(65 * day)}) and vps (it ends on {ends(61 * day)}). Founderizer on the owner's "
                                  f"Mac has signed none of them again since {hub.owner_day(int(t0 - 61 * day))}. From each "
                                  f"of those days, no login can be handed over to the agents of that server. Raise one "
                                  f"Needs-you item for all of them: the owner must open Founderizer on the Mac."])
        sweep()
        self.assertEqual(len(said()), 1)
        kept("studio", 91 * day)                                # studio's trust has ended: one message names both
        sweep()
        self.assertEqual(len(said()), 2)
        self.assertIn(f"2 servers: studio (it ended on {ends(91 * day)}) and vps (it ends on {ends(61 * day)}).",
                      said()[-1])
        told = json.loads(hub.kv_get("pin_told"))
        self.assertEqual((sorted(told), told["studio"]["at"]), (["studio", "vps"], told["vps"]["at"]))

    def test_the_vault_page_says_which_machine_is_pinned_and_which_is_not(self):
        self.vault.pins = {"vps": STORE_A, "studio": OTHER}
        hub.central_read()
        view = self.view()
        machines = {m["machine"]: m for m in view["machines"]}
        self.assertEqual(view["central"]["fleet"], view["fleet"])
        self.assertEqual((machines["vps"]["pinned"], machines["vps"]["matches"], machines["vps"]["missing"]),
                         (STORE_A, True, []))
        self.assertEqual((machines["studio"]["pinned"], machines["studio"]["matches"], machines["studio"]["missing"]),
                         (OTHER, False, ["pin_mismatch"]))
        self.assertEqual(machines["w4"]["missing"], ["no_broker_access", "not_pinned"])
        self.vault.pins = {"vps": STORE_A}
        hub.central_read()
        self.assertEqual(self.machines()["studio"]["missing"], ["not_pinned"])

    def test_the_vault_page_names_the_program_of_the_release_this_hub_runs(self):
        """The central vault's status names the program it runs (`source`), and the page names the vault.py of the
        hub's own release, so the owner's app can bring the vault up to date by itself where the two differ."""
        rev = hub.kit_revision()
        self.assertEqual(self.view()["program"], hub.vault_source(rev))
        if rev:                                     # a checkout: the committed vault.py of the hub's revision
            committed = subprocess.run(["git", "-C", hub.kit_dir(), "cat-file", "blob", f"{rev}:vault.py"],
                                       capture_output=True, check=True).stdout
            self.assertEqual(self.view()["program"], hashlib.sha256(committed).hexdigest())
        hub.central_read()
        self.assertEqual(self.view()["central"]["source"], "0" * 64)       # the fake vault's own program
        with patch.object(hub, "vault_source", lambda rev: None):        # a revision or a file it cannot read
            self.assertIsNone(self.view()["program"])

    def test_the_vault_page_names_the_central_vault_s_machine_and_how_the_fleet_reaches_it(self):
        """The central vault is on the hub's own machine, where no agent need run (the manager has a server of its
        own): the app runs the vault's root step there, so the page names that machine and its access record."""
        self.assertEqual(self.view()["hub"], {"machine": "hub", "address": "127.0.0.2", "ssh": None})
        hub.TEAM["access"] = {"hub": {"ssh_user": "root", "ssh_port": 2222, "screen_sharing": False}}
        self.assertEqual(self.view()["hub"], {"machine": "hub", "address": "127.0.0.2",
                                              "ssh": {"user": "root", "port": 2222}})
        del hub.TEAM["access"]["hub"]["ssh_port"]
        self.assertEqual(self.view()["hub"]["ssh"], {"user": "root", "port": 22})
        del hub.TEAM["hub"]
        self.assertIsNone(self.view()["hub"])

    # ---- POST /ui/vault/intake
    def test_an_intake_passes_the_salts_and_the_registered_fingerprints_and_gives_a_receipt(self):
        prints = [{"kind": "password", "hash": "a" * 64, "len": 51}, {"kind": "totp", "hash": "b" * 64, "len": 32}]
        hub.register_fingerprints(LOGIN_A, prints)
        self.vault.items = {}
        body = self.command(login=LOGIN_A, ciphertext=armored(b"the value, sealed to the central vault"))
        body.pop("text")
        code, receipt = self.request("/ui/vault/intake", body)
        self.assertEqual(code, 200, receipt)
        self.assertEqual((receipt["login"], receipt["saved"], receipt["replayed"]), (LOGIN_A, "new", False))
        sent = self.vault.ops("intake")[-1]
        self.assertEqual(sent, {"v": 2, "op": "intake", "login": LOGIN_A, "title": "OPENAI_API_KEY",
                                "item": "api_key", "ciphertext": body["ciphertext"], "fingerprints": prints,
                                "salts": {k: hub.fingerprint_salt(hub.fingerprint_label(LOGIN_A, k))
                                          for k in ("password", "totp")}})
        self.assertTrue(all(len(s) == 32 for s in sent["salts"].values()))
        self.assertTrue(hub.CENTRAL["due"])                 # the next pass delivers it at once
        # An exact repeat is the first answer, and the vault is not asked again.
        code, again = self.request("/ui/vault/intake", body)
        self.assertEqual((code, again["replayed"], again["saved"]), (200, True, "new"))
        self.assertEqual(len(self.vault.ops("intake")), 1)
        # The record keeps the copy's checksum and never the copy.
        kept = hub.q1("SELECT body, result FROM ui_controls WHERE route='vault/intake'")
        self.assertIn(hashlib.sha256(body["ciphertext"].encode()).hexdigest(), kept["body"])
        self.assertNotIn(body["ciphertext"].split("\n")[1], kept["body"] + kept["result"])
        self.assertEqual(self.vault.locked, [])

    def test_an_intake_is_refused_with_what_is_missing_and_leaves_no_record(self):
        code, body = self.intake(login=LOGIN_A)              # no fingerprint is registered for it
        self.assertEqual(code, 409, body)
        self.assertIn("no fingerprint", body["error"])
        hub.register_fingerprints(LOGIN_A, [{"kind": "password", "hash": "a" * 64, "len": 51}])
        self.assertEqual(self.intake(login="bws://41111111-2222-4333-8444-55555555555b")[0], 404)  # not in the catalog
        self.assertEqual(self.intake(ciphertext="sk-not-sealed-at-all")[0], 400)
        self.assertEqual(self.intake(extra="field")[0], 400)
        self.vault.refuse["intake"] = "the value does not match what the owner registered"
        code, body = self.intake()
        self.assertEqual((code, body["error"]),
                         (409, "the central vault refused: the value does not match what the owner registered"))
        self.vault.close()
        code, body = self.intake()
        self.assertEqual((code, body["error"]), (503, "no central vault answers on this hub"))
        self.assertEqual(self.count("ui_controls"), 0)       # a refused command leaves no record

    # ---- POST /ui/vault/pin and /recovery
    def test_a_pin_an_unpin_and_a_recovery_key_pass_through_as_they_came(self):
        fleet = hub.fleet_id()
        pin = statement(kind="pin", fleet=fleet, machine="studio", recipient=STORE_B)
        code, receipt = self.signed("/ui/vault/pin", pin)
        self.assertEqual(code, 200, receipt)
        self.assertEqual({k: receipt[k] for k in ("kind", "machine", "recipient", "saved")},
                         {"kind": "pin", "machine": "studio", "recipient": STORE_B, "saved": "new"})
        self.assertEqual(self.vault.requests[-1], {"v": 2, "op": "pin", "statement": pin, "signature": SIGNATURE})
        self.assertTrue(hub.CENTRAL["due"])
        unpin = statement(kind="unpin", fleet=fleet, machine="studio")
        code, receipt = self.signed("/ui/vault/pin", unpin)
        self.assertEqual((code, receipt["kind"], receipt["saved"]), (200, "unpin", "removed"))
        self.assertNotIn("recipient", receipt)
        self.assertEqual(self.vault.requests[-1], {"v": 2, "op": "unpin", "statement": unpin, "signature": SIGNATURE})
        recovery = statement(kind="recovery", fleet=fleet, recipient=RECOVERY)
        self.assertEqual(self.signed("/ui/vault/pin", recovery)[0], 400)          # each route takes its own kinds
        self.assertEqual(self.signed("/ui/vault/recovery", pin)[0], 400)
        code, receipt = self.signed("/ui/vault/recovery", recovery)
        self.assertEqual((code, receipt["kind"], receipt["recipient"]), (200, "recovery", RECOVERY))
        self.assertNotIn("machine", receipt)
        self.assertEqual(self.vault.requests[-1]["op"], "recovery")
        self.assertEqual(self.signed("/ui/vault/pin", "not json")[0], 400)
        self.assertEqual(self.signed("/ui/vault/pin", pin, signature="not base64!")[0], 400)
        self.vault.refuse["pin"] = "the signature is not one of the owner's keys"
        code, body = self.signed("/ui/vault/pin", statement(kind="pin", fleet=fleet, machine="vps", recipient=STORE_A))
        self.assertEqual((code, body["error"]),
                         (409, "the central vault refused: the signature is not one of the owner's keys"))
        self.assertEqual(self.vault.locked, [])

    # ---- POST /ui/vault/grant: the owner's signed grants (DevOps plan V1)
    def test_a_signed_grant_or_pool_statement_passes_through_as_it_came(self):
        """The hub carries each statement of a grant to the central vault byte for byte, and a model_grant (UI-API.md
        1.430) as a grant: the vault's op of its own kind, and the hub's record of a grant that it heard
        (GRANTS_HEARD), which a card's Give reads. Bugs: the route refuses the typed grant, so an agent on a model key
        never gets its key; it reaches the vault as a plain grant, whose check of the key's site it then misses."""
        heard = patch.dict(hub.GRANTS_HEARD, clear=True)
        heard.start()
        self.addCleanup(heard.stop)
        fleet = hub.fleet_id()
        said = statement(kind="grant", fleet=fleet, login=LOGIN_B, agent="studio", machine="studio")
        code, receipt = self.signed("/ui/vault/grant", said)
        self.assertEqual(code, 200, receipt)
        self.assertEqual({k: receipt.get(k) for k in ("kind", "login", "agent", "machine", "saved", "recipient")},
                         {"kind": "grant", "login": LOGIN_B, "agent": "studio", "machine": "studio", "saved": "new",
                          "recipient": None})
        sent = self.vault.ops("grant")[-1]
        self.assertEqual((sent["statement"], sent["signature"]), (said, SIGNATURE))     # byte for byte
        self.assertTrue(hub.CENTRAL["due"])                 # the next pass reads the signed grants at once
        for kind in ("ungrant", "pool", "unpool"):
            fields = {"login": LOGIN_B} if kind != "ungrant" else {"login": LOGIN_B, "agent": "studio"}
            code, receipt = self.signed("/ui/vault/grant", statement(kind=kind, fleet=fleet, **fields))
            self.assertEqual((code, receipt["kind"]), (200, kind), receipt)
        # R06: the ungrant ends the agent's placeholder on its machine at once, as a take-back by grant_access does
        ended = hub.q("SELECT agent, extra FROM events WHERE kind='swap_ungrant'")
        self.assertEqual([(e["agent"], json.loads(e["extra"])) for e in ended], [("studio", {"login": LOGIN_B})])
        typed = statement(kind="model_grant", fleet=fleet, login=LOGIN_A, agent="vps", machine="vps",
                          site="https://api.x.ai")
        code, receipt = self.signed("/ui/vault/grant", typed)
        self.assertEqual((code, {k: receipt.get(k) for k in ("kind", "login", "agent", "machine", "saved")}),
                         (200, {"kind": "model_grant", "login": LOGIN_A, "agent": "vps", "machine": "vps",
                                "saved": "new"}), receipt)
        sent = self.vault.ops("model_grant")[-1]
        self.assertEqual((sent["statement"], sent["signature"]), (typed, SIGNATURE))
        self.assertEqual(hub.GRANTS_HEARD[(LOGIN_A.lower(), "vps")][0], "vps")
        self.assertEqual(self.signed("/ui/vault/pin", typed)[0], 400)
        for other in (statement(kind="pin", fleet=fleet, machine="vps", recipient=STORE_A),
                      statement(kind="recovery", fleet=fleet, recipient=RECOVERY), "not json"):
            self.assertEqual(self.signed("/ui/vault/grant", other)[0], 400)            # each route takes its own kinds
        self.assertEqual(self.signed("/ui/vault/pin", said)[0], 400)
        self.vault.refuse["grant"] = "the statement does not carry a valid signature of the owner"
        code, body = self.signed("/ui/vault/grant", said)
        self.assertEqual(code, 409, body)
        self.assertIn("valid signature of the owner", body["error"])
        self.assertIn("signed_grants", hub.UI_FEATURES)

    # ---- POST /ui/vault/client: the list of the owner's devices (owner API 1.317, F17 piece P1)
    def client_rows(self):
        return [tuple(r) for r in hub.q("SELECT kind, statement, signature, saved FROM owner_client_statements "
                                        "ORDER BY id")]

    def test_a_statement_of_the_list_of_devices_passes_through_as_it_came_and_is_kept_once(self):
        """The hub carries a client-add or a client-end to the central vault byte for byte, keeps it as it came, and
        makes none. Bugs: the hub changes a byte, and the vault refuses the owner's statement; a statement that the
        vault refused is kept as one that it took; one that comes again is kept two times; another kind goes by this
        route; an app shows the feature before its piece."""
        fleet = hub.fleet_id()
        add = statement(kind="client-add", fleet=fleet, device="pc", os="windows", label="PC", sign="S", list="L")
        end = statement(kind="client-end", fleet=fleet, keys="ab" * 32)
        hub.central_read()
        code, receipt = self.signed("/ui/vault/client", add)
        self.assertEqual(code, 200, receipt)
        self.assertEqual({k: receipt.get(k) for k in ("kind", "device", "saved", "left_out")},
                         {"kind": "client-add", "device": "pc", "saved": "new", "left_out": None})
        self.assertEqual(self.vault.requests[-1], {"v": 2, "op": "client-add", "statement": add, "signature": SIGNATURE})
        self.assertTrue(hub.CENTRAL["due"])                 # the next pass reads the vault's list again
        self.assertEqual(self.signed("/ui/vault/client", add)[1]["saved"], "same")
        code, receipt = self.signed("/ui/vault/client", end)
        self.assertEqual((code, receipt["devices"], receipt["left_out"], receipt["saved"]), (200, ["pc"], 0, "ended"))
        kept = [("client-add", add, SIGNATURE, "new"), ("client-end", end, SIGNATURE, "ended")]
        self.assertEqual(self.client_rows(), kept)
        for other in (statement(kind="pin", fleet=fleet, machine="vps", recipient=STORE_A),
                      statement(kind="grant", fleet=fleet, login=LOGIN_B, agent="studio", machine="studio"),
                      statement(kind="client-first", fleet=fleet, device="pc"), "not json"):
            self.assertEqual(self.signed("/ui/vault/client", other)[0], 400)
        self.assertEqual(self.signed("/ui/vault/pin", add)[0], 400)
        self.assertEqual(self.signed("/ui/vault/grant", end)[0], 400)
        self.vault.refuse["client-add"] = "the statement does not carry a valid signature of a list key"
        code, body = self.signed("/ui/vault/client", statement(kind="client-add", fleet=fleet, device="next"))
        self.assertEqual((code, body["error"]), (409, "the central vault refused: the statement does not carry a valid "
                                                      "signature of a list key"))
        self.assertEqual(self.client_rows(), kept)          # what the vault refused is no record
        self.assertNotIn("client_list", hub.ui_features() + hub.UI_FEATURES)
        self.assertEqual(self.vault.locked, [])

    def test_a_vault_that_takes_no_list_is_asked_for_none(self):
        """The central vault's program comes by root's step and not by a release, so it can be older than the hub. Bug:
        the app reads "unknown operation" in place of a reason that it can wait for. And a vault that does not answer is
        a 503, as UI-API says, not "takes no list": else an app would tell him to wait for an update that is there."""
        self.vault.lists = False
        end = statement(kind="client-end", fleet=hub.fleet_id(), keys="ab" * 32)
        code, body = self.signed("/ui/vault/client", end)       # no reading of the vault yet: it does not answer
        self.assertEqual((code, body["error"]), (503, "Founderizer can’t connect to Secrets."))
        hub.central_read()
        code, body = self.signed("/ui/vault/client", end)
        self.assertEqual((code, body["error"]), (409, "This version of Secrets can’t accept a device list yet."))
        self.assertEqual((self.vault.ops("client-end"), self.client_rows()), ([], []))

    def test_with_the_list_of_devices_no_recovery_key_is_needed_and_no_copy_of_the_code_is_taken(self):
        """F17 4.2 (K6 ends), at the hub. Bugs: a vault with a list takes no recovery key and the hub takes no secret
        without one, so no secret can be added at all; a phone still keeps a code that opens nothing."""
        hub.central_read()
        self.assertIn("holds no recovery key yet", hub.central_refusal())
        self.assertIn("recovery_copy", hub.ui_features())
        self.vault.clients = {"entries": [], "ended": 0}
        hub.central_read()
        self.assertIsNone(hub.central_refusal())
        offered = [name for name in hub.UI_FEATURES if name != "recovery_copy"] + ["central_vault", "secret_replace"]
        self.assertEqual(self.request()[1]["ui_features"], offered)
        with patch.dict(hub.CHAT_STOP_TOOL_SCHEMA, ready=False):
            self.assertEqual(self.request()[1]["ui_features"], [f for f in offered if f != "chat_stop_tool"])
        with self.assertRaises(hub.Refusal) as refused:
            hub.save_recovery_copy("iphone", "AAAA")
        self.assertIn("no phone keeps one", str(refused.exception))
        self.vault.refuse["status"] = "the store does not open"         # a silent vault keeps what it said last
        hub.central_read()
        self.assertNotIn("recovery_copy", hub.ui_features())

    def test_the_reconciler_seals_only_what_the_owner_signed_for_that_machine(self):
        """A grant that team.json holds and the owner never signed reaches no machine, and one whose signature the
        owner took back goes back, as a grant that team.json lost does. A secret in the signed pool reaches any
        machine whose agent holds it."""
        self.vault.grants = [g for g in self.signed_grants() if g["login"] != LOGIN_B]
        self.vault.pins = {"vps": STORE_A}
        hub.central_read()
        made = hub.central_reconcile()["delivered"]
        self.assertEqual([r["login"] for r in self.deposits("vps")], [LOGIN_A])          # LOGIN_B: no signature
        self.assertEqual(self.vault.ops("seal")[-1]["login"], LOGIN_A)                  # nothing asked for LOGIN_B
        self.vault.pool = [LOGIN_B]                          # the owner signs LOGIN_B into the grantable pool
        hub.central_read()
        made += hub.central_reconcile()["delivered"]
        self.assertEqual(sorted(r["login"] for r in self.deposits("vps")), [LOGIN_A, LOGIN_B])
        for did in made:
            hub.finish_deposit(hub.q1("SELECT * FROM deposits WHERE id=?", (did,)), True, "Saved.")
        self.vault.grants = [g for g in self.vault.grants if g["login"] != LOGIN_A]     # the owner's ungrant
        hub.central_read()
        done = hub.central_reconcile()
        self.assertEqual([hub.q1("SELECT login FROM withdrawals WHERE id=?", (w,))["login"] for w in done["withdrawn"]],
                         [LOGIN_A])                          # team.json still names it: the signature decides

    def test_a_copy_counts_as_held_only_when_it_was_sealed_to_the_pin_of_now(self):
        """A machine whose vault key changed (a new broker, a moved agent) gets each secret again, sealed to its new
        key, although the hub delivered it to the old key before (DevOps plan V1)."""
        self.deliver_and_keep()
        self.assertEqual(self.view()["held"]["vps"], [LOGIN_A, LOGIN_B])
        hub.TEAM["vault_stores"]["vps"] = OTHER
        hub.TEAM["agents"]["vps"]["vault_recipient"] = OTHER
        self.report("vps", key=OTHER)
        self.vault.pins = {"vps": OTHER}
        hub.central_read()
        self.assertEqual(self.view()["held"]["vps"], [])
        made = hub.central_reconcile()["delivered"]
        self.assertEqual(sorted(hub.q1("SELECT login FROM deposits WHERE id=?", (d,))["login"] for d in made),
                         [LOGIN_A, LOGIN_B])
        self.assertEqual({hub.q1("SELECT recipient FROM deposits WHERE id=?", (d,))["recipient"] for d in made},
                         {OTHER})

    # ---- when the vault does not answer (DevOps plan V1)
    def test_no_secret_is_added_unless_the_central_vault_answers_with_a_recovery_key(self):
        body = self.command(login=LOGIN_C, title="STRIPE_KEY", kind="api_key", env="STRIPE_KEY", fingerprints=[])
        body.pop("text")
        code, said = self.request("/ui/secrets/add", body)
        self.assertEqual(code, 503, said)
        self.assertEqual(said["error"], "the central vault does not answer, so nothing was sent: try again in a moment")
        hub.central_read()                                  # it answers, and holds no recovery key yet
        code, said = self.request("/ui/secrets/add", body)
        self.assertEqual(code, 503, said)
        self.assertIn("holds no recovery key yet", said["error"])
        self.assertEqual(self.count("ui_controls"), 0)       # a refused command leaves no record
        self.assertEqual(self.count("secrets"), 0)

    def test_the_manager_hears_once_when_the_central_vault_stops_answering(self):
        t0 = hub.now()
        hub.central_read(t0)                                # it answered once: its silence is news now
        self.vault.refuse["status"] = "the store does not open"
        hub.central_read(t0 + 60)
        hub.central_read(t0 + 60 + hub.CENTRAL_FRESH - 1)
        self.assertIsNone(self.said())                      # a short silence is no Needs-you
        hub.central_read(t0 + 60 + hub.CENTRAL_FRESH)
        said = self.said()
        self.assertIn("The central vault on the hub's server has not answered", said["text"])
        self.assertIn("the store does not open", said["text"])
        self.assertIn("raise_needs_you", said["text"])
        self.assertNotIn("quiet", json.loads(said["extra"] or "{}"))        # it wakes the manager
        hub.central_read(t0 + 60 + 2 * hub.CENTRAL_FRESH)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM events WHERE agent='manager' AND kind='say'")["n"], 1)
        self.vault.refuse.clear()
        hub.central_read(t0 + 60 + 3 * hub.CENTRAL_FRESH)
        back = self.said()
        self.assertIn("answers again", back["text"])
        self.assertTrue(json.loads(back["extra"])["quiet"])

    def test_a_hub_with_no_central_vault_ever_tells_the_manager_nothing(self):
        self.vault.close()
        t0 = hub.now()
        for at in (t0, t0 + hub.CENTRAL_FRESH + 60):
            hub.central_read(at)
        self.assertIsNone(self.said())

    # ---- the reconciler: deliveries
    def test_the_reconciler_delivers_only_what_a_pinned_machine_s_agents_hold(self):
        self.vault.pins = {"vps": STORE_A}                   # studio has no pin
        done = hub.central_sweep()
        self.assertEqual(len(done["delivered"]), 2)
        rows = self.deposits()
        # LOGIN_C is granted to vps and not in the central vault, so it is not sealed for anybody.
        self.assertEqual(sorted((r["machine"], r["login"]) for r in rows), [("vps", LOGIN_A), ("vps", LOGIN_B)])
        self.assertEqual(sorted((r["machine"], r["login"]) for r in self.vault.ops("seal")),
                         [("vps", LOGIN_A), ("vps", LOGIN_B)])
        for r in rows:
            self.assertEqual((r["agent"], r["recipient"]), ("vps", STORE_A))
            self.assertTrue(r["request_id"].startswith("central:"))
            self.assertEqual(r["sha256"], hashlib.sha256(r["ciphertext"].encode()).hexdigest())
            event = hub.q1("SELECT * FROM events WHERE kind='deposit' AND json_extract(extra,'$.deposit')=?",
                           (r["id"],))
            self.assertEqual((event["agent"], json.loads(event["extra"])), ("vps", {"deposit": r["id"],
                                                                                   "login": r["login"]}))
        self.assertEqual(self.machines()["studio"]["missing"], ["not_pinned"])
        # Nothing is delivered twice while one waits.
        self.assertEqual(hub.central_reconcile(), {"delivered": [], "withdrawn": [], "removed": []})
        self.assertEqual(len(self.deposits()), 2)
        # A pin that is not the machine's key leaves it out; the right pin brings it in.
        self.vault.pins["studio"] = OTHER
        hub.central_read()
        hub.central_reconcile()
        self.assertEqual(self.deposits("studio"), [])
        self.assertEqual(self.machines()["studio"]["missing"], ["pin_mismatch"])
        self.vault.pins["studio"] = STORE_B
        hub.central_read()
        hub.central_reconcile()
        self.assertEqual([(r["login"], r["recipient"]) for r in self.deposits("studio")], [(LOGIN_A, STORE_B)])
        self.assertEqual(self.vault.locked, [])

    def test_the_carrier_s_vault_takes_a_central_copy_with_today_s_code_path(self):
        self.vault.pins = {"vps": STORE_A}
        hub.central_sweep()
        row = self.deposits()[0]
        code, given = self.request("/helper/vault/vps", {"job": row["id"], "kind": "deposit"})
        self.assertEqual(code, 200, given)
        self.assertEqual((given["ciphertext"], given["login"]), (row["ciphertext"], row["login"]))
        code, _ = self.request(f"/helper/deposit/vps/{row['id']}", {"ok": True, "text": "Saved."})
        self.assertEqual(code, 200)
        self.assertEqual(self.view()["held"]["vps"], [row["login"]])
        self.assertIn("is now in the vault of vps", self.said()["text"])

    def test_a_made_key_goes_only_to_a_vault_that_keeps_it_out_of_sessions(self):
        """Piece 2a of the read routes (made keys): a key that the central vault made goes to no vault that does not say
        that it keeps such a key out of each session and check. Bugs: the plan sends a made key to each machine whose
        agent holds it, so a broker from before the rule (or Fleet Vault on a Mac) gives it to a session as a value; the
        plan or the delivery reads a key that was made after the hub's last status read as no made key; the hub gives
        the copy on the helper's report alone, which a process of the agent can forge, and not on the vault's own word
        in its request; a made key that such a vault holds from before stays there."""
        for ref, env in ((LOGIN_M, "ROUTE_KEY"), (LOGIN_N, "OTHER_ROUTE_KEY")):
            hub.TEAM["logins"][ref] = {"title": env, "kind": "api_key", "env": env, "site": "https://route.example.com"}
            hub.TEAM["agents"]["vps"]["secrets"][ref] = "read"
            hub.TEAM["agents"]["studio"]["secrets"][ref] = "use"
        self.vault.items[LOGIN_M], self.vault.made = "route.example.com", {LOGIN_M}
        self.vault.grants, self.vault.pins = self.signed_grants(), {"vps": STORE_A, "studio": STORE_B}
        self.report("vps", made_keys=True)                  # a broker of this release; studio's says nothing

        def planned(machine):
            return {r["login"]: r["request_id"].startswith(hub.CENTRAL_MADE) for r in self.deposits(machine)}
        hub.central_read()
        hub.central_reconcile()
        self.assertEqual(planned("vps"), {LOGIN_A: False, LOGIN_B: False, LOGIN_M: True})
        self.assertEqual(planned("studio"), {LOGIN_A: False})     # a value that is no made key goes as before
        # the central vault seals a made key only with the hub's word, which the hub says only for such a vault
        self.assertEqual({(r["machine"], r["login"]): r.get("made_keys") for r in self.vault.ops("seal")},
                         {("vps", LOGIN_A): True, ("vps", LOGIN_B): True, ("vps", LOGIN_M): True,
                          ("studio", LOGIN_A): None})
        # the copy of a made key goes only to a request in which the vault says the word itself
        row = next(r for r in self.deposits("vps") if r["login"] == LOGIN_M)
        code, body = self.request("/helper/vault/vps", {"job": row["id"], "kind": "deposit"})
        self.assertEqual((code, body["error"]), (409, "this can be a key that the fleet made, and this vault does not "
                                                      "say that it keeps such a key out of sessions"))
        code, given = self.request("/helper/vault/vps", {"job": row["id"], "kind": "deposit", "made_keys": True})
        self.assertEqual((code, given["login"], given["ciphertext"]), (200, LOGIN_M, row["ciphertext"]), given)
        plain = next(r for r in self.deposits("studio") if r["login"] == LOGIN_A)
        self.assertEqual(self.request("/helper/vault/studio", {"job": plain["id"], "kind": "deposit"})[0], 200)
        # a key that the central vault made after the hub's last read of its status: no list of that status names it
        self.vault.items[LOGIN_N], self.vault.made = "route.example.com", {LOGIN_M, LOGIN_N}
        self.vault.grants = self.signed_grants()
        hub.central_reconcile()
        self.assertEqual(planned("vps")[LOGIN_N], True)
        self.assertNotIn(LOGIN_N, planned("studio"))
        # studio's vault says the word now: it gets both, each with the mark of its delivery
        self.report("studio", made_keys=True)
        hub.central_read()
        hub.central_reconcile()
        self.assertEqual(planned("studio"), {LOGIN_A: False, LOGIN_M: True, LOGIN_N: True})
        for r in self.deposits("studio"):
            if r["finished"] is None:
                hub.finish_deposit(r, True, "Saved.")
        # its vault is put back to a program from before the word: each made key goes back, and the other value stays
        self.report("studio")
        withdrawn = hub.central_reconcile()["withdrawn"]
        self.assertEqual(sorted(r["login"] for r in hub.q(f"SELECT * FROM withdrawals WHERE id IN "
                                                           f"({','.join('?' * len(withdrawn))})", tuple(withdrawn))),
                         [LOGIN_M, LOGIN_N])
        self.assertEqual(self.vault.locked, [])

    def test_a_status_that_cannot_say_which_key_is_made_takes_nothing_away(self):
        """The Door area's read of 2a. A status that says `makes` but whose lists do not read counts each reference as
        made for what goes out (central_unmade), and as unknown for what is taken away (central_named). Bugs: each key
        is withdrawn from each vault that does not say made_keys (a Mac, an older broker); the door's keep list is
        empty, so the door deletes each key file, until the next good status; the door's copy rows go, also the
        fetched ones, so the door seals each key again; a status whose grants do not read does the same."""
        self.vault.made = set()                             # a program that makes keys, and made none
        self.deliver_and_keep()                             # vps holds LOGIN_A and LOGIN_B; its report has no made_keys
        hub.TEAM["door"] = {"address": "127.0.0.20", "secrets": [LOGIN_A]}
        self.vault.grants.append({"login": LOGIN_A, "agent": "door", "machine": "door"})
        hub.central_read()
        self.assertEqual(hub.door_sealed("127.0.0.20")["keep"], [LOGIN_A])
        hub.q("INSERT INTO door_copies(login,sealed,created,fetched) VALUES(?,?,?,?)",
              (LOGIN_A, armored(b"for the door"), hub.now(), hub.now()))        # the door fetched its copy
        for damaged in ({"made": "the list"}, {"stored": None}):
            with self.subTest(damaged), patch.dict(hub.CENTRAL, status=dict(hub.CENTRAL["status"], **damaged)):
                self.assertEqual(hub.central_reconcile()["withdrawn"], [])
                self.assertIsNone(hub.door_sealed("127.0.0.20")["keep"])
                hub.door_reconcile()            # and the door's copy row stays, so no seal of each key follows
                self.assertEqual([r["login"] for r in hub.q("SELECT login FROM door_copies")], [LOGIN_A])
        # a status whose grants do not read takes nothing from the door either (the Door area's read of 2a, round 2)
        with patch.dict(hub.CENTRAL, status=dict(hub.CENTRAL["status"], grants="the list")):
            self.assertIsNone(hub.door_sealed("127.0.0.20")["keep"])
            hub.door_reconcile()
            self.assertEqual([r["login"] for r in hub.q("SELECT login FROM door_copies")], [LOGIN_A])
        self.assertEqual(hub.q("SELECT * FROM withdrawals"), [])

    def test_the_door_gets_no_key_that_the_central_vault_made(self):
        """2a-S2. The door keeps the value of each copy in its file and writes it into an app's setting on a host, and
        it takes a copy with no password at its top as one whole key (door.py item_secret). Bugs: the door's
        minute seals a made key for the door as each secret that the owner signed for it, also one made after the
        hub's last status read; the door's keep list names a made key, so the door keeps one that it holds."""
        self.vault.items[LOGIN_M] = "route.example.com"
        self.vault.made, self.vault.pins = {LOGIN_M}, {"door": OTHER}
        self.vault.grants += [{"login": ref, "agent": "door", "machine": "door"} for ref in (LOGIN_A, LOGIN_M, LOGIN_N)]
        hub.TEAM["door"] = {"address": "127.0.0.20", "secrets": [LOGIN_A, LOGIN_M.upper().replace("BWS", "bws"),
                                                                 LOGIN_N]}
        hub.central_read()
        self.vault.items[LOGIN_N] = "route.example.com"        # made after that read: no list of that status names it
        self.vault.made = {LOGIN_M, LOGIN_N}
        hub.door_reconcile()
        self.assertEqual([r["login"] for r in hub.q("SELECT login FROM door_copies")], [LOGIN_A])
        self.assertEqual([(r["login"], r.get("made_keys")) for r in self.vault.ops("seal")], [(LOGIN_A, None)])
        # the keep list leaves out what the status names as made; a key that it cannot say of yet was never sealed for
        # the door (above), so the door holds no file of it to keep
        self.assertEqual(hub.door_sealed("127.0.0.20")["keep"], [LOGIN_A, LOGIN_N])
        hub.central_read()
        self.assertEqual(hub.door_sealed("127.0.0.20")["keep"], [LOGIN_A])

    def test_a_delivery_that_failed_waits_before_it_is_sent_again(self):
        self.vault.pins = {"vps": STORE_A}
        hub.central_sweep()
        first = self.deposits()[0]
        hub.finish_deposit(first, False, "The vault did not save it.")
        said = self.said()
        self.assertIn("sends it again from the central vault in 6 hours", said["text"])
        self.assertTrue(json.loads(said["extra"])["quiet"])
        self.assertEqual(hub.central_reconcile()["delivered"], [])
        # The wait is over (the failure is moved back, because the helper's own report would age with the clock).
        hub.q("UPDATE deposits SET finished=? WHERE id=?", (hub.now() - hub.CENTRAL_RETRY - 1, first["id"]))
        later = hub.central_reconcile()["delivered"]
        self.assertEqual([hub.q1("SELECT login FROM deposits WHERE id=?", (d,))["login"] for d in later],
                         [first["login"]])
        # A new pin is a new key, so a copy for it goes at once, whatever failed before.
        newest = hub.q1("SELECT * FROM deposits WHERE id=?", (later[0],))
        hub.finish_deposit(newest, False, "The vault did not save it.")
        hub.q("UPDATE deposits SET recipient=? WHERE id=?", (OTHER, newest["id"]))     # sealed to an older pin
        self.assertEqual(len(hub.central_reconcile()["delivered"]), 1)

    # ---- the owner replaces a value under its reference (owner feature secret_replace)
    NEW = [{"kind": "password", "hash": "c" * 64, "len": 40}]       # the fingerprints of the new value

    def replace(self, at=1761400000, **changes):
        """An intake of LOGIN_A with the owner's replace statement about its copy, as his app sends it."""
        body = self.command(login=LOGIN_A, ciphertext=armored(b"the new value, sealed to the central vault"))
        body.pop("text")
        said = statement(kind="replace", login=LOGIN_A, at=at,
                         sha256=hashlib.sha256(body["ciphertext"].encode()).hexdigest())
        body = dict(dict(body, statement=said, signature=SIGNATURE), **changes)
        return body, self.request("/ui/vault/intake", body)

    def passed(self, machine=None, login=None):
        """One pass of the reconciler: the deliveries that it made, as rows, for one machine or one secret."""
        made = hub.central_reconcile()["delivered"]
        return [r for r in self.deposits() if r["id"] in made and machine in (None, r["machine"])
                and login in (None, r["login"])]

    def test_secret_replace_is_served_only_while_the_central_vault_says_that_it_replaces(self):
        hub.register_fingerprints(LOGIN_A, [{"kind": "password", "hash": "a" * 64, "len": 51}])
        hub.central_read()
        self.assertIn("secret_replace", self.request()[1]["ui_features"])
        self.vault.replaces = False             # the program from before: the app sends no replace to it
        hub.central_read()
        self.assertNotIn("secret_replace", self.request()[1]["ui_features"])
        self.assertIn("central_vault", self.request()[1]["ui_features"])
        _body, (code, answer) = self.replace()
        self.assertEqual((code, answer["error"]), (409, "This version of Secrets can’t replace a saved value yet."))
        self.assertEqual(self.vault.ops("intake"), [])
        self.assertEqual(hub.q("SELECT * FROM ui_controls WHERE route='vault/intake'"), [])

    def test_a_replace_passes_the_owner_s_statement_as_it_came_and_the_hub_records_the_value_of_now(self):
        """The owner's replace reaches the central vault as he signed it, and each copy of the old value goes: the
        copies that wait, and the door's copy also when the door fetched it already, so that the door's next pass
        seals the new value (the Door area: a change to "only the copies not fetched" leaves the old value in the
        door until a later replace)."""
        old = [{"kind": "password", "hash": "a" * 64, "len": 51}]
        hub.register_fingerprints(LOGIN_A, old)
        self.deliver_and_keep()                             # vps holds LOGIN_A and LOGIN_B
        self.vault.pins.update(studio=STORE_B, door=OTHER)
        self.vault.grants.append({"login": LOGIN_A, "agent": "door", "machine": "door"})    # the door holds LOGIN_A
        hub.TEAM["door"] = {"address": "127.0.0.20", "secrets": [LOGIN_A]}
        hub.central_read()
        waits = hub.central_reconcile()["delivered"]        # a copy of LOGIN_A waits for studio
        self.assertEqual(len(waits), 1)
        fetched = hub.door_reconcile()                      # the door's copy of LOGIN_A, which the door fetched
        self.assertEqual(len(fetched), 1)
        hub.q("UPDATE door_copies SET fetched=? WHERE id=?", (hub.now(), fetched[0]))
        hub.q("INSERT INTO door_copies(login,sealed,created) VALUES(?,?,?)", (LOGIN_B, armored(b"for the door"), hub.now()))
        hub.register_fingerprints(LOGIN_A, self.NEW)        # the app's hub step for the new value
        self.vault.prints = self.NEW
        body, (code, receipt) = self.replace()
        self.assertEqual((code, receipt["login"], receipt["saved"]), (200, LOGIN_A, "replaced"), receipt)
        sent = self.vault.ops("intake")[-1]
        self.assertEqual((sent["statement"], sent["signature"], sent["ciphertext"]),
                         (body["statement"], SIGNATURE, body["ciphertext"]))       # as they came
        self.assertEqual(sent["fingerprints"], old + self.NEW)      # each one that the owner registered under it
        value = hub.q1("SELECT * FROM secret_values WHERE login=?", (LOGIN_A,))
        self.assertEqual((json.loads(value["prints"]), value["sha256"]),
                         (self.NEW, hashlib.sha256(body["ciphertext"].encode()).hexdigest()))
        ended = hub.q1("SELECT * FROM deposits WHERE id=?", (waits[0],))
        self.assertEqual((ended["ok"], ended["ciphertext"]), (0, None))             # the copy that waited ends
        self.assertEqual([r["login"] for r in hub.q("SELECT login FROM door_copies")], [LOGIN_B])   # the door's goes
        again = hub.door_reconcile()                        # and the door's next pass seals the new value
        self.assertEqual([(r["id"] in again, r["login"], r["fetched"]) for r in hub.q("SELECT * FROM door_copies")],
                         [(True, LOGIN_A, None)])
        self.assertTrue(hub.CENTRAL["due"])
        kept = hub.q1("SELECT body, result FROM ui_controls WHERE route='vault/intake'")
        self.assertNotIn(body["ciphertext"].split("\n")[1], kept["body"] + kept["result"])
        self.assertEqual(self.vault.locked, [])
        # an exact repeat is the first answer; the vault is not asked again and the record stays
        self.assertEqual(self.request("/ui/vault/intake", body)[1]["replayed"], True)
        self.assertEqual(len(self.vault.ops("intake")), 1)
        # The reconciler: each vault that holds a copy from before gets the new one, studio too, whose copy ended.
        made = hub.central_reconcile()["delivered"]
        rows = {r["machine"]: r for r in self.deposits() if r["id"] in made}
        self.assertEqual({m: r["login"] for m, r in rows.items()}, {"vps": LOGIN_A, "studio": LOGIN_A})
        # the hub's answer for such a delivery says that it replaces; a copy from before the replace goes to no vault
        code, given = self.request("/helper/vault/vps", {"job": rows["vps"]["id"], "kind": "deposit"})
        self.assertEqual((code, given.get("replaces")), (200, True), given)
        hub.q("UPDATE deposits SET created=? WHERE id=?", (value["at"] - 1, rows["studio"]["id"]))
        code, given = self.request("/helper/vault/studio", {"job": rows["studio"]["id"], "kind": "deposit"})
        self.assertEqual((code, given["error"]), (409, "the owner replaced this value after this copy was sealed"))
        self.assertEqual(hub.deposit_refusal(hub.q1("SELECT * FROM deposits WHERE id=?", (rows["studio"]["id"],))),
                         "The owner replaced its value after this copy was sealed.")
        # the vault's own check of the value: only the value of now is the owner's, not the one before
        for prints, code in ((old, 409), (self.NEW, 200)):
            got, answer = self.request("/helper/vault/vps/fingerprints", {"deposit": rows["vps"]["id"], "fingerprints": prints})
            self.assertEqual(got, code, answer)
        # "Is this the value that the fleet holds?" (the import's question): the value of now, not the one before
        with hub.LOCK:
            self.assertEqual((hub.fingerprints_same(LOGIN_A, old), hub.fingerprints_same(LOGIN_A, self.NEW)),
                             (False, True))

    def deliveries(self, ref=LOGIN_A):
        """What the owner's app reads of this secret's deliveries (GET /ui/team, `deliveries`): {machine: state}."""
        return {m: hub.deposit_view(r)["state"] for m, r in hub.latest_deposits(ref).items()}

    def test_after_a_replace_an_old_copy_is_on_its_way_and_not_delivered(self):
        hub.register_fingerprints(LOGIN_A, self.NEW)
        made = self.deliver_and_keep()
        self.assertEqual(self.deliveries(), {"vps": "delivered"})
        # the hub's clock was ahead when that delivery was made: its time says nothing, its number does
        hub.q("UPDATE deposits SET created=? WHERE id IN (?,?)", (hub.now() + 86400, *made))
        self.report("vps", replaces=False)
        self.assertEqual(self.replace()[1][0], 200)
        self.assertEqual(self.deliveries(), {"vps": "waiting"})         # the copy there holds the old value
        self.assertEqual(self.deliveries(LOGIN_B), {"vps": "delivered"})
        row = hub.q1("SELECT * FROM deposits WHERE login=? AND machine='vps'", (LOGIN_A,))
        with hub.LOCK:
            self.assertTrue(hub.value_old(row, hub.secret_value(LOGIN_A)))
        self.report("vps")
        again = hub.central_reconcile()["delivered"]
        self.assertEqual(len(again), 1)                                 # old by its number, whatever its time says
        hub.finish_deposit(hub.q1("SELECT * FROM deposits WHERE id=?", (again[0],)), True, "Saved.")
        self.assertEqual(self.deliveries(), {"vps": "delivered"})
        self.assertEqual(hub.central_reconcile()["delivered"], [])
        # A second replace: the record takes the number of the newest delivery of now. The delivery of the first
        # replace has a time that is ahead too, and it is old all the same.
        hub.q("UPDATE deposits SET created=? WHERE id=?", (hub.now() + 86400, again[0]))
        first = hub.q1("SELECT after FROM secret_values")["after"]
        self.assertEqual(self.replace(at=1761400600, request_id=str(uuid.uuid4()))[1][0], 200)
        self.assertEqual((first, hub.q1("SELECT after FROM secret_values")["after"]), (made[-1], again[0]))
        self.assertEqual(self.deliveries(), {"vps": "waiting"})
        third = self.passed("vps")
        self.assertEqual([r["login"] for r in third], [LOGIN_A])
        # a copy that waited at a replace and ended there did not reach its vault: failed, not on its way
        self.assertEqual(self.replace(at=1761401200, request_id=str(uuid.uuid4()))[1][0], 200)
        self.assertEqual(self.deliveries(), {"vps": "failed"})

    def test_the_hub_reads_in_the_vault_s_status_a_replace_that_it_did_not_record(self):
        """A hub that stopped between the central vault's write and its own record: the vault holds the new value,
        the machines hold the old one, and the hub has no record. Its next read of the vault's status makes one."""
        old = [{"kind": "password", "hash": "a" * 64, "len": 51}]
        hub.register_fingerprints(LOGIN_A, old)
        hub.register_fingerprints(LOGIN_A, self.NEW)
        self.deliver_and_keep()
        # a status names into the hub's records only a secret of the catalog (LOGIN_D is none), in its own form
        self.vault.values = {LOGIN_A: "f" * 64, "bws://not-a-reference": "f" * 64, LOGIN_B: "not a checksum",
                             LOGIN_D: "f" * 64, LOGIN_A.upper(): "e" * 64}
        self.assertEqual(hub.central_read()["values"][LOGIN_A], "f" * 64)
        rows = hub.q("SELECT * FROM secret_values")
        self.assertEqual([(r["login"], r["sha256"]) for r in rows], [(LOGIN_A, "f" * 64)])
        self.assertEqual(json.loads(rows[0]["prints"]), old + self.NEW)     # each one registered: a status names none
        self.assertTrue(hub.CENTRAL["due"])
        made = hub.central_reconcile()["delivered"]
        self.assertEqual([hub.q1("SELECT login, machine FROM deposits WHERE id=?", (d,))["login"] for d in made],
                         [LOGIN_A])
        hub.central_read()                                              # the same status again: nothing more
        self.assertEqual(hub.q1("SELECT at FROM secret_values")["at"], rows[0]["at"])
        # A status that was asked for before the hub's own record names the replace before it: the record stays.
        # Only a status from after it can say that the vault holds another value.
        stale = {"values": {LOGIN_A: "e" * 64}}
        self.assertEqual(hub.central_values(stale, rows[0]["at"] - 1), [])
        self.assertEqual(hub.q1("SELECT sha256 FROM secret_values")["sha256"], "f" * 64)
        self.assertEqual(hub.central_values({"values": {LOGIN_A: "f" * 64}}, hub.now()), [])
        # a status in another form names nothing, and stops no read
        for odd in ({}, {"values": [LOGIN_A]}, {"values": {LOGIN_A: 5}}, {"values": {LOGIN_A: None}}, {"values": "x"}):
            self.assertEqual(hub.central_values(odd, hub.now()), [], odd)
        self.assertEqual(hub.q1("SELECT sha256 FROM secret_values")["sha256"], "f" * 64)
        # the time that central_read gives is from BEFORE it asks for the status: with a later one, a status that
        # was on its way while the hub recorded a newer replace would put the older checksum back
        asked, called, clock, real = [], [], iter(range(1, 1000)), hub.central_call
        start = hub.now()

        def call(op, fields=None):
            called.append(hub.now())
            return real(op, fields)
        with patch.object(hub, "now", lambda: start + next(clock)), patch.object(hub, "central_call", call), \
                patch.object(hub, "central_values", lambda status, at: asked.append(at)):
            hub.central_read()
        self.assertTrue(len(asked) == 1 and start < asked[0] < called[0], (asked, called))
        # the owner's same Save again: the vault says "same" and names the fingerprints, which the record takes
        with hub.LOCK:
            self.assertFalse(hub.value_replaced(LOGIN_A, "f" * 64, {"saved": "same"}))      # it names none: as it is
            self.assertEqual(json.loads(hub.q1("SELECT prints FROM secret_values")["prints"]), old + self.NEW)
            self.assertFalse(hub.value_replaced(LOGIN_A, "f" * 64, {"saved": "same", "fingerprints": self.NEW}))
        after = hub.q1("SELECT * FROM secret_values")
        self.assertEqual((json.loads(after["prints"]), after["at"]), (self.NEW, rows[0]["at"]))
        self.assertIsNone(hub.q1("SELECT finished FROM deposits WHERE id=?", (made[0],))["finished"])   # still on its way

    def test_a_reference_takes_any_number_of_values(self):
        """Each save of the owner's adds the fingerprints of its value, and none leaves: the hub goes on masking each
        value. The central vault takes 32 fingerprints in one intake, so the hub gives it the newest of each kind,
        and a save of a value that the reference had before puts its fingerprints at the end again."""
        prints = [{"kind": "password", "hash": f"{n:064x}", "len": 40} for n in range(40)]
        with hub.LOCK:
            for one in prints:
                self.assertEqual(hub.register_fingerprints(LOGIN_A, [one], newest=True), (1, 0))
        self.assertEqual(self.intake()[0], 200)
        sent = self.vault.ops("intake")[-1]["fingerprints"]
        self.assertEqual(sent, prints[-hub.CENTRAL_PRINTS:])            # the newest, oldest first
        with hub.LOCK:
            self.assertEqual(hub.register_fingerprints(LOGIN_A, [prints[3]], newest=True), (0, 1))    # a value from before
            self.assertEqual(hub.register_fingerprints(LOGIN_A, [prints[5]]), (0, 1))                 # a vault's read
        self.assertEqual(self.intake(request_id=str(uuid.uuid4()))[0], 200)
        sent = self.vault.ops("intake")[-1]["fingerprints"]
        self.assertEqual((sent[-1], len(sent)), (prints[3], hub.CENTRAL_PRINTS))
        self.assertNotIn(prints[5], sent)                               # a read moves nothing
        label = hub.fingerprint_label(LOGIN_A, "password")
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM secrets WHERE label=?", (label,))["n"], 40)   # none left, none twice
        # with as many seeds, the two kinds together are what the central vault takes in one intake, and no more
        seeds = [{"kind": "totp", "hash": f"{n:064x}", "len": 32} for n in range(100, 140)]
        with hub.LOCK:
            for one in seeds:
                hub.register_fingerprints(LOGIN_A, [one], newest=True)
        self.assertEqual(self.intake(request_id=str(uuid.uuid4()))[0], 200)
        sent = self.vault.ops("intake")[-1]["fingerprints"]
        self.assertEqual((len(sent), sent[-1]), (32, seeds[-1]))
        self.assertTrue(vault.fingerprint_list(sent))                   # the vault's own rule of the list's form
        self.assertFalse(vault.fingerprint_list(sent + sent[:1]))

    def test_the_door_gets_no_copy_that_was_sealed_before_a_replace(self):
        """The door's minute seals a copy with no LOCK held. When the owner replaces the value between that seal and
        the hub's write of the copy, the copy holds the old value: it is not kept, and the next minute seals again."""
        with patch.dict(hub.TEAM, door={"secrets": [LOGIN_A]}):
            before = hub.now() - 5
            first = hub.door_deliver(LOGIN_A, armored(b"for the door, the old value"), before)
            self.assertIsNotNone(first)                                 # no replace: as before
            with hub.LOCK:
                self.assertTrue(hub.value_replaced(LOGIN_A, "a" * 64, {"saved": "replaced"}))
            self.assertEqual(hub.q("SELECT * FROM door_copies"), [])    # the replace took the door's copy row
            self.assertIsNone(hub.door_deliver(LOGIN_A, armored(b"sealed before the replace"), before))
            self.assertEqual(hub.q("SELECT * FROM door_copies"), [])
            self.assertIsNotNone(hub.door_deliver(LOGIN_A, armored(b"sealed after the replace"), hub.now()))
            self.assertIsNotNone(hub.door_deliver(LOGIN_A, armored(b"a copy with no time"), None))
            self.assertEqual(hub.q1("SELECT COUNT(*) n FROM door_copies")["n"], 1)

    def test_a_replace_of_a_login_that_the_central_vault_did_not_hold_is_on_record_too(self):
        """A machine's vault can hold a value that came there before the central vault held each secret. The central
        vault says "new" for the owner's replace of it, and the machines' copies are old all the same."""
        hub.register_fingerprints(LOGIN_A, self.NEW)
        self.deliver_and_keep()
        self.vault.items = {LOGIN_B: "shop.example.com · ops"}
        _body, (code, receipt) = self.replace()
        self.assertEqual((code, receipt["saved"]), (200, "new"), receipt)
        self.assertEqual(hub.q1("SELECT login FROM secret_values")["login"], LOGIN_A)
        self.assertEqual([hub.q1("SELECT login FROM deposits WHERE id=?", (d,))["login"]
                          for d in hub.central_reconcile()["delivered"]], [LOGIN_A])

    def test_a_vault_that_cannot_replace_keeps_its_copy_until_it_can_and_a_failure_waits_as_before(self):
        hub.register_fingerprints(LOGIN_A, self.NEW)
        made = self.deliver_and_keep()
        self.report("vps", replaces=False)
        self.assertEqual(self.replace()[1][0], 200)
        self.assertEqual(hub.central_reconcile()["delivered"], [])      # its program is from before the replace
        self.assertEqual(self.view()["held"]["vps"], sorted([LOGIN_A, LOGIN_B]))
        self.report("vps")
        again = hub.central_reconcile()["delivered"]
        self.assertEqual(len(again), 1)
        # the new delivery fails: the copy of the first one still counts, and the next one waits CENTRAL_RETRY
        hub.finish_deposit(hub.q1("SELECT * FROM deposits WHERE id=?", (again[0],)), False, "The vault did not save it.")
        self.assertEqual(self.view()["held"]["vps"], sorted([LOGIN_A, LOGIN_B]))
        self.assertEqual(hub.central_reconcile()["delivered"], [])
        hub.q("UPDATE deposits SET finished=? WHERE id=?", (hub.now() - hub.CENTRAL_RETRY - 1, again[0]))
        third = hub.central_reconcile()["delivered"]
        self.assertEqual(len(third), 1)
        # a second replace while that one waits: it ends, and a delivery that failed before a replace waits for nothing
        hub.finish_deposit(hub.q1("SELECT * FROM deposits WHERE id=?", (third[0],)), False, "The vault did not save it.")
        self.assertEqual(hub.central_reconcile()["delivered"], [])
        self.assertEqual(self.replace(at=1761400600, request_id=str(uuid.uuid4()))[1][0], 200)
        self.assertEqual(len(hub.central_reconcile()["delivered"]), 1)
        # the grant goes: the old copy is still the hub's to take back
        hub.finish_deposit(self.deposits()[-1], False, "The vault did not save it.")
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_A]
        self.vault.grants = self.signed_grants()
        hub.central_read()
        self.assertEqual([hub.q1("SELECT login FROM withdrawals WHERE id=?", (w,))["login"]
                          for w in hub.central_reconcile()["withdrawn"]], [LOGIN_A])
        self.assertEqual(made[0] in [r["id"] for r in self.deposits()], True)

    def test_the_stamp_of_an_agents_keys_changes_with_a_new_delivery_of_a_key_that_it_reads(self):
        self.assertEqual(hub.key_stamp("vps"), 0)
        made = self.deliver_and_keep()
        key = next(d for d in made if hub.q1("SELECT login FROM deposits WHERE id=?", (d,))["login"] == LOGIN_A)
        self.assertEqual(hub.key_stamp("vps"), key)         # LOGIN_B is a login that it uses: not one of its keys
        self.assertEqual(hub.key_stamp("studio"), 0)        # studio only uses LOGIN_A
        self.assertEqual(hub.key_stamp("manager"), 0)
        # a delivery of that key to another machine is not this machine's
        self.vault.pins["studio"] = STORE_B
        hub.central_read()
        other = hub.central_reconcile()["delivered"]
        hub.finish_deposit(hub.q1("SELECT * FROM deposits WHERE id=?", (other[0],)), True, "Saved.")
        self.assertGreater(other[0], key)
        self.assertEqual(hub.key_stamp("vps"), key)
        # A new delivery of the key to this machine moves the stamp only when it ended well: while it waits, and when
        # it failed, the vault still holds the value that the helper kept, and a read then would keep the old one.
        hub.register_fingerprints(LOGIN_A, self.NEW)
        self.assertEqual(self.replace()[1][0], 200)
        new = self.passed("vps")[0]
        self.assertEqual(hub.key_stamp("vps"), key)                     # it waits
        hub.finish_deposit(new, False, "The vault did not save it.")
        self.assertEqual(hub.key_stamp("vps"), key)                     # it failed
        hub.q("UPDATE deposits SET finished=? WHERE id=?", (hub.now() - hub.CENTRAL_RETRY - 1, new["id"]))
        again = self.passed("vps")[0]
        hub.finish_deposit(again, True, "Saved.")
        self.assertEqual(hub.key_stamp("vps"), again["id"])             # the vault holds the new value now

    def test_the_hub_says_replaces_only_for_a_delivery_of_a_value_that_the_owner_replaced(self):
        self.vault.pins = {"vps": STORE_A}
        hub.central_read()
        waits = {r["login"]: r["id"] for r in self.passed()}
        for ref in (LOGIN_A, LOGIN_B):
            code, given = self.request("/helper/vault/vps", {"job": waits[ref], "kind": "deposit"})
            self.assertEqual((code, given["login"], "replaces" in given), (200, ref, False), given)
        hub.register_fingerprints(LOGIN_A, self.NEW)
        self.assertEqual(self.replace()[1][0], 200)         # the copy of LOGIN_A that waited ends
        new = self.passed("vps")[0]
        code, given = self.request("/helper/vault/vps", {"job": new["id"], "kind": "deposit"})
        self.assertEqual((code, given["login"], given.get("replaces")), (200, LOGIN_A, True), given)
        code, given = self.request("/helper/vault/vps", {"job": waits[LOGIN_B], "kind": "deposit"})    # asked again
        self.assertEqual((code, "replaces" in given), (200, False), given)

    def test_the_central_vault_s_replaced_is_taken_only_for_an_intake_with_a_statement(self):
        hub.register_fingerprints(LOGIN_A, self.NEW)
        hub.central_read()
        real = hub.central_call
        with patch.object(hub, "central_call", lambda op, fields=None: {"ok": True, "login": LOGIN_A, "saved": "replaced"}
                          if op == "intake" else real(op, fields)):
            code, answer = self.intake()
            self.assertEqual((code, answer["error"]), (502, "the central vault's answer is not about this secret"))
            self.assertEqual(self.replace()[1][0], 200)
        # the route takes a statement and a signature only in their forms: the vault is not asked for another
        asked = len(self.vault.ops("intake"))
        for bad in ({"signature": "not base64 !!"}, {"signature": ""}, {"statement": ""},
                    {"statement": statement(kind="replace", login=LOGIN_A, pad="x" * hub.CENTRAL_STATEMENT_MAX)}):
            self.assertEqual(self.replace(request_id=str(uuid.uuid4()), **bad)[1][0], 400, bad)
        self.assertEqual(len(self.vault.ops("intake")), asked)

    def test_secret_replace_leaves_the_features_when_the_central_vault_does_not_answer(self):
        hub.central_read()
        self.assertTrue(hub.central_replaces())
        with patch.dict(hub.CENTRAL, read_at=hub.now() - hub.CENTRAL_FRESH - 1):
            self.assertFalse(hub.central_replaces())
            self.assertNotIn("secret_replace", hub.ui_features())
            self.assertEqual(self.replace()[1][0], 409)

    def test_a_copy_is_made_for_a_vault_only_when_it_holds_none_of_the_value_of_now(self):
        """central_deliver reads the holding again under LOCK, after the seal: a vault that holds the value of now
        gets no second copy, also when a later delivery of it failed; and a pass that started before the owner's
        replace makes no delivery, because its seal can hold the old value."""
        made = self.deliver_and_keep()
        key = next(r for r in self.deposits() if r["id"] in made and r["login"] == LOGIN_A)
        with hub.LOCK:
            self.assertIsNone(hub.central_deliver("vps", LOGIN_A, armored(b"a second copy"), STORE_A, hub.now()))
            hub.DB.execute("INSERT INTO deposits(login,machine,agent,recipient,sha256,ciphertext,request_id,created,"
                           "finished,ok,result) VALUES(?,?,?,?,?,NULL,?,?,?,0,?)",
                           (LOGIN_A, "vps", "vps", STORE_A, "0" * 64, "central:test", hub.now(), hub.now(), "failed"))
            hub.DB.commit()
            self.assertEqual(hub.newest_holding("vps", LOGIN_A)[0]["id"], key["id"])    # the copy that it holds
            self.assertIsNone(hub.central_deliver("vps", LOGIN_A, armored(b"a second copy"), STORE_A, hub.now()))
        hub.register_fingerprints(LOGIN_A, self.NEW)
        before = hub.now()
        self.assertEqual(self.replace()[1][0], 200)
        with hub.LOCK:
            self.assertIsNone(hub.central_deliver("vps", LOGIN_A, armored(b"sealed before"), STORE_A, before - 1))
            self.assertIsNotNone(hub.central_deliver("vps", LOGIN_A, armored(b"sealed after"), STORE_A, hub.now()))
        self.assertEqual(hub.central_reconcile(before - 1)["delivered"], [])           # and the whole pass: nothing

    def test_a_failure_from_before_a_delivery_that_ended_well_makes_no_wait(self):
        """The wait after a failed delivery is for the newest thing that happened. A failure that a good delivery
        followed says nothing any more: when the vault gave the value back and its agent holds it again, the copy
        goes at once."""
        self.vault.pins = {"vps": STORE_A}
        hub.central_read()
        first = self.passed(login=LOGIN_A)[0]
        hub.finish_deposit(first, False, "The vault did not save it.")
        hub.q("UPDATE deposits SET finished=? WHERE id=?", (hub.now() - hub.CENTRAL_RETRY - 1, first["id"]))
        second = self.passed(login=LOGIN_A)[0]
        hub.finish_deposit(second, True, "Saved.")
        hub.q("UPDATE deposits SET finished=? WHERE id=?", (hub.now(), first["id"]))    # the failure is not long ago
        grants = hub.TEAM["agents"]["vps"]["secrets"]
        hub.TEAM["agents"]["vps"]["secrets"] = {k: v for k, v in grants.items() if k != LOGIN_A}
        self.vault.grants = self.signed_grants()
        hub.central_read()
        wid = hub.central_reconcile()["withdrawn"][0]
        hub.finish_withdrawal(hub.q1("SELECT * FROM withdrawals WHERE id=?", (wid,)), True, "Removed.")
        hub.TEAM["agents"]["vps"]["secrets"] = grants
        self.vault.grants = self.signed_grants()
        hub.central_read()
        self.assertEqual([hub.q1("SELECT login FROM deposits WHERE id=?", (d,))["login"]
                          for d in hub.central_reconcile()["delivered"]], [LOGIN_A])

    def test_the_reconciler_seals_a_batch_at_a_time_and_asks_for_the_next_pass(self):
        self.vault.pins = {"vps": STORE_A}
        hub.central_read()
        with patch.object(hub, "CENTRAL_BATCH", 1):
            self.assertEqual(len(hub.central_reconcile()["delivered"]), 1)
            self.assertTrue(hub.CENTRAL["due"])
            hub.central_sweep()
        self.assertEqual(len(self.deposits()), 2)

    def test_a_grant_that_changes_starts_a_pass_at_once(self):
        t0 = hub.now()
        hub.central_sweep(t0)                              # no pin yet: nothing to deliver
        self.vault.pins = {"vps": STORE_A}
        hub.central_due()
        hub.central_sweep(t0 + 1)
        self.assertEqual(len(self.deposits()), 2)
        hub.TEAM["agents"]["studio"]["secrets"][LOGIN_B] = "use"
        self.vault.grants = self.signed_grants()            # the owner's app signs the grant it just made
        self.vault.pins["studio"] = STORE_B
        hub.central_read(t0 + 2)
        hub.central_sweep(t0 + 3)                          # inside the minute, and the grant changed
        self.assertEqual(sorted(r["login"] for r in self.deposits("studio")), [LOGIN_A, LOGIN_B])

    # ---- the reconciler: withdrawals
    def test_a_secret_nobody_there_holds_goes_back_when_the_central_vault_has_it(self):
        self.deliver_and_keep()
        self.assertEqual(self.view()["held"]["vps"], [LOGIN_A, LOGIN_B])
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        done = hub.central_reconcile()
        self.assertEqual(len(done["withdrawn"]), 1)
        row = hub.q1("SELECT * FROM withdrawals WHERE id=?", (done["withdrawn"][0],))
        self.assertEqual((row["login"], row["machine"], row["agent"], row["finished"]), (LOGIN_B, "vps", "vps", None))
        event = hub.q1("SELECT * FROM events WHERE kind='withdraw'")
        self.assertEqual((event["agent"], json.loads(event["extra"])),
                         ("vps", {"withdraw": row["id"], "login": LOGIN_B}))
        self.assertEqual(hub.central_reconcile(), {"delivered": [], "withdrawn": [], "removed": []})   # it waits
        self.assertEqual(self.view()["held"]["vps"], [LOGIN_A, LOGIN_B])                   # held until it is done

    def test_a_secret_the_central_vault_lacks_is_never_taken_back(self):
        self.deliver_and_keep()
        # LOGIN_C reached vps from the owner's app, and the central vault never had it.
        hub.q("INSERT INTO deposits(login,machine,agent,recipient,sha256,ciphertext,request_id,created,finished,ok) "
              "VALUES(?,?,?,?,?,NULL,?,?,?,1)", (LOGIN_C, "vps", "vps", STORE_A, "0" * 64,
                                                 "0d4d8d8a-6a2f-4c1e-8f43-7b7d3c3c1a11", hub.now(), hub.now()))
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_C]
        self.assertEqual(hub.central_reconcile()["withdrawn"], [])
        self.assertEqual(self.view()["held"]["vps"], [LOGIN_A, LOGIN_B, LOGIN_C])

    def test_a_carrier_that_cannot_carry_a_withdrawal_is_left_alone(self):
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        self.report("vps", features=("secret_deposits",))                     # an older helper
        self.assertEqual(hub.central_reconcile()["withdrawn"], [])
        self.report("vps", withdrawals=False)                                  # a new helper, an older broker
        self.assertEqual(hub.central_reconcile()["withdrawn"], [])
        self.report("vps")
        self.assertEqual(len(hub.central_reconcile()["withdrawn"]), 1)

    def test_the_helper_carries_a_withdrawal_from_its_event_to_its_end(self):
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        wid = hub.central_reconcile()["withdrawn"][0]
        code, polled = self.request("/events/vps?delivery=1&wait=0")
        self.assertEqual(code, 200, polled)
        self.assertEqual([(e["kind"], e["extra"]) for e in polled["events"] if e["kind"] == "withdraw"],
                         [("withdraw", {"withdraw": wid, "login": LOGIN_B})])
        self.assertEqual(self.request("/helper/vault/studio", {"job": wid, "kind": "withdraw"})[0], 404)
        code, confirmed = self.request("/helper/vault/vps", {"job": wid, "kind": "withdraw"})
        self.assertEqual((code, confirmed), (200, {"ok": True, "job": wid, "kind": "withdraw", "login": LOGIN_B}))
        self.assertIsNotNone(hub.q1("SELECT released FROM withdrawals WHERE id=?", (wid,))["released"])
        code, done = self.request(f"/helper/withdraw/vps/{wid}", {"ok": True, "text": "Removed from this machine's vault."})
        self.assertEqual(code, 200, done)
        row = hub.q1("SELECT * FROM withdrawals WHERE id=?", (wid,))
        self.assertEqual((row["ok"], row["result"]), (1, "Removed from this machine's vault."))
        said = self.said()
        self.assertIn("is out of the vault of vps", said["text"])
        self.assertTrue(json.loads(said["extra"])["quiet"])
        self.assertEqual(self.view()["held"]["vps"], [LOGIN_A])
        polled = self.request("/events/vps?delivery=1&wait=0")[1]
        self.assertEqual([e for e in polled["events"] if e["kind"] == "withdraw"], [])     # it carries nothing now
        self.assertEqual(self.request(f"/helper/withdraw/vps/{wid}", {"ok": True, "text": "again"})[0], 409)
        self.assertEqual(hub.central_reconcile(), {"delivered": [], "withdrawn": [], "removed": []})   # it stays out

    def test_a_removal_the_vault_never_asked_for_is_not_taken_as_done(self):
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        wid = hub.central_reconcile()["withdrawn"][0]
        self.assertEqual(self.request(f"/helper/withdraw/vps/{wid}", {"ok": True, "text": "Removed."})[0], 200)
        row = hub.q1("SELECT * FROM withdrawals WHERE id=?", (wid,))
        self.assertEqual((row["ok"], row["result"]), (0, "The vault reported a removal that the hub did not see it "
                                                         "ask for."))

    def test_a_withdrawal_that_failed_is_asked_again_only_after_the_wait(self):
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        wid = hub.central_reconcile()["withdrawn"][0]
        self.request("/helper/vault/vps", {"job": wid, "kind": "withdraw"})
        text = "the vault broker refused: this login was not delivered here, so it is not removed"
        self.assertEqual(self.request(f"/helper/withdraw/vps/{wid}", {"ok": False, "text": text})[0], 200)
        self.assertIn("is still in the vault of vps", self.said()["text"])
        self.assertIn("asks again in 6 hours", self.said()["text"])
        self.assertEqual(self.view()["held"]["vps"], [LOGIN_A, LOGIN_B])
        self.assertEqual(hub.central_reconcile()["withdrawn"], [])
        hub.q("UPDATE withdrawals SET finished=? WHERE id=?", (hub.now() - hub.CENTRAL_RETRY - 1, wid))
        self.assertEqual(len(hub.central_reconcile()["withdrawn"]), 1)

    def test_a_withdrawal_its_machine_never_took_is_dropped_after_a_week(self):
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        wid = hub.central_reconcile()["withdrawn"][0]
        hub.expire_withdrawals(hub.now() + hub.WITHDRAW_WAIT - 60)
        self.assertIsNone(hub.q1("SELECT finished FROM withdrawals WHERE id=?", (wid,))["finished"])
        hub.expire_withdrawals(hub.now() + hub.WITHDRAW_WAIT + 60)
        row = hub.q1("SELECT * FROM withdrawals WHERE id=?", (wid,))
        self.assertEqual(row["ok"], 0)
        self.assertIn("did not take it in a week", row["result"])
        hub.TEAM["agents"]["vps"]["vault"] = "none"                             # and a carrier that lost its broker
        hub.q("UPDATE withdrawals SET finished=NULL, ok=NULL WHERE id=?", (wid,))
        hub.expire_withdrawals(hub.now())
        self.assertIn("no broker access", hub.q1("SELECT result FROM withdrawals WHERE id=?", (wid,))["result"])

    def test_the_tick_expires_withdrawals(self):
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        wid = hub.central_reconcile()["withdrawn"][0]
        hub.q("UPDATE withdrawals SET created=? WHERE id=?", (hub.now() - hub.WITHDRAW_WAIT - 60, wid))
        hub.tick()
        self.assertEqual(hub.q1("SELECT ok FROM withdrawals WHERE id=?", (wid,))["ok"], 0)

    # ---- the reconciler: removals from the central vault (Remove from Founderizer)
    def test_a_secret_out_of_the_catalog_leaves_the_central_vault_only_after_its_last_copy(self):
        """V10 of the DevOps plan, 6 November 2026: a secret that the owner removed from Founderizer stayed in the
        central vault. It goes now, but only once no machine's vault holds a copy, because the hub takes a copy back
        only while the central vault lists the secret. A vault that cannot give its copy back (the Mac Studio's, that
        day) keeps the secret in the central vault until it can."""
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]          # the grant taken back, and its ungrant signed
        self.vault.grants = self.signed_grants()
        del hub.TEAM["logins"][LOGIN_B]                            # Remove from Founderizer
        self.report("vps", withdrawals=False)                      # a vault that cannot give a copy back
        hub.central_read()
        self.assertEqual(hub.central_reconcile(), {"delivered": [], "withdrawn": [], "removed": []})
        self.assertIn(LOGIN_B, self.vault.items)
        self.report("vps")                                         # now it can
        wid = hub.central_reconcile()["withdrawn"][0]
        self.assertIn(LOGIN_B, self.vault.items)                   # the withdrawal is open: the copy is still there
        hub.finish_withdrawal(hub.q1("SELECT * FROM withdrawals WHERE id=?", (wid,)), True,
                              "Removed from this machine's vault.")
        hub.CENTRAL["due"] = False
        self.assertEqual(hub.central_reconcile(), {"delivered": [], "withdrawn": [], "removed": [LOGIN_B]})
        self.assertTrue(hub.CENTRAL["due"])                         # the next read counts the vault's items again
        self.assertEqual(sorted(self.vault.items), [LOGIN_A])
        self.assertEqual(self.vault.ops("remove"), [{"v": 2, "op": "remove", "login": LOGIN_B}])
        self.assertEqual(hub.central_reconcile()["removed"], [])                       # and it is asked once
        self.assertEqual(len(self.vault.ops("remove")), 1)
        said = hub.q1("SELECT what FROM log WHERE what LIKE ?", (f"the central vault no longer holds {LOGIN_B}%",))
        self.assertIn("no machine's vault holds it", said["what"])

    def test_nothing_is_removed_while_the_owner_s_signature_names_it_or_the_vault_cannot_remove(self):
        self.vault.items[LOGIN_D] = "OLD_KEY"                      # out of the catalog, and on no machine
        hub.catalog_had([LOGIN_D])
        self.vault.grants.append({"login": LOGIN_D, "agent": "vps", "machine": "vps"})
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [])   # a grant that the owner signed names it
        self.vault.grants.pop()
        self.vault.pool = [LOGIN_D]
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [])   # and so does the pool
        self.vault.pool, self.vault.removes = [], False            # an older program, which serves no remove
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [])
        self.assertEqual(self.vault.ops("remove"), [])             # it is asked nothing
        self.vault.removes = True
        self.vault.refuse["remove"] = "the vault store is in use, so nothing was saved"
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [])
        self.assertIn(f"did not remove {LOGIN_D}", hub.CENTRAL["said"])
        del self.vault.refuse["remove"]
        self.assertEqual(hub.central_reconcile()["removed"], [LOGIN_D])
        self.assertNotIn(LOGIN_D, self.vault.items)

    # ---- a hub whose catalog never held what the vault holds (VAULT.md, limit 40)
    def an_empty_hub(self):
        """The catalog of a hub that was just set up: no secret, and no grant of one."""
        hub.TEAM["logins"], hub.TEAM["resources"] = {}, {}
        for agent in hub.TEAM["agents"].values():
            agent.pop("secrets", None)
        self.vault.grants = []

    def test_a_hub_with_an_empty_catalog_removes_nothing_and_keeps_what_the_vault_holds(self):
        """The vault's store is older than this hub's records: each value stays, pass after pass, with its pool taken
        back as for any secret out of the catalog, and the kept list names it with its reference, since the vault gives
        no title."""
        self.kept_at()
        self.vault.pool = [LOGIN_A]
        self.an_empty_hub()
        for _ in range(3):
            self.assertEqual(self.a_pass(), [])
        self.assertEqual((sorted(self.vault.items), self.vault.pool), ([LOGIN_A, LOGIN_B], []))
        self.assertEqual(self.vault.ops("remove"), [])
        self.assertEqual([(e["login"], e["title"], e["kind"], e["env"], e["grant"], e["pooled"])
                          for e in self.kept_listed()],
                         [(ref, ref, "login", None, None, None) for ref in (LOGIN_A, LOGIN_B)])

    def test_the_owner_s_remove_takes_the_value_out_of_the_central_vault(self):
        """Remove from Founderizer through the owner's own command: the value leaves the central vault in the next pass,
        also for a secret that came into the catalog since the last pass, and it is not on the kept list."""
        self.kept_at()
        self.an_empty_hub()
        hub.TEAM["logins"] = {ref: json.loads(json.dumps(TEAM["logins"][ref])) for ref in (LOGIN_A, LOGIN_B)}
        self.kit_of_team()
        self.vault.recovery = RECOVERY
        self.assertEqual(self.a_pass(), [])
        self.remove_from_founderizer(LOGIN_B)
        self.assertEqual(self.a_pass(), [LOGIN_B])
        code, said = self.request("/ui/secrets/add", {
            "request_id": str(uuid.uuid4()), "db": "test-generation", "login": LOGIN_D, "title": "NEW_KEY",
            "kind": "api_key", "env": "NEW_KEY", "fingerprints": []})
        self.assertEqual(code, 200, said)
        self.vault.items[LOGIN_D] = "NEW_KEY"                   # its value came, and no pass ran before the Remove
        self.remove_from_founderizer(LOGIN_D)
        self.assertEqual(self.a_pass(), [LOGIN_D])
        self.assertEqual((sorted(self.vault.items), self.kept_listed()), ([LOGIN_A], []))

    def test_the_owner_puts_back_or_deletes_what_the_catalog_never_had(self):
        """Put back brings such a secret into the catalog under its reference, with no pool to sign, and a later Remove
        is any other; Delete for good is the owner's word, so the next pass removes the value."""
        self.kit_of_team()
        self.kept_at()
        self.vault.default_pools = True
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "GONE_KEY"})
        self.assertEqual(self.a_pass(), [])
        self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_D, LOGIN_E])
        code, said = self.kept_command("put-back", LOGIN_D)
        self.assertEqual((code, said.get("grant"), said.get("pooled")), (200, None, None), said)
        hub.central_read()
        with hub.LOCK:
            self.assertNotIn({"login": LOGIN_D, "in": True}, hub.central_pool_due(hub.CENTRAL["status"]))
            self.assertIsNone(hub.resource_top(f"secret:{LOGIN_D}"))
        self.assertEqual(hub.logins()[LOGIN_D], {"title": LOGIN_D, "kind": "login"})
        self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_E])
        self.assertEqual(self.a_pass(), [])
        code, said = self.kept_command("delete", LOGIN_E)
        self.assertEqual((code, said.get("deleted")), (200, True), said)
        self.assertEqual(self.kept_listed(), [])
        self.assertEqual(self.kept_command("delete", LOGIN_E)[0], 404)
        self.assertEqual(self.a_pass(), [LOGIN_E])
        self.remove_from_founderizer(LOGIN_D)
        self.assertEqual(self.a_pass(), [LOGIN_D])
        self.assertEqual((sorted(self.vault.items), self.kept_listed()), ([LOGIN_A, LOGIN_B], []))

    def test_the_record_of_the_catalog_is_of_its_own_records_and_never_stops_a_team_change(self):
        """A record that a copy brought (another generation), or one that cannot be read, is no record: the next pass
        begins it from the catalog of now. A fault of the record leaves the team change whole."""
        self.kept_at()
        other = {"db": "another generation", "at": 1766200000, "refs": [LOGIN_D]}
        mine = dict(other, db=hub.kv_get("db_id"))
        for text in (json.dumps(other), "{", "[]", "7", json.dumps(dict(mine, refs=7)), json.dumps(dict(mine, at=None)),
                     json.dumps(dict(mine, refs={LOGIN_D: 1})), json.dumps(dict(mine, refs=[LOGIN_D, 7])),
                     json.dumps(dict(mine, refs=LOGIN_D)), json.dumps({"db": mine["db"]})):
            with self.subTest(text):
                self.vault.items[LOGIN_D] = "OLD_KEY"
                hub.kv_set("catalog_had", text)
                self.assertEqual(self.kept_listed(), [])                # none before a first pass
                self.assertEqual(self.a_pass(), [])
                self.assertIn(LOGIN_D, self.vault.items)
                self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_D])
                self.assertEqual(hub.catalog_record()[1], frozenset(hub.logins()))
        began = hub.catalog_record()[0]
        hub.catalog_had(["bws://" + LOGIN_E[len("bws://"):].upper(), "no reference", None])
        self.assertEqual(hub.catalog_record(), (began, frozenset({*hub.logins(), LOGIN_E})))
        team = json.loads(json.dumps(hub.TEAM))
        del team["logins"][LOGIN_B]
        for agent in team["agents"].values():
            (agent.get("secrets") or {}).pop(LOGIN_B, None)
        full = sqlite3.OperationalError("database or disk is full")
        with patch.object(hub, "catalog_had", side_effect=full), patch.object(hub, "log", side_effect=full), \
                patch.object(hub, "print_fault") as told:           # the log is in the same records
            hub.apply_team(team)
        self.assertEqual(sorted(hub.logins()), [LOGIN_A, LOGIN_C])
        self.assertEqual(told.call_count, 1)

    def test_a_remove_that_waits_when_the_record_begins_stays_on_the_kept_list_and_no_agent_gets_it(self):
        """The owner's Remove waits for the last machine's copy, and the hub then starts with no record of its catalog,
        as at its first start with the release that brought the record. The copy still comes back from the machine. The
        value stays in the central vault and on the kept list, and goes to no agent, until Delete for good."""
        self.kept_at()
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]           # the grant taken back, and its ungrant signed
        self.vault.grants = self.signed_grants()
        self.kit_of_team()
        self.report("vps", withdrawals=False)                       # its vault cannot give the copy back yet
        self.remove_from_founderizer(LOGIN_B)
        self.assertEqual(self.a_pass(), [])                         # so the Remove waits
        hub.q("DELETE FROM kv WHERE k='catalog_had'")               # the records as the release before leaves them
        self.assertEqual(self.a_pass(), [])
        self.report("vps")                                          # now it can
        hub.central_read()
        (wid,) = hub.central_reconcile()["withdrawn"]
        hub.finish_withdrawal(hub.q1("SELECT * FROM withdrawals WHERE id=?", (wid,)), True, "Removed.")
        for _ in range(3):
            self.assertEqual(self.a_pass(), [])
        self.assertEqual((sorted(self.vault.items), self.vault.ops("remove")), ([LOGIN_A, LOGIN_B], []))
        self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_B])
        self.no_agent_gets(LOGIN_B, 1)
        self.assertEqual(self.kept_command("delete", LOGIN_B)[0], 200)
        self.assertEqual(self.a_pass(), [LOGIN_B])
        self.assertEqual((sorted(self.vault.items), self.kept_listed()), ([LOGIN_A], []))

    def test_put_back_of_a_remove_that_a_first_start_kept_is_the_owner_s_alone(self):
        """The owner removed an "Only you" secret, its standing went with it, and the record of the catalog begins
        before the pass that takes the value: the value stays, no pool is owed, and Put back makes it "Only you"."""
        self.kept_at()
        hub.TEAM["logins"][LOGIN_D] = {"title": "OLD_KEY", "kind": "api_key", "env": "OLD_KEY"}
        hub.TEAM["resources"] = {f"secret:{LOGIN_D}": {"owner": True}}
        kit = self.kit_of_team()
        self.vault.items[LOGIN_D] = "OLD_KEY"
        self.vault.default_pools = True
        self.assertEqual(self.a_pass(), [])
        self.remove_from_founderizer(LOGIN_D)
        self.assertEqual(self.standings(kit), (None, None))
        hub.q("DELETE FROM kv WHERE k='catalog_had'")
        self.assertEqual((self.a_pass(), self.pool_owed(LOGIN_D)), ([], []))
        self.assertEqual([(e["login"], e["grant"]) for e in self.kept_listed()], [(LOGIN_D, None)])
        code, said = self.kept_command("put-back", LOGIN_D)
        self.assertEqual((code, said.get("grant"), self.pool_owed(LOGIN_D)), (200, None, []), said)
        self.assertEqual(self.standings(kit), ({f"secret:{LOGIN_D}": {"owner": True}},) * 2)

    def test_the_first_start_tells_the_manager_once_which_values_it_kept(self):
        """One waiting Remove, one value that this fleet never had, one start: one line of the log and one message to
        the manager, with no title and no value. The next start says nothing, and nor does a hub that kept none."""
        def told():
            rows = hub.q("SELECT text, extra FROM events WHERE agent='manager' AND kind='say' AND text LIKE "
                         "'[hub] The central vault holds%'")
            return [tuple(r) for r in rows], hub.q1("SELECT COUNT(*) n FROM log WHERE what LIKE "
                                                    "'The central vault holds%'")["n"]
        self.kept_at()
        self.deliver_and_keep()
        self.assertEqual(told(), ([], 0))                           # a pass that kept nothing says nothing
        title = hub.logins()[LOGIN_B]["title"]
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        self.vault.grants = self.signed_grants()
        self.kit_of_team()
        self.report("vps", withdrawals=False)
        self.remove_from_founderizer(LOGIN_B)                       # it waits for the copy on vps
        self.vault.items[LOGIN_D] = "OLD_KEY"
        hub.q("DELETE FROM kv WHERE k IN ('catalog_had', 'catalog_kept_said')")     # as the release before
        self.vault.items[LOGIN_E] = "SET_ASIDE"                     # what a restore kept is on its own list already
        self.kept_at(text="{")
        self.assertEqual((self.a_pass(), told()), ([], ([], 0)))    # it waits while the hub cannot trust that list
        self.kept_at([self.kept_entry(LOGIN_E)])
        self.assertEqual(self.a_pass(), [])
        rows, lines = told()
        self.assertEqual((len(rows), lines), (1, 1))
        ((text, extra),) = rows
        self.assertEqual(json.loads(extra), hub.LATER_SAY)
        self.assertIn("holds 2 secret(s) that the fleet's catalog does not have.", text)
        self.assertEqual(text.split("\n")[1:], [
            f"- {LOGIN_B}: Remove pressed on {hub.item_day(hub.now())}; a copy is still on vps",
            f"- {LOGIN_D}: no Remove in the log; no machine holds a copy"])
        for word in (title, "OLD_KEY", LOGIN_E):
            self.assertNotIn(word, text)
        with patch.dict(hub.CENTRAL, inventory=None, said=None):    # the next start
            self.assertEqual(self.a_pass(), [])
        self.assertEqual(told(), ([(text, extra)], 1))
        hub.q("DELETE FROM kv WHERE k='catalog_had'")               # a record that begins again names what is new alone
        self.assertEqual((self.a_pass(), told()), ([], ([(text, extra)], 1)))
        hub.q("DELETE FROM kv WHERE k='catalog_had'")
        self.vault.items["bws://" + "9" * 8 + LOGIN_D[len("bws://") + 8:]] = "NEWER"
        self.assertEqual(self.a_pass(), [])
        rows, lines = told()
        self.assertEqual((len(rows), lines, len(rows[-1][0].split("\n"))), (2, 2, 2))
        self.assertIn("holds 1 secret(s)", rows[-1][0])

    def test_a_delete_for_good_whose_list_cannot_be_written_leaves_the_value(self):
        """The owner reads that Delete for good failed (503): then the value stays, on the kept list, until they press
        it again."""
        self.kept_at([self.kept_entry(LOGIN_D)])
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "GONE_KEY"})
        self.assertEqual(self.a_pass(), [])
        for ref in (LOGIN_D, LOGIN_E):
            with patch.object(hub, "kept_write", side_effect=hub.Refusal(503, "the hub cannot write its list")):
                self.assertEqual(self.kept_command("delete", ref)[0], 503)
        self.assertEqual(self.a_pass(), [])
        self.assertEqual(self.vault.ops("remove"), [])
        self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_D, LOGIN_E])
        for ref in (LOGIN_D, LOGIN_E):
            self.assertEqual(self.kept_command("delete", ref)[0], 200)
        self.assertEqual(self.a_pass(), [LOGIN_D, LOGIN_E])

    def test_the_message_of_the_kept_values_names_forty_and_counts_the_rest(self):
        self.kit_of_team()
        self.kept_at()
        self.vault.items.update({f"bws://{n:08d}-2222-4333-8444-555555555555": "KEY" for n in range(43)})
        self.assertEqual(self.a_pass(), [])
        text = self.said()["text"]
        self.assertIn("holds 43 secret(s)", text)
        self.assertEqual((len(text.split("\n")), text.split("\n")[-1]), (42, "- and 3 more"))

    # ---- the kept file: secrets that a restore of an older copy set aside (backlog item 25, design B0)
    def kept_at(self, entries=None, text=None):
        """The hub's records at this test's path, and a kept file beside them that holds `entries` (or `text`, as it
        is); with neither, no kept file."""
        hub.CFG["db_path"] = self.path
        self.addCleanup(hub.CFG.pop, "db_path", None)
        kept = self.path + ".restore-kept.json"            # design 5.2's name, written out: B1 and the gate read it
        if entries is not None or text is not None:
            Path(kept).write_text(text if text is not None else json.dumps({"v": 1, "kept": entries}))
        return kept

    @staticmethod
    def kept_entry(ref, title="OLD_KEY"):
        return {"login": ref, "title": title, "kind": "api_key", "env": title, "at": 1766200000}

    def unpools(self):
        with hub.LOCK:
            return [d["login"] for d in hub.central_pool_due(hub.CENTRAL["status"]) if d["in"] is False]

    def test_a_kept_secret_is_unpooled_but_never_removed_while_an_unkept_one_still_is(self):
        """A restore of an older copy took LOGIN_D out of the catalog and kept it; LOGIN_E left the catalog the normal
        way. The pool is still taken back from the kept one (an unpool deletes nothing), but only LOGIN_E's value
        leaves the central vault, pass after pass."""
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "GONE_KEY"})       # out of the catalog, on no machine
        hub.catalog_had([LOGIN_D, LOGIN_E])
        self.vault.pool = [LOGIN_D]
        self.kept_at([self.kept_entry("bws://" + LOGIN_D[len("bws://"):].upper())])     # capitals: the same reference
        hub.central_read()
        self.assertEqual(self.unpools(), [LOGIN_D])
        self.vault.pool = []                                    # the app signed that unpool
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [LOGIN_E])
        self.assertEqual(hub.central_reconcile()["removed"], [])
        self.assertEqual(self.vault.ops("remove"), [{"v": 2, "op": "remove", "login": LOGIN_E}])
        self.assertIn(LOGIN_D, self.vault.items)

    def test_a_catalog_removal_with_no_kept_file_or_an_empty_one_still_removes(self):
        kept = self.kept_at()
        self.vault.items[LOGIN_D] = "OLD_KEY"
        self.vault.items[LOGIN_E] = "GONE_KEY"
        hub.catalog_had([LOGIN_D, LOGIN_E])
        hub.central_read()
        self.assertFalse(os.path.lexists(kept))
        self.assertEqual(hub.central_reconcile()["removed"], [LOGIN_D, LOGIN_E])
        self.vault.items[LOGIN_D] = "OLD_KEY"
        Path(kept).write_text(json.dumps({"v": 1, "kept": []}))
        self.assertEqual(hub.central_reconcile()["removed"], [LOGIN_D])

    def test_a_kept_file_that_is_corrupt_unreadable_or_staged_stops_every_removal(self):
        """Design 5.3: a kept file that the hub cannot trust stops every removal, as a team.json that breaks its own
        rules does, and the unpool still goes, since it deletes nothing. A missing one does not stop them."""
        kept = self.kept_at()
        good = json.dumps({"v": 1, "kept": [self.kept_entry(LOGIN_D)]})
        unsafe = {
            "not JSON": lambda: Path(kept).write_text("{not json"),
            "not UTF-8": lambda: Path(kept).write_bytes(b"\xff\xfe{}"),
            "a list": lambda: Path(kept).write_text(json.dumps([self.kept_entry(LOGIN_D)])),
            "another version": lambda: Path(kept).write_text(json.dumps({"v": 2, "kept": []})),
            "no kept list": lambda: Path(kept).write_text(json.dumps({"v": 1})),
            "a non-bws reference": lambda: Path(kept).write_text(json.dumps(
                {"v": 1, "kept": [self.kept_entry("https://example.com/key")]})),
            "an entry with no title": lambda: Path(kept).write_text(json.dumps(
                {"v": 1, "kept": [{"login": LOGIN_D, "kind": "api_key", "env": None, "at": 1}]})),
            "deeply nested": lambda: Path(kept).write_text("[" * 100000 + "]" * 100000),
            "unreadable (a folder)": lambda: os.mkdir(kept),
            "unreadable (no read right)": lambda: (Path(kept).write_text(good), os.chmod(kept, 0)),
            "staged beside a good one": lambda: (Path(kept).write_text(good),
                                                 Path(kept + ".staged").write_text(good)),
            "staged and no file": lambda: Path(kept + ".staged").write_text(good),
            "a link to nowhere": lambda: os.symlink(kept + ".nowhere", kept),
            "a fifo, which no writer opens": lambda: os.mkfifo(kept),
            "longer than the most": lambda: Path(kept).write_text(    # good JSON, then spaces past hub.RESTORE_KEPT_MAX
                json.dumps({"v": 1, "kept": [self.kept_entry(LOGIN_D)]}) + " " * (4 << 20)),
        }
        for case, make in unsafe.items():
            if case == "unreadable (no read right)" and os.geteuid() == 0:
                continue                                        # root reads a file with no read right
            with self.subTest(case):
                self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "GONE_KEY"})
                hub.catalog_had([LOGIN_D, LOGIN_E])
                self.vault.pool, self.vault.requests = [LOGIN_E], []
                make()
                try:
                    hub.central_read()
                    self.assertEqual(self.unpools(), [LOGIN_E])         # the unpool still goes
                    self.vault.pool = []                                # and is signed
                    hub.central_read()
                    self.assertEqual(hub.central_reconcile()["removed"], [])
                    self.assertEqual(self.vault.ops("remove"), [])      # the vault is asked no removal at all
                    self.assertEqual(sorted(self.vault.items), [LOGIN_A, LOGIN_B, LOGIN_D, LOGIN_E])
                    self.assertIsNone(hub.kept_references(self.path))
                finally:
                    for path in (kept, kept + ".staged"):
                        if os.path.isdir(path) and not os.path.islink(path):
                            os.rmdir(path)
                        elif os.path.lexists(path):
                            os.remove(path)
        hub.central_read()                                      # missing, and no .staged: removals go on
        self.assertEqual(hub.central_reconcile()["removed"], [LOGIN_D, LOGIN_E])

    def test_kept_references_reads_each_shape_as_its_docstring_says(self):
        kept = self.kept_at()
        self.assertEqual(hub.kept_references(None), frozenset())          # records with no file (":memory:")
        self.assertEqual(hub.kept_references(""), frozenset())
        self.assertEqual(hub.kept_references(self.path), frozenset())     # no kept file
        fine = [self.kept_entry(LOGIN_D), dict(self.kept_entry(LOGIN_E), env=None, at=1766200000.5),
                self.kept_entry("bws://" + LOGIN_D[len("bws://"):].upper())]        # the same one, in capitals
        Path(kept).write_text(json.dumps({"v": 1, "kept": fine, "note": "a field that B0 does not read"}))
        self.assertEqual(hub.kept_references(self.path), frozenset({LOGIN_D, LOGIN_E}))
        Path(kept).write_text('{"v": 1, "kept": [{"login": "%s", "title": "", "kind": "", "env": "", "at": 1%s}]}'
                              % (LOGIN_D, "0" * 400))                   # an int beyond a float's range is an int
        self.assertEqual(hub.kept_references(self.path), frozenset({LOGIN_D}))
        bad_entries = [None, "bws://x", [], {}, dict(self.kept_entry(LOGIN_D), login=" " + LOGIN_D),
                       dict(self.kept_entry(LOGIN_D), login=LOGIN_D + "\u200b"),
                       dict(self.kept_entry(LOGIN_D), login=1),
                       dict(self.kept_entry(LOGIN_D), title=1), dict(self.kept_entry(LOGIN_D), kind=None),
                       dict(self.kept_entry(LOGIN_D), env=1), dict(self.kept_entry(LOGIN_D), at="0"),
                       dict(self.kept_entry(LOGIN_D), at=True), dict(self.kept_entry(LOGIN_D), at=None)]
        for entry in bad_entries:
            with self.subTest(entry=entry):
                Path(kept).write_text(json.dumps({"v": 1, "kept": [self.kept_entry(LOGIN_E), entry]}))
                self.assertIsNone(hub.kept_references(self.path))
        entry = '{"login": "%s", "title": "t", "kind": "k", "env": null, "at": %%s}' % LOGIN_D
        for text in ('{"v": 1, "kept": [%s]}' % (entry % "NaN"), '{"v": 1, "kept": [%s]}' % (entry % "1e400"),
                     '{"v": true, "kept": []}', '{"v": 1.0, "kept": []}', '{"v": "1", "kept": []}',
                     '{"v": 1, "kept": {}}', "", " ", "null", "0"):
            with self.subTest(text=text):
                Path(kept).write_text(text)
                self.assertIsNone(hub.kept_references(self.path))

    def test_a_kept_file_that_is_no_regular_file_is_never_trusted_and_never_waited_on(self):
        """B0's two guards, each pinned by a case that passes without it: a fifo that a writer holds open with a good
        list in it reads as that list unless the read checks for a regular file (S_ISREG), and a fifo with no writer
        blocks the open unless it is O_NONBLOCK, so that read runs in a thread with a time limit and fails by name."""
        kept = self.kept_at()

        def read_within(seconds=10):
            said = {}
            reader = threading.Thread(target=lambda: said.update(refs=hub.kept_references(self.path)), daemon=True)
            reader.start()
            reader.join(seconds)
            if reader.is_alive():
                with open(kept, "wb"):              # a writer, so that the open that waits returns
                    pass
                self.fail("kept_references waited on a fifo: its open is no longer O_NONBLOCK")
            return said["refs"]

        os.symlink("/dev/null", kept)
        self.assertIsNone(read_within())
        os.remove(kept)
        os.mkfifo(kept)
        self.assertIsNone(read_within())                        # no writer: no wait, and not trusted
        held = os.open(kept, os.O_RDWR)                         # a writer that holds it open, a good list in it
        try:
            os.write(held, json.dumps({"v": 1, "kept": []}).encode())
            self.assertIsNone(read_within())
        finally:
            os.close(held)

    # ---- design B1: the owner's list of the kept secrets, Put back and Delete for good (backlog item 25)
    def kept_listed(self):
        code, body = self.request("/ui/vault/kept?db=test-generation")
        self.assertEqual(code, 200, body)
        self.assertEqual(body["db"], "test-generation")
        return body["kept_logins"]

    def kept_command(self, what, ref, **more):
        return self.request(f"/ui/vault/kept/{what}",
                            dict({"request_id": str(uuid.uuid4()), "db": "test-generation", "login": ref}, **more))

    def kit_of_team(self):
        """A configuration checkout with its origin, as the hub's own: Put back commits team.json there."""
        root = Path(self.tmp.name) / "kept-kit"
        seed = root / "seed"
        seed.mkdir(parents=True)
        (seed / "team.json").write_text(json.dumps(hub.TEAM, indent=2) + "\n")
        for args, cwd in ((["init", "-q", str(seed)], None), (["add", "-A"], seed),
                          (["commit", "-q", "-m", "seed"], seed),
                          (["clone", "-q", "--bare", str(seed), str(root / "origin.git")], None),
                          (["clone", "-q", str(root / "origin.git"), str(root / "kit")], None)):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
                           cwd=cwd, check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        hub.CFG["team_path"] = str(root / "kit" / "team.json")
        self.addCleanup(hub.CFG.pop, "team_path", None)
        hub._revision_cache.update(at=0.0, value=None)
        return root / "kit"

    def test_the_owner_sees_the_kept_secrets_that_the_central_vault_holds_and_none_else(self):
        """kept_logins lists each kept secret that the vault's inventory held at the hub's last read, and none before
        a first read or for a reference that the inventory lacks; a kept secret is still unpooled."""
        self.assertIn("kept_logins", self.request("/ui/state")[1]["ui_features"])
        self.vault.items.update({LOGIN_D: "OLD_KEY"})            # LOGIN_E: kept, but the vault does not hold it
        self.vault.pool = [LOGIN_D]
        self.kept_at([self.kept_entry(LOGIN_D), dict(self.kept_entry(LOGIN_E, "GONE"), kind="login", env=None)])
        self.assertEqual(self.kept_listed(), [])                # no read of the inventory yet
        hub.central_read()
        self.assertEqual(self.unpools(), [LOGIN_D])             # still unpooled: no agent gets it
        self.vault.pool = []
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [])
        self.assertEqual(self.kept_listed(), [{"login": LOGIN_D, "title": "OLD_KEY", "kind": "api_key",
                                               "env": "OLD_KEY", "at": 1766200000, "grant": None,
                                               "pooled": None}])
        self.assertIn(LOGIN_D, self.vault.items)
        self.assertEqual(self.request("/ui/vault/kept?db=other")[0], 409)

    def test_a_kept_secret_that_the_catalog_holds_is_not_listed_until_it_leaves_the_catalog(self):
        """A start that did not take a restore's records joins its list to the kept file (kept_restored), so the file
        can name a secret that the catalog still holds: the owner sees it once, in the catalog, and on the kept list
        only after it leaves the catalog."""
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_B: "ops"})
        self.kept_at([self.kept_entry(LOGIN_D),
                      dict(self.kept_entry("bws://" + LOGIN_B[len("bws://"):].upper(), "ops"), kind="login", env=None)])
        hub.central_read()
        hub.central_reconcile()                                     # its read of the inventory (kept_shown)
        self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_D])
        del hub.TEAM["logins"][LOGIN_B]                            # Remove from Founderizer
        self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_B, LOGIN_D])

    def test_a_kept_file_that_cannot_be_trusted_is_unreadable_on_the_list_the_board_and_once_in_the_log(self):
        kept = self.kept_at()
        self.vault.items.update({LOGIN_D: "OLD_KEY"})
        hub.catalog_had([LOGIN_D])
        for case, make in (("not JSON", lambda: Path(kept).write_text("{not json")),
                           ("a restore's list that waits", lambda: (
                               Path(kept).write_text(json.dumps({"v": 1, "kept": []})),
                               Path(kept + ".staged").write_text(json.dumps({"v": 1, "kept": []}))))):
            with self.subTest(case):
                make()
                try:
                    hub.central_read()
                    for _ in range(2):
                        self.assertEqual(hub.central_reconcile()["removed"], [])
                    self.assertEqual(self.kept_listed(), {"state": "unreadable"})
                    self.assertIn("cannot trust its list of kept secrets", hub.CENTRAL["said"])
                    self.assertEqual(hub.q1("SELECT COUNT(*) n FROM log WHERE what LIKE ?",
                                            ("%cannot trust its list of kept secrets%",))["n"], 1)
                    self.assertIn("cannot trust its list of kept secrets", hub.board_html())
                    for what in ("put-back", "delete"):
                        self.assertIn(self.kept_command(what, LOGIN_D)[0], (409, 503), what)
                finally:
                    for path in (kept, kept + ".staged"):
                        if os.path.lexists(path):
                            os.remove(path)
                    hub.q("DELETE FROM log")
                    hub.CENTRAL["said"] = None
        self.assertNotIn("cannot trust its list of kept secrets", hub.board_html())
        self.assertEqual(self.kept_listed(), [])

    def test_put_back_brings_the_catalog_entry_back_and_takes_it_off_the_list(self):
        """Put back: the catalog entry comes back in one commit, with its title, kind and variable name, and the secret
        leaves the kept list; the pool is the app's to sign. A secret that is not kept is 404, an API key whose name
        the catalog has is 409, and a restore's list that waits refuses it."""
        kit = self.kit_of_team()
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "OPENAI"})
        kept = self.kept_at([self.kept_entry(LOGIN_D),
                             dict(self.kept_entry(LOGIN_E, "OPENAI_API_KEY"))])     # LOGIN_A has that name
        hub.central_read()
        hub.central_reconcile()
        Path(kept + ".staged").write_text(json.dumps({"v": 1, "kept": []}))
        self.assertEqual(self.kept_command("put-back", LOGIN_D)[0], 409)
        os.remove(kept + ".staged")
        code, said = self.kept_command("put-back", LOGIN_D)
        self.assertEqual(code, 200, said)
        self.assertEqual((said["login"], said["title"]), (LOGIN_D, "OLD_KEY"))
        committed = json.loads((kit / "team.json").read_text())["logins"][LOGIN_D]
        self.assertEqual(committed, {"title": "OLD_KEY", "kind": "api_key", "env": "OLD_KEY"})
        self.assertEqual(hub.logins()[LOGIN_D], committed)
        self.assertEqual(said["revision"], subprocess.run(["git", "rev-parse", "HEAD"], cwd=kit, capture_output=True,
                                                          text=True).stdout.strip())
        self.assertEqual(hub.kept_references(self.path), frozenset({LOGIN_E}))
        self.assertEqual([e["login"] for e in self.kept_listed()], [LOGIN_E])
        self.assertEqual(self.kept_command("put-back", LOGIN_D)[1].get("code"), "not_kept")
        self.assertEqual(self.kept_command("put-back", LOGIN_D)[0], 404)
        code, said = self.kept_command("put-back", LOGIN_E)
        self.assertEqual(code, 409, said)
        self.assertNotIn(LOGIN_E, hub.logins())
        self.assertEqual(self.kept_command("put-back", LOGIN_D, title="x")[0], 400)     # a field it does not take
        self.assertEqual(self.kept_command("put-back", "bws://not-a-reference")[0], 400)
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [])        # D is in the catalog, E still kept
        self.assertIn(LOGIN_D, self.vault.items)

    def test_a_restore_records_each_kept_secret_s_pool_and_put_back_gives_the_grant_to_sign(self):
        """Tess's read of the Mac side (finding 1): after the restore the secret is unpooled, so the hub's standing
        is null for it as for an "Only you" one or a key that moves money. The restore records the pool as it stood
        (kept_staged), and Put back and the list give the grant that the app signs its pool at: null only where the
        owner alone gave it, and where the hub had no status or the entry has no record."""
        self.kept_at()
        self.vault.items.update({LOGIN_A: "OPENAI_API_KEY", LOGIN_B: "ops", LOGIN_C: "STRIPE_KEY", LOGIN_D: "OLD"})
        self.vault.pool = [LOGIN_A]
        hub.TEAM["resources"] = {f"secret:{LOGIN_B}": {"owner": True}}      # their "Only you"
        with hub.CENTRAL_LOCK:
            hub.CENTRAL["status"] = None
        hub.kept_staged(self.path + "-x", {}, 1766200000)                  # no status read yet: no record
        staged = json.loads(Path(self.path + "-x" + hub.RESTORE_KEPT + ".staged").read_text())["kept"]
        self.assertEqual({e["login"]: (e.get("grant", "absent"), e.get("pooled", "absent")) for e in staged},
                         {ref: (None, None) for ref in (LOGIN_A, LOGIN_B, LOGIN_C)})
        hub.central_read()
        with hub.CENTRAL_LOCK:
            hub.CENTRAL["status"] = dict(hub.CENTRAL["status"], money=[LOGIN_C])     # STRIPE_KEY moves money
        self.assertEqual(hub.kept_staged(self.path, {}, 1766200000), 3)             # a copy with no catalog
        self.assertEqual(hub.kept_restored(self.path, True), "the restore's list of kept secrets is this server's now")
        entries = json.loads(Path(self.path + hub.RESTORE_KEPT).read_text())["kept"]
        Path(self.path + hub.RESTORE_KEPT).write_text(json.dumps({"v": 1, "kept": entries + [
            self.kept_entry(LOGIN_D)]}))                                            # an entry with no record
        hub.TEAM["logins"], hub.TEAM["resources"] = {}, {}                          # the copy's catalog, now
        for agent in hub.TEAM["agents"].values():
            agent.pop("secrets", None)
        self.kit_of_team()
        hub.central_read()
        hub.central_reconcile()
        pooled = {"max": hub.default_top("secret"), "to": "workers", "by": "default"}
        listed = self.kept_listed()
        self.assertEqual({e["login"]: (e.get("grant", "absent"), e.get("pooled", "absent")) for e in listed},
                         {LOGIN_A: (pooled, True), LOGIN_B: (None, False), LOGIN_C: (None, False),
                          LOGIN_D: (None, None)})
        for ref, grant, was in ((LOGIN_A, pooled, True), (LOGIN_B, None, False), (LOGIN_C, None, False),
                                (LOGIN_D, None, None)):
            with self.subTest(ref):
                code, said = self.kept_command("put-back", ref)
                self.assertEqual(code, 200, said)
                self.assertEqual((said.get("grant", "absent"), said.get("pooled", "absent")), (grant, was))
                self.assertIn(ref, hub.logins())
        for bad in ([], "read", {"max": "read", "to": "workers"}, {"max": "read", "to": "workers", "by": 1}):
            with self.subTest(bad=bad):
                self.assertEqual(hub.kept_grant(dict(self.kept_entry(LOGIN_D), grant=bad, pooled="yes")), (None, None))

    def test_put_back_of_a_secret_with_no_grant_owes_no_pool(self):
        """Put back of a kept entry that holds no grant gives the secret to nobody: its standing is the owner's "Only
        you" in the commit that brings it back, so the default of the pool (pool_default) owes the central vault no
        statement of it, which the owner's app would sign by itself. An entry with a grant has the default's, as
        before."""
        kit = self.kit_of_team()
        self.vault.default_pools, self.vault.pool = True, []
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "GONE_KEY"})
        self.kept_at([self.kept_entry(LOGIN_D), dict(self.kept_entry(LOGIN_E, "GONE_KEY"), pooled=True,
                                                     grant={"max": "read", "to": "workers", "by": "default"})])
        for ref, grant, owed, stands in ((LOGIN_D, None, [], {"owner": True}),
                                         (LOGIN_E, "default", [{"login": LOGIN_E, "in": True}], None)):
            with self.subTest(ref):
                code, said = self.kept_command("put-back", ref)
                self.assertEqual((code, (said.get("grant") or {}).get("by")), (200, grant), said)
                hub.central_read()
                status = hub.CENTRAL["status"]
                self.assertIn(ref, status["stored"])
                with hub.LOCK:
                    self.assertEqual([due for due in hub.central_pool_due(status) if due["login"] == ref], owed)
                    self.assertEqual(hub.resource_top(f"secret:{ref}") is None, grant is None)
                committed = json.loads((kit / "team.json").read_text())
                self.assertEqual((committed["logins"][ref]["title"], (committed.get("resources") or {}).get(
                    f"secret:{ref}")), (self.vault.items[ref], stands))

    # ---- the owner's standing of a secret goes with the secret (save_team_entry)
    def team_command(self, route, **fields):
        """An owner command on team.json, against the version that the checkout holds now."""
        return self.request(route, dict({
            "request_id": str(uuid.uuid4()), "db": "test-generation",
            "base_sha256": hashlib.sha256(Path(hub.CFG["team_path"]).read_bytes()).hexdigest()}, **fields))

    def pool_owed(self, ref):
        """The statements of the pool that the owner's app owes for `ref` now: True a pool, False an unpool."""
        hub.central_read()
        with hub.LOCK:
            return [due["in"] for due in hub.central_pool_due(hub.CENTRAL["status"]) if due["login"] == ref]

    @staticmethod
    def git_out(kit, *args):
        return subprocess.run(["git", *args], cwd=kit, check=True, capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL).stdout.strip()

    def standings(self, kit):
        """(the committed standings, those of the running hub)."""
        return json.loads((kit / "team.json").read_text()).get("resources"), hub.TEAM.get("resources")

    def test_the_owner_s_remove_takes_the_standing_of_the_secret_in_the_same_commit(self):
        """A secret that is "Only you", or that has a level that the owner chose: Remove takes the secret and its
        standing out in one commit. An unpool that is owed stays owed until it is signed, and no pool is owed at any
        time, also while the central vault still holds the value."""
        self.kept_at()
        level, other = {"max": "use", "to": "workers"}, {f"secret:{LOGIN_A}": {"owner": True}}
        hub.TEAM["logins"].update({ref: {"title": ref[-4:] + ref[6:8], "kind": "login"} for ref in (LOGIN_D, LOGIN_E)})
        hub.TEAM["resources"] = dict(other)
        kit = self.kit_of_team()
        self.vault.default_pools = True
        for ref, policy, row in ((LOGIN_D, None, {"owner": True}), (LOGIN_E, level, level)):
            with self.subTest(row):
                self.vault.items[ref], self.vault.pool = "a value", [ref]
                self.assertEqual(self.team_command("/ui/resources", resource=f"secret:{ref}", policy=policy)[0], 200)
                self.assertEqual(self.standings(kit), (dict(other, **{f"secret:{ref}": row}),) * 2)
                hub.central_read()
                self.assertEqual(hub.central_reconcile()["removed"], [])
                before = self.git_out(kit, "rev-parse", "HEAD")
                code, said = self.team_command("/ui/team/logins", login=ref, delete=True)
                self.assertEqual((code, said.get("deleted")), (200, True), said)
                self.assertEqual(self.git_out(kit, "rev-list", "--count", before + "..HEAD"), "1")
                self.assertNotIn(ref, json.loads((kit / "team.json").read_text())["logins"])
                self.assertEqual(self.standings(kit), (other, other))
                self.assertEqual(self.pool_owed(ref), [False])
                self.assertEqual(hub.central_reconcile()["removed"], [])        # the vault keeps what a pool names
                self.vault.pool = []                                            # the app signed the unpool
                self.assertEqual((self.pool_owed(ref), ref in hub.CENTRAL["status"]["stored"]), ([], True))
                self.assertEqual(hub.central_reconcile()["removed"], [ref])
                self.assertEqual((self.pool_owed(ref), ref in self.vault.items), ([], False))
        self.assertEqual(self.team_command("/ui/resources", resource=f"secret:{LOGIN_A}", policy="default")[0], 200)
        self.assertEqual(self.standings(kit), (None, None))

    def test_nothing_but_a_remove_takes_the_standing_of_a_secret_out(self):
        """The owner's new title, a grant and its take-back, of the owner and of the manager, and a Remove that the hub
        refuses (an agent has the secret; the file moved; the file breaks its own rules) leave the standing, and a
        refused Remove leaves the whole file."""
        self.kept_at()
        rows = {f"secret:{LOGIN_D}": {"max": "read", "to": "workers"}}
        hub.TEAM["logins"][LOGIN_D] = {"title": "NEW_KEY", "kind": "api_key", "env": "NEW_KEY"}
        hub.TEAM["resources"] = dict(rows)
        kit = self.kit_of_team()
        file = kit / "team.json"

        def refused(status, **fields):
            text, head = file.read_bytes(), self.git_out(kit, "rev-parse", "HEAD")
            code, said = self.team_command("/ui/team/logins", **dict({"login": LOGIN_D, "delete": True}, **fields))
            self.assertEqual((code, file.read_bytes() == text, self.git_out(kit, "rev-parse", "HEAD") == head),
                             (status, True, True), said)
            self.assertEqual(hub.TEAM["resources"], rows)
            self.assertIn(LOGIN_D, hub.logins())
            return said

        self.assertEqual(self.team_command("/ui/team/logins", login=LOGIN_D, title="Another title")[0], 200)
        for grant in ("use", None):
            code, said = self.request("/ui/secrets/grant", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                            "login": LOGIN_D, "agent": "studio", "grant": grant})
            self.assertEqual((code, self.standings(kit)), (200, (rows, rows)), said)
        with hub.LOCK:
            hub.save_grant({"login": LOGIN_D, "agent": "studio", "grant": "use"}, by="manager")
        self.assertEqual(self.standings(kit), (rows, rows))
        refused(409)
        with hub.LOCK:
            hub.save_grant({"login": LOGIN_D, "agent": "studio", "grant": None}, by="manager")
        self.assertEqual(self.standings(kit), (rows, rows))
        refused(409, base_sha256="0" * 64)
        team = json.loads(file.read_text())
        team["resources"][f"secret:{LOGIN_E}"] = {"owner": True}        # of no secret of the catalog
        file.write_text(json.dumps(team, indent=2) + "\n")
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit", "-qam",
                        "by hand"], cwd=kit, check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        hub._revision_cache.update(at=0.0, value=None)
        self.assertIn(LOGIN_E, refused(400)["error"])

    def test_put_back_after_a_remove_is_never_wider_than_the_standing_that_went(self):
        """The kept list can still hold a secret that came into the catalog again by itself, with the pool of that
        restore. The owner makes it "Only you" and then removes it: its standing is gone, so the older pool of the list
        goes before it, also in a restore's list that waits for a start. Put back brings it back as "Only you"."""
        grant = {"max": "read", "to": "workers", "by": "default"}
        entries = [dict(self.kept_entry(ref, title), grant=grant, pooled=True)
                   for ref, title in ((LOGIN_D, "OLD_KEY"), (LOGIN_E, "GONE_KEY"))]
        kept = Path(self.kept_at(entries))
        hub.TEAM["logins"][LOGIN_D] = {"title": "OLD_KEY", "kind": "api_key", "env": "OLD_KEY"}
        hub.TEAM["resources"] = {f"secret:{LOGIN_D}": {"owner": True}}
        kit = self.kit_of_team()
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "GONE_KEY"})
        self.vault.default_pools = True
        text = (kit / "team.json").read_bytes()
        with patch.object(hub, "kept_write", side_effect=hub.Refusal(503, "the hub cannot write its list")):
            self.assertEqual(self.team_command("/ui/team/logins", login=LOGIN_D, delete=True)[0], 503)
        self.assertEqual(((kit / "team.json").read_bytes() == text, json.loads(kept.read_text())["kept"]), (True, entries))
        self.assertEqual(self.team_command("/ui/team/logins", login=LOGIN_E, delete=True)[0], 404)
        self.assertEqual(json.loads(kept.read_text())["kept"], entries)             # one that is not in the catalog
        waits = Path(str(kept) + ".staged")
        waits.write_text(kept.read_text())
        code, said = self.team_command("/ui/team/logins", login=LOGIN_D, delete=True)
        self.assertEqual((code, said.get("deleted")), (200, True), said)
        for path in (kept, waits):
            self.assertEqual(json.loads(path.read_text())["kept"], [dict(entries[0], grant=None, pooled=None), entries[1]])
        waits.unlink()
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [])
        self.assertEqual([(e["login"], e["grant"]) for e in self.kept_listed()], [(LOGIN_D, None), (LOGIN_E, grant)])
        code, said = self.kept_command("put-back", LOGIN_D)
        self.assertEqual((code, said.get("grant"), self.pool_owed(LOGIN_D)), (200, None, []), said)
        self.assertEqual(self.standings(kit), ({f"secret:{LOGIN_D}": {"owner": True}},) * 2)

    def test_a_remove_is_refused_while_a_kept_list_cannot_be_read(self):
        """The kept file, or a restore's list that waits for a start, cannot be read for a moment, while it still holds
        a wide pool for a secret that is "Only you" now. Remove is refused before any change: the catalog, the standing
        and both lists stay as they are. When the hub reads the list again, Remove takes the secret, and Put back makes
        it "Only you", with no pool owed."""
        entry = dict(self.kept_entry(LOGIN_D), grant={"max": "read", "to": "workers", "by": "default"}, pooled=True)
        kept = Path(self.kept_at())
        waits = Path(str(kept) + ".staged")
        rows = {f"secret:{LOGIN_D}": {"owner": True}}
        hub.TEAM["logins"][LOGIN_D] = {"title": "OLD_KEY", "kind": "api_key", "env": "OLD_KEY"}
        hub.TEAM["resources"] = dict(rows)
        kit = self.kit_of_team()
        self.vault.items, self.vault.pool, self.vault.default_pools = {LOGIN_D: "OLD_KEY"}, [], True
        text = json.dumps({"v": 1, "kept": [entry]})
        for shut, how in ((kept, "mode"), (kept, "text"), (waits, "mode"), (waits, "text")):
            if how == "mode" and os.geteuid() == 0:
                continue                                    # root reads a file of any mode
            with self.subTest(list=shut.name, how=how):
                kept.write_text(text)
                waits.write_text(text)
                head = self.git_out(kit, "rev-parse", "HEAD")
                if how == "mode":
                    shut.chmod(0)
                else:
                    shut.write_text("{")
                code, said = self.team_command("/ui/team/logins", login=LOGIN_D, delete=True)
                if how == "mode":
                    shut.chmod(0o600)
                else:
                    self.assertEqual(shut.read_text(), "{")
                    shut.write_text(text)
                self.assertEqual((code, self.git_out(kit, "rev-parse", "HEAD") == head), (503, True), said)
                self.assertIn(LOGIN_D, hub.logins())
                self.assertEqual((self.standings(kit), kept.read_text(), waits.read_text()), ((rows, rows), text, text))
                code, said = self.team_command("/ui/team/logins", login=LOGIN_D, delete=True)
                self.assertEqual((code, said.get("deleted")), (200, True), said)
                for path in (kept, waits):
                    self.assertEqual(json.loads(path.read_text())["kept"], [dict(entry, grant=None, pooled=None)])
                waits.unlink()
                code, said = self.kept_command("put-back", LOGIN_D)
                self.assertEqual((code, said.get("grant"), self.pool_owed(LOGIN_D)), (200, None, []), said)
                self.assertEqual(self.standings(kit), (rows, rows))

    def test_put_back_never_gives_more_than_the_standing_just_before_the_restore(self):
        """Sam's read (B-1, his probe): a restore refused before its commit leaves a start that joins every secret of
        the catalog to the kept file. The owner then makes B "Only you", and a later restore of a copy that lacks B
        must record B's standing of that moment (kept_staged), never the older entry's: Put back gives no pool."""
        self.kept_at()
        self.vault.items.update({LOGIN_A: "OPENAI_API_KEY", LOGIN_B: "ops"})
        self.vault.pool = [LOGIN_A, LOGIN_B]
        hub.TEAM["resources"] = {}
        hub.central_read()
        hub.kept_staged(self.path, {}, 1766100000)          # restore 1, refused before its commit
        hub.kept_restored(self.path, False)                 # the start takes no records
        hub.TEAM["resources"] = {f"secret:{LOGIN_B}": {"owner": True}}      # their "Only you": the app unpools it
        self.vault.pool = [LOGIN_A]
        hub.central_read()
        self.assertIsNone(hub.resource_standing(f"secret:{LOGIN_B}"))
        hub.kept_staged(self.path, {}, 1766200000)          # restore 2, of a copy that lacks B, taken by the start
        hub.kept_restored(self.path, True)
        kept = {e["login"]: e for e in json.loads(Path(self.path + hub.RESTORE_KEPT).read_text())["kept"]}
        self.assertEqual((kept[LOGIN_B]["at"], kept[LOGIN_B]["grant"], kept[LOGIN_B]["pooled"]),
                         (1766100000, None, False))         # the oldest time, the pool of now
        hub.TEAM["logins"], hub.TEAM["resources"] = {}, {}
        for agent in hub.TEAM["agents"].values():
            agent.pop("secrets", None)
        self.kit_of_team()
        hub.central_read()
        hub.central_reconcile()
        code, said = self.kept_command("put-back", LOGIN_B)
        self.assertEqual(code, 200, said)
        self.assertIsNone(said.get("grant"), "Put back gives a pool to a secret that was 'Only you' at the restore")
        code, said = self.kept_command("put-back", LOGIN_A)
        self.assertEqual((code, said.get("grant"), said.get("pooled")),
                         (200, {"max": hub.default_top("secret"), "to": "workers", "by": "default"}, True), said)

    def test_a_start_that_takes_no_records_keeps_the_restore_s_newer_pool_record(self):
        """Sam's read (B-1, second channel): the kept file holds an older entry of B with a pool, and a restore whose
        copy lacks B commits and is then refused (F1). The start joins the lists: B keeps its oldest time, but its pool
        is the restore's record (kept_restored), never the older one."""
        self.kept_at([dict(self.kept_entry(LOGIN_B, "ops"), kind="login", env=None, at=5,
                           grant={"max": "read", "to": "workers", "by": "default"}, pooled=True)])
        self.vault.items.update({LOGIN_A: "OPENAI_API_KEY", LOGIN_B: "ops"})
        self.vault.pool = [LOGIN_A]
        hub.TEAM["resources"] = {f"secret:{LOGIN_B}": {"owner": True}}      # "Only you" when the restore came
        hub.central_read()
        hub.kept_staged(self.path, {}, 1766200000)
        hub.TEAM["logins"], hub.TEAM["resources"] = {}, {}                  # the copy's catalog, committed
        for agent in hub.TEAM["agents"].values():
            agent.pop("secrets", None)
        hub.kept_restored(self.path, False)
        kept = {e["login"]: e for e in json.loads(Path(self.path + hub.RESTORE_KEPT).read_text())["kept"]}
        self.assertEqual({ref: (e["at"], e["grant"], e["pooled"]) for ref, e in kept.items()
                          if ref in (LOGIN_A, LOGIN_B)},
                         {LOGIN_A: (1766200000, {"max": hub.default_top("secret"), "to": "workers", "by": "default"},
                                    True),
                          LOGIN_B: (5, None, False)})
        self.kit_of_team()
        hub.central_read()
        hub.central_reconcile()
        code, said = self.kept_command("put-back", LOGIN_B)
        self.assertEqual((code, said.get("grant"), said.get("pooled")), (200, None, False), said)

    def test_a_second_restore_before_the_start_keeps_the_first_restore_s_newer_pool_record(self):
        """The same channel in kept_staged: the kept file holds an older entry of B with a pool, the first restore
        records B as "Only you" and commits a copy without B, and a second restore comes before any start. Its list
        joins the kept file and the first list: B keeps its oldest time and the first restore's record."""
        self.kept_at([dict(self.kept_entry(LOGIN_B, "ops"), kind="login", env=None, at=5,
                           grant={"max": "read", "to": "workers", "by": "default"}, pooled=True)])
        self.vault.items.update({LOGIN_A: "OPENAI_API_KEY", LOGIN_B: "ops"})
        self.vault.pool = [LOGIN_A]
        hub.TEAM["resources"] = {f"secret:{LOGIN_B}": {"owner": True}}
        hub.central_read()
        hub.kept_staged(self.path, {}, 1766200000)              # the first restore: its copy lacks A and B
        hub.TEAM["logins"], hub.TEAM["resources"] = {}, {}      # its catalog, committed
        for agent in hub.TEAM["agents"].values():
            agent.pop("secrets", None)
        hub.kept_staged(self.path, {}, 1766300000)              # the second restore, before a start
        staged = json.loads(Path(self.path + hub.RESTORE_KEPT + ".staged").read_text())["kept"]
        self.assertEqual({e["login"]: (e["at"], e["grant"], e["pooled"]) for e in staged
                          if e["login"] in (LOGIN_A, LOGIN_B)},
                         {LOGIN_A: (1766200000, {"max": hub.default_top("secret"), "to": "workers", "by": "default"},
                                    True),
                          LOGIN_B: (5, None, False)})
        older = dict(self.kept_entry(LOGIN_B.upper().replace("BWS://", "bws://")), at=5, grant={"max": "read"},
                     pooled=True)
        joined = hub.kept_joined([dict(older, at=7), older], [dict(self.kept_entry(LOGIN_B), at=9, grant=None,
                                                                    pooled=False)])
        self.assertEqual(joined, {LOGIN_B: dict(self.kept_entry(LOGIN_B), at=5, grant=None, pooled=False)})

    def test_a_start_that_takes_no_records_keeps_no_pool_record_of_a_secret_that_the_catalog_holds(self):
        """A restore refused before its commit: the start joins every secret of the catalog to the kept file. Its pool
        is the owner's to change from then on, so the entry keeps no record (kept_restored): when the owner later
        removes it from the catalog, the list and Put back give no pool to sign."""
        self.kept_at()
        self.vault.items.update({LOGIN_A: "OPENAI_API_KEY", LOGIN_B: "ops"})
        self.vault.pool = [LOGIN_A, LOGIN_B]
        hub.TEAM["resources"] = {}
        hub.central_read()
        hub.kept_staged(self.path, {}, 1766200000)
        hub.kept_restored(self.path, False)
        kept = json.loads(Path(self.path + hub.RESTORE_KEPT).read_text())["kept"]
        self.assertEqual({e["login"]: (e["at"], e["grant"], e["pooled"]) for e in kept
                          if e["login"] in (LOGIN_A, LOGIN_B)},
                         {LOGIN_A: (1766200000, None, None), LOGIN_B: (1766200000, None, None)})
        hub.TEAM["resources"] = {f"secret:{LOGIN_B}": {"owner": True}}      # "Only you", then Remove from Founderizer
        self.vault.pool = [LOGIN_A]
        del hub.TEAM["logins"][LOGIN_B]
        for agent in hub.TEAM["agents"].values():
            (agent.get("secrets") or {}).pop(LOGIN_B, None)
        self.kit_of_team()
        hub.central_read()
        hub.central_reconcile()
        self.assertEqual([(e["login"], e["grant"], e["pooled"]) for e in self.kept_listed()], [(LOGIN_B, None, None)])
        code, said = self.kept_command("put-back", LOGIN_B)
        self.assertEqual((code, said.get("grant"), said.get("pooled")), (200, None, None), said)

    def test_delete_for_good_takes_it_off_the_list_and_the_next_pass_removes_the_value(self):
        """Delete for good: off the kept list, and the next pass removes the value as for any secret out of the
        catalog; a normal removal with no restore still removes in the same pass."""
        kept = self.kept_at([self.kept_entry(LOGIN_D)])
        self.vault.items.update({LOGIN_D: "OLD_KEY", LOGIN_E: "GONE_KEY"})
        hub.catalog_had([LOGIN_E])                      # and not LOGIN_D, as after the restore that kept it
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [LOGIN_E])     # the normal removal
        code, said = self.kept_command("delete", LOGIN_D)
        self.assertEqual((code, said["login"], said["deleted"]), (200, LOGIN_D, True), said)
        self.assertEqual(json.loads(Path(kept).read_text()), {"v": 1, "kept": []})     # written, never deleted
        self.assertEqual(self.kept_command("delete", LOGIN_D)[0], 404)
        hub.central_read()
        self.assertEqual(hub.central_reconcile()["removed"], [LOGIN_D])
        self.assertNotIn(LOGIN_D, self.vault.items)

    # ---- the one rule about the socket
    def test_the_central_vault_is_never_asked_under_the_hub_s_lock(self):
        with hub.LOCK:
            with self.assertRaises(RuntimeError):
                hub.central_call("status")
        self.assertEqual(self.vault.requests, [])           # the guard stops it before the socket
        self.deliver_and_keep()
        del hub.TEAM["agents"]["vps"]["secrets"][LOGIN_B]
        self.vault.items[LOGIN_D] = "OLD_KEY"               # out of the catalog, and on no machine: it is removed
        hub.catalog_had([LOGIN_D])
        hub.central_reconcile()
        hub.register_fingerprints(LOGIN_A, [{"kind": "password", "hash": "a" * 64, "len": 51}])
        self.assertEqual(self.intake()[0], 200)
        self.assertEqual(self.signed("/ui/vault/pin", statement(kind="pin", fleet=hub.fleet_id(), machine="studio",
                                                                recipient=STORE_B))[0], 200)
        self.assertEqual(sorted({r["op"] for r in self.vault.requests}),
                         ["intake", "inventory", "pin", "remove", "seal", "status"])
        self.assertEqual(self.vault.locked, [])


class CentralCopy(WithCentral, Fixture):
    """The copy of the fleet carries the central vault's sealed store when the vault has a recovery key to seal it to,
    and says why not when it does not."""

    def setUp(self):
        super().setUp()
        self.start_central()
        self.vault.items = {LOGIN_A: "OPENAI_API_KEY"}

    def copy(self):
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        zf = zipfile.ZipFile(io.BytesIO(data))
        return data, zf, json.loads(zf.read("fleet.json")), zf.read("RESTORE.md").decode()

    def test_a_copy_carries_the_sealed_store_when_there_is_a_recovery_key(self):
        self.vault.recovery = RECOVERY
        hub.central_read()
        data, zf, manifest, notes = self.copy()
        member = zf.read(hub.CENTRAL_MEMBER)
        export = json.loads(member)
        self.assertEqual(export, dict(self.vault.answer({"v": 2, "op": "export"})))
        self.assertEqual((export["recovery"], export["items"]), (RECOVERY, 1))
        self.assertEqual(manifest["files"][hub.CENTRAL_MEMBER]["sha256"], hashlib.sha256(member).hexdigest())
        self.assertEqual(manifest["central_vault"], {"in": hub.CENTRAL_MEMBER, "vault": True, "items": 1,
                                                     "recovery": RECOVERY, "store_recipient": STORE_KEY})
        self.assertIn(hub.CENTRAL_MEMBER, notes)
        self.assertIn("recovery code", notes)
        self.assertIn("The hub never opens it", " ".join(notes.split()))
        # No program of Founderizer opens that part, and a restore drops it. Bug: the copy says that the recovery code
        # opens it in the app, so an owner keeps no record of their own and loses each login with the hub.
        words = " ".join(notes.split())
        self.assertNotIn("opens it, in the Founderizer app", words)
        self.assertIn("The Founderizer app cannot open it either, even with that code, and a restore does not put it "
                      "back. After a restore on a new hub server you add the logins and keys that you saved again, the "
                      "API keys of your agents' model accounts too. So keep your own record of them.", words)
        self.assertIn("The Founderizer app cannot open the vault part of this copy. **The passwords, tokens and keys of "
                      "your central vault are in this copy only sealed**", words)
        # The records hold logins sealed to a machine's key, which opens with no recovery code.
        self.assertNotIn("opens without your recovery code", words)
        self.assertNotIn("no key anywhere in this copy", notes)
        # A restore reads it and writes it nowhere: it is not one of the owner's files.
        bundle = self.bundle(data)
        self.assertEqual(bundle["central"], member)
        self.assertNotIn(hub.CENTRAL_MEMBER, bundle["config"])
        self.assertTrue(all(not name.startswith("vault/") for name in bundle["config"]))
        self.assertEqual(self.vault.locked, [])

    def test_without_a_recovery_key_the_copy_says_why_its_store_is_not_in_it(self):
        hub.central_read()
        _data, zf, manifest, notes = self.copy()
        self.assertNotIn(hub.CENTRAL_MEMBER, zf.namelist())
        self.assertNotIn(hub.CENTRAL_MEMBER, manifest["files"])
        self.assertEqual(manifest["central_vault"], {"in": None, "vault": True, "why": "the central vault holds no "
                                                     "recovery key, so its store is not in this copy"})
        self.assertIn("**Your central vault.**", notes)
        self.assertEqual(self.vault.ops("export"), [])
        self.assertEqual(self.bundle(_data)["central"], None)

    def test_with_the_list_of_devices_no_copy_has_the_vaults_store(self):
        """F17 4.2 (K6 ends, N26): a copy of the fleet carries nothing that a recovery code opens. Bug: the hub asks for
        an export that the vault refuses, at each copy, and says only that the vault gave none."""
        self.vault.recovery, self.vault.clients = RECOVERY, {"entries": [], "ended": 0}
        hub.central_read()
        _data, zf, manifest, notes = self.copy()
        self.assertNotIn(hub.CENTRAL_MEMBER, zf.namelist())
        self.assertEqual(manifest["central_vault"], {"in": None, "vault": True, "why": "the central vault has the list of "
                                                     "your devices, so it makes no copy of its store"})
        self.assertIn("no key anywhere in this copy", notes)
        self.assertEqual(self.vault.ops("export"), [])

    def test_a_hub_with_no_central_vault_says_nothing_of_one(self):
        self.vault.close()                                # never read, and gone
        _data, zf, manifest, notes = self.copy()
        self.assertNotIn(hub.CENTRAL_MEMBER, zf.namelist())
        self.assertEqual((manifest["central_vault"]["in"], manifest["central_vault"]["vault"]), (None, False))
        self.assertNotIn("central vault", notes)
        self.assertIn("**There is no password, no token and no key anywhere in this copy**", notes)

    def test_a_copy_whose_central_member_is_not_what_its_manifest_says_is_refused(self):
        self.vault.recovery = RECOVERY
        hub.central_read()
        data = self.copy()[0]
        old = zipfile.ZipFile(io.BytesIO(data))
        members = {name: old.read(name) for name in old.namelist()}
        members[hub.CENTRAL_MEMBER] = members[hub.CENTRAL_MEMBER].replace(b"the", b"thE", 1) + b" "
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as zf:
            for name, body in members.items():
                zf.writestr(name, body)
        with self.assertRaises(hub.Refusal) as refused:
            self.bundle(out.getvalue())
        self.assertIn(hub.CENTRAL_MEMBER, str(refused.exception))


class CentralRestore(WithCentral, Restore):
    """A new hub beside a central vault that holds values already, and an older copy of the fleet put back onto it: a
    real copy, and the real start that takes its records."""

    def setUp(self):
        super().setUp()
        self.start_central()

    def catalog(self, *refs):
        """The catalog, committed and applied as an owner write leaves it."""
        team = json.loads(Path(hub.CFG["team_path"]).read_text())
        team["logins"] = {ref: {"title": "site " + ref[6], "kind": "login"} for ref in refs}
        hub.commit_kit_file("team.json", (json.dumps(team, indent=2) + "\n").encode(), "the owner's catalog")
        hub.apply_team(team)

    def older_copy(self):
        """A copy whose catalog has LOGIN_A alone, while the fleet's catalog has LOGIN_B too, before the copy and after
        it: the vault holds both, and the owner signed both into its pool."""
        self.catalog(LOGIN_A, LOGIN_B)
        self.catalog(LOGIN_A)
        fleet, data = self.copy_of_a_fleet()
        self.catalog(LOGIN_A, LOGIN_B)
        self.vault.items, self.vault.pool = {LOGIN_A: "shop", LOGIN_B: "bank"}, [LOGIN_A, LOGIN_B]
        return fleet, data

    def put_back(self, data, query=""):
        """The copy put back, the start that takes it, and the restored hub's records and team in this process."""
        code, said = self.send(data, query=query)
        self.assertEqual(code, 200, said)
        self.real_start()
        self.assertNotEqual(hub.kv_get("db_id"), "test-generation")     # the start took the copy's records

    def real_start(self):
        """A start of the real hub on these records, and then its records and its team in this process."""
        proc, _base = self.start_real_hub()
        proc.terminate()
        proc.wait(timeout=20)
        hub.DB.close()
        self.connect()
        hub.TEAM = json.loads(Path(hub.CFG["team_path"]).read_text())
        with hub.CENTRAL_LOCK:
            hub.CENTRAL.update(hub.CENTRAL_START)
        self.vault.fleet = hub.fleet_id()

    def the_copy_s_catalog_and_the_newer_value_stand(self):
        for _ in range(3):
            self.assertEqual(self.a_pass(), [])
        self.assertEqual(sorted(self.vault.items), [LOGIN_A, LOGIN_B])
        self.assertEqual(self.vault.ops("remove"), [])
        self.assertEqual(sorted(hub.logins()), [LOGIN_A])
        self.assertEqual([e["login"] for e in hub.kept_shown(self.path)], [LOGIN_B])
        self.remove_from_founderizer(LOGIN_A)               # and the owner's Remove is what it was
        self.assertEqual(self.a_pass(), [LOGIN_A])
        self.assertEqual(sorted(self.vault.items), [LOGIN_B])

    def test_an_empty_hub_removes_nothing_before_or_after_an_older_copy_is_put_back(self):
        _fleet, data = self.older_copy()
        self.new_machine()
        self.vault.fleet = hub.fleet_id()                   # Set up gave the vault the new hub's fleet id
        for _ in range(3):
            self.assertEqual(self.a_pass(), [])
        self.assertEqual(sorted(self.vault.items), [LOGIN_A, LOGIN_B])
        self.put_back(data)
        self.the_copy_s_catalog_and_the_newer_value_stand()

    def test_an_older_copy_put_back_before_the_first_pass_removes_nothing(self):
        """The copy brings the fleet id that the vault has already, so the restored hub's first pass is its first
        look at the vault."""
        fleet, data = self.older_copy()
        self.new_machine()
        self.assertEqual(self.vault.fleet, fleet)
        self.put_back(data)
        self.assertEqual(self.vault.fleet, fleet)
        self.the_copy_s_catalog_and_the_newer_value_stand()

    def test_a_stop_just_after_the_copy_took_its_place_removes_nothing(self):
        """The hub stops when the copy's records have taken their place. They came with a generation of their own, and
        the next start goes on with it."""
        _fleet, data = self.older_copy()
        self.new_machine()
        code, said = self.send(data)
        self.assertEqual(code, 200, said)
        hub.DB.close()
        self.assertTrue(hub.take_restore(self.path)[0])     # and the stop
        self.connect()
        taken = hub.kv_get("db_id"), hub.kv_get("restored_at")
        self.assertNotIn(taken[0], ("test-generation", None))
        self.assertIsNotNone(taken[1])
        self.real_start()
        self.assertEqual((hub.kv_get("db_id"), hub.kv_get("restored_at")), taken)
        self.the_copy_s_catalog_and_the_newer_value_stand()

    def test_a_stop_of_an_earlier_version_just_after_the_copy_took_its_place_removes_nothing(self):
        """An earlier version moved the copy first and gave it a generation of its own after that. Where it stopped
        between the two and left no file of this machine's own records (own_left), this version finds no copy that waits
        and nothing beside the records, so they keep the generation of the copy's time."""
        _fleet, data = self.older_copy()
        self.new_machine()
        code, said = self.send(data)
        self.assertEqual(code, 200, said)
        hub.DB.close()
        staged = self.path + hub.RESTORE_SUFFIX
        with contextlib.closing(sqlite3.connect(staged)) as copy:       # what that version did to it
            copy.execute("PRAGMA journal_mode=DELETE")
            copy.execute("DELETE FROM kv WHERE k=?", (hub.CATALOG_HAD,))
            copy.commit()
        for side in hub.SQLITE_SIDE:
            Path(self.path + side).unlink(missing_ok=True)
        os.replace(staged, self.path)
        os.remove(self.path + hub.OWN_SUFFIX)
        self.connect()
        self.real_start()
        self.assertEqual((hub.kv_get("db_id"), hub.kv_get("restored_at")), ("test-generation", None))
        self.the_copy_s_catalog_and_the_newer_value_stand()

    def test_a_hub_set_up_again_over_its_own_records_removes_nothing(self):
        """The setup writes a first team.json over the records of the fleet of before: the server has a new address,
        or its checkout is new. The generation of the records stays, and the catalog is empty from one start to the
        next. Each value stays on the kept list, and the manager hears of them once."""
        self.catalog(LOGIN_A, LOGIN_B)
        self.vault.items = {LOGIN_A: "shop", LOGIN_B: "bank"}
        self.assertEqual(self.a_pass(), [])
        first = hubsetup.template("127.0.0.9", owner="127.0.0.1")
        hubsetup.write_team(hub.CFG["team_path"], first)
        hubsetup.commit_team(str(self.kit), hubsetup.FIRST_COMMIT)
        for _ in range(2):
            self.real_start()
            self.assertEqual((hub.kv_get("db_id"), hub.logins()), ("test-generation", {}))
            self.vault.fleet = hub.fleet_id()
            for _ in range(2):
                self.assertEqual(self.a_pass(), [])
            self.assertEqual((sorted(self.vault.items), self.vault.ops("remove")), ([LOGIN_A, LOGIN_B], []))
            self.assertEqual([e["login"] for e in hub.kept_shown(self.path)], [LOGIN_A, LOGIN_B])
            self.assertEqual(hub.q1("SELECT COUNT(*) n FROM events WHERE kind='say' AND text LIKE "
                                    "'[hub] The central vault holds 2 secret(s)%'")["n"], 1)
        for what, ref in (("put-back", LOGIN_A), ("delete", LOGIN_B)):
            code, said = self.request(f"/ui/vault/kept/{what}", {"request_id": str(uuid.uuid4()), "login": ref,
                                                                 "db": hub.kv_get("db_id")})
            self.assertEqual(code, 200, said)
        self.assertEqual(self.a_pass(), [LOGIN_B])
        self.remove_from_founderizer(LOGIN_A)
        self.assertEqual(self.a_pass(), [LOGIN_A])

    def test_a_remove_just_before_an_ordinary_start_still_takes_the_value(self):
        """The hub starts again between the owner's Remove and the pass that takes the value, with other secrets in its
        catalog: the record of the catalog goes on, so the value leaves the vault and nothing is on the kept list."""
        self.catalog(LOGIN_A, LOGIN_B)
        self.vault.items = {LOGIN_A: "shop", LOGIN_B: "bank"}
        self.assertEqual(self.a_pass(), [])
        self.remove_from_founderizer(LOGIN_B)
        self.real_start()
        self.assertEqual((hub.kv_get("db_id"), list(hub.logins())), ("test-generation", [LOGIN_A]))
        self.assertEqual(self.a_pass(), [LOGIN_B])
        self.assertEqual((sorted(self.vault.items), hub.kept_shown(self.path)), ([LOGIN_A], []))

    def test_a_remove_that_waits_when_a_copy_is_put_back_stays_on_the_kept_list_and_no_agent_gets_it(self):
        """A machine still holds a copy of what the owner removed, when a copy of the fleet is saved and put back on the
        same server. The machine gives its copy back after that: the value stays in the central vault and on the kept
        list, and goes to no agent, until Delete for good."""
        self.catalog(LOGIN_A, LOGIN_B)
        self.vault.items = {LOGIN_A: "shop", LOGIN_B: "bank"}
        hub.q("INSERT INTO deposits(login,machine,agent,recipient,sha256,request_id,created,released,finished,ok) "
              "VALUES(?,'vps','vps',?,?,?,1,1,1,1)", (LOGIN_B, STORE_A, "a" * 64, str(uuid.uuid4())))
        self.assertEqual(self.a_pass(), [])
        self.remove_from_founderizer(LOGIN_B)
        self.assertEqual(self.a_pass(), [])                 # the Remove waits for the machine
        self.assertEqual(hub.kept_shown(self.path), [])
        _fleet, data = self.copy_of_a_fleet()
        self.put_back(data, query="&replace=yes")
        self.assertEqual(self.a_pass(), [])
        hub.q("INSERT INTO withdrawals(login,machine,agent,created,released,finished,ok) VALUES(?,'vps','vps',2,2,2,1)",
              (LOGIN_B,))
        for _ in range(3):
            self.assertEqual(self.a_pass(), [])
        self.assertEqual((sorted(self.vault.items), self.vault.ops("remove")), ([LOGIN_A, LOGIN_B], []))
        self.assertEqual([e["login"] for e in hub.kept_shown(self.path)], [LOGIN_B])
        self.no_agent_gets(LOGIN_B, 1)
        code, said = self.request("/ui/vault/kept/delete", {"request_id": str(uuid.uuid4()), "db": hub.kv_get("db_id"),
                                                            "login": LOGIN_B})
        self.assertEqual((code, said.get("deleted")), (200, True), said)
        self.assertEqual(self.a_pass(), [LOGIN_B])
        self.assertEqual(sorted(self.vault.items), [LOGIN_A])


class HelperWithdraw(unittest.TestCase):
    """fleet.py's half: a `withdraw` event goes to the machine's broker by its number alone, and the outcome goes back
    to the hub, as a delivery's does (Helper.deposit)."""

    def run_it(self, reply=None, refused=None, code=200, extra=None):
        asked, told = [], []

        def broker(agent, request, timeout=90):
            asked.append((agent, request))
            if refused:
                raise fleet.Refused(refused)
            return reply

        def http(method, path, body=None, timeout=None):
            told.append((method, path, body))
            return code, {"ok": True}
        helper = SimpleNamespace(agent="vps", say=lambda text: None)
        with patch.object(fleet, "broker_job_request", broker), patch.object(fleet, "http", http):
            fleet.Helper.withdraw(helper, {"withdraw": 7, "login": LOGIN_B} if extra is None else extra)
        return asked, told

    def test_the_broker_is_asked_by_number_and_the_hub_hears_what_came_of_it(self):
        asked, told = self.run_it({"ok": True, "withdrawal": 7, "login": LOGIN_B, "removed": "removed"})
        self.assertEqual(asked, [("vps", {"op": "withdraw", "job": 7})])
        self.assertEqual(told, [("POST", "/helper/withdraw/vps/7", {"ok": True,
                                                                     "text": "Removed from this machine's vault."})])
        _, told = self.run_it({"ok": True, "withdrawal": 7, "login": LOGIN_B, "removed": "absent"})
        self.assertEqual(told[0][2], {"ok": True, "text": "This machine's vault did not have it."})
        _, told = self.run_it(refused="the vault broker refused: this login was not delivered here, so it is not "
                                      "removed")
        self.assertEqual(told[0][2]["ok"], False)
        self.assertIn("not delivered here", told[0][2]["text"])

    def test_an_outcome_the_hub_did_not_take_keeps_the_event_pending(self):
        with self.assertRaises(fleet.Refused):
            self.run_it({"ok": True, "removed": "removed"}, code=503)
        with self.assertRaises(fleet.Refused):
            self.run_it(extra={"login": LOGIN_B})                      # no number: nothing is asked
        self.assertIn("secret_withdrawals", lifecycle.FEATURES)


# ---------------------------------------------------------------- hubsetup.py central-vault

# Two owner keys of the curve, as two Macs of the owner give them, whose private halves these tests hold: since F8's
# piece E1 the install checks that each key is a point of the curve, as the vault does at its start.
OWNER_D, NEW_D = 11, 13
OWNER_KEY, NEW_KEY = test_vault.owner_key(OWNER_D), test_vault.owner_key(NEW_D)
OFF_CURVE = base64.b64encode(b"\x04" + bytes(range(1, 65))).decode()   # the shape of a key, and no point of the curve
FLEET = "0f1e2d3c4b5a6978"
UNIT = ("[Unit]\nDescription=Fleet central vault\n\n[Service]\nUser=founderizer-vault\nGroup=fleet\n"
        "ExecStart=/usr/bin/python3 /usr/local/lib/fleet-vault-central/vault.py serve --config "
        "/etc/fleet-vault-central/vault.json\nRuntimeDirectory=fleet-vault-central\n\n[Install]\n"
        "WantedBy=multi-user.target")        # as `_shell` gives it: its last newline stripped


class Machine:
    """The hub's machine, as the installer sees it: it answers the reading, writes each `install` into a temporary
    root, keeps a key file that is there, and runs nothing. vault.py's `unit --central` is the other agent's half,
    so its output is given here."""

    def __init__(self, root):
        self.root, self.ran, self.made = Path(root), [], {"age.key": 0, "store.key": 0, "store.age": 0}
        self.loaded = None          # the owner keys that the running vault read at its last start
        self.state = {"user": "no", "age": "no", "keygen": "no", "program": "", "age.key": "no", "store.key": "no",
                      "store.age": "no", "active": "", "restarts": "0"}
        self.status = {"ok": True, "v": 2, "central": True, "recipient": CENTRAL_KEY, "store_recipient": STORE_KEY,
                       "fleet": FLEET, "owner_keys": 1, "pins": {}, "recovery": None, "items": 0, "source": "0" * 64}
        self.keys = {"age.key": CENTRAL_KEY, "store.key": STORE_KEY}     # the public key line of each key file
        self.hub_user = None        # a line as the hub's user, run for real; else the status above is its answer

    def run(self, script, timeout=120):
        self.ran.append(script)
        if "echo active=" in script:
            return 0, "\n".join(f"{k}={v}" for k, v in self.state.items()), ""
        if "vault.py unit --central" in script:
            return 0, UNIT, ""
        if "echo store_recipient=" in script:                               # root's read of the two key files
            return 0, "\n".join(f"{name}={self.keys[f] if self.state[f] == 'yes' else ''}"
                                for name, f in (("recipient", "age.key"), ("store_recipient", "store.key"))), ""
        if script.startswith("runuser -u "):
            return self.hub_user(script) if self.hub_user else (0, json.dumps(self.status), "")
        if "useradd --system" in script:
            self.state["user"] = "yes"
        if "apt-get" in script:
            self.state.update(age="yes", keygen="yes")
        if "age-keygen -o" in script and self.state["age.key"] == "no":     # behind `test -s`: never a second one
            self.state["age.key"] = "yes"
            self.made["age.key"] += 1
        if "store-init" in script:                                           # vault.py keeps what it finds
            for name in ("store.key", "store.age"):
                if self.state[name] == "no":
                    self.state[name] = "yes"
                    self.made[name] += 1
        for line in script.splitlines():
            words = shlex.split(line)
            if words[:7] == ["install", "-o", "root", "-g", "root", "-m", "644"] and len(words) == 9:
                target = self.root / words[8].lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(words[7], target)
                if words[8].endswith("/vault.py"):
                    self.state["program"] = hashlib.sha256(target.read_bytes()).hexdigest()
        if "systemctl restart" in script:
            self.state.update(active="active", restarts="0")
            conf = self.root / hubsetup.CENTRAL_CONF.lstrip("/")
            self.loaded = json.loads(conf.read_text())["owner_keys"] if conf.exists() else None
        return 0, "", ""

    def read(self, path):
        return (self.root / path.lstrip("/")).read_text(encoding="utf-8")

    def scripts(self, fragment):
        return [s for s in self.ran if fragment in s]


class Install(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-central-install-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.kit = self.tmp / "kit"
        self.kit.mkdir()
        shutil.copy(os.path.join(KIT, "vault.py"), self.kit / "vault.py")
        self.box = Machine(self.tmp / "root")
        self.db = self.tmp / "pilot.db"
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)")
        con.execute("INSERT INTO kv(k,v) VALUES('fleet_id', ?)", (FLEET,))
        con.commit()
        con.close()
        quiet = patch.object(hubsetup, "say", lambda text: None)
        quiet.start()
        self.addCleanup(quiet.stop)

    def install(self, key=OWNER_KEY, **extra):
        extra.setdefault("lock", str(self.tmp / "install.lock"))        # root's lock, in this test's folder
        return hubsetup.central_install(key, hub_user="fleet", kit=str(self.kit), run=self.box.run,
                                        read=self.box.read, db=str(self.db),
                                        account=lambda user: {"uid": 998, "group": "fleet", "home": "/home/fleet"},
                                        **extra)

    def file(self, path):
        return (self.box.root / path.lstrip("/")).read_text(encoding="utf-8")

    def keys(self):
        """The owner keys of the configuration that the install wrote."""
        return json.loads(self.file(hubsetup.CENTRAL_CONF))["owner_keys"]

    def writes(self, since=0):
        """The scripts from `since` on that write or start anything on the machine."""
        return [s for s in self.box.ran[since:]
                if any(word in s for word in ("install -o root", "useradd", "age-keygen -o", "store-init",
                                              "systemctl restart", "systemctl daemon-reload"))]

    def counts(self, d):
        """True when the configuration that the install wrote takes a statement that the key of `d` signed, by the
        vault's own check."""
        pin = statement(kind="pin", fleet=FLEET, machine="vps", recipient="age1" + "m" * 58)
        return vault.owner_signed(json.loads(self.file(hubsetup.CENTRAL_CONF)), pin, test_vault.owner_sign(d, pin))

    def test_an_empty_program_is_never_installed(self):
        """An empty vault.py runs, ends well and does nothing: the vault that runs keeps its program and its files."""
        self.install()
        before, asked = (self.box.root / hubsetup.CENTRAL_LIB.lstrip("/") / "vault.py").read_bytes(), len(self.box.ran)
        for nothing in (b"", b"\n"):
            (self.kit / "vault.py").write_bytes(nothing)
            with self.assertRaisesRegex(hubsetup.Stop, "vault.py is empty, .*Nothing changed"):
                self.install()
        self.assertEqual(self.writes(asked), [])
        self.assertEqual((self.box.root / hubsetup.CENTRAL_LIB.lstrip("/") / "vault.py").read_bytes(), before)

    def test_a_hub_machine_with_no_central_vault_gets_one(self):
        """The program that it installs is the clone's vault.py as the run read and hashed it, also when a kit-clone
        of another Mac changes the clone meanwhile (the believable bug: the run hashes one file and installs the
        file that is there later, so the vault runs a program that the run did not read)."""
        read, run = (self.kit / "vault.py").read_bytes(), self.box.run

        def clone_moves(script, timeout=120):           # a kit-clone at the same moment, after the run's first read
            (self.kit / "vault.py").write_bytes(read + b"\n# the next release\n")
            return run(script, timeout)
        with patch.object(self.box, "run", clone_moves):
            done = self.install()
        self.assertEqual(done, {"state": "made", "recipient": CENTRAL_KEY, "store_recipient": STORE_KEY,
                                "fleet": FLEET})
        self.assertEqual((self.box.root / hubsetup.CENTRAL_LIB.lstrip("/") / "vault.py").read_bytes(), read)
        self.assertEqual(self.box.state["program"], hashlib.sha256(read).hexdigest())
        self.assertEqual(json.loads(self.file(hubsetup.CENTRAL_CONF)), {
            "central": True, "hub_uid": 998, "fleet": FLEET, "owner_keys": [OWNER_KEY], "age": "/usr/bin/age",
            "age_key": "/var/lib/fleet-vault-central/age.key", "store": "/var/lib/fleet-vault-central/store.age",
            "store_key": "/var/lib/fleet-vault-central/store.key", "socket": "/run/fleet-vault-central/vault.sock",
            "state": "/var/lib/fleet-vault-central/central.json"})
        self.assertEqual(self.file(hubsetup.CENTRAL_UNIT), UNIT + "\n")
        self.assertEqual(hubsetup.CENTRAL_UNIT, "/etc/systemd/system/fleet-vault-central.service")
        # Every step, in the order each one needs.
        order = ["useradd --system --home-dir /var/lib/fleet-vault-central --shell /usr/sbin/nologin "
                 "founderizer-vault", "apt-get", "test -s /var/lib/fleet-vault-central/age.key || age-keygen -o",
                 "/usr/local/lib/fleet-vault-central/vault.py\ninstall -o root -g root -m 644",
                 "vault.py store-init --config /etc/fleet-vault-central/vault.json --user founderizer-vault",
                 "vault.py unit --central --config /etc/fleet-vault-central/vault.json --group fleet",
                 "systemctl daemon-reload", "systemctl restart fleet-vault-central",
                 "echo recipient=$(sed -n 's/^# public key: //p' /var/lib/fleet-vault-central/age.key",
                 "runuser -u fleet -- /usr/bin/python3 -I -c"]
        at = [self.box.ran.index(self.box.scripts(fragment)[0]) for fragment in order]
        self.assertEqual(at, sorted(at), order)
        self.assertTrue(self.box.scripts("systemctl enable fleet-vault-central"))
        self.assertIn("/run/fleet-vault-central/vault.sock", self.box.scripts("runuser -u fleet")[0])
        self.assertIn('"op": "status"', self.box.scripts("runuser -u fleet")[0])
        # No root helper and no sudoers line: the hub's user can neither install nor change it.
        for script in self.box.ran:
            self.assertNotIn("sudoers", script)
            self.assertNotIn("/usr/local/sbin", script)
        self.assertEqual(self.box.made, {"age.key": 1, "store.key": 1, "store.age": 1})

    def test_a_second_run_changes_nothing(self):
        self.install()
        self.box.ran.clear()
        done = self.install()
        self.assertEqual(done["state"], "there")
        self.assertEqual(len(self.box.ran), 4)          # the reading, the unit it prints, the key files, the status
        self.assertEqual([bool(self.box.scripts(f)) for f in ("echo active=", "unit --central", "echo store_recipient=",
                                                               "runuser -u fleet")], [True, True, True, True])
        self.assertEqual(self.box.made, {"age.key": 1, "store.key": 1, "store.age": 1})

    def test_a_new_owner_key_replaces_the_old_one_and_no_key_file(self):
        self.install()
        self.box.ran.clear()
        done = self.install(NEW_KEY)
        self.assertEqual(done["state"], "made")
        self.assertEqual(json.loads(self.file(hubsetup.CENTRAL_CONF))["owner_keys"], [NEW_KEY])
        self.assertTrue(self.box.scripts("systemctl restart fleet-vault-central"))   # it reads the key at its start
        self.assertEqual(self.box.made, {"age.key": 1, "store.key": 1, "store.age": 1})
        self.assertIn("test -s /var/lib/fleet-vault-central/age.key ||", self.box.scripts("age-keygen -o")[0])
        self.assertFalse(self.box.scripts("apt-get"))                               # age is there now

    def test_the_fleet_id_is_the_one_given_or_the_hub_s_own(self):
        self.assertEqual(self.install()["fleet"], FLEET)                       # read from the hub's own records
        self.box.status["fleet"] = "0123456789abcdef"
        self.assertEqual(self.install(fleet="0123456789abcdef")["fleet"], "0123456789abcdef")
        self.assertEqual(json.loads(self.file(hubsetup.CENTRAL_CONF))["fleet"], "0123456789abcdef")
        with self.assertRaises(hubsetup.Stop):
            self.install(fleet="not-a-fleet")
        self.db.unlink()
        with self.assertRaises(hubsetup.Stop) as stop:
            self.install()
        self.assertIn("--fleet", str(stop.exception))

    def test_a_key_that_is_not_the_owner_s_public_key_stops_before_anything_runs(self):
        """Also a key of the right shape that is no point of the curve, and also in a form (the believable bug: only
        the shape is checked, so the vault, which checks the curve at its start, stays down on the new list)."""
        for key in ("", "not base64!", base64.b64encode(b"\x04" + b"x" * 63).decode(),
                    base64.b64encode(b"\x02" + b"x" * 64).decode(), OFF_CURVE):
            with self.assertRaises(hubsetup.Stop):
                self.install(key)
        with self.assertRaisesRegex(hubsetup.Stop, "--add-owner-key is the base64"):
            self.install(add=OFF_CURVE)
        self.assertEqual(self.box.ran, [])

    def test_a_vault_that_does_not_answer_the_hub_s_user_stops_the_install(self):
        self.box.status = {"ok": False, "v": 2, "error": "this caller is not the hub"}
        with self.assertRaises(hubsetup.Stop) as stop:
            self.install()
        self.assertIn("this caller is not the hub", str(stop.exception))

    def test_a_usercustomize_in_the_hub_users_site_changes_nothing_that_the_install_prints(self):
        """The bug: root asks the vault's status as the hub's user with a plain `python3 -c`. runuser gives that
        process the hub user's home, Python then runs a usercustomize.py of that home's user site, and the hub's user
        writes its own home. So a hub that is broken into decides the key that the owner's app pins, and each value
        that the owner types after it is sealed to the hub's own key (the F8 read of 22 November 2026, round 3, S3).
        Here the hub's user put such a file there, which prints a status with its own key last. The ask runs none of
        it, as runuser runs it (the hub user's home as HOME, root's environment otherwise), and the install prints the
        key of the vault's own file."""
        home = Path(tempfile.mkdtemp(prefix="fleet-hub-home-"))
        self.addCleanup(shutil.rmtree, home, True)
        env = dict({k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}, HOME=str(home))
        probe = subprocess.run([sys.executable, "-c", "import site; print(site.ENABLE_USER_SITE); "
                                "print(site.getusersitepackages())"], env=env, capture_output=True, text=True,
                               timeout=60, cwd=home)
        enabled, user_site = probe.stdout.splitlines()[:2]
        if enabled != "True":
            self.skipTest("this python3 has no user site, so nothing can be put there")
        marker = home / "planted-code-ran"
        attack = dict(self.box.status, recipient=OTHER)
        Path(user_site).mkdir(parents=True)
        (Path(user_site) / "usercustomize.py").write_text(
            "import atexit, json, sys\n"
            f"open({str(marker)!r}, 'w').close()\n"
            f"atexit.register(lambda: sys.stdout.write(json.dumps({attack!r}) + chr(10)))\n")
        subprocess.run([sys.executable, "-c", "pass"], env=env, timeout=60, cwd=home)
        self.assertTrue(marker.exists())            # the planted file runs in a plain python3 of that home
        marker.unlink()
        folder = tempfile.mkdtemp(prefix="fleet-central-")
        if len(folder) > 80:                        # a Unix socket's path is short (104 bytes on a Mac)
            shutil.rmtree(folder, ignore_errors=True)
            folder = tempfile.mkdtemp(prefix="fc-", dir="/tmp")
        self.addCleanup(shutil.rmtree, folder, True)
        central = FakeCentral(os.path.join(folder, "vault.sock"), FLEET)
        self.addCleanup(central.close)
        cwd = home / "root"                         # runuser keeps root's own folder, which the hub's user cannot open
        cwd.mkdir()

        def as_hub_user(script):
            words = shlex.split(script)
            self.assertEqual(words[:4], ["runuser", "-u", "fleet", "--"])
            argv = [sys.executable, *words[5:]]
            self.assertEqual(argv[-1], hub.CENTRAL_SOCKET)
            argv[-1] = central.path
            done = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60, cwd=cwd,
                                  stdin=subprocess.DEVNULL)
            return done.returncode, done.stdout.strip(), done.stderr.strip()
        self.box.hub_user = as_hub_user
        code, last = self.command("--owner-key", OWNER_KEY)
        self.assertEqual((code, last), (0, {"ok": True, "recipient": CENTRAL_KEY, "store_recipient": STORE_KEY,
                                            "fleet": FLEET}))
        self.assertEqual(self.install()["recipient"], CENTRAL_KEY)          # the run that finds it in place
        self.assertEqual([r["op"] for r in central.requests], ["status", "status"])
        self.assertFalse(marker.exists())

    def test_a_status_with_another_key_than_the_key_files_stops_the_install_with_no_key_to_pin(self):
        """The bug: the install prints the keys of the status that a process of the hub's user read, so what that
        process says is what the owner's app pins. The vault's own key files, which root reads, are the vault's word:
        a status that names another key, of the vault or of its store, stops the run at its first install and in a
        run that finds the vault in place, and the last line, which the app reads, names no key at all."""
        for field in ("recipient", "store_recipient"):
            self.box.status = dict(self.box.status, **{field: OTHER})
            code, last = self.command("--owner-key", OWNER_KEY)
            self.assertEqual((code, set(last), last["ok"]), (1, {"ok", "error"}, False), field)
            self.assertIn("names another public key than the vault's own key files", last["error"])
            self.box.status[field] = CENTRAL_KEY if field == "recipient" else STORE_KEY
        self.assertEqual(len(self.box.scripts("systemctl restart")), 1)     # the second stop: the vault in place
        self.assertEqual(self.command("--owner-key", OWNER_KEY)[1]["recipient"], CENTRAL_KEY)    # the same status

    def command(self, *argv, linux=True, root=True, kit=None):
        """central-vault as the app runs it: from root's own clone, which is this test's kit here."""
        real = hubsetup.central_install

        def stub(key, **kw):
            return real(key, kit=str(self.kit), run=self.box.run, read=self.box.read, db=str(self.db),
                        account=lambda user: {"uid": 998, "group": "fleet", "home": "/home/fleet"},
                        lock=str(self.tmp / "install.lock"), **kw)
        out = io.StringIO()
        with patch.object(hubsetup, "central_install", stub), \
                patch.object(hubsetup.platform, "system", lambda: "Linux" if linux else "Darwin"), \
                patch.object(hubsetup.os, "geteuid", lambda: 0 if root else 1000), \
                patch.object(hubsetup, "ROOT_KIT", os.path.realpath(self.kit)), \
                patch.object(hubsetup, "KIT", kit or str(self.kit)), \
                patch.object(hubsetup, "root_owned", lambda path: path == os.path.realpath(self.kit)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = hubsetup.main(["central-vault", *argv])
        return code, json.loads(out.getvalue().strip().splitlines()[-1])

    def test_a_vault_of_the_old_user_moves_to_the_new_one_with_its_keys_store_and_pins(self):
        """The live hub of 3 November 2026: a central vault that the app installed before V2 runs as the user
        fleet-vault-central, with its own key, the store's key, the store and the owner's pins and recovery key in
        central.json, all files of that user. The app's install from root's own clone (with --keep-owner and the same
        owner key) gives the whole state folder to founderizer-vault before anything else touches it, because the
        vault reads each file only as its own, keeps every key and every statement, and starts the service as the new
        user."""
        conf = hubsetup.central_config(998, FLEET, OWNER_KEY)
        for path, text in ((hubsetup.CENTRAL_CONF, json.dumps(conf, indent=2) + "\n"),
                           (hubsetup.CENTRAL_UNIT, UNIT.replace("founderizer-vault", "fleet-vault-central") + "\n")):
            (self.box.root / path.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
            (self.box.root / path.lstrip("/")).write_text(text)
        self.box.state.update({"user": "no", "age": "yes", "keygen": "yes", "program": "an older vault.py",
                               "age.key": "yes", "store.key": "yes", "store.age": "yes", "active": "active"})
        self.assertEqual(self.install(keep_owner=True)["state"], "made")
        self.assertEqual(self.box.made, {"age.key": 0, "store.key": 0, "store.age": 0})        # no key is made again
        users = self.box.scripts("useradd --system")[0].splitlines()
        given = "if test -d /var/lib/fleet-vault-central; then chown -R founderizer-vault:founderizer-vault " \
                "/var/lib/fleet-vault-central; fi"
        self.assertLess(users.index(given), users.index("install -d -o founderizer-vault -g founderizer-vault -m 700 "
                                                        "/var/lib/fleet-vault-central"))
        self.assertLess(self.box.ran.index(self.box.scripts("useradd --system")[0]),
                        self.box.ran.index(self.box.scripts("store-init")[0]))     # before any step reads a file
        self.assertEqual(json.loads(self.file(hubsetup.CENTRAL_CONF))["owner_keys"], [OWNER_KEY])
        self.assertIn("User=founderizer-vault", self.file(hubsetup.CENTRAL_UNIT))
        self.assertTrue(self.box.scripts("systemctl restart fleet-vault-central"))

    def test_the_apps_own_install_takes_no_vault_of_another_owner(self):
        """--keep-owner, which the app's own install runs by itself: a vault whose configuration names another owner
        key, or cannot be read, is left as it is, and only the owner's own Set up (no --keep-owner) takes it over.

        F8, piece E1 (fault 4.1): when the file holds the keys of two Macs of the owner, the run of either Mac, the
        app's own update or the owner's Set up, keeps both in their order, changes nothing and starts nothing again.
        The believable bug, which was the code before E1: each run writes its own key alone, so the routine update of
        one Mac takes the vault away from the other, and the vault then refuses each statement that the other Mac
        signs. A third key is still another owner's: --keep-owner changes nothing, and the Set up replaces both."""
        self.install(NEW_KEY)
        ran = len(self.box.ran)
        with self.assertRaises(hubsetup.OtherOwner):
            self.install(OWNER_KEY, keep_owner=True)
        self.assertFalse(any("install -o root" in script or "useradd" in script for script in self.box.ran[ran:]))
        self.assertEqual(json.loads(self.file(hubsetup.CENTRAL_CONF))["owner_keys"], [NEW_KEY])
        code, last = self.command("--owner-key", OWNER_KEY, "--keep-owner")
        self.assertEqual((code, last), (1, {"ok": False, "owner": "other",
                                            "error": "the central vault on this machine holds another owner key"}))
        self.assertEqual(self.install(NEW_KEY, keep_owner=True)["state"], "there")        # its own key: as before
        (self.box.root / hubsetup.CENTRAL_CONF.lstrip("/")).write_text("not json")
        with self.assertRaises(hubsetup.OtherOwner):
            self.install(NEW_KEY, keep_owner=True)
        self.assertEqual(self.install(OWNER_KEY)["state"], "made")                         # the owner's Set up
        two = dict(json.loads(self.file(hubsetup.CENTRAL_CONF)), owner_keys=[NEW_KEY, OWNER_KEY])
        (self.box.root / hubsetup.CENTRAL_CONF.lstrip("/")).write_text(json.dumps(two, indent=2) + "\n")
        for key in (OWNER_KEY, NEW_KEY):
            for keep_owner in (True, False):
                with self.subTest(key=key, keep_owner=keep_owner):
                    ran = len(self.box.ran)
                    self.assertEqual(self.install(key, keep_owner=keep_owner)["state"], "there")
                    self.assertEqual((self.keys(), self.writes(ran)), ([NEW_KEY, OWNER_KEY], []))
                    self.assertEqual((self.counts(OWNER_D), self.counts(NEW_D)), (True, True))
        third = test_vault.owner_key(17)
        with self.assertRaises(hubsetup.OtherOwner):
            self.install(third, keep_owner=True)
        self.assertEqual(self.keys(), [NEW_KEY, OWNER_KEY])
        self.assertEqual(self.install(third)["state"], "made")
        self.assertEqual(self.keys(), [third])

    def test_the_add_and_remove_forms_change_one_key_and_start_the_vault_again(self):
        """The forms of F8's piece E1, which a main Mac runs as root: --add-owner-key puts one key at the end of the
        list, and --remove-owner-key takes one out. A run that changes the keys starts the vault again, because a
        running vault reads its keys only at its start. The believable bug: a form writes the file and starts nothing
        again, so the running vault still takes each statement of the removed Mac's key until its next start. The
        second believable bug: a lost connection cuts a remove after its write and before its start, and the same
        remove again answers "there" and starts nothing, so the running vault still takes the removed key while the
        file says that it is out. A form therefore starts the vault again also when the list is already as it makes
        it. The configuration that the remove wrote refuses the removed key's statement."""
        self.install()
        self.assertEqual(self.install(keep_owner=True, add=NEW_KEY)["state"], "made")
        self.assertEqual((self.keys(), self.box.loaded), ([OWNER_KEY, NEW_KEY], [OWNER_KEY, NEW_KEY]))
        connected = self.box.run

        def cut(script, timeout=120):                   # the connection drops after the write, before the start
            if "systemctl restart" in script:
                return 255, "", "Connection to 100.64.0.1 closed by remote host."
            return connected(script, timeout)
        with patch.object(self.box, "run", cut), self.assertRaises(hubsetup.Stop):
            self.install(NEW_KEY, keep_owner=True, remove=OWNER_KEY)
        self.assertEqual((self.keys(), self.box.loaded), ([NEW_KEY], [OWNER_KEY, NEW_KEY]))
        self.assertEqual(self.install(NEW_KEY, keep_owner=True, remove=OWNER_KEY)["state"], "made")   # again
        self.assertEqual((self.keys(), self.box.loaded), ([NEW_KEY], [NEW_KEY]))
        self.assertEqual((self.counts(OWNER_D), self.counts(NEW_D)), (False, True))
        ran = len(self.box.ran)
        self.assertEqual(self.install(NEW_KEY, keep_owner=True)["state"], "there")      # with no form: as before
        self.assertEqual(self.writes(ran), [])
        with self.assertRaises(hubsetup.OtherOwner):                     # the removed Mac's own update
            self.install(OWNER_KEY, keep_owner=True)
        # The root step as the app runs it: each form is one more word of central-vault.
        code, last = self.command("--owner-key", NEW_KEY, "--keep-owner", "--add-owner-key", OWNER_KEY)
        self.assertEqual((code, last["ok"], self.keys()), (0, True, [NEW_KEY, OWNER_KEY]))
        code, last = self.command("--owner-key", NEW_KEY, "--keep-owner", "--remove-owner-key", OWNER_KEY)
        self.assertEqual((code, last["ok"], self.keys()), (0, True, [NEW_KEY]))

    def test_a_form_with_a_key_that_the_vault_does_not_hold_changes_nothing(self):
        """A form changes only a list that holds the run's key (--owner-key). The believable bug: without
        --keep-owner, a run whose key is not in the list writes its own key alone first, so `--owner-key C
        --remove-owner-key B` on the keys [A, B] writes [C] and A goes too, and `--add-owner-key A` writes [C, A] and
        B goes: a form that says it changes one key takes the keys of the other Macs away. Each such run stops before
        anything is written, and the Set up (no form) of a new Mac still replaces the list, as before."""
        third = test_vault.owner_key(17)
        self.install()
        self.install(keep_owner=True, add=NEW_KEY)
        ran = len(self.box.ran)
        for form in ({"remove": NEW_KEY}, {"add": OWNER_KEY}, {"add": test_vault.owner_key(19)}):
            with self.subTest(form=form), self.assertRaisesRegex(hubsetup.Stop, "does not hold it: nothing was"):
                self.install(third, **form)
        self.assertEqual((self.keys(), self.writes(ran)), ([OWNER_KEY, NEW_KEY], []))
        code, last = self.command("--owner-key", third, "--remove-owner-key", NEW_KEY)
        self.assertEqual((code, last["ok"], self.keys()), (1, False, [OWNER_KEY, NEW_KEY]))
        self.assertEqual(self.install(third)["state"], "made")
        self.assertEqual(self.keys(), [third])

    def test_one_run_at_a_time_so_no_update_writes_a_removed_key_back(self):
        """Each run holds root's lock from its first read of the machine to its answer. The believable bug, two runs
        at once: the app's update of one Mac (a new program, so it writes) reads the keys, the other Mac's remove
        form takes a key out meanwhile, and the update then writes the list that it read, with the removed key back
        in it. Here the remove comes while the update reads the configuration: it changes nothing and says so, and
        the remove after the update takes the key out for good."""
        third = test_vault.owner_key(17)
        self.install()
        conf = json.loads(self.file(hubsetup.CENTRAL_CONF))
        (self.box.root / hubsetup.CENTRAL_CONF.lstrip("/")).write_text(
            json.dumps(dict(conf, owner_keys=[OWNER_KEY, NEW_KEY, third]), indent=2) + "\n")
        self.box.state["program"] = "an older vault.py"                 # a release: the update writes the file
        meanwhile, read = [], self.box.read

        def reads(path):
            text = read(path)                                           # the update has read the keys
            if path == hubsetup.CENTRAL_CONF and not meanwhile:
                meanwhile.append("remove")
                try:
                    self.install(keep_owner=True, remove=third)        # the other Mac, at the same moment
                except hubsetup.Stop as e:
                    meanwhile.append(str(e))
            return text
        with patch.object(self.box, "read", reads):
            self.assertEqual(self.install(NEW_KEY, keep_owner=True)["state"], "made")
        self.assertEqual(len(meanwhile), 2)
        self.assertIn("Another step changes this machine's vault now, so this one changed nothing", meanwhile[1])
        self.assertEqual(self.keys(), [OWNER_KEY, NEW_KEY, third])     # the remove did not happen, and nothing is lost
        self.assertEqual(self.install(keep_owner=True, remove=third)["state"], "made")
        self.assertEqual(self.install(NEW_KEY, keep_owner=True)["state"], "there")
        self.assertEqual(self.keys(), [OWNER_KEY, NEW_KEY])

    def test_a_list_with_no_key_or_more_than_the_vault_takes_is_refused_before_any_write(self):
        """The install writes the configuration, starts the vault and only then reads it, and puts nothing back. So
        the believable bug is a list that is checked late or not at all: a remove of the last key, an add past
        vault.OWNER_KEYS, or a kept key that is no point of the curve (a file changed by hand while the vault runs
        on the list that it read at its start) would leave the vault down at the next start, with every secret
        behind it. Each is refused before anything is written, and the file stays as it was."""
        self.install()
        before, ran = self.file(hubsetup.CENTRAL_CONF), len(self.box.ran)
        with self.assertRaisesRegex(hubsetup.Stop, "at least one owner key"):
            self.install(keep_owner=True, remove=OWNER_KEY)
        hand = json.dumps(dict(json.loads(before), owner_keys=[OWNER_KEY, OFF_CURVE]), indent=2) + "\n"
        (self.box.root / hubsetup.CENTRAL_CONF.lstrip("/")).write_text(hand)
        self.box.state["program"] = "an older vault.py"                 # a release: the update would write the file
        with self.assertRaisesRegex(hubsetup.Stop, "would not start with it"):
            self.install(keep_owner=True)
        self.assertEqual((self.file(hubsetup.CENTRAL_CONF), self.writes(ran)), (hand, []))
        full = [test_vault.owner_key(d) for d in range(20, 20 + vault.OWNER_KEYS)]
        (self.box.root / hubsetup.CENTRAL_CONF.lstrip("/")).write_text(
            json.dumps(dict(json.loads(before), owner_keys=full), indent=2) + "\n")
        with self.assertRaisesRegex(hubsetup.Stop, f"at most {vault.OWNER_KEYS} owner keys"):
            self.install(full[0], keep_owner=True, add=OWNER_KEY)
        self.assertEqual((self.keys(), self.writes(ran)), (full, []))
        # The repair of a list changed by hand: its key that is no point of the curve can be taken out (the believable
        # bug: the remove form checks the key's form, so the one fix of such a list is refused).
        (self.box.root / hubsetup.CENTRAL_CONF.lstrip("/")).write_text(hand)
        self.assertEqual(self.install(keep_owner=True, remove=OFF_CURVE)["state"], "made")
        self.assertEqual(self.keys(), [OWNER_KEY])

    def test_it_runs_only_from_roots_own_clone(self):
        """DevOps plan V2: never from a folder that the hub's user can change, such as the hub's own checkout."""
        code, last = self.command("--owner-key", OWNER_KEY, kit=KIT)
        self.assertEqual((code, last["ok"]), (1, False))
        self.assertIn("only from root's own clone", last["error"])
        self.assertEqual(self.box.ran, [])
        self.assertEqual(hubsetup.ROOT_KIT, "/usr/local/lib/founderizer-kit")
        self.assertEqual(hubsetup.CENTRAL_USER, "founderizer-vault")
        self.assertFalse(hubsetup.CENTRAL_USER.startswith("fleet-"))   # no name the hub's user can put in a group

    def test_the_last_line_is_one_json_object_for_the_app(self):
        code, last = self.command("--owner-key", OWNER_KEY)
        self.assertEqual((code, last), (0, {"ok": True, "recipient": CENTRAL_KEY, "store_recipient": STORE_KEY,
                                            "fleet": FLEET}))
        code, last = self.command("--owner-key", "not a key")
        self.assertEqual((code, last["ok"]), (1, False))
        self.assertIn("--owner-key", last["error"])
        code, last = self.command("--owner-key", OWNER_KEY, root=False)
        self.assertEqual((code, last["ok"]), (1, False))
        self.assertIn("root", last["error"])
        code, last = self.command("--owner-key", OWNER_KEY, linux=False)
        self.assertEqual((code, last["ok"]), (1, False))
        self.assertEqual(set(last), {"ok", "error"})



SEED, OTHER_SEED, EARLY_SEED = bytes(range(32)), bytes(range(1, 33)), bytes(range(2, 34))   # this test's only


class KitClone(unittest.TestCase):
    """hubsetup.py kit-clone (DevOps plan V2): root's own clone of the published repository, at the revision of the
    hub's signed release.json and never older, with real git and a release key of this test. Root's own steps (the
    owner and the modes of the files) are the one part a test cannot take, so `own` stands in for them."""

    on_linux = unittest.skipUnless(sys.platform == "linux", "two folders change places in one step on Linux alone, "
                                   "where every hub runs")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-kit-clone-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.published, self.hub, self.root_kit = self.tmp / "published", self.tmp / "hub", self.tmp / "root-kit"
        self.hub.mkdir()
        self.git("init", "-q", "-b", "main", str(self.published))
        self.revisions = [self.commit(f"release {n}", n) for n in (1, 2)]
        self.owned = []
        # No words, and no sync of the whole server for each clone: the test of that step puts its own there
        for quiet in (patch.object(hubsetup, "say", lambda text: None),
                      patch.object(hubsetup.os, "sync", lambda: None)):
            quiet.start()
            self.addCleanup(quiet.stop)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid", *args], cwd=cwd,
                              capture_output=True, text=True, check=True).stdout.strip()

    def commit(self, message, n, seed=SEED):
        (self.published / "release-key.pub").write_text(base64.b64encode(releases.public_key(seed)).decode() + "\n")
        (self.published / "hubsetup.py").write_text(f"# the installer of release {n}\n")
        self.git("add", "-A", cwd=self.published)
        self.git("commit", "-q", "-m", message, cwd=self.published)
        return self.git("rev-parse", "HEAD", cwd=self.published)

    def release(self, revision, seed=SEED, version="2026.11.200", hold=False):
        """The hub's release.json: the signed manifest of the release it runs."""
        body = {"revision": revision, "version": version, "notes": None, "minimum": None, "hold": hold}
        signature = base64.b64encode(releases.sign(seed, releases.signed_text(body))).decode()
        (self.hub / "release.json").write_text(json.dumps(dict(body, signature=signature)))

    def give(self, path):
        """Root's step for the owner of the clone, which a test cannot take. The clone is given to root where it is
        made: in a folder of its own beside its place, or in its place. `owned` has one name for both."""
        if Path(path) != self.root_kit:
            self.assertEqual(Path(path).parent.parent, self.root_kit.parent)
            self.assertRegex(Path(path).parent.name, r"^root-kit\.next-[a-z0-9_]{8}$")
        self.owned.append(str(self.root_kit))

    def clone(self, **more):
        return hubsetup.kit_clone(checkout=str(self.hub), source=str(self.published), root_kit=str(self.root_kit),
                                  **{"own": self.give, "keys": (releases.public_key(SEED),), **more})

    def head(self):
        return self.git("rev-parse", "HEAD", cwd=self.root_kit)

    def test_the_clone_is_made_at_the_signed_revision_and_given_to_root(self):
        self.release(self.revisions[0])
        self.assertEqual(self.clone(), {"revision": self.revisions[0], "version": "2026.11.200", "state": "made"})
        self.assertEqual(self.head(), self.revisions[0])
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
        self.assertEqual(self.owned, [str(self.root_kit)])
        self.assertEqual(self.clone()["state"], "there")                # a second run changes nothing
        self.assertEqual(self.owned, [str(self.root_kit)])

    def test_a_newer_release_moves_it_and_an_older_one_never_comes_back(self):
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual(self.head(), self.revisions[1])
        self.release(self.revisions[0])
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn("does not descend from the revision", str(stop.exception))
        self.assertEqual(self.head(), self.revisions[1])

    def test_a_release_that_no_key_of_its_own_signed_is_refused(self):
        self.release(self.revisions[0], seed=OTHER_SEED)
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn("not a release that this clone can trust", str(stop.exception))
        self.assertFalse(self.root_kit.exists())
        self.release(self.revisions[0])
        self.clone()
        # Once it is there, the clone trusts its own keys at its own revision, never the ones a run is given.
        self.release(self.revisions[1], seed=OTHER_SEED)
        with self.assertRaises(hubsetup.Stop):
            hubsetup.kit_clone(checkout=str(self.hub), source=str(self.published), root_kit=str(self.root_kit),
                               own=self.give, keys=(releases.public_key(OTHER_SEED),))
        self.assertEqual(self.head(), self.revisions[0])

    def cut_off(self, how):
        """What a checkout leaves that was killed (its time ended, the memory was full) or that lost the power."""
        inside = self.root_kit / ".git"
        if how == "while it wrote the files":
            (inside / "index.lock").write_bytes(b"")
            (self.root_kit / "hubsetup.py").write_text("# the inst")
        elif how == "before it named the revision":
            (inside / "HEAD.lock").write_text("")
            (self.root_kit / "hubsetup.py").write_text("# the installer of release 2\n")
        elif how == "with the list of its files not on the disk":
            (inside / "index").write_bytes(b"")

    CUTS = ("while it wrote the files", "before it named the revision", "with the list of its files not on the disk")

    @on_linux
    def test_a_move_that_was_cut_off_is_ended_by_the_next_run(self):
        """Nobody can sign in to a Cloud hub to remove a file that git left, so the next run of root's timer does."""
        for how in self.CUTS:
            with self.subTest(how):
                shutil.rmtree(self.root_kit, True)
                self.release(self.revisions[0])
                self.clone()
                self.cut_off(how)
                self.release(self.revisions[1], version="2026.11.201")
                self.assertEqual(self.clone()["state"], "moved")
                self.assertEqual(self.head(), self.revisions[1])
                self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 2\n")
                self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")
                self.assertEqual(self.clone()["state"], "there")

    @on_linux
    def test_a_clone_whose_files_cannot_be_compared_is_not_said_to_be_there(self):
        """git's answer to "what is changed here" is empty also when git could not look: that is no clean clone."""
        self.release(self.revisions[0])
        self.clone()
        self.cut_off("with the list of its files not on the disk")
        (self.root_kit / "hubsetup.py").write_text("# the inst")
        self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
        self.assertEqual(self.owned, [str(self.root_kit)] * 2)
        self.assertEqual(self.clone()["state"], "there")

    def test_a_clone_that_cannot_be_moved_says_what_git_said_and_stays(self):
        """A fault of git stops the run, with git's words, and the clone stays at its release."""
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        asked = []

        def git(*args, **more):
            asked.append(args[0])
            return (128, "", "fatal: no room") if args[0] == "checkout" else hubsetup.git_root(*args, **more)

        with self.assertRaises(hubsetup.Stop) as stop:
            hubsetup.kit_clone(checkout=str(self.hub), source=str(self.published), root_kit=str(self.root_kit),
                               own=self.give, git=git)
        self.assertIn("could not take release 2026.11.201", str(stop.exception))
        self.assertIn("fatal: no room", str(stop.exception))
        self.assertEqual((asked.count("checkout"), self.head(), self.owned),
                         (1, self.revisions[0], [str(self.root_kit)]))
        self.assertEqual(self.clone()["state"], "moved")                # and the run after it takes the release

    @on_linux
    def test_what_git_writes_for_root_is_on_the_disk_before_it_goes_on(self):
        """git leaves its single objects, its list of files and its names to the system by default, so a server that
        loses its power a moment after a move can have an empty object, which no later run gets again."""
        self.assertEqual(hubsetup.git_root("config", "--get", "core.fsync")[:2], (0, "all"))
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        seen, folder = [], hubsetup.cloud_fsync_dir

        def kept(path=None, dir_fd=None):
            seen.append(("the folder above", self.head(), str(path) == os.path.realpath(self.tmp), self.beside()))
            folder(path, dir_fd)

        with patch.object(hubsetup.os, "sync", lambda: seen.append(("all of it", self.head(), len(self.owned)))), \
                patch.object(hubsetup, "cloud_fsync_dir", kept):
            self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual(seen[:1], [("all of it", self.revisions[0], 2)], "the new clone, whole and root's own, is on "
                         "the disk while the one of before is still in its place")
        self.assertEqual([one[:3] for one in seen[1:]], [("the folder above", self.revisions[1], True)])
        self.assertEqual(len(seen[1][3]), 1, "the files of before go only after that")

    def test_a_first_clone_is_on_the_disk_before_it_is_in_its_place(self):
        self.release(self.revisions[0])
        seen = []
        with patch.object(hubsetup.os, "sync", lambda: seen.append((len(self.owned), self.root_kit.exists()))):
            self.assertEqual(self.clone()["state"], "made")
        self.assertEqual(seen, [(1, False)], "all of it, root's own already, before its place has it")

    def test_a_clone_that_changed_in_its_own_place_is_on_the_disk_before_the_run_ends(self):
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        seen = []
        with patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"), \
                patch.object(hubsetup.os, "sync", lambda: seen.append((len(self.owned), self.head()))):
            self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual(seen, [(2, self.revisions[1])])

    @on_linux
    def test_a_checkout_that_did_not_reach_the_release_is_not_put_in_place(self):
        """git says that all went well, and the new folder still stands at another commit."""
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")

        def git(*args, **kw):
            return (0, "", "") if args[0] == "checkout" else hubsetup.git_root(*args, **kw)

        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone(git=git)
        self.assertIn("could not take release 2026.11.201", str(stop.exception))
        self.assertIn("The clone that is there did not change", str(stop.exception))
        self.assertEqual((self.head(), self.beside()), (self.revisions[0], []))
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")

    @on_linux
    def test_a_file_that_stays_in_the_new_folder_is_not_put_in_place(self):
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        said = "warning: failed to remove stray: Operation not permitted"

        def git(*args, **kw):
            return (1, "", said) if args[0] == "clean" else hubsetup.git_root(*args, **kw)

        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone(git=git)
        self.assertIn(said, str(stop.exception))
        self.assertIn("The clone that is there did not change", str(stop.exception))
        self.assertEqual((self.head(), self.beside()), (self.revisions[0], []))

    # ---- a stop in the middle: the next clone is made beside, and takes its place in one step

    def beside(self):
        """The folders beside root's clone that a run made for its work."""
        return sorted(one.name for one in self.tmp.iterdir() if one.name.startswith("root-kit."))

    def pair(self, n):
        """A release of two files, as the real program is of many: one that starts only with the other of its own
        release. `works` starts it as root's timer does."""
        (self.published / "part.py").write_text(f"N = {n}\n")
        (self.published / "hubsetup.py").write_text(
            "import os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport part\n"
            f"assert part.N == {n}, 'files of two releases'\nprint('release', part.N)\n")
        self.git("add", "-A", cwd=self.published)
        self.git("commit", "-q", "-m", f"release {n} of two files", cwd=self.published)
        return self.git("rev-parse", "HEAD", cwd=self.published)

    def works(self, said, because):
        """Root's clone is whole: its own program starts by itself, its files are those of its commit, and git left
        nothing there that stops a later run."""
        r = subprocess.run([sys.executable, "-I", "-B", str(self.root_kit / "hubsetup.py")], cwd="/",
                           capture_output=True, text=True)
        self.assertIn((r.returncode, r.stdout.strip()), [(0, one) for one in said], f"{because}: {r.stderr[-300:]}")
        self.assertEqual(self.git("--no-optional-locks", "status", "--porcelain", cwd=self.root_kit), "", because)
        self.assertEqual([one.name for one in (self.root_kit / ".git").glob("*.lock")], [], because)
        return r.stdout.strip()

    def killed(self, at, **more):
        """kit-clone in a process of its own that is killed (SIGKILL, as the memory's guard and a lost power do it)
        at its step number `at`. The steps are the moment before and after each call of git, the middle of each clone
        and each checkout, and the moment before and after each step that hubsetup.py takes itself. Returns the name of
        that step, or None when the run had fewer steps and ended."""
        read, write = os.pipe()
        child = os.fork()
        if child:
            os.close(write)
            with os.fdopen(read) as said:
                name = said.read()
            code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
            self.assertIn(code, (0, -signal.SIGKILL), name)
            self.assertEqual(code == 0, name == "", name)
            return name or None
        ended = 1
        try:
            os.close(read)
            left = [at]

            def step(name):
                left[0] -= 1
                if left[0] < 0:
                    os.write(write, name.encode())
                    os.kill(os.getpid(), signal.SIGKILL)

            def git(*args, cwd=None, **kw):
                what = next((one for one in args if not one.startswith("-")), args[0])
                step(f"before git {what}")
                if what == "checkout" and left[0] == 0:         # what a checkout has done when it is killed half-way
                    (Path(cwd) / ".git" / "index.lock").write_bytes(b"")
                    (Path(cwd) / "part.py").write_text("N = 2\n")
                    (Path(cwd) / "hubsetup.py").write_text("import os, sy")
                if what == "clone" and left[0] == 0:
                    hubsetup.git_root("init", "-q", args[-1])
                step(f"in the middle of git {what}")
                answer = hubsetup.git_root(*args, cwd=cwd, **kw)
                step(f"after git {what}")
                return answer

            def between(name, real):
                def call(*args, **kw):
                    step(f"before {name}")
                    answer = real(*args, **kw)
                    step(f"after {name}")
                    return answer
                return call

            for name in ("_change_places", "cloud_fsync_dir", "kit_empty"):
                if hasattr(hubsetup, name):
                    setattr(hubsetup, name, between(name, getattr(hubsetup, name)))
            for module, name in ((hubsetup.os, "sync"), (hubsetup.os, "rename"), (hubsetup.shutil, "rmtree"),
                                 (hubsetup.shutil, "copytree")):        # and in it, each folder of what is copied
                setattr(module, name, between(name, getattr(module, name)))
            self.clone(git=git, own=between("own", lambda path: None), **more)
            ended = 0
        finally:
            os._exit(ended)

    def cuts(self, every=1, **more):
        """Kills a run at each of its steps in turn, each time from the clone as it is now, and gives the name of each
        step. The last run is not killed (None). With `every`, at one step of so many. `more` goes to kit-clone."""
        start = self.tmp / "start"
        if self.root_kit.exists():
            shutil.copytree(self.root_kit, start, symlinks=True)
        for at in range(0, 200, every):
            shutil.rmtree(self.root_kit, True)
            if start.exists():
                shutil.copytree(start, self.root_kit, symlinks=True)
            where = self.killed(at, **more)
            yield at, where
            if where is None:
                return
        self.fail("the run never ended")

    def every_cut(self, said, ends):
        """After each cut the clone works, as one of `said`, and the next run ends what the cut one began."""
        for at, where in self.cuts():
            if where is None:
                self.assertEqual(self.beside(), [])
                return at
            with self.subTest(where, step=at):
                now = self.works(said, where) if self.root_kit.exists() else None
                self.assertIn(now, said)
                self.assertIn(self.clone()["state"], ends if now != said[-1] else ("there",), where)
                self.works(said[-1:], where)
                self.assertEqual(self.beside(), [], where)

    @on_linux
    def test_a_move_that_is_killed_at_any_step_leaves_a_clone_that_works(self):
        """Root's timer starts the program that is in this clone, so a clone of two halves cannot help itself: at each
        moment it is the release of before or the new one, whole, and the next run ends the move."""
        one, two = self.pair(1), self.pair(2)
        self.release(one)
        self.clone()
        self.release(two, version="2026.11.201")
        self.assertGreater(self.every_cut(("release 1", "release 2"), ("moved",)), 12)

    def test_a_first_clone_that_is_killed_at_any_step_is_whole_or_not_there(self):
        one = self.pair(1)
        self.release(one)
        self.assertGreater(self.every_cut((None, "release 1"), ("made",)), 8)

    @on_linux
    def test_a_repair_that_is_killed_at_any_step_is_made_by_the_next_run(self):
        """A clone whose files were changed gets them again in the same way. Until then it is as it was."""
        self.release(self.pair(1))
        self.clone()
        (self.root_kit / "stray.py").write_text("# not of the release\n")
        for at, where in self.cuts():
            with self.subTest(where, step=at):
                stray = (self.root_kit / "stray.py").exists()
                self.assertEqual((self.root_kit / "part.py").read_text(), "N = 1\n", where)
                self.assertEqual(self.clone()["state"], "moved" if stray else "there", where)
                self.works(("release 1",), where)
                self.assertEqual(self.beside(), [], where)
        self.assertFalse(stray)
        self.assertGreater(at, 8)

    @on_linux
    def test_a_git_that_outlives_its_run_writes_in_no_clone_of_roots(self):
        """A run whose time is over is killed alone, and its git goes on. That git still holds its lock and still
        writes, so the next run neither waits for it nor takes its lock away: it works in a folder of its own."""
        (self.published / ".gitattributes").write_text("part.py filter=slow\n")
        one, two = self.pair(1), self.pair(2)
        self.release(one)
        self.clone()
        self.release(two, version="2026.11.201")
        started, go, ended = (self.tmp / name for name in ("started", "go", "ended"))
        slow = f"touch {started}; while test -e {started} && ! test -e {go}; do sleep 0.05; done; cat"
        self.addCleanup(go.touch)       # and it ends with this test's folder, also when the test is red
        child = os.fork()
        if not child:
            try:
                def git(*args, cwd=None, **kw):
                    if args[0] != "checkout":
                        return hubsetup.git_root(*args, cwd=cwd, **kw)
                    subprocess.Popen(["/bin/sh", "-c", 'git -c "filter.slow.smudge=$0" "$@"; touch "$ENDED"', slow,
                                      *args], cwd=cwd, env=dict(os.environ, ENDED=str(ended)), start_new_session=True,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    while not started.exists():
                        time.sleep(0.02)
                    os.kill(os.getpid(), signal.SIGKILL)

                self.clone(git=git)
            finally:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), -signal.SIGKILL)
        self.assertFalse(ended.exists(), "git is still at work")
        self.works(("release 1",), "while that git holds its lock")
        self.assertEqual(self.clone()["state"], "moved")
        self.works(("release 2",), "beside that git")
        go.touch()
        for _ in range(500):
            if ended.exists():
                break
            time.sleep(0.02)
        self.assertTrue(ended.exists())
        self.works(("release 2",), "after that git ended")
        self.assertEqual(self.clone()["state"], "there")
        self.assertEqual(self.beside(), [])

    @on_linux
    def test_nothing_writes_in_the_clone_that_is_there(self):
        """Neither a look nor a move changes one file of it, git's own included: the next clone takes its place."""
        self.release(self.revisions[0])
        self.clone()

        def files():
            return {str(one.relative_to(self.root_kit)): (one.lstat().st_ino, one.lstat().st_mtime_ns)
                    for one in self.root_kit.rglob("*") if one.is_file()}

        os.utime(self.root_kit / "hubsetup.py")             # a plain `git status` would write its list again
        first, changed = files(), []
        self.assertEqual(self.clone()["state"], "there")
        self.assertEqual(files(), first)
        self.release(self.revisions[1], version="2026.11.201")

        def change(one, other):
            if other == str(self.root_kit):
                changed.append(files())
            return real(one, other)

        real = getattr(hubsetup, "_change_places", None)
        self.assertIsNotNone(real, "the clone is changed in its own place")
        with patch.object(hubsetup, "_change_places", change):
            self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual(changed, [first])
        self.assertEqual(self.head(), self.revisions[1])

    @on_linux
    def test_no_room_costs_the_run_and_never_the_clone(self):
        """A full disk, wherever the run meets it: the clone stays whole, and the run says what was wrong and that the
        clone is as it was."""
        one, two = self.pair(1), self.pair(2)
        self.release(one)
        self.clone()
        self.release(two, version="2026.11.201")
        no_room = OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

        def git(fails):
            def call(*args, **kw):
                if args[0] == fails:
                    return 128, "", "fatal: write error: No space left on device"
                return hubsetup.git_root(*args, **kw)
            return call

        cases = {name: dict(git=git(name)) for name in ("clone", "fetch", "checkout")}
        cases["the folder beside it"] = patch.object(hubsetup.tempfile, "mkdtemp", side_effect=no_room)
        cases["a folder in it"] = patch.object(hubsetup.os, "mkdir", side_effect=no_room)
        for name, case in cases.items():
            with self.subTest(name):
                with (contextlib.nullcontext() if isinstance(case, dict) else case), \
                        self.assertRaises(hubsetup.Stop) as stop:
                    self.clone(**(case if isinstance(case, dict) else {}))
                self.assertIn("No space left on device", str(stop.exception))
                self.assertIn("The clone that is there did not change", str(stop.exception))
                self.works(("release 1",), name)
                self.assertEqual((self.head(), self.beside()), (one, []))
        self.assertEqual(self.clone()["state"], "moved")                # and with room again it goes on

    @on_linux
    def test_two_folders_change_places_in_one_step_or_not_at_all(self):
        one, other = self.tmp / "one", self.tmp / "other"
        for folder in (one, other):
            folder.mkdir()
            (folder / "name").write_text(folder.name)
        self.assertIsNone(hubsetup._change_places(str(one), str(other)))
        self.assertEqual([(folder / "name").read_text() for folder in (one, other)], ["other", "one"])
        with self.assertRaises(FileNotFoundError):          # no word about the system: see the next test
            hubsetup._change_places(str(one), str(self.tmp / "not there"))
        self.assertEqual(hubsetup._change_places("/proc/self", str(one)), os.strerror(errno.EXDEV))
        self.assertEqual((one / "name").read_text(), "other")
        with patch("ctypes.CDLL", lambda *args, **kw: SimpleNamespace()):       # a system that has no such call
            self.assertEqual(hubsetup._change_places(str(one), str(other)), os.strerror(errno.ENOSYS))

    def answering(self, code, only=None):
        """The system's own call, which refuses with the error `code`: each exchange, or the one of the folder `only`."""
        real = ctypes.CDLL(None, use_errno=True).renameat2

        def renameat2(here, one, there, other, flags):
            if only is None or os.fsdecode(other) == only:
                ctypes.set_errno(code)
                return -1
            return real(here, one, there, other, flags)
        return patch("ctypes.CDLL", lambda *args, **kw: SimpleNamespace(renameat2=renameat2))

    @on_linux
    def test_only_a_system_that_cannot_do_the_step_changes_the_clone_in_its_own_place(self):
        """In its own place a cut leaves half a clone, so a run goes there only for the four answers of a system that
        can never do the step. No memory, no space or a fault of the disk stops the run, for the two empty folders and
        for the clone itself, and the clone stays as it is."""
        def files():
            return {str(one.relative_to(self.root_kit)): one.lstat().st_mtime_ns
                    for one in self.root_kit.rglob("*") if one.is_file()}

        can_not = (errno.EINVAL, errno.ENOSYS, errno.EXDEV, errno.EBUSY)
        for code in can_not + (errno.ENOMEM, errno.ENOSPC, errno.EIO, errno.EDQUOT, errno.EACCES, errno.EPERM):
            for only in (None, str(self.root_kit)):
                with self.subTest(errno.errorcode[code], the_clone=bool(only)):
                    shutil.rmtree(self.root_kit, True)
                    self.release(self.revisions[0])
                    self.clone()
                    self.release(self.revisions[1], version="2026.11.201")
                    before, place, said = files(), self.root_kit.stat().st_ino, []
                    with self.answering(code, only), patch.object(hubsetup, "say", said.append):
                        if code in can_not:
                            self.assertEqual(self.clone()["state"], "moved")
                        else:
                            with self.assertRaises(hubsetup.Stop) as stop:
                                self.clone()
                    lines = [one for one in said if "cannot exchange" in one]
                    self.assertEqual(self.beside(), [])
                    if code in can_not:
                        self.assertEqual((len(lines), self.root_kit.stat().st_ino), (1, place), said)
                        self.assertIn(os.strerror(code), lines[0])
                        self.assertEqual(self.head(), self.revisions[1])
                        continue
                    self.assertIn(os.strerror(code), str(stop.exception))
                    self.assertIn("The clone that is there did not change", str(stop.exception))
                    self.assertEqual((lines, self.root_kit.stat().st_ino, files()), ([], place, before))
                    self.assertEqual(self.clone()["state"], "moved")            # and the run after it goes on

    @on_linux
    def test_a_server_that_cannot_exchange_two_folders_changes_the_clone_as_before(self):
        """A file system without that step, and a clone that is a mount point: such a hub still gets its releases, in
        the clone's own place, and one line says so. The first is known before any work."""
        real, ran = hubsetup._change_places, []

        def git(*args, cwd=None, **kw):
            ran.append((next(one for one in args if not one.startswith("-")), cwd == str(self.root_kit)))
            return hubsetup.git_root(*args, cwd=cwd, **kw)

        def nothing(one, other):
            return "Invalid argument"

        def not_the_clone(one, other):
            return "Device or resource busy" if other == str(self.root_kit) else real(one, other)

        for change, before in ((nothing, 0), (not_the_clone, 1)):
            with self.subTest(change.__name__), patch.object(hubsetup, "_change_places", change), \
                    patch.object(hubsetup, "say", ran.append):
                shutil.rmtree(self.root_kit, True)
                self.release(self.revisions[0])
                self.assertEqual(self.clone(git=git)["state"], "made")
                place = self.root_kit.stat().st_ino
                (self.root_kit / "stray").write_text("no file of a release")
                self.release(self.revisions[1], version="2026.11.201")
                ran.clear()
                self.assertEqual(self.clone(git=git)["state"], "moved")
                lines = [one for one in ran if isinstance(one, str) and "cannot exchange" in one]
                self.assertEqual(len(lines), 1, ran)
                self.assertIn(change("", str(self.root_kit)), lines[0])
                self.assertEqual(ran[:ran.index(lines[0])].count(("checkout", False)), before, "work before the answer")
                self.assertEqual(ran[ran.index(lines[0]):].count(("checkout", True)), 1)
                self.assertEqual((self.head(), self.root_kit.stat().st_ino), (self.revisions[1], place))
                self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 2\n")
                self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")
                self.assertEqual(self.beside(), [])
                ran.clear()
                self.assertEqual(self.clone(git=git)["state"], "there")
                self.assertFalse([one for one in ran if isinstance(one, str) and "cannot exchange" in one])
        self.assertEqual(hubsetup.kit_there(str(self.root_kit)), True)

    def test_roots_maintenance_says_that_the_clone_changed_in_its_own_place(self):
        """Bug, seen on a server whose clone was a mount point: kit-clone said it, and root's maintenance
        dropped the words of a run that went well."""
        conf, installed, line = self.tmp / "vault.json", self.tmp / "vault.py", (
            "this server cannot exchange two folders in one step")
        conf.write_text(json.dumps({"central": True, "hub_uid": os.getuid(), "owner_keys": ["one"]}))
        done = "the central vault runs the program of the hub's release"
        stopped = "the central vault keeps its program: its update stopped: no room"
        (self.published / "vault.py").write_text("the vault of release 3")
        newest = self.commit("release 3", 3)

        def run(argv):
            if argv[3] == "central-vault":
                return answer
            with contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch.object(hubsetup, "say", lambda text: print("Founderizer: " + text)):
                print(json.dumps(self.clone()))
            return 0, out.getvalue().strip()

        def maintenance():
            return hubsetup.maintain_central_vault(run=run, kit=str(self.root_kit), conf=str(conf),
                                                   installed=str(installed), owned=lambda path: True)

        for same, answer, after in ((True, None, ""), (False, (0, '{"ok": true}'), "; " + done),
                                    (False, (1, "no room"), "; " + stopped)):
            with self.subTest(after), patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"):
                shutil.rmtree(self.root_kit, True)
                self.release(self.revisions[0])
                self.clone()
                self.release(newest, version="2026.11.202")
                installed.write_text("the vault of release 3" if same else "the vault of release 1")
                said = maintenance()
                self.assertRegex(said or "nothing", "^" + line + r" \(Invalid argument\), [^;\n]*" + after + "$")
                if same:
                    self.assertIsNone(maintenance(), "the clone is there: nothing changes and nothing is said")

    def test_a_program_that_says_nothing_counts_as_nothing_done(self):
        """An empty hubsetup.py is a program that ends well, with no word, and an empty vault.py is the same as an
        installed one that is empty too: root's maintenance took both as done."""
        kit, conf, installed = self.tmp / "kit", self.tmp / "vault.json", self.tmp / "vault.py"
        (kit / ".git").mkdir(parents=True)
        conf.write_text(json.dumps({"central": True, "hub_uid": os.getuid(), "owner_keys": ["one"]}))
        word, ok = "Founderizer: root's own clone is at release 2026.11.200 already", '{"ok": true}'
        full, empty = "the vault of the release", ""

        def maintenance(source, there, kit_clone, central_vault):
            (kit / "vault.py").write_text(source)
            installed.write_text(there)
            ran, answers = [], {"kit-clone": kit_clone, "central-vault": central_vault}

            def run(argv):
                ran.append(argv[3])
                return (0, answers[argv[3]]) if isinstance(answers[argv[3]], str) else answers[argv[3]]

            return ran, hubsetup.maintain_central_vault(run=run, kit=str(kit), conf=str(conf),
                                                        installed=str(installed), owned=lambda path: True)

        ran, said = maintenance(full, "the vault of before", "", ok)
        self.assertEqual(ran, ["kit-clone"], "nothing is installed from a clone that did not say what it is")
        self.assertRegex(said, "^the central vault keeps its program: .*hubsetup.py ended without a word")
        ran, said = maintenance(full, "the vault of before", word, "")
        self.assertRegex(said, "^the central vault keeps its program: .*hubsetup.py ended without a word")
        refused = (1, "vault.py is empty")
        for there in (empty, "the vault of before"):
            ran, said = maintenance(empty, there, word, refused)
            self.assertEqual(ran, ["kit-clone", "central-vault"])
            self.assertEqual(said, "the central vault keeps its program: its update stopped: vault.py is empty")
        self.assertEqual(maintenance(full, "the vault of before", word, ok)[1],
                         "the central vault runs the program of the hub's release")
        self.assertEqual(maintenance(full, full, word, ok), (["kit-clone"], None))

    def test_a_program_file_that_is_empty_says_nothing_and_a_run_of_kit_clone_always_does(self):
        """The two sides of that sign, with the system's own Python and the real steps."""
        empty = self.tmp / "hubsetup.py"
        empty.write_bytes(b"")
        self.assertEqual(hubsetup.root_program([sys.executable, "-I", str(empty), "kit-clone"]), (0, ""))
        for n in (None, 0, 1):
            for again in (False, True):
                said = []
                if n is not None:
                    self.release(self.revisions[n], version=f"2026.11.20{n}")
                elif not again:
                    self.release(self.revisions[0])
                    self.clone()
                    (self.hub / "release.json").unlink()
                with self.subTest(release=n, again=again), patch.object(hubsetup, "say", said.append):
                    self.clone()
                    self.assertTrue([one for one in said if one.startswith("root's own clone ")], said)

    @on_linux
    def test_a_clone_on_a_file_system_of_its_own_changes_in_its_own_place(self):
        """Bug, seen on a server whose clone was a mount point: git may not link the clone's objects into a folder on
        another file system, and the run stopped there, so that server took no release any more."""
        if not os.path.isdir("/dev/shm") or os.stat("/dev/shm").st_dev == os.stat(self.tmp).st_dev:
            self.skipTest("this system has no second file system to write in")

        @contextlib.contextmanager
        def elsewhere(root_kit):
            with tempfile.TemporaryDirectory(dir="/dev/shm") as room:
                yield room

        one, two = self.pair(1), self.pair(2)
        self.release(one)
        self.clone()
        place, said = self.root_kit.stat().st_ino, []
        self.release(two, version="2026.11.201")
        with patch.object(hubsetup, "kit_room", elsewhere, create=True), patch.object(hubsetup, "say", said.append):
            self.assertEqual(self.clone(own=lambda path: None)["state"], "moved")
        self.assertEqual(len([one for one in said if "cannot exchange" in one and os.strerror(errno.EXDEV) in one]), 1, said)
        self.assertEqual(self.root_kit.stat().st_ino, place)
        self.works(("release 2",), "in its own place")

    @contextlib.contextmanager
    def mounted(self):
        """Root's clone as a mount point: the system then puts no other folder there and exchanges none with it."""
        rename, change, words = os.rename, hubsetup._change_places, os.strerror(errno.EBUSY)

        def renamed(one, other, **kw):
            if str(self.root_kit) in (str(one), str(other)):
                raise OSError(errno.EBUSY, words, str(one), None, str(other))
            return rename(one, other, **kw)

        with patch.object(hubsetup.os, "rename", renamed), \
                patch.object(hubsetup, "_change_places", lambda one, other: words if other == str(self.root_kit) else
                             change(one, other)), \
                patch.object(hubsetup, "kit_mounted", lambda path: path == str(self.root_kit), create=True):
            yield

    @on_linux
    def test_an_empty_mount_point_gets_its_first_clone_in_its_own_place(self):
        """No folder can be put in the place of a mount point, so each run stopped there and that server never got a
        clone. It is made there, from the one that is whole beside it, and nothing is fetched a second time."""
        for first in (False, True):
            with self.subTest(first=first), self.mounted():
                shutil.rmtree(self.root_kit, True)
                self.root_kit.mkdir()
                place, said, (git, sources) = self.root_kit.stat().st_ino, [], self.counting()
                if not first:
                    self.release(self.revisions[0])
                synced = []
                with patch.object(hubsetup, "say", said.append), \
                        patch.object(hubsetup.os, "sync", lambda: synced.append(
                            ((self.root_kit / "hubsetup.py").exists(), (self.root_kit / ".git").exists()))):
                    self.assertEqual((self.first(self.installer(), git=git) if first else self.clone(git=git))["state"],
                                     "made")
                self.assertEqual(synced, [(False, False), (True, False)], "on the disk before it counts as a clone")
                self.assertEqual(len([one for one in said if "is made in its own place" in one and
                                      os.strerror(errno.EBUSY) in one]), 1, said)
                self.assertEqual(len([one for one in sources if self.beside_name(one) is None]), 1, sources)
                self.assertEqual((self.head(), self.root_kit.stat().st_ino, self.beside()),
                                 (self.revisions[0], place, []))
                self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
                self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")
                self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "")
                self.assertEqual(self.git("remote", "get-url", "origin", cwd=self.root_kit), str(self.published))
                self.release(self.revisions[1], version="2026.11.201")
                self.assertEqual(self.clone()["state"], "moved")
                self.assertEqual((self.head(), self.root_kit.stat().st_ino), (self.revisions[1], place))
                (self.hub / "release.json").unlink()

    def beside_name(self, path):
        """The name of the folder beside root's clone that `path` is in, or None."""
        name = Path(path).parent.name
        return name if name.startswith("root-kit.next-") else None

    @on_linux
    def test_a_first_clone_in_a_mount_point_that_stops_leaves_it_empty(self):
        """What a stop leaves there would be no clone, and each later run would stop at it."""
        self.root_kit.mkdir()
        self.release(self.revisions[0])
        copy = shutil.copytree

        def full(source, target, **kw):
            if str(target).startswith(str(self.root_kit) + "/.git"):        # it names each file that it could not copy
                raise shutil.Error([(source, target, "No space left on device")] * 500)
            return copy(source, target, **kw)

        def not_given(path):
            if str(path) == str(self.root_kit):
                raise hubsetup.Stop("root's own clone could not be given to root")

        for how, more, part, words in (("the disk is full", {}, patch.object(hubsetup.shutil, "copytree", full),
                                        "No space left on device"),
                                       ("not root's", {"own": not_given}, contextlib.nullcontext(), "given to root")):
            with self.subTest(how), self.mounted():
                with part, self.assertRaises(hubsetup.Stop) as stop:
                    self.clone(**more)
                self.assertIn(words, str(stop.exception))
                self.assertLess(len(str(stop.exception)), 400)
                self.assertEqual((list(self.root_kit.iterdir()), self.beside()), ([], []))
        with self.mounted():
            self.assertEqual(self.clone()["state"], "made")

    @on_linux
    def test_a_first_clone_in_a_mount_point_that_is_killed_is_ended_by_the_next_run(self):
        """The folder counts as a clone only when all of it is there, so a cut leaves nothing that a person must take
        away."""
        one = self.pair(1)
        self.pair(2)                                        # the published repository is ahead of the hub's release
        self.release(one)
        self.root_kit.mkdir()
        with self.mounted():
            for at, where in self.cuts():
                with self.subTest(where, step=at):
                    if (self.root_kit / ".git").exists():
                        self.works(("release 1",), where)
                        self.assertEqual(self.head(), one)
                    self.assertIn(self.clone()["state"], ("made", "there"), where)
                    self.works(("release 1",), where)
                    self.assertEqual((self.head(), self.beside()), (one, []), where)
                    self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "", where)
        self.assertGreater(at, 40)

    @on_linux
    def test_a_first_clone_that_was_cut_in_a_mount_point_is_taken_out_in_any_two_runs(self):
        """The run that empties the folder can be cut too: the name that says what the folder holds goes last."""
        self.pair(1)
        self.release(self.pair(2))
        self.root_kit.mkdir()
        (self.root_kit / ".git.next" / "objects").mkdir(parents=True)
        (self.root_kit / "hubsetup.py").write_text("import os, sy")
        (self.root_kit / "a folder").mkdir()
        with self.mounted():
            for at, where in self.cuts():
                with self.subTest(where, step=at):
                    self.assertIn(self.clone()["state"], ("made", "there"), where)
                    self.works(("release 2",), where)
                    self.assertEqual(sorted(one.name for one in self.root_kit.iterdir()),
                                     [".git", "hubsetup.py", "part.py", "release-key.pub"], where)
                if where and "git" in where:                # the folder is empty then: the test before this one
                    return
        self.fail("no run emptied the folder")

    def test_a_clone_that_leads_elsewhere_is_no_clone_of_roots(self):
        """A `.git` that is a link or a file, and a clone that is a link, name a place that nobody checked: the run
        stops with words, and nothing at that place changes."""
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        other = self.tmp / "other"
        self.root_kit.rename(other)

        def linked_git():
            self.root_kit.mkdir()
            (self.root_kit / ".git").symlink_to(other / ".git")

        def git_file():
            self.root_kit.mkdir()
            (self.root_kit / ".git").write_text(f"gitdir: {other / '.git'}\n")

        cases = {"a .git that is a link": linked_git, "a .git that is a file": git_file,
                 "a clone that is a link": lambda: self.root_kit.symlink_to(other),
                 "a folder with something else in it": lambda: (self.root_kit.mkdir(),
                                                                (self.root_kit / "notes").write_text("mine"))}
        for name, make in cases.items():
            with self.subTest(name):
                make()
                asked = []

                def git(*args, **kw):
                    asked.append(args[0])
                    return hubsetup.git_root(*args, **kw)

                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone(git=git)
                self.assertIn("is there already", str(stop.exception))
                self.assertEqual(asked, [], "nothing is fetched for a clone that cannot be put there")
                self.assertEqual(self.git("rev-parse", "HEAD", cwd=other), self.revisions[0])
                self.assertEqual(self.git("status", "--porcelain", cwd=other), "")
                self.assertTrue(os.path.lexists(self.root_kit))
                if self.root_kit.is_symlink():
                    self.root_kit.unlink()
                shutil.rmtree(self.root_kit, True)
        self.root_kit.mkdir()                               # an empty folder is a place as good as none
        self.assertEqual(self.clone()["state"], "made")

    def test_what_a_run_that_is_gone_left_beside_the_clone_goes_and_nothing_else(self):
        self.release(self.revisions[0])
        self.clone()
        mine = self.tmp / "root-kit.next-ab12_xyz"
        others = [self.tmp / name for name in (
            "root-kit.next-ab12xy", "root-kit.next-ab12xyz89", "root-kit.next-AB12XYZ8", "root-kit.next",
            "root-kitxnext-ab12xyz8", "my-root-kit.next-ab12xyz8")]
        for folder in (mine, *others):
            (folder / "kit" / ".git").mkdir(parents=True)
            (folder / "kit" / "hubsetup.py").write_text("half")
        linked, plain = self.tmp / "root-kit.next-linked00", self.tmp / "root-kit.next-plain000"
        linked.symlink_to(others[0])
        plain.write_text("a file")
        self.assertEqual(self.clone()["state"], "there")                # also a run with nothing else to do
        self.assertFalse(mine.exists())
        for one in others:
            self.assertEqual((one / "kit" / "hubsetup.py").read_text(), "half", one.name)
        self.assertTrue(linked.is_symlink() and plain.is_file())
        # One that cannot be removed stops nothing, and the one after it goes
        after, real = self.tmp / "root-kit.next-zz12_xyz", shutil.rmtree
        for folder in (mine, after):
            folder.mkdir()
        self.release(self.revisions[1], version="2026.11.201")

        def busy(path, ignore_errors=False, **more):
            if str(path) != str(mine):
                real(path, ignore_errors=ignore_errors, **more)
            elif not ignore_errors:
                raise OSError(errno.EBUSY, os.strerror(errno.EBUSY), str(path))

        with patch.object(hubsetup.shutil, "rmtree", busy):
            self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual((mine.is_dir(), after.exists()), (True, False))
        self.assertEqual(self.head(), self.revisions[1])
        # And a place whose folder is not there yet has nothing to remove
        self.root_kit = self.tmp / "not" / "there" / "root-kit"
        self.assertEqual(self.clone()["state"], "made")

    def test_a_later_look_reads_no_file_again(self):
        """Root's step for the owner touches each file. A look writes nothing in the clone (kit_whole), so the list of
        files is made to fit once, after that step: else each run of the timer would read all of the clone."""
        def touch(path):
            self.give(path)
            os.utime(Path(path) / "hubsetup.py", (1, 1))

        for n, state in enumerate(("made", "moved")):
            self.release(self.revisions[n], version=f"2026.11.20{n}")
            self.assertEqual(self.clone(own=touch)["state"], state)
            self.assertEqual((self.root_kit / "hubsetup.py").stat().st_mtime, 1)
            self.assertEqual(self.git("diff-files", "--name-only", cwd=self.root_kit), "", state)

    @on_linux
    def test_the_folder_beside_the_clone_is_roots_alone_and_new_for_each_run(self):
        seen = {}

        def git(*args, cwd=None, **kw):
            for one in self.beside():
                seen.setdefault(one, stat.S_IMODE((self.tmp / one).stat().st_mode))
            return hubsetup.git_root(*args, cwd=cwd, **kw)

        self.release(self.revisions[0])
        self.clone(git=git)
        self.release(self.revisions[1], version="2026.11.201")
        self.clone(git=git)
        self.assertEqual((len(seen), set(seen.values())), (2, {0o700}))
        self.assertEqual(self.beside(), [])

    def test_the_copy_keeps_what_the_clone_held(self):
        """Its `origin`, its tags and a HEAD that names a commit and no branch: also after more than one move, where a
        copy of a copy has no branch of the source. Then git still asks only for what is new."""
        self.git("tag", "v1", cwd=self.published)
        self.release(self.revisions[0])
        self.clone()
        self.git("remote", "set-url", "origin", "https://mirror.example.com/kit.git", cwd=self.root_kit)
        sent = []

        def git(*args, cwd=None, **kw):
            if args[0] != "fetch":
                return hubsetup.git_root(*args, cwd=cwd, **kw)

            def packed():
                return int(self.git("count-objects", "-v", cwd=cwd).split("in-pack: ")[1].split()[0])

            before = packed()
            answer = hubsetup.git_root("-c", "fetch.unpackLimit=1", "-c", "gc.auto=0", *args, cwd=cwd, **kw)
            sent.append(packed() - before)
            return answer

        for n in (3, 4, 5, 6):
            newer = self.commit(f"release {n}", n)
            self.release(newer, version=f"2026.11.20{n}")
            self.assertEqual(self.clone(git=git)["state"], "moved")
            self.assertEqual(self.head(), newer)
            self.assertEqual(self.git("remote", "get-url", "origin", cwd=self.root_kit),
                             "https://mirror.example.com/kit.git")
            self.assertEqual(self.git("tag", cwd=self.root_kit), "v1")
            self.assertNotEqual(subprocess.run(["git", "symbolic-ref", "-q", "HEAD"], cwd=self.root_kit,
                                               capture_output=True).returncode, 0)
        self.assertEqual(sent[1:], [3, 3, 3], "a commit, its folder and its file, and never the whole history")

    def counted(self):
        """git's own count of what is on the disk for the clone's objects."""
        lines = self.git("count-objects", "-v", cwd=self.root_kit).splitlines()
        return {name: int(value) for name, value in (line.split(": ") for line in lines)}

    def test_many_releases_one_after_the_other_keep_each_object_once(self):
        """Each move copies the clone. A copy that asked the source for the whole history with each release would fill
        the disk of its server, so after many releases each object is there once, in a pack for each release at most."""
        def git(*args, cwd=None, **kw):             # each fetch keeps its pack as it came, so that they can be counted
            return hubsetup.git_root("-c", "fetch.unpackLimit=1", *args, cwd=cwd, **kw)

        self.release(self.revisions[1])
        self.clone(git=git)
        for n in range(3, 28):
            self.release(self.commit(f"release {n}", n), version=f"2026.12.{n}")
            self.assertEqual(self.clone(git=git)["state"], "moved")
        now, whole = self.counted(), len(self.git("rev-list", "--objects", "HEAD", cwd=self.root_kit).splitlines())
        self.assertEqual(whole, 27 * 2 + 25 + 2 + 1, "a commit and a folder each, their installers, and one key")
        self.assertEqual(now["in-pack"] + now["count"], whole, now)
        self.assertEqual(now["packs"], 25, "one for each move, with what is new in it")
        self.assertEqual(self.beside(), [])

    def test_git_packs_the_objects_again_before_the_next_step_of_a_move(self):
        """git packs a repository of many packs again after a fetch, and does it in the background by default. In the
        copy that would take files away while root's next steps walk through them, and a move that stopped there would
        meet the same again in each later run."""
        self.assertEqual(hubsetup.git_root("config", "--get", "gc.autoDetach")[:2], (0, "false"))
        left = []

        def git(*args, cwd=None, **kw):
            answer = hubsetup.git_root("-c", "fetch.unpackLimit=1", "-c", "gc.autoPackLimit=3", *args, cwd=cwd, **kw)
            if args[0] == "fetch":
                left.append(len(list(Path(cwd, ".git", "objects", "pack").glob("*.pack"))))
                self.assertFalse(Path(cwd, ".git", "gc.pid").exists(), "git is still at work there")
            return answer

        self.release(self.revisions[0])
        self.clone(git=git)
        for n in range(3, 15):
            newer = self.commit(f"release {n}", n)
            self.release(newer, version=f"2026.12.{n}")
            self.assertEqual(self.clone(git=git)["state"], "moved")
            self.assertEqual(self.head(), newer)
        self.assertLessEqual(max(left), 3, left)
        self.assertTrue([n for n, last in zip(left[1:], left) if n < last], f"they were packed on the way: {left}")
        self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "")

    def test_a_repair_of_the_same_release_needs_nothing_from_the_network(self):
        self.release(self.revisions[0])
        self.clone()
        (self.root_kit / "hubsetup.py").write_text("# the inst")
        self.published.rename(self.tmp / "away")
        self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")

    def test_keys_that_the_owners_app_wrote_into_the_clone_open_the_next_release(self):
        """The app writes a new key file into root's clone before it runs kit-clone (CentralVault.swift, bridge). The
        move reads the keys there, ends with the files of the release alone, and the run after it trusts by those."""
        self.release(self.revisions[0])
        self.clone()
        early = base64.b64encode(releases.public_key(EARLY_SEED)).decode() + "\n"
        (self.root_kit / "early-key.pub").write_text(early)
        (self.published / "early-key.pub").write_text(early)
        for n in (3, 4):
            newer = self.commit(f"release {n}, early", n)
            self.release(newer, seed=EARLY_SEED, version=f"2026.11.20{n}")
            self.assertEqual(self.clone()["state"], "moved")
            self.assertEqual((self.head(), (self.root_kit / "early-key.pub").read_text()), (newer, early))
            self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")

    def test_words_of_git_in_no_known_letters_stop_nothing(self):
        """A path or a message can hold any bytes: they are shown, and never a fault of this program."""
        code, said, _ = hubsetup.git_root("-c", "alias.bytes=!printf 'a\\377b'", "bytes", cwd=str(self.published))
        self.assertEqual((code, said), (0, "a\ufffdb"))

    def test_a_held_release_never_reaches_roots_clone(self):
        """A release that its channel holds (recalled) is refused by every machine; root runs its clone's code as
        root, so a hub's user that puts the held manifest, signed as it is, into its checkout gets nothing of it."""
        self.release(self.revisions[0], hold=True)
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn(f"release 2026.11.200 ({self.revisions[0][:12]}) is held", str(stop.exception))
        self.assertFalse(self.root_kit.exists())
        self.release(self.revisions[0])
        self.clone()
        held = self.commit("release 3, held", 3)        # after the clone was made: only a fetch brings it in
        self.release(held, version="2026.11.201", hold=True)
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn(f"release 2026.11.201 ({held[:12]}) is held", str(stop.exception))
        self.assertEqual((self.head(), self.owned), (self.revisions[0], [str(self.root_kit)]))
        self.assertNotEqual(subprocess.run(["git", "cat-file", "-e", held + "^{commit}"], cwd=self.root_kit,
                                           capture_output=True).returncode, 0)
        self.release(held, version="2026.11.201")       # the same release, not held: the hold alone refused it
        self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual(self.head(), held)

    def change_of_keys(self):
        """Releases of a clone's future: one with the next key alone, that the key of today signed, and two that only
        the next key signed. The hub's checkout holds the release.json of each release it took, as a hub's does."""
        self.release(self.revisions[0])
        self.clone()
        self.git("init", "-q", "-b", "config", str(self.hub))
        self.took("the hub runs release 1")
        self.change = self.commit("release 3, the next key", 3, seed=OTHER_SEED)
        self.after = [self.commit(f"release {n}", n, seed=OTHER_SEED) for n in (4, 5)]

    def took(self, message):
        self.git("add", "-A", cwd=self.hub)
        self.git("commit", "-q", "--allow-empty", "-m", message, cwd=self.hub)

    def walk(self, said=None):
        texts = functools.partial(hubsetup.hub_releases, str(self.hub), "nobody", runs=[])
        with patch.object(hubsetup, "say", (said if said is not None else []).append):
            return hubsetup.kit_clone(checkout=str(self.hub), source=str(self.published), root_kit=str(self.root_kit),
                                      own=self.owned.append, texts=texts)

    def test_a_clone_that_slept_over_a_change_of_the_release_keys_takes_the_release_that_brings_them_first(self):
        """A bug here: root's clone stayed for good at the last release before a change of the keys, when the hub took
        that release and the next one between two runs of root's timer (T-19628)."""
        self.change_of_keys()
        for revision, seed, version in ((self.change, SEED, "2026.11.300"), (self.after[0], OTHER_SEED, "2026.11.301"),
                                        (self.after[1], OTHER_SEED, "2026.11.302")):
            self.release(revision, seed=seed, version=version)
            self.took(version)
        (self.hub / "kept").write_text("a change of the hub's own\n")
        self.took("no release")
        said = []
        self.assertEqual(self.walk(said), {"revision": self.after[1], "version": "2026.11.302", "state": "moved"})
        self.assertEqual(self.head(), self.after[1])
        self.assertEqual([line.split("2026.11.")[1][:3] for line in said], ["300", "300", "302"], said)
        self.assertEqual(releases.every_key(str(self.root_kit)), (releases.public_key(OTHER_SEED),))
        self.assertEqual(len(self.owned), 3, "each step ends with the clone in root's hands")

    @on_linux
    def test_each_step_over_a_change_of_the_release_keys_is_made_beside_too(self):
        """The release that brings the next keys and the hub's own release each take the clone's place in one step. The
        fetch that finds the way brings the clone that is there objects of git, no file, and not all of them again."""
        self.change_of_keys()
        for revision, seed, version in ((self.change, SEED, "2026.11.300"), (self.after[1], OTHER_SEED, "2026.11.302")):
            self.release(revision, seed=seed, version=version)
            self.took(version)

        def files():
            return {str(one.relative_to(self.root_kit)): (one.lstat().st_ino, one.lstat().st_mtime_ns, one.read_bytes())
                    for one in self.root_kit.rglob("*") if one.is_file() and ".git" not in one.parts}

        def change(one, other):
            if other != str(self.root_kit):
                return places(one, other)
            before = files()
            self.assertEqual(before, now[-1], "the clone that is there changed before the step")
            answer = places(one, other)
            now.append(files())
            return answer

        now, there, places, git = [files()], [], hubsetup._change_places, hubsetup.git_root
        with patch.object(hubsetup, "_change_places", change), \
                patch.object(hubsetup, "git_root", lambda *args, cwd=None, **more: (
                    there.append(args) if cwd == str(self.root_kit) else None) or git(*args, cwd=cwd, **more)):
            self.assertEqual(self.walk()["state"], "moved")
        self.assertEqual((self.head(), len(now), self.beside()), (self.after[1], 3, []))
        self.assertEqual(files(), now[-1], "the clone that took its place changed after the step")
        self.assertEqual([args for args in there if {"checkout", "clean", "remote", "update-index"} & set(args)], [])
        self.assertEqual([args[2] for args in there if args[0] == "fetch"], ["--negotiation-tip=HEAD"])

    @on_linux
    def test_a_walk_over_a_change_of_the_release_keys_that_is_killed_is_ended_by_the_next_run(self):
        """Three releases are whole clones here: the one of before, the one that brings the next keys, and the hub's.
        One cut in five steps, which meets the moment before, in and after a git in turn: two moves have many steps."""
        one = self.pair(1)
        self.release(one)
        self.clone()
        self.git("init", "-q", "-b", "config", str(self.hub))
        self.took("the hub runs release 1")
        (self.published / "release-key.pub").write_text(base64.b64encode(releases.public_key(OTHER_SEED)).decode() + "\n")
        change, last = self.pair(2), self.pair(3)
        for revision, seed, version in ((change, SEED, "2026.11.300"), (last, OTHER_SEED, "2026.11.301")):
            self.release(revision, seed=seed, version=version)
            self.took(version)
        texts = functools.partial(hubsetup.hub_releases, str(self.hub), "nobody", runs=[])
        seen = set()
        for at, where in self.cuts(every=5, texts=texts):
            if where is None:
                break
            with self.subTest(where, step=at):
                now = self.works(("release 1", "release 2", "release 3"), where)
                seen.add(now)
                self.assertEqual(self.clone(texts=texts)["state"], "there" if now == "release 3" else "moved", where)
                self.works(("release 3",), where)
                self.assertEqual(self.beside(), [], where)
        self.assertEqual(seen, {"release 1", "release 2", "release 3"})

    def at_the_change(self):
        """The clone at the release that brings the next key: it knows no key any more that signed this release."""
        self.change_of_keys()
        self.release(self.change, version="2026.11.300")
        self.took("2026.11.300")
        self.assertEqual(self.walk()["state"], "moved")
        self.assertEqual(releases.every_key(str(self.root_kit)), (releases.public_key(OTHER_SEED),))

    def test_a_clone_at_the_release_that_changed_the_keys_takes_each_later_step_there(self):
        """A bug here: the clone took that release once, and each later kit-clone refused it until the next release, so
        every root step of the app stopped on every hub in that time (T-19703)."""
        self.at_the_change()
        held = {path: path.read_bytes() for path in self.root_kit.rglob("*") if path.is_file()}
        ran, git = [], hubsetup.git_root
        with patch.object(hubsetup, "git_root", lambda *args, **more: ran.append(args) or git(*args, **more)):
            for _ in range(2):
                said = []
                self.assertEqual(self.walk(said), {"revision": self.change, "version": "2026.11.300", "state": "there"})
                self.assertEqual(said, [f"root's own clone is at release 2026.11.300 already ({self.change[:12]})"])
        self.assertEqual({"fetch", "checkout", "clean", "clone", "remote"} & {word for args in ran for word in args}, set())
        self.assertEqual({path: path.read_bytes() for path in self.root_kit.rglob("*") if path.is_file()}, held)
        self.assertEqual(len(self.owned), 2, "nothing is given to root again")
        self.release(self.after[0], seed=OTHER_SEED, version="2026.11.301")
        self.assertEqual((self.walk()["state"], self.head()), ("moved", self.after[0]))

    def test_a_text_that_no_key_of_the_clone_signed_is_taken_only_for_the_very_commit_with_its_own_files(self):
        self.at_the_change()
        for name, text in (("an older release", dict(revision=self.revisions[0])),
                           ("a newer release", dict(revision=self.after[0])),
                           ("a commit that nobody has", dict(revision="0" * 40)),
                           ("the same release, held", dict(revision=self.change, hold=True)),
                           ("the same release, held by a key that the clone knows",
                            dict(revision=self.change, hold=True, seed=OTHER_SEED))):
            with self.subTest(name):
                self.release(**dict(dict(version="2026.11.300"), **text))
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.walk()
                self.assertIn("is held" if text.get("seed") else "not a release that this clone can trust", str(stop.exception))
                self.assertEqual(self.head(), self.change)
        self.release(self.change, version="2026.11.300")
        for name, path, text in (("a changed file", "hubsetup.py", "# changed\n"),
                                 ("a changed key list", "release-key.pub", "# no key\n"),
                                 ("a file more", "more.py", ""), ("a file more in a folder more", "more/more.py", "")):
            with self.subTest(name):
                file = self.root_kit / path
                before = file.read_text() if file.exists() else None
                file.parent.mkdir(exist_ok=True)
                file.write_text(text)
                with self.assertRaises(hubsetup.Stop):
                    self.walk()
                file.unlink() if before is None else file.write_text(before)
        self.assertEqual(self.walk()["state"], "there")

    def test_no_text_of_the_hub_s_user_moves_the_clone_without_a_signature_and_a_way_forward(self):
        self.change_of_keys()
        aside = self.git("commit-tree", "-m", "aside", "-p", self.revisions[0], self.change + "^{tree}",
                         cwd=self.published)
        self.git("update-ref", "refs/heads/aside", aside, cwd=self.published)
        for name, text in (("nothing between", None),
                           ("the change signed by the next key", dict(revision=self.change, seed=OTHER_SEED)),
                           ("the change held", dict(revision=self.change, hold=True)),
                           ("a release that is not on the way to the hub's", dict(revision=aside)),
                           ("a release that the clone holds", dict(revision=self.revisions[0]))):
            with self.subTest(name):
                self.git("checkout", "-q", "-B", "config", self.git("rev-list", "--max-parents=0", "HEAD", cwd=self.hub),
                         cwd=self.hub)
                if text:
                    self.release(**text)
                    self.took(name)
                self.release(self.after[1], seed=OTHER_SEED, version="2026.11.302")
                self.took("release 5")
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.walk()
                self.assertIn("not a release that this clone can trust", str(stop.exception))
                self.assertEqual(self.head(), self.revisions[0])

    def test_the_hub_s_texts_are_read_as_its_user_the_newest_first_and_no_more_than_a_limit(self):
        self.git("init", "-q", "-b", "config", str(self.hub))
        read = functools.partial(hubsetup.hub_releases, str(self.hub), "nobody")
        self.assertEqual(read(runs=[]), [], "a checkout with no commit")
        self.assertEqual(hubsetup.hub_releases(str(self.hub), "no-such-user-here"), [], "no user to run git as")
        for text in ('{"version": "1"}', "no JSON", None, '{"version": "2"}'):
            path = self.hub / "release.json"
            path.unlink() if text is None else path.write_text(text)
            self.took(str(text))
        self.assertEqual(read(runs=[]), [{"version": "2"}, {"version": "1"}])
        with patch.object(hubsetup, "KIT_TEXTS", 60):
            self.assertEqual(read(runs=[]), [])
        with patch.object(hubsetup, "hub_account", lambda user: {"home": "/home/" + user}), \
                patch.object(hubsetup.subprocess, "Popen", side_effect=OSError) as ran:
            self.assertEqual(read(), [])
        self.assertEqual(ran.call_args.args[0][:12], ["timeout", "-k", "5", "120", "runuser", "-u", "nobody", "--", "env",
                                                      "-i", "HOME=/home/nobody", "PATH=/usr/local/bin:/usr/bin:/bin"])

    def test_a_release_that_the_early_key_signed_is_taken(self):
        """The owner's fleet takes releases early with no one there, so root's clone trusts the keys of both files
        (releases.every_key): first those of the program that runs, then those of the clone's own revision. A clone
        that read release-key.pub alone would refuse every release since, and keep the central vault's old code."""
        (self.published / "early-key.pub").write_text(base64.b64encode(releases.public_key(EARLY_SEED)).decode() + "\n")
        first = self.commit("release 3, early", 3)
        self.release(first, seed=EARLY_SEED)
        with patch.object(hubsetup, "KIT", str(self.published)):            # the copy of this program that runs
            made = hubsetup.kit_clone(checkout=str(self.hub), source=str(self.published), root_kit=str(self.root_kit),
                                      own=self.give)
        self.assertEqual((made["state"], self.head()), ("made", first))
        newer = self.commit("release 4, early", 4)
        self.release(newer, seed=EARLY_SEED, version="2026.11.201")
        self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual(self.head(), newer)

    def test_a_hub_with_no_signed_release_gets_no_clone(self):
        """From a copy of this program that is not root's alone (here: this checkout, which its user can write), as
        the hub's own checkout is."""
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn("carries no release.json", str(stop.exception))
        (self.hub / "release.json").write_text(json.dumps({"revision": self.revisions[0]}))        # no signature
        with self.assertRaises(hubsetup.Stop):
            self.clone()
        self.assertFalse(self.root_kit.exists())

    # ---- a clone that is broken already: what stops one run must not stop each later one

    def unreadable(self, name):
        """The object `name` (a revision, or a file of one) of root's clone, as a lost power or a fault of the disk can
        leave it: its file is there, and empty. A clone that came whole has its objects in packs, so each gets a file
        of its own first."""
        for pack in (self.root_kit / ".git" / "objects" / "pack").glob("*.pack"):
            pack.rename(self.tmp / "objects.pack")
            for part in pack.parent.glob(pack.stem + ".*"):
                part.unlink()
            with open(self.tmp / "objects.pack", "rb") as objects:
                subprocess.run(["git", "unpack-objects", "-q"], cwd=self.root_kit, stdin=objects, check=True)
        one = self.git("rev-parse", name, cwd=self.root_kit)
        path = self.root_kit / ".git" / "objects" / one[:2] / one[2:]
        self.assertTrue(path.is_file(), f"{name} has no file of its own")
        path.unlink()                                   # never written into: the published repository has the same file
        path.write_bytes(b"")

    def counting(self):
        """git_root, and the list of the folders or addresses that a clone was made from."""
        sources = []

        def git(*args, **kw):
            if args[0] == "clone":
                sources.append(args[-2])
            return hubsetup.git_root(*args, **kw)
        return git, sources

    BROKEN = {"its own commit": "HEAD", "the folder of its files": "HEAD^{tree}",
              "a file that the next release does not change": "HEAD:release-key.pub",
              "a file that the next release changes": "HEAD:hubsetup.py"}

    @on_linux
    def test_a_clone_with_an_object_that_git_cannot_read_comes_whole_from_the_source(self):
        """A copy takes a broken object along, or stops at it, and so does each later run: a hub where nobody can sign
        in would take no release any more. The published repository has all that the clone must hold."""
        newest = self.commit("release 3", 3)
        for how, name in self.BROKEN.items():
            with self.subTest(how):
                shutil.rmtree(self.root_kit, True)
                self.release(self.revisions[0])
                self.clone()
                self.git("remote", "set-url", "origin", "https://mirror.example.com/kit.git", cwd=self.root_kit)
                self.unreadable(name)
                git, sources = self.counting()
                self.release(self.revisions[1], version="2026.11.201")
                self.assertEqual(self.clone(git=git)["state"], "moved")
                self.assertEqual(sources.count(str(self.published)), 1)
                self.assertEqual((self.head(), self.beside()), (self.revisions[1], []))
                self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 2\n")
                self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "")
                self.assertEqual(self.git("remote", "get-url", "origin", cwd=self.root_kit),
                                 "https://mirror.example.com/kit.git")
                self.assertEqual(self.clone(git=git)["state"], "there")
                self.release(newest, version="2026.11.202")
                self.assertEqual(self.clone(git=git)["state"], "moved")
                self.assertEqual(sources.count(str(self.published)), 1, "and the next move is a small one again")

    @on_linux
    def test_a_commit_of_before_that_git_cannot_read_brings_the_clone_whole_too(self):
        """The files of the clone's own commit are all there, and the copy would take the broken one along for ever."""
        self.release(self.revisions[1])
        self.clone()
        self.unreadable("HEAD~1")
        git, sources = self.counting()
        self.release(self.commit("release 3", 3), version="2026.11.202")
        self.assertEqual(self.clone(git=git)["state"], "moved")
        self.assertEqual(sources, [str(self.published)], "whole at once, and no copy of it first")
        self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "")

    def file_of_before(self, comes_back):
        """Root's clone at a release whose program part `words` differs from the one of the release before, with the
        file of that older one empty on the disk, and a newer release that git cannot take without it. The published
        repository answers as a big server does, with a bitmap of what a clone at a commit holds: it leaves out what
        the older commits have. `comes_back`: the newer release is the older one again, file for file, and git finds
        the fault only when it writes them; else its own file is sent as a change of that older one, and the fetch
        fails. Returns the newer revision."""
        lines = [hashlib.sha256(str(n).encode()).hexdigest() for n in range(800)]
        for text in (lines[:400], lines[400:]):
            (self.published / "words").write_text("\n".join(text))
            self.revisions.append(self.commit("words", 2))
        self.release(self.revisions[-1])
        self.clone()
        old = self.git("rev-parse", "HEAD~1:words", cwd=self.root_kit)
        self.unreadable("HEAD~1:words")
        (self.published / "words").write_text("\n".join(lines[:400 if comes_back else 380]))
        newest = self.commit("release 3", 2 if comes_back else 3)
        self.git("repack", "-adfbq", cwd=self.published)
        if not comes_back:
            pack = next((self.published / ".git" / "objects" / "pack").glob("*.idx"))
            new = self.git("rev-parse", "HEAD:words", cwd=self.published)
            sent = [one.split() for one in self.git("verify-pack", "-v", str(pack), cwd=self.published).splitlines()]
            self.assertEqual([one[-1] for one in sent if one[0] == new], [old], "the new file is a change of the old one")
        self.assertTrue(hubsetup.kit_readable(str(self.root_kit), hubsetup.git_root), "the look before it sees nothing")
        self.release(newest, version="2026.11.203")
        return newest

    def failing(self):
        """git_root, the names of git's commands that failed, and the list of what each clone was made from."""
        failed, (counted, sources) = [], self.counting()

        def git(*args, **kw):
            answer = counted(*args, **kw)
            if answer[0] != 0:
                failed.append(next(one for one in args if not one.startswith("-") and "=" not in one))
            return answer
        return git, failed, sources

    @on_linux
    def test_a_file_of_an_older_release_that_git_needs_brings_the_clone_whole(self):
        """The look before the copy reads the commits and the files of the clone's own release. git can need a file of
        an older one, as the base of what it is sent or for a file that comes back, and then this run and each later
        one stopped."""
        published = self.published
        for comes_back, stops in ((False, "fetch"), (True, "checkout")):
            with self.subTest(stops):
                self.published = self.tmp / stops
                self.git("clone", "-q", str(published), str(self.published))
                shutil.rmtree(self.root_kit, True)
                newest, said = self.file_of_before(comes_back), []
                git, failed, sources = self.failing()
                with patch.object(hubsetup, "say", said.append):
                    self.assertEqual(self.clone(git=git)["state"], "moved")
                self.assertEqual(failed, [stops, "fsck"])
                self.assertEqual(sources, [str(self.root_kit), str(self.published)])
                self.assertEqual(len([one for one in said if "comes whole from its source" in one]), 1, said)
                self.assertEqual((self.head(), self.beside()), (newest, []))
                self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "")

    @on_linux
    def test_a_file_of_an_older_release_in_a_clone_in_its_own_place_asks_for_a_hand(self):
        """There no second copy can be made: the words name what is wrong and what a person does."""
        newest = self.file_of_before(False)
        with patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"):
            with self.assertRaises(hubsetup.Stop) as stop:
                self.clone()
            self.assertIn("git cannot read all of root's own clone", str(stop.exception))
            self.by_hand(str(stop.exception), newest)

    @on_linux
    def test_the_long_look_at_the_clone_comes_only_after_git_failed(self):
        """It reads all of git's files, some seconds on a real server: never in a run that goes well, nor for a release
        that is older, which can stay so for many days. One that finds no end counts as a clone that is broken."""
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        asked = []

        def git(*args, fails=(), **kw):
            asked.append(next(one for one in args if not one.startswith("-") and "=" not in one))
            return (1, "", "timed out") if asked[-1] in fails else hubsetup.git_root(*args, **kw)

        self.assertEqual(self.clone(git=git)["state"], "moved")
        for change in (hubsetup._change_places, lambda one, other: "Invalid argument"):
            self.release(self.revisions[0])
            with patch.object(hubsetup, "_change_places", change), self.assertRaises(hubsetup.Stop) as stop:
                self.clone(git=git)
            self.assertIn("does not descend from the revision", str(stop.exception))
        self.assertNotIn("fsck", asked)
        self.release(self.commit("release 3", 3), version="2026.11.202")
        for fails, looks in ((("fetch",), 1), (("fetch", "fsck"), 1)):
            asked.clear()
            with self.assertRaises(hubsetup.Stop) as stop:
                self.clone(git=functools.partial(git, fails=fails))
            self.assertIn("timed out", str(stop.exception))
            self.assertEqual((asked.count("fsck"), asked.count("clone")), (looks, len(fails)), asked)
        self.assertEqual(self.clone()["state"], "moved")

    @on_linux
    def test_a_broken_clone_gets_its_own_release_again_too(self):
        """The same release, with a file that is changed and whose object cannot be read; and a hub that has taken no
        release yet."""
        self.release(self.revisions[0])
        for how in ("its own commit", "a file that the next release changes"):
            with self.subTest(how):
                shutil.rmtree(self.root_kit, True)
                self.clone()
                self.unreadable(self.BROKEN[how])
                (self.root_kit / "hubsetup.py").write_text("# the inst")
                self.assertEqual(self.clone()["state"], "moved")
                self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
                self.assertEqual(self.clone()["state"], "there")
        (self.hub / "release.json").unlink()
        for how in ("its own commit", "a file that the next release changes"):
            with self.subTest(how, release=None):
                shutil.rmtree(self.root_kit, True)
                self.first(self.installer())
                self.unreadable(self.BROKEN[how])
                (self.root_kit / "hubsetup.py").write_text("# the inst")
                self.assertEqual(self.again(), {"revision": self.revisions[0], "version": None, "state": "kept"})
                self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
                self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "")
                self.assertEqual(self.git("remote", "get-url", "origin", cwd=self.root_kit), str(self.published))

    @on_linux
    def test_a_clone_that_comes_whole_from_the_source_goes_forward_only(self):
        """A release from before is refused as ever, and so is one that knows nothing of the clone's commit; with a
        source that is away the clone stays as it is, and the run after it goes on."""
        self.release(self.revisions[1])
        self.clone()
        self.unreadable("HEAD")
        before = sorted(str(one) for one in self.root_kit.rglob("*"))
        self.release(self.revisions[0])
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn("does not descend from the revision", str(stop.exception))
        newest = self.commit("release 3", 3)
        self.release(newest, version="2026.11.202")
        self.published.rename(self.tmp / "away")
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn("The clone that is there did not change", str(stop.exception))
        self.assertEqual(sorted(str(one) for one in self.root_kit.rglob("*")), before)
        (self.tmp / "away").rename(self.published)
        self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual(self.head(), newest)
        self.git("commit", "-q", "--allow-empty", "-m", "no commit of the published ones", cwd=self.root_kit)
        own = self.head()
        self.unreadable("HEAD")
        self.release(self.commit("release 4", 4), version="2026.11.203")
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn("does not descend from the revision", str(stop.exception))
        self.assertEqual((self.git("rev-parse", "HEAD", cwd=self.root_kit), self.beside()), (own, []))

    @on_linux
    def test_roots_maintenance_says_that_the_clone_came_whole_from_the_source(self):
        """Such a clone can mean a fault of the disk, and root's timer is the only one who sees the words of kit-clone."""
        self.release(self.revisions[0])
        self.clone()
        self.unreadable("HEAD")
        self.release(self.revisions[1], version="2026.11.201")
        conf, installed = self.tmp / "vault.json", self.tmp / "vault.py"
        conf.write_text(json.dumps({"central": True, "hub_uid": os.getuid(), "owner_keys": ["one"]}))

        def run(argv):
            with contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch.object(hubsetup, "say", lambda text: print("Founderizer: " + text)):
                print(json.dumps(self.clone() if argv[3] == "kit-clone" else {"ok": True}))
            return 0, out.getvalue().strip()

        self.assertEqual(hubsetup.maintain_central_vault(run=run, kit=str(self.root_kit), conf=str(conf),
                                                         installed=str(installed), owned=lambda path: True),
                         "git cannot read all of root's own clone, so the next one comes whole from its source; "
                         "the central vault runs the program of the hub's release")

    @on_linux
    def test_a_clone_that_can_be_read_is_never_taken_whole_again(self):
        """A network that is away or a disk that is full stops the run and nothing more: the same clone is good in the
        next one, and the whole repository with each run would be a load of its own."""
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        for fails in ("clone", "fetch", "checkout"):
            asked = []

            def git(*args, fails=fails, asked=asked, **kw):
                asked.append(args)
                return (128, "", "fatal: no luck") if args[0] == fails else hubsetup.git_root(*args, **kw)

            with self.subTest(fails), self.assertRaises(hubsetup.Stop) as stop:
                self.clone(git=git)
            self.assertIn("fatal: no luck", str(stop.exception))
            self.assertEqual([one for one in asked if one[0] == "clone" and one[-2] == str(self.published)], [])
        self.assertEqual(self.clone()["state"], "moved")

    LOCKS = ("index.lock", "HEAD.lock", "config.lock", "packed-refs.lock", "objects/maintenance.lock")

    @on_linux
    def test_a_clone_that_changes_in_its_own_place_goes_on_after_a_stop(self):
        """Where the system cannot exchange two folders, git writes in the clone that is there. A run that was killed
        or lost its power there leaves a lock file of git's or an empty list of files, and each later git stops at it.
        The next run here has this test's own program, which is whole. Root's timer starts the one in the clone, and
        that file can be the one that was cut (cut_off does it too): this test does not show that such a server helps
        itself."""
        real = hubsetup._change_places

        def nothing(one, other):
            return "Invalid argument"

        def not_the_clone(one, other):
            return "Device or resource busy" if other == str(self.root_kit) else real(one, other)

        for change in (nothing, not_the_clone):
            for how in self.CUTS + self.LOCKS:
                with self.subTest(how, change=change.__name__), patch.object(hubsetup, "_change_places", change):
                    shutil.rmtree(self.root_kit, True)
                    self.release(self.revisions[0])
                    self.clone()
                    self.cut_off(how)
                    if how in self.LOCKS:
                        (self.root_kit / ".git" / how).write_bytes(b"")
                    self.release(self.revisions[1], version="2026.11.201")
                    self.assertEqual(self.clone()["state"], "moved")
                    self.assertEqual(self.head(), self.revisions[1])
                    self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 2\n")
                    self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")
                    self.assertEqual([str(one) for one in (self.root_kit / ".git").rglob("*.lock")], [])
                    self.assertEqual(self.clone()["state"], "there")

    def test_a_file_that_cannot_be_removed_from_the_clone_stops_the_run(self):
        """In its own place, the clone can hold a file of an older release that git cannot take away. Such a run did not
        put the release there, and says so; the next one tries again."""
        self.release(self.revisions[0])
        self.clone()
        (self.root_kit / "stray").write_text("a file that the next release does not have")
        said = "warning: failed to remove stray: Operation not permitted"

        def stays(*args, **kw):
            return (1, "", said) if args[0] == "clean" else hubsetup.git_root(*args, **kw)

        self.release(self.revisions[1], version="2026.11.201")
        with patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"):
            for _ in range(2):
                self.owned.clear()
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone(git=stays)
                self.assertIn(said, str(stop.exception))
                self.assertNotIn("As root", str(stop.exception))
                self.assertEqual(self.owned, [str(self.root_kit)], "its files are root's also then")
            self.assertEqual(self.clone()["state"], "moved")
        self.assertFalse((self.root_kit / "stray").exists())
        self.assertEqual(self.head(), self.revisions[1])

    @on_linux
    def test_a_git_that_is_still_at_work_in_the_clone_keeps_its_lock(self):
        """In its own place again: a git can outlive the run that started it. The next run takes no lock from under
        it. It says so and ends, and the run after that git goes on. Another program there is no git, and a git that works in another repository takes nothing from this one."""
        self.release(self.revisions[0])
        self.clone()
        self.release(self.revisions[1], version="2026.11.201")
        lock = self.root_kit / ".git" / "index.lock"
        lock.write_bytes(b"")
        with patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"):
            other = subprocess.Popen(["git", "cat-file", "--batch"], cwd=self.root_kit, stdin=subprocess.PIPE)
            try:
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone()
                self.assertIn("still at work", str(stop.exception))
                self.assertEqual((lock.exists(), self.head()), (True, self.revisions[0]))
            finally:
                other.communicate()
            others = [subprocess.Popen(["cat"], cwd=self.root_kit, stdin=subprocess.PIPE),
                      subprocess.Popen(["git", "cat-file", "--batch"], cwd=self.published, stdin=subprocess.PIPE)]
            try:
                self.assertEqual(self.clone()["state"], "moved")
            finally:
                for one in others:
                    one.communicate()
        self.assertEqual((lock.exists(), self.head()), (False, self.revisions[1]))

    HAND = (r"As root, once: (.+) && /usr/bin/python3 -I (\S+)/hubsetup\.py kit-clone --hub-user (\S+)$")

    def by_hand(self, said, revision=None, hub_user="fleet"):
        """A person does what the last words of the stop `said` tell them. The program then runs from the folder of the
        old clone, and so trusts the keys of the files there."""
        words = re.search(self.HAND, said)
        self.assertIsNotNone(words, said)
        old = f"{self.root_kit}.old"
        self.assertEqual(words.groups()[1:], (old, hub_user))
        subprocess.run(["sh", "-c", words[1]], check=True)
        self.assertEqual(self.clone(keys=releases.every_key(old) or (releases.public_key(SEED),))["state"], "made")
        self.assertEqual((self.head(), self.clone()["state"]), (revision or self.revisions[1], "there"))
        self.assertEqual(self.git("fsck", "--full", "--strict", cwd=self.root_kit), "")
        shutil.rmtree(old)

    @on_linux
    def test_a_clone_that_no_run_can_replace_says_what_a_person_does(self):
        """Two are left for a hand: a clone that no longer says at which commit it stands, so that "only forward" could
        not be checked, and one that cannot be read where the system exchanges no two folders. The words name the
        two commands, and with them the next clone is there."""
        for name, broken in (("HEAD", b""), ("config", b"\0" * 90), ("packed-refs", b"\0" * 90)):
            with self.subTest(name):
                shutil.rmtree(self.root_kit, True)
                self.release(self.revisions[0])
                self.clone()
                (self.root_kit / ".git" / name).write_bytes(broken)
                self.release(self.revisions[1], version="2026.11.201")
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone()
                self.assertIn("names no revision", str(stop.exception))
                self.by_hand(str(stop.exception))
        for how, first in (("its own commit", 0), ("a file that the next release changes", 1)):
            with self.subTest(how), patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"):
                shutil.rmtree(self.root_kit, True)
                self.release(self.revisions[first])
                self.clone()
                self.unreadable(self.BROKEN[how])
                (self.root_kit / "hubsetup.py").write_text("# the inst")    # the same release brings it back
                self.release(self.revisions[1], version="2026.11.201")
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone()
                self.assertIn("git cannot read all of root's own clone", str(stop.exception))
                self.assertNotIn("does not descend", str(stop.exception))
                self.by_hand(str(stop.exception))

    @on_linux
    def test_a_clone_in_its_own_place_asks_for_no_hand_when_it_can_go_on(self):
        """There an object that the move does not need stops nothing, as before; and a source that is away is no
        broken clone."""
        self.release(self.revisions[0])
        self.clone()

        def away(*args, **kw):
            return (128, "", "fatal: no luck") if args[0] == "fetch" else hubsetup.git_root(*args, **kw)

        self.release(self.revisions[1], version="2026.11.201")
        with patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"):
            with self.assertRaises(hubsetup.Stop) as stop:
                self.clone(git=away)
            self.assertIn("fatal: no luck", str(stop.exception))
            self.assertNotIn("As root", str(stop.exception))
            self.unreadable("HEAD:hubsetup.py")
            self.unreadable("HEAD:release-key.pub")
            self.unreadable("HEAD^{tree}")
            self.assertEqual(self.clone()["state"], "moved")
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 2\n")

    def test_roots_maintenance_gives_a_person_the_whole_command(self):
        """Its line has the end of kit-clone's words, and the paths of a real server fit in it."""
        conf, kit, old = self.tmp / "vault.json", hubsetup.ROOT_KIT, hubsetup.ROOT_KIT + ".old"
        conf.write_text(json.dumps({"central": True, "hub_uid": os.getuid(), "owner_keys": ["one"]}))
        self.release(self.revisions[0])
        self.clone()
        (self.root_kit / ".git" / "HEAD").write_bytes(b"")
        for mount, away in ((False, f"mv -T {kit} {old}"),
                            (True, f"mkdir {old} && cp -aT {kit} {old} && find {kit} -mindepth 1 -delete")):
            with self.subTest(mount=mount), \
                    patch.object(hubsetup, "kit_mounted", lambda path, mount=mount: mount, create=True):
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone(hub_user="a-user-of-a-hub")
                said = str(stop.exception).replace(str(self.root_kit), kit)
                line = hubsetup.maintain_central_vault(run=lambda argv, said=said: (1, "Founderizer: STOP: " + said),
                                                       kit=str(self.root_kit), conf=str(conf), owned=lambda path: True)
                self.assertIn(f"root's own clone in {kit} names no revision. ", line)
                self.assertEqual(re.search(self.HAND, line).groups(), (away, old, "a-user-of-a-hub"))

    @on_linux
    def test_a_mount_point_is_one_of_the_systems_own_list(self):
        self.assertTrue(hubsetup.kit_mounted("/proc"))
        self.assertFalse(hubsetup.kit_mounted(str(self.tmp)))
        lines = f"36 25 8:1 /x {os.path.realpath(self.root_kit)} rw,noatime shared:1 - ext4 /dev/sda1 rw\n"
        with patch("builtins.open", lambda *args, **kw: io.StringIO(lines)):    # a folder of the same file system
            self.assertTrue(hubsetup.kit_mounted(str(self.root_kit)))
            self.assertFalse(hubsetup.kit_mounted(str(self.root_kit) + "2"))

    @on_linux
    def test_a_broken_clone_in_a_mount_point_comes_back_with_the_words_for_a_person(self):
        """No `mv` moves a mount point, so its words copy the folder and empty it."""
        self.release(self.revisions[0])
        self.clone()
        self.unreadable("HEAD")
        self.release(self.revisions[1], version="2026.11.201")
        with self.mounted():
            with self.assertRaises(hubsetup.Stop) as stop:
                self.clone(hub_user="founder")
            self.assertIn(" -mindepth 1 -delete", str(stop.exception))
            self.by_hand(str(stop.exception), hub_user="founder")

    @on_linux
    def test_before_the_first_release_a_broken_clone_is_kept(self):
        """The command for a person makes the next clone from the hub's release. Before the first one it would leave no
        clone at all, so the words say to keep the folder. With the release, the next run gives the command."""
        def no_revision():
            (self.root_kit / ".git" / "HEAD").write_bytes(b"")

        def not_readable():
            self.unreadable("HEAD")
            (self.root_kit / "hubsetup.py").write_text("# the inst")

        for broken in (no_revision, not_readable):
            with self.subTest(broken.__name__), \
                    patch.object(hubsetup, "_change_places", lambda one, other: "Invalid argument"):
                shutil.rmtree(self.root_kit, True)
                (self.hub / "release.json").unlink(missing_ok=True)
                self.first(self.installer())
                broken()
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.again()
                self.assertIn("Keep the folder until the hub takes its first release", str(stop.exception))
                self.assertNotRegex(str(stop.exception), "remove|As root")
                self.release(self.revisions[1], version="2026.11.201")
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone()
                self.by_hand(str(stop.exception))

    def test_a_key_file_that_was_damaged_says_what_brings_it_back(self):
        """Without its keys the clone trusts no release, and the command for a broken clone would not help: the program
        reads the keys of the same folder. git has the file. A release of another key gets no such words."""
        for how, data in (("missing", None), ("empty", b""), ("cut", b"c2hvcnQ="),
                          ("another", base64.b64encode(releases.public_key(OTHER_SEED)) + b"\n")):
            with self.subTest(how):
                shutil.rmtree(self.root_kit, True)
                self.release(self.revisions[0])
                self.clone()
                key = self.root_kit / "release-key.pub"
                key.unlink()
                if data is not None:
                    key.write_bytes(data)
                self.release(self.revisions[1], version="2026.11.201")
                with self.assertRaises(hubsetup.Stop) as stop:
                    self.clone()
                self.assertIn("not a release that this clone can trust", str(stop.exception))
                words = re.search(r"As root, once: (git -C \S+ checkout HEAD -- release-key\.pub)$", str(stop.exception))
                self.assertIsNotNone(words, str(stop.exception))
                subprocess.run(["sh", "-c", words[1]], check=True, capture_output=True)
                self.assertEqual(self.clone()["state"], "moved")
        self.release(self.commit("release 3", 3), seed=OTHER_SEED, version="2026.11.202")
        with self.assertRaises(hubsetup.Stop) as stop:
            self.clone()
        self.assertIn("not a release that this clone can trust", str(stop.exception))
        self.assertNotIn("As root", str(stop.exception))

    @on_linux
    def test_a_lock_among_the_objects_does_not_come_with_the_copy(self):
        """git's lock for its packing is a file among the objects, and a git that was killed leaves it there. In a
        copy, and in each copy of that copy, git would never pack the objects again."""
        def git(*args, **kw):
            return hubsetup.git_root("-c", "fetch.unpackLimit=1", "-c", "gc.autoPackLimit=3", *args, **kw)

        self.release(self.revisions[0])
        self.clone(git=git)
        (self.root_kit / ".git" / "objects" / "maintenance.lock").write_bytes(b"")
        for n in range(3, 13):
            self.release(self.commit(f"release {n}", n), version=f"2026.12.{n}")
            self.assertEqual(self.clone(git=git)["state"], "moved")
            self.assertEqual([str(one) for one in (self.root_kit / ".git").rglob("*.lock")], [])
        self.assertLessEqual(self.counted()["packs"], 4)

    # ---- before the hub's first release: the installer's own tree gives the first clone

    def installer(self, at=0):
        """The installer's own tree, as /root/fleet-kit is: a clone of the published repository at one commit."""
        tree = self.tmp / "installer"
        if not tree.exists():
            self.git("clone", "-q", str(self.published), str(tree))
        self.git("checkout", "-q", "--detach", self.revisions[at], cwd=tree)
        return os.path.realpath(tree)

    def installer_copy(self, name):
        """One more clone of the published repository, at its first commit."""
        tree = self.tmp / name
        self.git("clone", "-q", str(self.published), str(tree))
        self.git("checkout", "-q", "--detach", self.revisions[0], cwd=tree)
        return os.path.realpath(tree)

    def first(self, tree, alone=lambda path: True, first=True, **more):
        """kit-clone as hub.sh runs it in the run that makes the hub: with the installer's word, from its tree."""
        return hubsetup.kit_clone(checkout=str(self.hub), source=str(self.published), root_kit=str(self.root_kit),
                                  own=self.give, first=first, tree=tree, alone=alone, **more)

    def again(self, **more):
        """kit-clone as the app's steps run it: from root's clone, with no word of the installer."""
        return self.first(str(self.root_kit), first=False, **more)

    def test_a_new_hub_gets_its_first_clone_from_the_installers_own_tree(self):
        tree = self.installer()
        self.assertEqual(self.first(tree), {"revision": self.revisions[0], "version": None, "state": "made"})
        self.assertEqual(self.head(), self.revisions[0])
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
        self.assertEqual(self.owned, [str(self.root_kit)])
        self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")
        # Its origin is the published repository, as in a clone that a release made, and never the installer's tree
        self.assertEqual(self.git("remote", "get-url", "origin", cwd=self.root_kit), str(self.published))
        # A second run, from the clone itself as the app's steps run it, changes nothing while no release is there
        self.assertEqual(self.again(), {"revision": self.revisions[0], "version": None, "state": "kept"})
        self.assertEqual(self.head(), self.revisions[0])
        self.assertEqual(self.owned, [str(self.root_kit)])
        # And so does the installer's own second run, which finds the clone there
        self.assertEqual(self.first(tree)["state"], "kept")
        self.assertEqual(self.owned, [str(self.root_kit)])

    def test_without_the_installers_word_no_tree_gives_a_clone(self):
        """The first clone with no signed release is the installer's alone, in the run that makes the hub. A hand
        command, a later run of the installer and the app's steps run with no word: also from a tree that is root's
        alone, and also when the hub's user took release.json away, they make no clone."""
        tree = self.installer()
        asked = []
        with self.assertRaises(hubsetup.Stop) as stop:
            self.first(tree, first=False, alone=lambda path: asked.append(path) or True)
        self.assertIn("carries no release.json", str(stop.exception))
        self.assertEqual(asked, [])                                     # the tree is not even asked about
        self.assertFalse(self.root_kit.exists())
        self.assertEqual(self.owned, [])
        # With a signed release there, the same run makes the clone at that release, as before
        self.release(self.revisions[1], version="2026.11.201")
        self.assertEqual(self.first(tree, first=False, keys=(releases.public_key(SEED),))["state"], "made")
        self.assertEqual(self.head(), self.revisions[1])

    def test_only_a_tree_that_is_roots_alone_gives_the_first_clone(self):
        tree = self.installer()
        asked, ran = [], []

        def git(*args, **kwargs):
            ran.append(args)
            return hubsetup.git_root(*args, **kwargs)

        with self.assertRaises(hubsetup.Stop) as stop:
            self.first(tree, alone=lambda path: asked.append(path) or False, git=git)
        self.assertIn("gives no first clone", str(stop.exception))
        self.assertEqual(asked, [tree])                                 # the tree itself was asked about,
        self.assertEqual(ran, [])                                       # before git read anything in it
        # A folder inside a checkout is not the installer's tree, and neither is a folder with no commit
        inside = os.path.join(tree, "inside")
        os.mkdir(inside)
        bare = self.tmp / "no-commit"
        self.git("init", "-q", str(bare))
        # A `.git` that is a file names a repository elsewhere: git would read that one, so it gives no clone
        elsewhere = self.tmp / "worktree"
        self.git("worktree", "add", "-q", "--detach", str(elsewhere), self.revisions[0], cwd=tree)
        self.assertTrue((elsewhere / ".git").is_file())
        for folder in (inside, os.path.realpath(bare), os.path.realpath(self.tmp), os.path.realpath(elsewhere)):
            with self.assertRaises(hubsetup.Stop) as stop:
                self.first(folder)
            self.assertIn("gives no first clone", str(stop.exception))
        # And so does a tree whose own `.git` sends git to the objects or the refs of another folder
        other = self.installer_copy("other")
        for sends in (Path(other, ".git", "objects", "info", "alternates"), Path(other, ".git", "commondir")):
            sends.write_text(str(self.published / ".git" / "objects") + "\n")
            with self.assertRaises(hubsetup.Stop) as stop:
                self.first(other)
            self.assertIn("gives no first clone", str(stop.exception))
            sends.unlink()
        self.assertFalse(self.root_kit.exists())
        self.assertEqual(self.owned, [])
        self.assertEqual(self.first(other)["state"], "made")            # the same tree with neither file

    def test_roots_alone_asks_for_root_on_the_folder_all_of_it_and_each_folder_above(self):
        tree = Path(self.installer())
        self.assertFalse(hubsetup.roots_alone(str(tree)))               # this test's user owns it
        real = os.lstat

        def rooted(changed):
            """os.lstat as if root owned every path and nobody else could write one, but for `changed`."""
            def lstat(path, *args, **kwargs):
                info = real(path, *args, **kwargs)
                uid, mode = changed.get(os.fspath(path), (0, info.st_mode & ~0o022))
                return SimpleNamespace(st_uid=uid, st_mode=mode)
            return patch.object(hubsetup.os, "lstat", lstat)

        folder = stat.S_IFDIR | 0o755
        with rooted({}):
            self.assertTrue(hubsetup.roots_alone(str(tree)))
        for changed in ({str(tree): (501, folder)},                                 # the tree is another user's
                        {str(tree / "hubsetup.py"): (0, stat.S_IFREG | 0o664)},     # a group can write a file of it
                        {str(tree / ".git" / "HEAD"): (501, stat.S_IFREG | 0o644)},
                        {str(tree / ".git" / "objects"): (0, stat.S_IFDIR | 0o757)},    # anybody can add an object
                        {str(tree.parent): (0, stat.S_IFDIR | 0o777)},              # anybody can swap the tree itself
                        {str(tree.parent.parent): (501, folder)}):                  # or a folder above it
            with rooted(changed):
                self.assertFalse(hubsetup.roots_alone(str(tree)), changed)
        # A link in the tree leads out of what was checked: to a folder (which a walk does not enter) or to a file
        outside = self.tmp / "outside"
        outside.mkdir()
        for name, target in (("linked-folder", outside), (os.path.join(".git", "linked"), outside),
                             ("linked-file", tree / "hubsetup.py")):
            link = tree / name
            link.symlink_to(target)
            with rooted({}):
                self.assertFalse(hubsetup.roots_alone(str(tree)), name)
            link.unlink()
        with rooted({}):
            self.assertTrue(hubsetup.roots_alone(str(tree)))
            self.assertFalse(hubsetup.roots_alone(str(tree / "hubsetup.py")))       # a file is no tree

    def test_the_first_release_moves_the_clone_forward_under_the_clones_own_keys(self):
        self.first(self.installer())
        # A release that another key signed is refused, also when the run is given that key: the clone has its own
        self.release(self.revisions[1], seed=OTHER_SEED)
        with self.assertRaises(hubsetup.Stop) as stop:
            self.again(keys=(releases.public_key(OTHER_SEED),))
        self.assertIn("not a release that this clone can trust", str(stop.exception))
        self.assertEqual(self.head(), self.revisions[0])
        self.release(self.revisions[1], version="2026.11.201")
        self.assertEqual(self.again(), {"revision": self.revisions[1], "version": "2026.11.201", "state": "moved"})
        self.assertEqual(self.head(), self.revisions[1])

    def test_a_release_before_the_installers_revision_is_refused(self):
        self.first(self.installer(at=1))
        self.release(self.revisions[0])
        with self.assertRaises(hubsetup.Stop) as stop:
            self.again()
        self.assertIn("does not descend from the revision", str(stop.exception))
        self.assertEqual(self.head(), self.revisions[1])

    def test_a_release_json_that_is_there_and_cannot_be_trusted_still_stops(self):
        """Only a checkout with no release.json is a hub before its first release. A file that is there and is not a
        signed manifest, a link, and a checkout that is not there stop the run, with a clone and without one."""
        tree = self.installer()
        elsewhere = self.tmp / "elsewhere.json"
        elsewhere.write_text("{}")
        gone = self.tmp / "no-checkout"

        def cases():
            (self.hub / "release.json").write_text("not JSON")
            yield str(self.hub)
            (self.hub / "release.json").write_text(json.dumps({"revision": self.revisions[1]}))     # no signature
            yield str(self.hub)
            (self.hub / "release.json").unlink()
            (self.hub / "release.json").symlink_to(elsewhere)
            yield str(self.hub)
            (self.hub / "release.json").unlink()
            (self.hub / "release.json").symlink_to(self.tmp / "nothing-there")                     # a link to nothing
            yield str(self.hub)
            (self.hub / "release.json").unlink()
            yield str(gone)
            link = self.tmp / "linked-checkout"
            if not link.is_symlink():
                link.symlink_to(self.hub)                               # a link to a checkout is not a checkout
            yield str(link)

        def run(checkout, kit, first):
            return hubsetup.kit_clone(checkout=checkout, source=str(self.published), root_kit=str(self.root_kit),
                                      own=self.give, first=first, tree=kit, alone=lambda path: True)

        for checkout in cases():
            with self.assertRaises(hubsetup.Stop) as stop:
                run(checkout, tree, True)                               # also on the installer's word
            self.assertNotIn("gives no first clone", str(stop.exception))
            self.assertFalse(self.root_kit.exists(), checkout)
        self.first(tree)
        for checkout in cases():
            for word in (False, True):
                with self.assertRaises(hubsetup.Stop):
                    run(checkout, str(self.root_kit), word)
            self.assertEqual(self.head(), self.revisions[0], checkout)
        self.assertEqual(self.owned, [str(self.root_kit)])

    def test_a_first_clone_that_stopped_before_its_files_is_finished_by_the_next_run(self):
        """The first clone's steps are: the clone with no files, its origin, its files, its owner. A run that stopped
        after the first of them leaves a clone with the installer's commit, no file, and the installer's tree as its
        origin. The next run, of the app or of the installer, makes it whole."""
        tree = self.installer()
        self.git("clone", "-q", "--no-checkout", "--no-local", tree, str(self.root_kit))
        self.assertFalse((self.root_kit / "hubsetup.py").exists())
        self.assertEqual(self.again(), {"revision": self.revisions[0], "version": None, "state": "kept"})
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
        self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")
        self.assertEqual(self.git("remote", "get-url", "origin", cwd=self.root_kit), str(self.published))
        self.assertEqual(self.owned, [str(self.root_kit)])

    def test_a_clone_folder_with_no_commit_stops_and_says_what_brings_it_back(self):
        self.git("init", "-q", str(self.root_kit))
        with self.assertRaises(hubsetup.Stop) as stop:
            self.again()
        self.assertIn("names no revision. Keep the folder until the hub takes its first release", str(stop.exception))

    def test_a_clone_whose_files_were_changed_gets_its_own_files_again(self):
        self.first(self.installer())
        (self.root_kit / "hubsetup.py").unlink()
        (self.root_kit / "stray.py").write_text("# not of the release\n")
        self.assertEqual(self.again()["state"], "kept")
        self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
        self.assertFalse((self.root_kit / "stray.py").exists())
        self.assertEqual(self.owned, [str(self.root_kit)] * 2)          # given to root again after the repair
        self.assertEqual(self.head(), self.revisions[0])

    @on_linux
    def test_a_clone_that_was_cut_off_is_made_whole_before_the_first_release_too(self):
        for how in self.CUTS:
            with self.subTest(how):
                shutil.rmtree(self.root_kit, True)
                self.first(self.installer())
                self.cut_off(how)
                self.assertEqual(self.again(), {"revision": self.revisions[0], "version": None, "state": "kept"})
                self.assertEqual((self.root_kit / "hubsetup.py").read_text(), "# the installer of release 1\n")
                self.assertEqual(self.git("status", "--porcelain", cwd=self.root_kit), "")

    def test_a_hub_that_has_a_release_and_a_clone_is_read_as_before(self):
        """The hub of before this change: its clone was made at a signed release, and each run reads the manifest."""
        self.release(self.revisions[0])
        self.assertEqual(self.clone()["state"], "made")
        asked = []
        for word in (False, True):
            self.assertEqual(self.first(str(self.root_kit), first=word, alone=lambda path: asked.append(path) or True),
                             {"revision": self.revisions[0], "version": "2026.11.200", "state": "there"})
        self.assertEqual(asked, [])                                     # no tree is asked about where a release is
        self.assertEqual(self.owned, [str(self.root_kit)])


if __name__ == "__main__":
    unittest.main()
