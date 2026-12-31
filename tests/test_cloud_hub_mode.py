"""A Founderizer Cloud hub (Wave C2b): root's hub.json and bootstrap-owner.json at its start, revoked.txt's shared lock,
no owner and no device on the hub's own port, a certificate's own renewal, a device paired in one call, servers that
join side by side with their cloud codes and no Tailscale, and the owner's launch window with its launch_pin. Round 1
of its audit (C2b-M1 to M5, S1 to S9): one hub takes hub.json and the socket, a cloud team.json passes the rules with
no hub.json, step (c)'s look, the owner's own hand for a device's certificate, renewal by the certificate alone,
launch_pin again, the fleet id first, a socket that waits for its owner, a cloud join with no SSH, one write for a
pairing, a revoke of a renewal chain and never of the last owner, no restore, a stable bootstrap mark, and a join
line that runs again after its hour.

Local only: Unix sockets and 127.0.0.1 in temporary folders (test_ui_api.OwnerAPI's hub, whose X-Test-Source gives
the other addresses, and real `python3 -m hub` processes on 127.0.0.1). OpenSSL 3 signs the certificates, as in
test_cloud_hub.

python3 -m unittest -v test_cloud_hub_mode
"""

import contextlib
import fcntl
import hashlib
import http.client
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from unittest.mock import patch

import cloud_gate
import cloud_hub
import hub
import leftovers
import refusal_words
import test_cloud_hub
import test_ui_api

FLEET = "0123456789abcdef"
CIDR, HUB_IP = "10.77.0.0/24", "10.77.0.2"
HOST = test_cloud_hub.CLOUD_HOST
OWNER_KEY = "the-owner-s-bearer-key-" + "a" * 32
TEAM = {"hub": {"machine": "hub", "port": 8765}, "addresses": {"owner": hub.CLOUD_OWNER, "hub": HUB_IP},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": ["shell", "web"]}}}
PROFILE = ("# Profile: manager\n\nWritten by the owner. Agents cannot change it.\n\n**Character.** Careful.\n\n"
           "**Responsible for.** Its work.\n\n**May do without asking.** Read files.\n\n**Must ask first.** Spending.\n")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main",
                           "-c", "commit.gpgsign=false", *args], cwd=cwd, check=True, capture_output=True,
                          text=True, stdin=subprocess.DEVNULL).stdout.strip()


def hub_json(folder, **changes):
    """hub.json as root's first boot writes it (hubsetup.cloud_hub_text, frozen in lanes/cloud-bootstrap.md), in a test
    folder: socket_mode is an integer, and `listen` is root's own key."""
    conf = {"v": 1, "cloud_mode": True, "fleet_id": FLEET, "hub_hostname": HOST, "private_cidr": CIDR,
            "hub_private_ip": HUB_IP, "socket": str(folder / "hub.sock"), "socket_mode": 0o600,
            "gate_uid": os.getuid(), "ca_dir": str(folder / "ca"), "revoked": str(folder / "revoked.txt"),
            "revoked_lock": str(folder / "revoked.lock"), "bootstrap_owner": str(folder / "bootstrap-owner.json"),
            "hosts": [HOST], "listen": "203.0.113.10", "git_daemon": False}
    conf.update(changes)
    path = folder / "hub.json"
    path.write_text(json.dumps({k: v for k, v in conf.items() if v is not None}, indent=2, sort_keys=True) + "\n")
    os.chmod(path, 0o640)               # root:<hub user> 640, as hubsetup writes it
    return str(path)


def dispatched_ui_routes():
    """(method, path) of each route of the hub's dispatch under /ui/ whose parts are all fixed (Handler.get and
    Handler.post), read from hub.py, which a fleet carries, and not from the contract files, which it does not."""
    found = set()
    for method, route in (("GET", hub.Handler.get), ("POST", hub.Handler.post)):
        for m in re.finditer(r'parts == \[("ui"(?:, "[^"]*")*)\]', inspect.getsource(route)):
            found.add((method, "/" + "/".join(json.loads("[" + m.group(1) + "]"))))
    return sorted(found)


def owner_json(folder, cert, key, reclaimed=False, revoke_before=0, fleet=FLEET, **more):
    """bootstrap-owner.json as root's first boot and reclaim write it (hubsetup.cloud_owner_text), root:<hub user> 640;
    `more`: keys of a later release."""
    path = folder / "bootstrap-owner.json"
    path.write_text(json.dumps(
        dict({"v": 1, "fleet_id": fleet, "owner_key_sha256": sha(key), "owner_cert_tbs_sha256": cert["tbs_sha256"],
              "owner_cert_cn": cert["cn"], "owner_cert_not_after": int(cert["not_after"]),
              "owner_p256_pub": "an example P-256 key that the central vault keeps", "reclaimed": reclaimed,
              "revoke_before": revoke_before}, **more), indent=2, sort_keys=True) + "\n")
    os.chmod(path, 0o640)


class GateVersions(unittest.TestCase):
    TBS, CN = ("X-Cloud-Device-TBS-SHA256", "a" * 64), ("X-Cloud-Device-CN", "owner-1")

    @staticmethod
    def parse(*lines):
        """What the hub reads from a head of these lines, as its HTTP server gives them: a name can be there twice."""
        head = http.client.HTTPMessage()
        for name, value in lines:
            head[name] = value
        return cloud_hub.parse_cloud_headers(head)

    def test_the_hub_takes_the_gate_of_this_release_and_of_the_one_before_and_no_other(self):
        """C-M9: root moves the gate after the hub's checkout, so a hub that took its own version alone refused every
        owner request in between; a hub that takes any version takes a gate that it does not know."""
        self.assertIn(cloud_gate.VERSION, cloud_hub.GATE_VERSIONS)
        self.assertLessEqual(len(cloud_hub.GATE_VERSIONS), 2)
        for version, more in (("1", ()), ("2", (("X-Cloud-CA", "owner"),))):
            with self.subTest(version=version):
                said = self.parse(("X-Cloud-Gate-Version", version), self.TBS, self.CN, *more)
                self.assertEqual((said["version"], said["tbs_sha256"], said["cn"]), (version, "a" * 64, "owner-1"))
                self.assertEqual(said["ca"], "owner")
        for version in ("", "0", "3", "v1", "1.0"):
            for more in ((), (("X-Cloud-CA", "owner"),)):
                with self.assertRaises(ValueError, msg=version):
                    self.parse(("X-Cloud-Gate-Version", version), self.TBS, self.CN, *more)

    def test_a_certificate_whose_ca_is_not_the_owners_is_never_taken_as_the_owners(self):
        """B-48, step 2b: a gate of version 2 knows two CAs and names the one that vouches for the certificate. Bug: a
        head with no CA, an unknown one or a server's is read as an owner device's, as each head of version 1 is; or a
        version 1 gate, which knows one CA, is believed when it names one."""
        one, two = ("X-Cloud-Gate-Version", "1"), ("X-Cloud-Gate-Version", "2")
        for name, head in (("no CA", (two,)),
                           *((f"CA {ca!r}", (two, ("X-Cloud-CA", ca)))
                             for ca in ("", "worker", "Owner", "hub", "owner,worker", "owner owner")),
                           ("version 1 with the owner's CA", (one, ("X-Cloud-CA", "owner"))),
                           ("version 1 with a server's CA", (one, ("X-Cloud-CA", "worker"))),
                           ("version 1 with an empty CA", (one, ("X-Cloud-CA", "")))):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "X-Cloud-CA"):
                self.parse(*head, self.TBS, self.CN)

    def test_a_header_of_the_gate_that_is_there_twice_is_refused(self):
        """Bug: a head with two values of one of the gate's headers is read by its first one alone, and two readers of
        it can take two callers. The gate sends each header once."""
        good = (("X-Cloud-Gate-Version", "2"), ("X-Cloud-CA", "owner"), self.TBS, self.CN,
                ("X-Cloud-Source", "198.51.100.7"))
        self.assertEqual(self.parse(*good)["source"], "198.51.100.7")
        for again in (*good, ("X-Cloud-Gate-Version", "1"), ("X-Cloud-CA", "worker"),
                      ("x-cloud-device-tbs-sha256", "b" * 64), ("X-Cloud-Device-CN", "owner-2")):
            with self.subTest(again=again), self.assertRaisesRegex(ValueError, "(?i)" + again[0]):
                self.parse(*good, again)


class CloudHub(test_ui_api.OwnerAPI):
    """A cloud hub as root's first boot leaves it: hub.json, a Hub CA, the first owner's certificate and
    bootstrap-owner.json, then the hub's start (cloud_start). The hub's checkout is a clone of a bare repository, so
    team.json commits push (test_servers.Servers)."""

    def setUp(self):
        super().setUp()
        self.cfg = dict(hub.CFG)
        self.dir = Path(tempfile.mkdtemp(prefix="fz-cm-"))
        os.chmod(self.dir, 0o700)
        owners = patch.object(cloud_hub, "CONFIG_OWNERS", (0, os.getuid()))     # root's files, in a test's folder
        owners.start()
        self.addCleanup(owners.stop)
        seed = self.dir / "seed"
        (seed / "profiles").mkdir(parents=True)
        (seed / "team.json").write_text(json.dumps(TEAM, indent=2) + "\n")
        (seed / "profiles" / "manager.md").write_text(PROFILE)
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(self.dir / "origin.git"))
        git("clone", "-q", str(self.dir / "origin.git"), str(self.dir / "kit"))
        hub.CFG.update(team_path=str(self.dir / "kit" / "team.json"), owner_key_dir=str(self.dir))
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = json.loads(json.dumps(TEAM))
        cloud_hub.init_ca(self.dir / "ca")
        self.assertEqual(hub.cloud_load_config(hub_json(self.dir))["fleet_id"], FLEET)
        self.owner = self.issue("owner-1")
        owner_json(self.dir, self.owner, OWNER_KEY)
        self.assertIsNotNone(hub.cloud_start())

    def tearDown(self):
        hub.cloud_stop()
        hub.CFG.clear()
        hub.CFG.update(self.cfg)
        hub.OWNER_KEY.update(stamp=None, value=None)
        hub.CLOUD.update(revoked_dirty=None)
        hub.LAUNCH_PIN_TRIED.clear()
        hub.LAUNCH_PIN_SWEPT["at"] = 0.0
        shutil.rmtree(self.dir, ignore_errors=True)
        super().tearDown()

    def issue(self, cn, days=90):
        _, csr = test_cloud_hub._make_p256_csr(self.dir, f"{cn}-{uuid.uuid4().hex[:6]}")
        return cloud_hub.issue_device_cert(str(self.dir / "ca"), csr, cn, days=days)

    def csr(self):
        return test_cloud_hub._make_p256_csr(self.dir, uuid.uuid4().hex[:8])[1]

    def cloud(self, method, path, cert, key=None, body=None, client="founderizer-swift/1/test", session=None,
              gate=(cloud_gate.VERSION, None)):
        """A request as the gate forwards it on the hub's socket, for the certificate `cert`, with the bearer `key`
        (none: no Authorization at all), the label `client` and the X-Fleet-Session `session`. `gate`: its version,
        and the CA that it names (None: none)."""
        head = {"X-Cloud-Gate-Version": gate[0], "X-Cloud-Device-TBS-SHA256": cert["tbs_sha256"],
                "X-Cloud-Device-CN": cert["cn"], "X-Cloud-Source": "198.51.100.7", "X-Fleet-Client": client}
        if gate[1] is not None:
            head["X-Cloud-CA"] = gate[1]
        if key:
            head["Authorization"] = "Bearer " + key
        if session:
            head["X-Fleet-Session"] = session
        return test_cloud_hub._unix_request(str(self.dir / "hub.sock"), method, path, headers=head, body=body)

    def tcp(self, method, path, key, source):
        """A request to the hub's own port from `source`, with the bearer `key`."""
        head = {"Content-Type": "application/json", "X-Fleet-Client": "founderizer-swift/1/test",
                "Authorization": "Bearer " + key}
        return self.request(path, self.command() if method != "GET" else None, headers=head, source=source)

    def pair(self, kind="iphone", owner=None, **more):
        status, paired = self.cloud("POST", "/ui/cloud/devices/pair", owner or self.owner, OWNER_KEY,
                                    dict({"db": "test-generation", "kind": kind, "csr_pem": self.csr()}, **more))
        self.assertEqual(status, 201, paired)
        return paired

    def renew(self, cert, key=None):
        """POST /ui/cloud/certs/renew as the apps' CloudCertRenewer sends it: the certificate, and no Authorization."""
        return self.cloud("POST", "/ui/cloud/certs/renew", cert, key, {"csr_pem": self.csr()})

    def revoked(self):
        return cloud_hub.read_revocation_list(self.dir / "revoked.txt")

    def fetch(self, source, key=None):
        """A fetch of the fleet's code over the hub's port from `source`, as join.sh makes it with a join code `key`."""
        url = f"{self.base}/code/{hub.served_repository()}/info/refs?service=git-upload-pack"
        head = {"X-Test-Source": source, **({"Authorization": "Bearer " + key, "X-Fleet-Caller": "join"} if key else {})}
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                    urllib.request.Request(url, headers=head), timeout=5) as answer:
                return answer.status
        except urllib.error.HTTPError as answer:
            return answer.code


class Bootstrap(CloudHub):
    def test_the_first_boot_s_owner_is_the_hub_s_before_its_socket_opens(self):
        """C-M1: a cloud hub has no SSH for the owner's key, so the key's SHA-256 and the first owner certificate come
        from root's bootstrap-owner.json, and the owner's first request through the gate is answered."""
        self.assertEqual(hub.owner_key()["sha256"], sha(OWNER_KEY))
        row = hub.q1("SELECT device, role, cn, revoked_at FROM cloud_device_certs WHERE tbs_sha256=?",
                     (self.owner["tbs_sha256"],))
        self.assertEqual(dict(row), {"device": "owner", "role": "owner", "cn": "owner-1", "revoked_at": None})
        self.assertEqual(hub.kv_get("fleet_id"), FLEET)
        self.assertEqual(self.revoked(), set())
        self.assertEqual(self.cloud("GET", "/ui/state", self.owner, OWNER_KEY)[0], 200)

    def test_a_restart_takes_the_same_file_once_and_never_puts_an_older_key_back(self):
        """The file stays in root's folder, which the hub cannot change, so it is read at each start: a key that the
        owner's computer registered since must outlive a restart, or each restart locks the owner out."""
        later = "a-key-that-the-owner-s-computer-registered-later-" + "c" * 16
        hub.keep_owner_key(sha(later))
        hub.cloud_stop()
        self.assertIsNotNone(hub.cloud_start())
        self.assertEqual(hub.owner_key()["sha256"], sha(later))
        self.assertEqual(self.cloud("GET", "/ui/state", self.owner, later)[0], 200)

    def test_a_reclaim_revokes_each_certificate_of_before_it_and_the_new_owner_gets_in(self):
        """C2a-M2: after the operator's reclaim, the lost device's renewals and the phones' certificates, which root
        never knew, are revoked before the socket opens, root's own digests stay, and the new owner's key is the key.
        A reclaim revokes them all, also a renewal that the hub dated after the reclaim's second (a clock that the
        provider's console stepped back), not only those of before revoke_before."""
        t0 = int(time.time())
        phone, renewal = self.issue("iphone"), self.issue("owner-1")
        hub.cloud_cert_register(phone["tbs_sha256"], "iphone", "device", "iphone", phone["not_after"])
        hub.cloud_cert_register(renewal["tbs_sha256"], "owner", "owner", "owner-1", renewal["not_after"], t0 + 30)
        hub.cloud_stop()
        root_added = "e" * 64                   # cloud-reclaim --revoke-tbs, written by root (hubsetup.cloud_revoke)
        (self.dir / "revoked.txt").write_text(f"{root_added}\n# end\n")
        new_owner, new_key = self.issue("owner-reclaim-1"), "the-new-owner-s-bearer-key-" + "d" * 24
        owner_json(self.dir, new_owner, new_key, reclaimed=True, revoke_before=t0)
        self.assertIsNotNone(hub.cloud_start())
        self.assertEqual(self.revoked(), {self.owner["tbs_sha256"], phone["tbs_sha256"], renewal["tbs_sha256"],
                                          root_added})
        self.assertEqual(hub.owner_key()["sha256"], sha(new_key))
        self.assertEqual(self.cloud("GET", "/ui/state", new_owner, new_key)[0], 200)
        for lost in (self.owner, renewal):
            status, said = self.cloud("GET", "/ui/state", lost, OWNER_KEY)
            self.assertEqual((status, said.get("auth")), (403, "cloud_cert_revoked"))

    def test_revoke_before_alone_revokes_what_the_hub_registered_until_then(self):
        t0 = time.time()
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": hub.CLOUD_DEVICE_ADDRESS}}
        before, after = self.issue("iphone"), self.issue("iphone")
        hub.cloud_cert_register(before["tbs_sha256"], "iphone", "device", "iphone", before["not_after"], t0 - 60)
        hub.cloud_cert_register(after["tbs_sha256"], "iphone", "device", "iphone", after["not_after"], t0 + 60)
        hub.cloud_stop()
        owner_json(self.dir, self.owner, OWNER_KEY, revoke_before=int(t0))
        self.assertIsNotNone(hub.cloud_start())
        self.assertEqual(self.revoked(), {before["tbs_sha256"]})

    def test_a_key_that_a_later_release_reads_takes_no_reclaim_again(self):
        """C2b-S8: the mark was a hash of each key that the hub read of the file, so a release that reads one more key
        found a new mark on each reclaimed hub, took the file again, and revoked each certificate of the owner's
        devices since the reclaim. The mark is of reclaimed, revoke_before and the owner certificate alone."""
        t0 = int(time.time())
        hub.cloud_stop()
        owner = self.issue("owner-reclaim-1")
        owner_json(self.dir, owner, OWNER_KEY, reclaimed=True, revoke_before=t0)
        self.assertIsNotNone(hub.cloud_start())
        paired = self.pair(owner=owner)
        hub.cloud_stop()
        owner_json(self.dir, owner, OWNER_KEY, reclaimed=True, revoke_before=t0, a_later_key="a later release's")
        with patch.object(cloud_hub, "BOOTSTRAP_KEYS", cloud_hub.BOOTSTRAP_KEYS | {"a_later_key"}):
            self.assertIsNotNone(hub.cloud_start())
        self.assertNotIn(paired["tbs_sha256"], self.revoked())
        self.assertEqual(self.cloud("GET", "/ui/state", paired, paired["device_key"])[0], 200)
        self.assertEqual(hub.kv_get(hub.CLOUD_BOOTSTRAP_TAKEN), sha(json.dumps(
            {"owner_cert_tbs_sha256": owner["tbs_sha256"], "reclaimed": True, "revoke_before": t0},
            sort_keys=True, separators=(",", ":"))))

    def test_a_file_that_cannot_be_taken_keeps_the_socket_shut(self):
        """A reclaim that the hub cannot read must not let a lost device in through the old state."""
        hub.cloud_stop()
        for bad in ({"fleet": "fedcba9876543210"}, {"reclaimed": True, "revoke_before": 0}):
            owner_json(self.dir, self.owner, OWNER_KEY, **bad)
            self.assertIsNone(hub.cloud_start(), bad)
            self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)
            self.assertFalse((self.dir / "hub.sock").exists())


class HubConfig(CloudHub):
    def test_root_s_hub_json_is_the_hub_s_cloud_settings(self):
        """C-M8, C2a-S7: the unit stays `python3 -m hub`, so hub.json alone makes a cloud hub, with C2a's integer
        socket mode and both optional paths' defaults."""
        hub.CFG.clear()
        hub.CFG.update(self.cfg)
        hub.cloud_load_config(hub_json(self.dir, socket_mode=432, gate_uid=999, revoked_lock=None,
                                       bootstrap_owner=None))
        self.assertTrue(hub.cloud_mode())
        self.assertEqual({k: hub.CFG[k] for k in ("cloud_socket", "cloud_socket_mode", "cloud_gate_uid",
                                                  "cloud_ca_dir", "cloud_revoked_path", "cloud_revoked_lock",
                                                  "cloud_bootstrap_owner", "cloud_hosts", "cloud_fleet_id",
                                                  "cloud_private_cidr", "cloud_hub_ip", "cloud_config_error")},
                         {"cloud_socket": str(self.dir / "hub.sock"), "cloud_socket_mode": 0o660,
                          "cloud_gate_uid": 999, "cloud_ca_dir": str(self.dir / "ca"),
                          "cloud_revoked_path": str(self.dir / "revoked.txt"),
                          "cloud_revoked_lock": "/var/lib/founderizer-cloud/revoked.lock",
                          "cloud_bootstrap_owner": "/etc/founderizer/cloud/bootstrap-owner.json",
                          "cloud_hosts": [HOST], "cloud_fleet_id": FLEET, "cloud_private_cidr": CIDR,
                          "cloud_hub_ip": HUB_IP, "cloud_config_error": None})
        hub.CFG.clear()
        hub.CFG.update(self.cfg)
        self.assertIsNone(hub.cloud_load_config(str(self.dir / "no-hub.json")))
        self.assertFalse(hub.cloud_mode())

    def test_a_hub_json_that_cannot_be_taken_keeps_cloud_mode_and_the_socket_shut(self):
        """A broken file never turns a cloud hub into one whose owner is an address, and never opens its socket."""
        hub.cloud_stop()
        bad = [{"socket_mode": "0660"}, {"socket_mode": 0o666}, {"git_daemon": True}, {"private_cidr": "8.8.8.0/24"},
               {"private_cidr": "10.77.0.0/29"}, {"hub_private_ip": "10.77.0.255"}, {"hub_private_ip": "10.77.0.0"},
               {"fleet_id": "ABC"}, {"hosts": ["other.example.com"]}, {"v": 2}]
        for change in bad:
            hub.CFG.clear()
            hub.CFG.update(self.cfg)
            self.assertIsNone(hub.cloud_load_config(hub_json(self.dir, **change)), change)
            self.assertTrue(hub.cloud_mode(), change)
            self.assertIsNone(hub.cloud_start(), change)
            self.assertFalse((self.dir / "hub.sock").exists(), change)
        (self.dir / "hub.json").write_text('{"v": 1, "v": 1, "cloud_mode": true}')
        self.assertIsNone(hub.cloud_load_config(str(self.dir / "hub.json")))
        self.assertIn("twice", hub.CFG["cloud_config_error"])

    def test_a_cloud_hub_json_with_no_gate_uid_is_not_taken(self):
        """Backlog 46 L1: hub.json's gate_uid null, or no gate_uid at all, was taken in cloud mode, and the hub then
        asked no peer uid on its socket (the gate's own route). Root's first boot always writes the gate's uid
        (hubsetup.cloud_hub_text), so a cloud hub.json without it is not root's: it is refused, cloud mode stays and
        the socket stays shut."""
        conf = json.loads(Path(hub_json(self.dir)).read_text())
        self.assertEqual(cloud_hub.hub_config(conf)["gate_uid"], os.getuid())
        for value in (None, "absent"):
            changed = dict(conf, gate_uid=value) if value is None else {k: v for k, v in conf.items() if k != "gate_uid"}
            with self.assertRaisesRegex(ValueError, "gate_uid", msg=value):
                cloud_hub.hub_config(changed)
        self.assertEqual(cloud_hub.hub_config({"v": 1, "cloud_mode": False}), {"cloud_mode": False})
        hub.cloud_stop()
        for text in (json.dumps(dict(conf, gate_uid=None)), json.dumps({k: v for k, v in conf.items()
                                                                         if k != "gate_uid"})):
            (self.dir / "hub.json").write_text(text)
            os.chmod(self.dir / "hub.json", 0o640)
            hub.CFG.clear()
            hub.CFG.update(self.cfg)
            self.assertIsNone(hub.cloud_load_config(str(self.dir / "hub.json")), text)
            self.assertIn("gate_uid", hub.CFG["cloud_config_error"])
            self.assertTrue(hub.cloud_mode())
            self.assertIsNone(hub.cloud_start())
            self.assertFalse((self.dir / "hub.sock").exists())

    def test_root_s_files_are_taken_only_as_root_s_with_no_write_for_others(self):
        """The audit's low note: hub.json may become 644 (C2a R2 N8), and either file names the hub's CA, its
        revoked.txt and its owner. Root's 640, 644 and 600 are taken; a file that its group or others can write, a
        link, or a file of another user is not, and keeps the socket shut."""
        path = Path(hub_json(self.dir))
        for mode in (0o640, 0o644, 0o600):
            os.chmod(path, mode)
            self.assertEqual(cloud_hub.read_json_file(path)["fleet_id"], FLEET, oct(mode))
        for mode in (0o660, 0o642, 0o646):
            os.chmod(path, mode)
            with self.assertRaisesRegex(ValueError, "written by its group or by others", msg=oct(mode)):
                cloud_hub.read_json_file(path)
        os.chmod(path, 0o640)
        (self.dir / "link.json").symlink_to(path)
        with self.assertRaises(OSError):
            cloud_hub.read_json_file(self.dir / "link.json")
        with patch.object(cloud_hub, "CONFIG_OWNERS", (os.getuid() + 1,)):
            with self.assertRaisesRegex(ValueError, "not root's"):
                cloud_hub.read_json_file(path)
            hub.cloud_stop()
            self.assertIsNone(hub.cloud_load_config(str(path)))
            self.assertTrue(hub.cloud_mode())
            self.assertIsNone(hub.cloud_start())
            self.assertFalse((self.dir / "hub.sock").exists())

    def test_the_hub_takes_each_private_range_and_address_that_root_s_first_boot_takes(self):
        """The audit's low note: the hub refused a hub address at .1 and took a /29, while root's first boot
        (hubsetup.cloud_range, cloud_private_ip) took .1 and stopped at /28: a hub.json that root wrote could keep
        the socket shut. Both now hold one rule."""
        import hubsetup
        for cidr in ("10.0.0.0/16", "10.77.0.0/24", "192.168.4.0/28", "10.77.0.0/29", "10.0.0.0/15", "8.8.8.0/24",
                     "10.77.0.1/24"):
            try:
                hubsetup.cloud_range(cidr)
                root_takes = True
            except hubsetup.Stop:
                root_takes = False
            try:
                cloud_hub.private_network(cidr)
                hub_takes = True
            except ValueError:
                hub_takes = False
            self.assertEqual(hub_takes, root_takes, cidr)
        network = cloud_hub.private_network(CIDR)
        for ip in ("10.77.0.1", "10.77.0.2", "10.77.0.254", "10.77.0.0", "10.77.0.255", "10.78.0.1"):
            try:
                hubsetup.cloud_private_ip(ip, CIDR)
                root_takes = True
            except hubsetup.Stop:
                root_takes = False
            try:
                cloud_hub.private_host(ip, network)
                hub_takes = True
            except ValueError:
                hub_takes = False
            self.assertEqual(hub_takes, root_takes, ip)


class RevokedLock(CloudHub):
    def test_root_s_digests_survive_each_write_of_the_hub_which_waits_for_root_s_lock(self):
        """C2a-M2: root's cloud-reclaim reads revoked.txt, adds its digests and writes it, under revoked.lock, while
        the hub runs. A hub write that did not wait, or that wrote from its records alone, took them away for good."""
        phone = self.issue("iphone")
        hub.cloud_cert_register(phone["tbs_sha256"], "iphone", "device", "iphone", phone["not_after"])
        root_added, held, done = "f" * 64, threading.Event(), threading.Event()

        def root():                 # hubsetup.cloud_revoke: its read and its write under the shared lock
            fd = os.open(self.dir / "revoked.lock", os.O_RDWR | os.O_CREAT, 0o660)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                kept = self.revoked()
                held.set()
                time.sleep(0.3)
                (self.dir / "revoked.txt").write_text("".join(f"{d}\n" for d in sorted(kept | {root_added}))
                                                      + "# end\n")
            finally:
                os.close(fd)
                done.set()
        threading.Thread(target=root, daemon=True).start()
        self.assertTrue(held.wait(5))
        hub.cloud_cert_revoke_tbs(phone["tbs_sha256"])
        hub.cloud_sync_revocations(best_effort=False)
        self.assertTrue(done.wait(5))
        self.assertEqual(self.revoked(), {phone["tbs_sha256"], root_added})
        hub.cloud_sync_revocations(best_effort=False)       # each later write keeps it too
        self.assertEqual(self.revoked(), {phone["tbs_sha256"], root_added})
        fd = os.open(self.dir / "revoked.lock", os.O_RDWR)
        try:                        # a lock that root holds for longer than the hub waits: the hub writes nothing
            fcntl.flock(fd, fcntl.LOCK_EX)
            before = (self.dir / "revoked.txt").read_bytes()
            hub.cloud_cert_revoke_tbs(self.owner["tbs_sha256"])
            with patch.object(cloud_hub, "REVOKED_LOCK_WAIT", 0.2), self.assertRaises(TimeoutError):
                hub.cloud_sync_revocations(best_effort=False)
            self.assertEqual((self.dir / "revoked.txt").read_bytes(), before)
        finally:
            os.close(fd)

    def test_no_thread_waits_for_root_s_lock_while_it_holds_the_hub_s_lock(self):
        """Backlog 46 L2: a write of revoked.txt took LOCK and then waited up to REVOKED_LOCK_WAIT (10 s) for root's
        revoked.lock, so while root's cloud-reclaim held it every request of the hub waited too. A write takes root's
        lock before LOCK; one that holds LOCK already tries root's lock once, and leaves the write to the thread of
        this hub that waits for it, or with none to a thread of its own, which writes once root lets go."""
        phone, other = self.issue("iphone"), self.issue("ipad")
        hub.cloud_cert_register(phone["tbs_sha256"], "iphone", "device", "iphone", phone["not_after"])
        hub.cloud_cert_register(other["tbs_sha256"], "ipad", "device", "ipad", other["not_after"])
        fd = os.open(self.dir / "revoked.lock", os.O_RDWR | os.O_CREAT, 0o660)
        writer, out, took = None, {}, False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)              # root's cloud-reclaim holds it
            hub.cloud_cert_revoke_tbs(phone["tbs_sha256"])

            def write():
                try:
                    out["value"] = hub.cloud_sync_revocations(best_effort=False)
                except BaseException as e:      # noqa: BLE001 - the test reads it below
                    out["error"] = e
            writer = threading.Thread(target=write, daemon=True)
            writer.start()
            time.sleep(0.3)                                 # the writer waits for root's lock now
            took = hub.LOCK.acquire(timeout=1)
            self.assertTrue(took, "a write of revoked.txt held LOCK while it waited for root's lock")
            start = time.monotonic()
            self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))     # under LOCK: one try, no wait
            self.assertLess(time.monotonic() - start, 1.0)
        finally:
            if took:
                hub.LOCK.release()
            os.close(fd)
        writer.join(5)
        self.assertFalse(writer.is_alive())
        self.assertNotIn("error", out)
        self.assertEqual(self.revoked(), {phone["tbs_sha256"]})
        fd = os.open(self.dir / "revoked.lock", os.O_RDWR)
        try:                                                # root alone holds it, and no thread of the hub waits
            fcntl.flock(fd, fcntl.LOCK_EX)
            with hub.LOCK:
                hub.cloud_cert_revoke_tbs(other["tbs_sha256"])
                start = time.monotonic()
                self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))
                self.assertLess(time.monotonic() - start, 1.0)
            self.assertEqual(self.revoked(), {phone["tbs_sha256"]})
        finally:
            os.close(fd)
        later = hub.CLOUD.get("revoked_retry")
        self.assertIsNotNone(later)
        later.join(5)
        self.assertFalse(later.is_alive())
        self.assertEqual(self.revoked(), {phone["tbs_sha256"], other["tbs_sha256"]})

    def revoke_in_the_writer_s_gap(self, strict):
        """A writer outside LOCK has written revoked.txt and let LOCK go, and still holds root's lock (it closes it
        next): it is paused right there, and a revocation is committed under LOCK in that gap and synced. Answers the
        two digests and the sync's own outcome, once the writer and the retry have ended."""
        phone, other = self.issue("iphone"), self.issue("ipad")
        hub.cloud_cert_register(phone["tbs_sha256"], "iphone", "device", "iphone", phone["not_after"])
        hub.cloud_cert_register(other["tbs_sha256"], "ipad", "device", "ipad", other["not_after"])
        hub.cloud_cert_revoke_tbs(phone["tbs_sha256"])
        real, gap, go, out = cloud_hub.revocation_lock, threading.Event(), threading.Event(), {}

        @contextlib.contextmanager
        def paused(path, wait=None):
            with real(path, wait=wait):
                yield
                if threading.current_thread() is writer and not gap.is_set():
                    out["writer_held_lock"] = hub.LOCK._is_owned()
                    gap.set()                               # written, LOCK let go, root's lock still held
                    go.wait(10)
        writer = threading.Thread(target=lambda: hub.cloud_sync_revocations(best_effort=False), daemon=True)
        with patch.object(cloud_hub, "revocation_lock", paused), patch.dict(hub.CLOUD, {"revoked_retry": None}):
            try:
                writer.start()
                self.assertTrue(gap.wait(5))
                self.assertEqual(self.revoked(), {phone["tbs_sha256"]})
                with hub.LOCK:
                    hub.cloud_cert_revoke_tbs(other["tbs_sha256"])
                    try:
                        out["value"] = hub.cloud_sync_revocations(best_effort=not strict)
                    except OSError as e:
                        out["error"] = e
            finally:
                go.set()
            writer.join(5)
            self.assertFalse(writer.is_alive())
            self.assertIs(out.pop("writer_held_lock"), False)
            later = hub.CLOUD.get("revoked_retry")
            self.assertIsNotNone(later, "a revocation in the finishing writer's gap started no retry")
            later.join(5)
            self.assertFalse(later.is_alive())
        return {phone["tbs_sha256"], other["tbs_sha256"]}, out

    def test_a_revocation_in_a_finishing_writer_s_gap_reaches_revoked_txt(self):
        """PR 284 review: a writer outside LOCK counted as one that would still write after it had read the records
        and let LOCK go, so a revocation committed in that gap started no retry and stayed out of revoked.txt until an
        unrelated sync. Each contended sync under LOCK asks for a retry, which reads the records after it."""
        both, out = self.revoke_in_the_writer_s_gap(strict=False)
        self.assertEqual(out, {"value": None})
        self.assertEqual(self.revoked(), both)

    def test_a_strict_sync_that_cannot_confirm_its_write_raises(self):
        """PR 284 review: a strict sync under LOCK that found root's lock taken answered None, as if written. It
        raises TimeoutError, and the retry writes the revocation all the same."""
        both, out = self.revoke_in_the_writer_s_gap(strict=True)
        self.assertIsInstance(out.get("error"), TimeoutError)
        self.assertEqual(self.revoked(), both)

    def test_contended_syncs_share_one_retry(self):
        """Retries coalesce: while one has not read the records yet, a contended sync under LOCK starts no second
        thread, and that one retry writes each revocation committed before it reads. When that retry ends without
        reading them, the requests that joined it share one new retry."""
        phone, other = self.issue("iphone"), self.issue("ipad")
        hub.cloud_cert_register(phone["tbs_sha256"], "iphone", "device", "iphone", phone["not_after"])
        hub.cloud_cert_register(other["tbs_sha256"], "ipad", "device", "ipad", other["not_after"])
        fd = os.open(self.dir / "revoked.lock", os.O_RDWR | os.O_CREAT, 0o660)
        first = None
        with patch.dict(hub.CLOUD, {"revoked_retry": None}):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)              # root's cloud-reclaim holds it
                with hub.LOCK:
                    hub.cloud_cert_revoke_tbs(phone["tbs_sha256"])
                    self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))
                    first = hub.CLOUD.get("revoked_retry")
                    hub.cloud_cert_revoke_tbs(other["tbs_sha256"])
                    self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))
                    self.assertIsNotNone(first)
                    self.assertIs(hub.CLOUD.get("revoked_retry"), first)
            finally:
                os.close(fd)
                if first is not None:
                    first.join(15)
            self.assertFalse(first.is_alive())
        self.assertEqual(self.revoked(), {phone["tbs_sha256"], other["tbs_sha256"]})
        # Several requests join a retry that has given up on root's lock already (PR 284 review): together they get
        # exactly one new retry, which writes each of them.
        late = [self.issue(name) for name in ("mac", "watch", "tv")]
        for cert in late:
            hub.cloud_cert_register(cert["tbs_sha256"], cert["cn"], "device", cert["cn"], cert["not_after"])
        real_lock, real_log, real_retry = cloud_hub.revocation_lock, hub.log, hub.cloud_sync_retry
        failed, go, ran = threading.Event(), threading.Event(), []

        def of_first():                     # the one retry thread until it has given up
            return threading.current_thread().name == "cloud-revoked-later" and not failed.is_set()

        def no_wait(path, wait=None):       # the first retry finds root's lock taken and gives up at once
            return real_lock(path, wait=0 if of_first() else wait)

        def paused(agent, what):            # and stops before the log line of that failure
            if of_first() and "write failed" in what:
                failed.set()
                go.wait(10)
            return real_log(agent, what)

        def counted(target):
            ran.append(threading.current_thread())
            return real_retry(target)
        fd, first = os.open(self.dir / "revoked.lock", os.O_RDWR), None
        with patch.object(cloud_hub, "revocation_lock", no_wait), patch.object(hub, "log", paused), \
                patch.object(hub, "cloud_sync_retry", counted), patch.dict(hub.CLOUD, {"revoked_retry": None}):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)              # root's cloud-reclaim holds it
                with hub.LOCK:
                    hub.cloud_cert_revoke_tbs(late[0]["tbs_sha256"])
                    self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))
                    first = hub.CLOUD.get("revoked_retry")
                    self.assertIsNotNone(first)
                self.assertTrue(failed.wait(5), "the first retry did not give up on root's lock")
                for cert in late[1:]:
                    with hub.LOCK:
                        hub.cloud_cert_revoke_tbs(cert["tbs_sha256"])
                        self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))
                        self.assertIs(hub.CLOUD.get("revoked_retry"), first)    # joined: no thread of its own
            finally:
                os.close(fd)                                # root lets go, and only then the failed retry goes on
                go.set()
            first.join(5)
            self.assertFalse(first.is_alive())
            later = hub.CLOUD.get("revoked_retry")
            self.assertIsNot(later, first, "the requests that joined a failed retry got no retry of their own")
            later.join(5)
            self.assertFalse(later.is_alive())
            self.assertEqual(ran, [first, later], "the requests that joined a failed retry got more than one retry")
        self.assertEqual(self.revoked(), {phone["tbs_sha256"], other["tbs_sha256"]} | {c["tbs_sha256"] for c in late})

    def test_a_request_that_joined_a_retry_which_then_fails_gets_a_retry_of_its_own(self):
        """PR 284 review: a retry that gave up on root's lock still counted as pending until it had logged that, and
        its log line waits for LOCK. A revocation committed under LOCK in that time joined it (no second thread), and
        the retry then only ended: the entry stayed out of revoked.txt until an unrelated sync. A retry that ends
        before it read the records hands each request that joined it to one new retry."""
        phone, other = self.issue("iphone"), self.issue("ipad")
        hub.cloud_cert_register(phone["tbs_sha256"], "iphone", "device", "iphone", phone["not_after"])
        hub.cloud_cert_register(other["tbs_sha256"], "ipad", "device", "ipad", other["not_after"])
        real_lock, real_log = cloud_hub.revocation_lock, hub.log
        failed, go = threading.Event(), threading.Event()

        def of_first():                     # the one retry thread until it has given up
            return threading.current_thread().name == "cloud-revoked-later" and not failed.is_set()

        def no_wait(path, wait=None):       # the first retry finds root's lock taken and gives up at once
            return real_lock(path, wait=0 if of_first() else wait)

        def paused(agent, what):            # and stops before the log line of that failure
            if of_first() and "write failed" in what:
                failed.set()
                go.wait(10)
            return real_log(agent, what)
        fd, first = os.open(self.dir / "revoked.lock", os.O_RDWR | os.O_CREAT, 0o660), None
        with patch.object(cloud_hub, "revocation_lock", no_wait), patch.object(hub, "log", paused), \
                patch.dict(hub.CLOUD, {"revoked_retry": None}):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)              # root's cloud-reclaim holds it
                with hub.LOCK:
                    hub.cloud_cert_revoke_tbs(phone["tbs_sha256"])
                    self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))
                    first = hub.CLOUD.get("revoked_retry")
                    self.assertIsNotNone(first)
                self.assertTrue(failed.wait(5), "the first retry did not give up on root's lock")
                with hub.LOCK:
                    hub.cloud_cert_revoke_tbs(other["tbs_sha256"])
                    self.assertIsNone(hub.cloud_sync_revocations(best_effort=True))
                    self.assertIs(hub.CLOUD.get("revoked_retry"), first)        # joined: no second thread
            finally:
                os.close(fd)                                # root lets go, and only then the failed retry goes on
                go.set()
            first.join(5)
            self.assertFalse(first.is_alive())
            later = hub.CLOUD.get("revoked_retry")
            self.assertIsNot(later, first, "the request that joined a failed retry got no retry of its own")
            later.join(5)
            self.assertFalse(later.is_alive())
            self.assertIsNone(hub.CLOUD.get("revoked_pending"))
        self.assertEqual(self.revoked(), {phone["tbs_sha256"], other["tbs_sha256"]})


class TcpPort(CloudHub):
    def test_no_address_on_the_hub_s_port_is_the_owner_or_a_device(self):
        """C-M4: on a cloud hub only a certificate through the gate is the owner or a device. Each owner and device
        route on the hub's port is refused, also when team.json names the caller's address as the owner's or a
        device's (127.0.0.1, the hub's own private address, an address of the fleet's range), and also with the
        owner's or the device's own key. The servers' routes stay."""
        device_key = "a-device-key-" + "b" * 32
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": "10.77.0.9"}}
        hub.q("INSERT INTO owner_devices(device,sha256,created,last_seen,kind) VALUES(?,?,?,NULL,?)",
              ("iphone", sha(device_key), time.time(), "iphone"))
        live = dispatched_ui_routes()
        self.assertGreater(len(live), 50)
        owner_routes = live + [("POST", "/ui/needs/1"), ("POST", "/ui/tasks/1/control"), ("GET", "/"),
                               ("GET", "/board"), ("GET", "/board.txt"), ("GET", "/records"), ("GET", "/events/owner")]
        sweeps = [("127.0.0.1", OWNER_KEY, owner_routes), ("10.77.0.9", device_key, owner_routes)] + \
            [(source, key, owner_routes[::25]) for source in (HUB_IP, "10.77.0.200", "100.64.0.99")
             for key in (OWNER_KEY, device_key)]
        for source, key, routes in sweeps:
            hub.TEAM["addresses"]["owner"] = source if key == OWNER_KEY else hub.CLOUD_OWNER
            for method, path in routes:
                status, said = self.tcp(method, path, key, source)
                self.assertEqual((status, said.get("auth")), (403, "cloud_tcp"), f"{method} {path} from {source}")
        for table in ("ui_requests", "ui_controls", "events"):
            self.assertEqual(self.count(table), 0, table)
        self.assertEqual(self.request("/health", source="10.77.0.11")[0], 200)

    def test_a_cloud_hub_has_no_practice_site_and_its_health_names_no_agent(self):
        """The practice site (/site/, /api/price, /outbox) knows no caller: each address of the private network could
        write hits, sends, sign-ins and the fingerprint of a key with it, and GET /health named the agents to each
        one, and through the gate to each certificate. On a cloud hub the site's addresses are no routes and write
        nothing, and /health says only that the hub answers. A hub of one's own keeps both."""
        def answer(method, path, body=None):
            """(status, body) of a call from a server of the fleet: a page is no JSON, and a 303 is not followed."""
            link = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
            try:
                link.request(method, path, None if body is None else json.dumps(body),
                             {"Content-Type": "application/json", "X-Test-Source": "10.77.0.11"})
                said = link.getresponse()
                return said.status, said.read()
            finally:
                link.close()

        def written():
            return {what: [tuple(row) for row in hub.q(sql)] for what, sql in (
                ("hits", "SELECT * FROM hits"), ("sends", "SELECT * FROM outbox"),
                ("visits", "SELECT k, v FROM kv WHERE k LIKE 'site%' ORDER BY k"),
                ("keys", "SELECT * FROM secrets"), ("log", "SELECT * FROM log WHERE agent IN ('site','outside')"))}
        send = {"key": "K-1", "text": "one"}
        before = written()
        for method, path, body in [("GET", f"/site/{page}", None) for page in (
                "blue", "orange", "price", "login", "account", "logout", "mfa", "mfa/expire", "key", "check")] + [
                ("GET", "/api/price", None), ("GET", "/outbox?key=K-1", None), ("GET", "/%73ite/key", None),
                ("GET", "/api/%70rice", None), ("POST", "/outbox", send), ("POST", "/site/login", {"username": "a"}),
                ("POST", "/site/check", {"code": "ABCDEF"}), ("POST", "/site/mfa", {"username": "a"})]:
            with self.subTest(method=method, path=path):
                self.assertEqual(answer(method, path, body), (404, b'{"error": "not found"}'))
                self.assertEqual(written(), before)
        with self.subTest(health="the hub's port"):
            self.assertEqual(self.request("/health", source="10.77.0.11"), (200, {"ok": True}))
        with self.subTest(health="the gate"):
            self.assertEqual(self.cloud("GET", "/health", self.owner), (200, {"ok": True}))
        with patch.dict(hub.CFG, cloud_mode=False):
            self.assertEqual([answer(*call)[0] for call in (("GET", "/site/blue"), ("GET", "/api/price"),
                                                            ("POST", "/outbox", send))], [200, 200, 200])
            self.assertEqual(self.request("/health"), (200, {"ok": True, "agents": ["manager"]}))

    @contextlib.contextmanager
    def line(self, gate=False):
        """A connection to the hub's port, or to the gate's socket of it, as a function that sends one head on it and
        gives (status, the answer's Connection header, body); its `ended()` is True once the hub ended it."""
        with socket.socket(socket.AF_UNIX if gate else socket.AF_INET, socket.SOCK_STREAM) as link:
            link.settimeout(self.patience)
            link.connect(str(self.dir / "hub.sock") if gate else ("127.0.0.1", self.server.server_port))
            host = test_cloud_hub.CLOUD_HOST if gate else f"127.0.0.1:{self.server.server_port}"

            def ask(method, path, *head):
                link.sendall("\r\n".join((f"{method} {path} HTTP/1.1", f"Host: {host}", *head, "", "")).encode())
                said = http.client.HTTPResponse(link, method=method)
                said.begin()
                return said.status, said.getheader("Connection"), said.read()

            def ended():
                try:
                    return link.recv(1) == b""
                except TimeoutError:
                    return False
            ask.ended = ended
            yield ask

    def test_a_closed_address_of_a_cloud_hub_waits_for_no_body(self):
        """A POST to a closed address that declared a body and sent none got its 404 at once, but the hub then waited
        for that body, 60 seconds of silence or 120 in all. The thread and the place of its connection were busy so
        long, for a caller with no key, and a full hub ends no busy connection. The connection now ends with the 404,
        also when it is a kept one's second request, on the hub's port and on the gate's socket."""
        for gate in (False, True):
            for path in ("/outbox", "/door/sealed/fresh"):
                for kept in (False, True):
                    with self.subTest(gate=gate, path=path, kept=kept), self.line(gate) as ask:
                        if kept:
                            self.assertEqual(ask("GET", "/health"), (200, None, b'{"ok": true}'))
                        self.assertEqual(ask("POST", path, "Content-Length: 1000"),
                                         (404, "close", b'{"error": "not found"}'))
                        self.assertTrue(ask.ended(), "the hub waits for the body of a request that it refused")

    def test_a_closed_address_is_closed_in_each_spelling_and_to_each_method(self):
        """Each method gets the one 404 of a closed address, a HEAD its head alone, before the method's own answers
        (a PUT's 405, the 501 of a method that the hub does not have). For this refusal the names are read without
        their case, and a "/" that came encoded is one. Nothing of it goes into the log."""
        def logged():
            return [tuple(row) for row in hub.q("SELECT agent, what FROM log")]
        before = logged()
        for path in ("/outbox", "/OutBox", "/%6Futbox", "/outbox%2F", "/Door/Sealed", "/door%2Fsealed%2ffresh",
                     "/SITE/key", "/site%2Fkey", "/API/Price", "/api%2Fprice?a=b"):
            for method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"):
                with self.subTest(method=method, path=path), self.line() as ask:
                    self.assertEqual(ask(method, path),
                                     (404, "close", b"" if method == "HEAD" else b'{"error": "not found"}'))
        self.assertEqual(logged(), before)

    def test_the_fleet_s_code_goes_with_a_key_alone(self):
        """C-S6: a cloud hub serves its code to a join code's or a server key's fetch, from its own address, never to
        a fetch with no key (no machine of a cloud fleet is from before keyed fetches)."""
        status, made = self.cloud("POST", "/ui/servers/join", self.owner, OWNER_KEY, {
            "request_id": str(uuid.uuid4()), "db": "test-generation", "kind": "linux", "machine": "worker-1",
            "private_ip": "10.77.0.11"})
        self.assertEqual(status, 200, made)
        with patch.object(hub.Handler, "code_run", lambda handler, *run: handler.send(200, "git\n", "text/plain")):
            self.assertEqual(self.fetch("10.77.0.11"), 403)
            self.assertEqual(self.fetch("10.77.0.12", made["code"]), 403)
            self.assertEqual(self.fetch("10.77.0.11", made["code"]), 200)

    def test_a_cloud_hub_asks_no_tailscale_and_its_owner_key_words_name_no_ssh(self):
        """The audit's low notes: a cloud hub has no Tailscale, and each `tailscale status` of its start, its join
        reads and its names failed there; and the owner key's refusals told a cloud owner to run `sh hub.sh
        --reclaim`, which needs SSH that the fleet does not have."""
        with patch.object(hub.subprocess, "run", side_effect=AssertionError("tailscale ran on a cloud hub")):
            self.assertIsNone(hub.tailnet_status())
        for key, code in ((None, "owner_key_required"), ("not-the-owner-s-key-" + "e" * 24, "owner_key_mismatch")):
            status, said = self.cloud("GET", "/ui/state", self.owner, key)
            self.assertEqual((status, said.get("auth")), (403, code))
            self.assertNotIn("hub.sh", said["error"])
            self.assertIn("Founderizer Cloud", said["error"])


class Renewal(CloudHub):
    def test_the_owner_and_a_phone_each_renew_their_own_certificate_through_the_gate(self):
        """C-M10: an expired owner certificate is a lockout with no SSH, and a phone cannot wait for the Mac. Each
        renews itself; the role, the device and the name are its certificate's, and the new one works at once."""
        paired = self.pair()
        for cert, key, role, device in ((self.owner, OWNER_KEY, "owner", "owner"),
                                        (paired, paired["device_key"], "device", "iphone")):
            status, issued = self.cloud("POST", "/ui/cloud/certs/renew", cert, key, {"csr_pem": self.csr()})
            self.assertEqual(status, 200, issued)
            self.assertEqual((issued["role"], issued["device"], issued["cn"]), (role, device, cert["cn"]))
            self.assertEqual(issued["tbs_sha256"], cloud_hub.tbs_sha256_pem(issued["cert_pem"]))
            self.assertEqual(self.cloud("GET", "/ui/state", issued, key)[0], 200)
            self.assertEqual(self.cloud("GET", "/ui/state", cert, key)[0], 200)     # the old one until its end
        status, said = self.cloud("POST", "/ui/cloud/certs/renew", paired, paired["device_key"],
                                  {"csr_pem": self.csr(), "device": "owner"})
        self.assertEqual(status, 400, said)
        status, said = self.cloud("POST", "/ui/cloud/certs/renew", paired, OWNER_KEY, {"csr_pem": self.csr()})
        self.assertEqual((status, said.get("auth")), (403, "device_key_mismatch"))

    def test_a_certificate_revoked_while_the_hub_signs_gets_nothing(self):
        """The signature runs outside LOCK: a revocation in that moment must win, or a lost phone renews itself out
        of its revocation."""
        real = cloud_hub.issue_device_cert

        def revoked_meanwhile(*args, **kwargs):
            issued = real(*args, **kwargs)
            hub.cloud_cert_revoke_tbs(self.owner["tbs_sha256"])
            return issued
        with patch.object(cloud_hub, "issue_device_cert", revoked_meanwhile):
            status, said = self.cloud("POST", "/ui/cloud/certs/renew", self.owner, OWNER_KEY, {"csr_pem": self.csr()})
        self.assertEqual((status, said.get("auth")), (403, "cloud_cert_revoked"))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM cloud_device_certs")["n"], 1)
        # A revoked certificate is refused before its route, and its body is read first: a request that the hub
        # closed with bytes unread gave the gate a reset, and the phone never learned that it was revoked
        status, said = self.cloud("POST", "/ui/cloud/certs/renew", self.owner, OWNER_KEY, {"csr_pem": "x" * (1 << 20)})
        self.assertEqual((status, said.get("auth")), (403, "cloud_cert_revoked"))

    def test_a_coded_refusal_of_a_signature_or_of_the_headers_keeps_its_code(self):
        """Renew and pair turn a ValueError of the signature, and renew one of the gate's headers, into `error` with
        refusal_body (lint_rules error_str): a coded refusal keeps its code, and a plain one answers its words alone,
        as before."""
        coded = refusal_words.Coded("hub_changed")
        with patch.object(cloud_hub, "issue_device_cert", side_effect=coded):
            status, said = self.renew(self.owner, OWNER_KEY)
            self.assertEqual((status, said), (400, {"code": "hub_changed", "error": str(coded)}))
            status, said = self.cloud("POST", "/ui/cloud/devices/pair", self.owner, OWNER_KEY,
                                      {"db": "test-generation", "kind": "iphone", "csr_pem": self.csr()})
            self.assertEqual((status, said), (400, {"code": "hub_changed", "error": str(coded)}))
        with patch.object(cloud_hub, "issue_device_cert", side_effect=ValueError("a plain check")):
            self.assertEqual(self.renew(self.owner, OWNER_KEY), (400, {"error": "a plain check"}))
        real, calls = cloud_hub.parse_cloud_headers, []

        def second_call_refuses(headers):
            # the first call is the socket's own certificate check (_cloud_cert_lookup), the second the route's
            calls.append(1)
            if len(calls) == 2:
                raise coded
            return real(headers)
        with patch.object(cloud_hub, "parse_cloud_headers", second_call_refuses):
            status, said = self.renew(self.owner, OWNER_KEY)
        self.assertEqual(len(calls), 2)
        self.assertEqual((status, said), (403, {"code": "hub_changed", "error": str(coded),
                                                "auth": "cloud_cert_invalid"}))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM cloud_device_certs")["n"], 1)
        self.assertFalse(hub.owner_devices())

    def test_the_owner_comes_in_through_a_gate_of_either_version_and_a_servers_certificate_through_none(self):
        """B-48, step 2b: the hub's half is live one release before the gate of version 2. Bug: the new gate's owner
        is refused, or a certificate of the servers' CA reaches a route of the owner's, here with the best case for it:
        the digest, the name and the key of the owner's own certificate."""
        body = {"csr_pem": self.csr()}
        for gate, good in ((("1", None), True), (("2", "owner"), True), (("2", "worker"), False), (("2", None), False),
                           (("1", "worker"), False), (("3", "owner"), False)):
            with self.subTest(gate=gate):
                status, said = self.cloud("GET", "/ui/state", self.owner, OWNER_KEY, gate=gate)
                self.assertEqual((status, said.get("auth")), (200, None) if good else (403, "cloud_cert_invalid"))
                status, said = self.cloud("POST", "/ui/cloud/certs/renew", self.owner, OWNER_KEY, body, gate=gate)
                self.assertEqual((status, said.get("auth")), (200, None) if good else (403, "cloud_cert_invalid"))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM cloud_device_certs")["n"], 3, "a refused head renewed")

    def test_a_renewal_comes_through_the_gate_alone(self):
        """Off a cloud hub too: the route has no certificate to renew on the hub's port."""
        hub.CFG["cloud_mode"] = False
        hub.TEAM["addresses"]["owner"] = "127.0.0.1"
        status, said = self.tcp("POST", "/ui/cloud/certs/renew", OWNER_KEY, "127.0.0.1")
        self.assertEqual((status, said.get("auth")), (403, "cloud_socket_only"))

    def test_a_certificate_alone_renews_the_owner_s_and_a_phone_s_with_no_key(self):
        """C2b-M5: the apps' CloudCertRenewer sends no Authorization (PLAN-v2.md, C4's lane), and the hub asked a phone
        for its device key: a phone never renewed, and its certificate ended after 90 days. The certificate alone
        renews, a phone's and the owner's; the new one has their role, device and name, the old one as its parent
        (renewed_from), and works at once."""
        paired = self.pair()
        for cert, key, role, device in ((paired, paired["device_key"], "device", "iphone"),
                                        (self.owner, OWNER_KEY, "owner", "owner")):
            status, issued = self.renew(cert)
            self.assertEqual(status, 200, issued)
            self.assertIn("-----BEGIN CERTIFICATE-----", issued["cert_pem"])
            self.assertEqual((issued["role"], issued["device"], issued["cn"]), (role, device, cert["cn"]))
            self.assertEqual(hub.q1("SELECT renewed_from FROM cloud_device_certs WHERE tbs_sha256=?",
                                    (issued["tbs_sha256"],))["renewed_from"], cert["tbs_sha256"])
            self.assertEqual(self.cloud("GET", "/ui/state", issued, key)[0], 200)

    def test_a_revoked_certificate_or_a_removed_device_renews_nothing(self):
        """C2b-M5: with no key asked, the certificate's own state is the whole check. A revoked certificate, a device
        that left team.json, a device whose key the owner took away, and a device that left while the hub signed,
        each get 403 and no new certificate."""
        revoked, removed, keyless, leaving = (self.pair(), self.pair(kind="windows"), self.pair(),
                                              self.pair(kind="windows"))
        hub.cloud_cert_revoke_tbs(revoked["tbs_sha256"])
        del hub.TEAM["owner_devices"][removed["device"]]
        hub.q("DELETE FROM owner_devices WHERE device=?", (keyless["device"],))
        before = self.count("cloud_device_certs")
        for cert in (revoked, removed, keyless):
            status, said = self.renew(cert)
            self.assertEqual(status, 403, (cert["device"], said))
        real = cloud_hub.issue_device_cert

        def left_meanwhile(*args, **kwargs):
            issued = real(*args, **kwargs)
            del hub.TEAM["owner_devices"][leaving["device"]]
            return issued
        with patch.object(cloud_hub, "issue_device_cert", left_meanwhile):
            status, said = self.renew(leaving)
        self.assertEqual((status, said.get("auth")), (403, "cloud_cert_revoked"))
        self.assertEqual(self.count("cloud_device_certs"), before)

    def test_the_ninth_live_certificate_of_a_name_is_refused_before_any_openssl_run(self):
        """C2b-M5 and the audit's low notes: the cap went after the signature, so each refused renewal cost the hub
        three OpenSSL runs; and it counted the identity `owner`, so all the owner's computers shared one place of 8.
        Eight live certificates of one name refuse the next renewal before any signature, and an owner computer of
        another name still renews."""
        t0 = time.time()
        for n in range(7):
            hub.cloud_cert_register(f"{n:064x}", "owner", "owner", "owner-1", t0 + 30 * 86400)
        other = self.issue("owner-mac-2")
        hub.cloud_cert_register(other["tbs_sha256"], "owner", "owner", "owner-mac-2", other["not_after"])
        with patch.object(cloud_hub, "issue_device_cert", side_effect=AssertionError("OpenSSL ran for a refusal")):
            status, said = self.renew(self.owner)
        self.assertEqual(status, 429, said)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM cloud_device_certs WHERE cn='owner-1'")["n"], 8)
        status, issued = self.renew(other)
        self.assertEqual(status, 200, issued)

    def test_the_hub_names_each_identity_whose_last_certificate_ends_soon(self):
        """C-M10: the hub says so before the gate cuts an identity; a renewed identity's older certificate is no
        warning, and neither is a removed device's or a revoked one."""
        t0 = time.time()
        hub.TEAM["owner_devices"] = {d: {"label": d, "address": hub.CLOUD_DEVICE_ADDRESS} for d in ("iphone", "pc")}
        for device, tbs, ends, gone in (("iphone", "1" * 64, 5, False), ("pc", "2" * 64, 3, False),
                                        ("pc", "3" * 64, 80, False), ("iphone-2", "4" * 64, 2, False),
                                        ("iphone", "5" * 64, 1, True)):
            hub.cloud_cert_register(tbs, device, "device", device, t0 + ends * 86400)
            if gone:
                hub.cloud_cert_revoke_tbs(tbs)
        self.assertEqual([(w["role"], w["device"], w["tbs_sha256"]) for w in hub.cloud_cert_expiry_warnings(t0)],
                         [("device", "iphone", "1" * 64)])
        self.assertIn(("owner", "owner"), {(w["role"], w["device"])
                                           for w in hub.cloud_cert_expiry_warnings(t0 + 80 * 86400)})
        status, health = self.cloud("GET", "/ui/health?db=test-generation", self.owner, OWNER_KEY)
        self.assertEqual(status, 200, health)
        self.assertEqual([w["device"] for w in health["cloud_certs_ending"]], ["iphone"])


class Pairing(CloudHub):
    def test_one_call_makes_a_device_its_key_and_its_certificate_and_the_device_gets_in_at_once(self):
        """C-M5: a device certificate needed a device key, and a device key a certificate. One owner call now makes
        the device with no address, its key and its certificate, and the device's first request through the gate is
        answered."""
        paired = self.pair()
        self.assertEqual((paired["device"], paired["label"], paired["cn"]), ("iphone", "iPhone", "iphone"))
        self.assertEqual(paired["tbs_sha256"], cloud_hub.tbs_sha256_pem(paired["cert_pem"]))
        team = json.loads(git("--git-dir", str(self.dir / "origin.git"), "show", "main:team.json"))
        self.assertEqual(team["owner_devices"], {"iphone": {"label": "iPhone", "address": hub.CLOUD_DEVICE_ADDRESS}})
        self.assertEqual(hub.owner_device_key("iphone")["sha256"], sha(paired["device_key"]))
        self.assertEqual(self.cloud("GET", "/ui/state", paired, paired["device_key"])[0], 200)
        status, said = self.cloud("POST", "/ui/cloud/devices/pair", paired, paired["device_key"],
                                  {"db": "test-generation", "kind": "iphone", "csr_pem": self.csr()})
        self.assertEqual((status, said.get("auth")), (403, "device_not_allowed"))
        second = self.pair(label="Work phone")
        self.assertEqual((second["device"], second["label"]), ("iphone-2", "Work phone"))

    def test_an_ai_session_or_a_program_never_links_a_device_with_a_certificate(self):
        """C2b-M4: only the owner's own hand links a device (OWNER_DEVICE_HAND). An AI session with the owner tools
        could send its own CSR to pair, and keep a device key and the certificate of a new owner device; enroll gave
        it the owner's own certificate. Both refuse the owner tools' labels, a session, and a program's label, and
        make nothing; the app's own call still pairs."""
        for client, session in (("founderizer-cli/1.0", None), ("founderizer-mcp/1.0", None),
                                ("founderizer-swift/1/test", "claude-code/an-example-session"), ("curl/8.5", None)):
            status, said = self.cloud("POST", "/ui/cloud/devices/pair", self.owner, OWNER_KEY,
                                      {"db": "test-generation", "kind": "iphone", "csr_pem": self.csr()},
                                      client=client, session=session)
            self.assertEqual((status, said.get("error")), (409, hub.OWNER_DEVICE_HAND), (client, session))
            status, said = self.cloud("POST", "/ui/cloud/certs/enroll", self.owner, OWNER_KEY,
                                      {"db": "test-generation", "role": "owner", "device": "owner", "cn": "owner-2",
                                       "csr_pem": self.csr()}, client=client, session=session)
            self.assertEqual((status, said.get("error")), (409, hub.OWNER_DEVICE_HAND), (client, session))
        self.assertFalse(hub.owner_devices())
        self.assertEqual(self.count("cloud_device_certs"), 1)
        self.assertEqual(self.pair()["device"], "iphone")

    def test_a_lost_answer_s_retry_gives_the_device_again_and_a_failed_pairing_leaves_nothing(self):
        """C2b-S5: pairing wrote team.json, the key's row and the certificate's row one after the other, with no
        request id, so a lost answer left a device that nobody held, one of the owner's four. The same request_id
        gives the same device and certificate with a new key (the lost one stops working) until the device calls;
        another body with it is refused; and a fault between the two rows leaves no device, key or certificate."""
        body = {"db": "test-generation", "kind": "iphone", "csr_pem": self.csr(), "request_id": str(uuid.uuid4())}
        status, first = self.cloud("POST", "/ui/cloud/devices/pair", self.owner, OWNER_KEY, body)
        self.assertEqual(status, 201, first)
        status, again = self.cloud("POST", "/ui/cloud/devices/pair", self.owner, OWNER_KEY, body)
        self.assertEqual(status, 201, again)
        self.assertEqual({k: again[k] for k in ("device", "tbs_sha256", "cert_pem")},
                         {k: first[k] for k in ("device", "tbs_sha256", "cert_pem")})
        self.assertNotEqual(again["device_key"], first["device_key"])
        self.assertEqual(list(hub.owner_devices()), ["iphone"])
        status, said = self.cloud("GET", "/ui/state", first, first["device_key"])
        self.assertEqual((status, said.get("auth")), (403, "device_key_mismatch"))
        self.assertEqual(self.cloud("GET", "/ui/state", again, again["device_key"])[0], 200)
        status, said = self.cloud("POST", "/ui/cloud/devices/pair", self.owner, OWNER_KEY, body)
        self.assertEqual((status, said.get("code")), (409, "pair_used"))
        status, said = self.cloud("POST", "/ui/cloud/devices/pair", self.owner, OWNER_KEY, dict(body, label="Other"))
        self.assertEqual((status, said.get("code")), (409, "command_reused"))
        with patch.object(hub, "cloud_cert_row", side_effect=hub.Refusal(503, "a stand-in fault of the records")):
            status, said = self.cloud("POST", "/ui/cloud/devices/pair", self.owner, OWNER_KEY,
                                      {"db": "test-generation", "kind": "windows", "csr_pem": self.csr(),
                                       "request_id": str(uuid.uuid4())})
        self.assertEqual(status, 503, said)
        self.assertNotIn("pc", hub.owner_devices())
        self.assertIsNone(hub.owner_device_key("pc"))
        team = json.loads(git("--git-dir", str(self.dir / "origin.git"), "show", "main:team.json"))
        self.assertEqual(list(team["owner_devices"]), ["iphone"])
        self.assertEqual(self.pair(kind="windows")["device"], "pc")


class CloudJoin(CloudHub):
    def code(self, machine, ip):
        return self.cloud("POST", "/ui/servers/join", self.owner, OWNER_KEY, {
            "request_id": str(uuid.uuid4()), "db": "test-generation", "kind": "linux", "machine": machine,
            "private_ip": ip})

    def join(self, code, source):
        return self.request("/join", {"code": code, "key_sha256": sha("server-key-" + source), "kind": "linux",
                                      "user": "fleet", "ssh_port": 22}, source=source)

    def test_two_servers_join_side_by_side_by_their_codes_with_no_tailscale(self):
        """C-M3: a second code cancelled the first, a code lived 1800 s of the hour's launch, and the name came from
        Tailscale (503 with none). Each cloud code names its server and its address, both stay open for the hour, and
        the join reads no Tailscale."""
        servers = (("worker-1", "10.77.0.11"), ("worker-2", "10.77.0.12"))
        codes = {}
        for machine, ip in servers:
            status, made = self.code(machine, ip)
            self.assertEqual(status, 200, made)
            self.assertRegex(made["code"], r"\A[A-Za-z0-9_-]{32}\Z")
            self.assertEqual((made["machine"], made["private_ip"]), (machine, ip))
            codes[machine] = made["code"]
        rows = hub.q("SELECT name, address, canceled, ROUND(expires - created) AS life FROM join_codes ORDER BY name")
        self.assertEqual([tuple(r) for r in rows], [("worker-1", "10.77.0.11", None, 3600.0),
                                                    ("worker-2", "10.77.0.12", None, 3600.0)])

        def no_tailscale():
            raise AssertionError("a cloud join read Tailscale")
        with patch.object(hub, "tailnet_status", no_tailscale):
            status, said = self.join(codes["worker-2"], "10.77.0.11")
            self.assertEqual(status, 403, said)
            for machine, ip in reversed(servers):
                status, joined = self.join(codes[machine], ip)
                self.assertEqual(status, 200, joined)
                self.assertEqual(joined["server"], machine)
                self.assertTrue(joined["repo"].startswith(f"http://{HUB_IP}:8765/code/"), joined["repo"])
        team = json.loads(git("--git-dir", str(self.dir / "origin.git"), "show", "main:team.json"))
        self.assertEqual({m: team["addresses"][m] for m, _ in servers}, dict(servers))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM join_codes WHERE used IS NOT NULL")["n"], 2)

    def test_a_cloud_code_is_for_a_named_server_at_a_free_host_address_of_the_fleet(self):
        for machine, ip in (("hub", "10.77.0.20"), ("Worker", "10.77.0.20"), ("worker-3", "10.77.0.0"),
                            ("worker-3", "10.77.0.255"), ("worker-3", HUB_IP),
                            ("worker-3", "10.78.0.5"), ("worker-3", "10.77.0.020")):
            self.assertEqual(self.code(machine, ip)[0], 400, (machine, ip))
        hub.TEAM["addresses"]["old-box"] = "10.77.0.40"                  # a server that joined before
        self.assertEqual(self.code("worker-5", "10.77.0.40")[0], 409)
        self.assertEqual(self.code("old-box", "10.77.0.41")[0], 409)
        self.assertEqual(self.code("worker-3", "10.77.0.30")[0], 200)
        self.assertEqual(self.code("worker-4", "10.77.0.30")[0], 409)       # another server's open code holds it
        self.assertEqual(self.code("worker-3", "10.77.0.31")[0], 200)       # the same server again: its new code
        self.assertEqual([tuple(r) for r in hub.q("SELECT address, canceled IS NOT NULL FROM join_codes ORDER BY id")],
                         [("10.77.0.30", 1), ("10.77.0.31", 0)])
        status, said = self.cloud("POST", "/ui/servers/join", self.owner, OWNER_KEY, {
            "request_id": str(uuid.uuid4()), "db": "test-generation", "kind": "linux"})
        self.assertEqual((status, said.get("code")), (409, "cloud_managed"))
        self.assertEqual(said["error"], hub.CLOUD_MANAGED)

    def test_a_cloud_join_gives_its_server_no_ssh_and_the_code_s_kind(self):
        """C2b-S4: join.sh sends its --ssh-port on every fleet, and the hub recorded SSH access (root, that port) for
        a server of a fleet that has no SSH, and took the kind that the body said. A cloud code's server is linux,
        with no access entry."""
        for machine, ip, kind, port in (("worker-1", "10.77.0.11", "linux", 2222), ("worker-2", "10.77.0.12", "mac",
                                                                                   None)):
            status, made = self.code(machine, ip)
            self.assertEqual(status, 200, made)
            status, joined = self.request("/join", {"code": made["code"], "key_sha256": sha("server-key-" + ip),
                                                    "kind": kind, "user": "fleet", "ssh_port": port}, source=ip)
            self.assertEqual(status, 200, joined)
        team = json.loads(git("--git-dir", str(self.dir / "origin.git"), "show", "main:team.json"))
        self.assertEqual({m: team["servers"][m]["kind"] for m in ("worker-1", "worker-2")},
                         {"worker-1": "linux", "worker-2": "linux"})
        self.assertFalse({"worker-1", "worker-2"} & set(team.get("access") or {}), team.get("access"))

    def test_join_sh_run_again_after_the_hour_fetches_with_its_used_code(self):
        """C2b-S9: join.sh fetches /code/ with its join code at each run, and a run after the code's hour (a later
        step that failed, a reboot) was refused, since the end came before "used from this address". A used code
        reads from its server's own address after its end, and joins again as a replay; an unused code that ended,
        and the used one from another address, are refused."""
        _, used = self.code("worker-1", "10.77.0.11")
        _, unused = self.code("worker-2", "10.77.0.12")
        self.assertEqual(self.join(used["code"], "10.77.0.11")[0], 200)
        hub.q("UPDATE join_codes SET expires=?", (time.time() - 1,))
        with patch.object(hub.Handler, "code_run", lambda handler, *run: handler.send(200, "git\n", "text/plain")):
            self.assertEqual(self.fetch("10.77.0.11", used["code"]), 200)
            self.assertEqual(self.fetch("10.77.0.12", used["code"]), 403)
            self.assertEqual(self.fetch("10.77.0.12", unused["code"]), 403)
        status, joined = self.join(used["code"], "10.77.0.11")
        self.assertEqual((status, joined.get("replayed")), (200, True), joined)

    def test_a_used_code_is_not_the_code_of_a_new_server_of_the_same_name_and_address(self):
        """Backlog 46 L3: a used cloud code read /code/ and joined again (a replay) while a machine of its name was at
        its address, whatever server that was: once its server left and a new one joined with that name and address,
        the old code, from a disk or an image of the old server, was the new server's too. A used code counts only for
        the server that it joined, with the key that it joined with."""
        ip = "10.77.0.11"
        _, old = self.code("worker-1", ip)
        self.assertEqual(self.join(old["code"], ip)[0], 200)
        with hub.LOCK:
            _, current, _ = hub.team_view(hub.kit_revision(fresh=True))
            hub.remove_server("worker-1", {"base_sha256": current})
        status, new = self.code("worker-1", ip)
        self.assertEqual(status, 200, new)
        status, joined = self.request("/join", {"code": new["code"], "key_sha256": sha("the new server's key"),
                                                "kind": "linux", "user": "fleet", "ssh_port": 22}, source=ip)
        self.assertEqual((status, joined.get("replayed")), (200, False), joined)
        with patch.object(hub.Handler, "code_run", lambda handler, *run: handler.send(200, "git\n", "text/plain")):
            self.assertEqual(self.fetch(ip, old["code"]), 403)
            self.assertEqual(self.fetch(ip, new["code"]), 200)
        status, said = self.join(old["code"], ip)               # the old server's code and key
        self.assertEqual(status, 410, said)
        status, joined = self.request("/join", {"code": new["code"], "key_sha256": sha("the new server's key"),
                                                "kind": "linux", "user": "fleet", "ssh_port": 22}, source=ip)
        self.assertEqual((status, joined.get("replayed")), (200, True), joined)
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='worker-1'")["sha256"],
                         sha("the new server's key"))


class StandInVault:
    """The central vault's socket as central_call reaches it: one JSON line in, one line out."""

    def __init__(self, path, launch, pins_lost=0):
        self.path, self.launch, self.asked, self.heard = str(path), launch, [], threading.Condition()
        self.pins_lost = pins_lost      # launch_pin calls that get no answer at all, as from a vault that restarts
        outer = self

        class Line(socketserver.StreamRequestHandler):
            def handle(self):
                asked = json.loads(self.rfile.readline())
                with outer.heard:
                    outer.asked.append(asked)
                    outer.heard.notify_all()
                    lost = asked.get("op") == "launch_pin" and outer.pins_lost > 0
                    outer.pins_lost -= lost
                if not lost:
                    self.wfile.write((json.dumps(outer.answer(asked)) + "\n").encode())
        self.server = socketserver.UnixStreamServer(self.path, Line)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def answer(self, asked):
        if asked.get("op") == "launch":
            return dict(self.launch, ok=True, kind="launch", saved="new")
        if asked.get("op") == "launch_pin":
            return {"ok": True, "kind": "launch_pin", "saved": "new", "machine": asked["machine"],
                    "recipient": asked["recipient"]}
        return {"ok": False, "error": "no such operation here"}

    def first(self, op, wait=5):
        with self.heard:
            self.heard.wait_for(lambda: any(a.get("op") == op for a in self.asked), wait)
        return next((a for a in self.asked if a.get("op") == op), None)

    def all(self, op, at_least=1, wait=5):
        """Each call of `op`, once at least `at_least` of them came (or after `wait` seconds)."""
        with self.heard:
            self.heard.wait_for(lambda: sum(a.get("op") == op for a in self.asked) >= at_least, wait)
            return [a for a in self.asked if a.get("op") == op]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Launch(CloudHub):
    def test_the_owner_s_launch_reaches_the_vault_and_a_new_server_of_it_pins_itself(self):
        """C-M6: no hub route took a launch statement and nothing called launch_pin, so a new server waited for the
        owner's Mac to pin its vault key. The statement goes to the vault as it came, and a server that it names pins
        its first reported key itself, once; a server that it does not name asks nothing."""
        t0 = int(time.time())
        launch = {"launch": "9" * 64, "machines": ["worker-1"], "expires": t0 + 3600}
        vault = StandInVault(self.dir / "vault.sock", launch)
        self.addCleanup(vault.close)
        hub.CFG["central_vault"] = vault.path
        statement = json.dumps({"at": t0, "expires": t0 + 3600, "fleet": FLEET, "kind": "launch",
                                "machines": "worker-1", "v": 1}, sort_keys=True, separators=(",", ":"))
        signature = "MEUCIQ" + "A" * 58 + "=="
        status, taken = self.cloud("POST", "/ui/vault/launch", self.owner, OWNER_KEY,
                                   {"db": "test-generation", "statement": statement, "signature": signature})
        self.assertEqual(status, 200, taken)
        self.assertEqual(taken, dict(launch, kind="launch", saved="new"))
        self.assertEqual(vault.first("launch"), {"v": 2, "op": "launch", "statement": statement,
                                                 "signature": signature})
        keys = {"w1": "age1" + "w" * 58, "w9": "age1" + "z" * 58}
        hub.TEAM["addresses"].update({"worker-1": "10.77.0.11", "worker-9": "10.77.0.19"})
        for agent, machine in (("w9", "worker-9"), ("w1", "worker-1")):
            hub.TEAM["agents"][agent] = {"role": "worker", "runtime": "codex", "machine": machine, "can": []}
            hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)",
                  (agent, json.dumps({"security": {"vault": {"broker_recipient": keys[agent]}}}), time.time()))
            with hub.LOCK:
                hub.keep_first_store(agent)
        self.assertEqual(vault.first("launch_pin"), {"v": 2, "op": "launch_pin", "machine": "worker-1",
                                                     "recipient": keys["w1"]})
        with hub.LOCK:
            hub.keep_first_store("w1")
        self.assertEqual([a.get("machine") for a in vault.asked if a.get("op") == "launch_pin"], ["worker-1"])

    def test_a_pin_that_failed_is_asked_again_and_a_launch_after_the_key_pins_it(self):
        """C2b-S1: launch_pin was one try for each key, asked only when the key came. A launch statement that came
        after the server's first key never pinned it, and a vault that gave no answer (a 503: it restarted) lost the
        pin until the owner's Mac opened. The launch route asks for a server that reported its key before, a try that
        failed is forgotten, and the sweep of an open launch asks again, until the vault took it."""
        t0 = int(time.time())
        launch = {"launch": "8" * 64, "machines": ["worker-2"], "expires": t0 + 3600}
        vault = StandInVault(self.dir / "vault.sock", launch, pins_lost=1)
        self.addCleanup(vault.close)
        hub.CFG["central_vault"] = vault.path
        key = "age1" + "v" * 58
        hub.TEAM["addresses"]["worker-2"] = "10.77.0.12"
        hub.TEAM["agents"]["w2"] = {"role": "worker", "runtime": "codex", "machine": "worker-2", "can": []}
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)",
              ("w2", json.dumps({"security": {"vault": {"broker_recipient": key}}}), time.time()))
        with hub.LOCK:
            hub.keep_first_store("w2")          # its first key, before any launch: nothing to ask yet
        self.assertEqual(hub.first_store("worker-2"), key)
        statement = json.dumps({"at": t0, "expires": t0 + 3600, "fleet": FLEET, "kind": "launch",
                                "machines": "worker-2", "v": 1}, sort_keys=True, separators=(",", ":"))
        status, taken = self.cloud("POST", "/ui/vault/launch", self.owner, OWNER_KEY,
                                   {"db": "test-generation", "statement": statement,
                                    "signature": "MEUCIQ" + "B" * 58 + "=="})
        self.assertEqual(status, 200, taken)
        self.assertEqual(vault.first("launch_pin"), {"v": 2, "op": "launch_pin", "machine": "worker-2",
                                                     "recipient": key})
        deadline = time.monotonic() + 5         # the vault gave no answer: the try is forgotten
        while ("worker-2", key) in hub.LAUNCH_PIN_TRIED and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertNotIn(("worker-2", key), hub.LAUNCH_PIN_TRIED)
        self.assertEqual(len(hub.cloud_launch_pin_sweep(time.time())), 1)
        self.assertEqual(len(vault.all("launch_pin", 2)), 2)
        deadline = time.monotonic() + 5
        while any(t.name == "launch-pin" and t.is_alive() for t in threading.enumerate()) and \
                time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIn(("worker-2", key), hub.LAUNCH_PIN_TRIED)     # taken: asked no more
        self.assertEqual(hub.cloud_launch_pin_sweep(time.time() + hub.LAUNCH_PIN_EVERY), [])
        self.assertEqual(len(vault.all("launch_pin", 3, wait=0.2)), 2)


class OneHubTakesHubJson(CloudHub):
    def test_a_socket_that_a_live_hub_holds_is_never_unlinked(self):
        """C2b-M1: a second hub on the machine unlinked /run/founderizer-cloud/hub.sock and bound its own: the gate
        sent the owner's requests to a hub that a test started, and when that hub stopped the live hub had no path.
        A socket that answers a connect() is held, and stays as it is; only a stale one is taken."""
        path = self.dir / "hub.sock"
        before = os.lstat(path)
        with self.assertRaisesRegex(OSError, "already held by a live hub"):
            cloud_hub.create_cloud_socket(str(path), hub.CloudUnixHandler, mode=0o600, allow_uid=os.getuid())
        self.assertEqual((os.lstat(path).st_dev, os.lstat(path).st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(self.cloud("GET", "/ui/state", self.owner, OWNER_KEY)[0], 200)
        stale = self.dir / "stale.sock"             # the path of a hub that ended with no unlink: nobody listens
        ended = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ended.bind(str(stale))
        ended.close()
        self.assertFalse(cloud_hub.socket_live(stale))
        taken = cloud_hub.create_cloud_socket(str(stale), hub.CloudUnixHandler, mode=0o600)
        self.addCleanup(taken.server_close)
        self.assertTrue(cloud_hub.socket_live(stale))

    def second_hub(self, *flags, parent_pipe=False):
        """A real `python3 -m hub` beside this machine's live cloud hub, as selftest.py and a test start one: its own
        records, home and team.json (the owner at 127.0.0.1), root's hub.json of this fleet (--cloud-hub-config), and
        `flags`. (process, its address, its output file)."""
        root = Path(tempfile.mkdtemp(prefix="fz-second-hub-"))
        leftovers.removed_when_gone(root)
        self.addCleanup(shutil.rmtree, root, True)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        (root / "team.json").write_text(json.dumps(dict(json.loads(json.dumps(TEAM)), hub={"machine": "hub",
                                                        "port": port}, addresses={"owner": "127.0.0.1",
                                                                                  "hub": "127.0.0.1"})))
        argv = [sys.executable, "-m", "hub", "--host", "127.0.0.1", "--port", str(port), "--db",
                str(root / "records" / "pilot.db"), "--team", str(root / "team.json"), "--tick", "60",
                "--cloud-hub-config", str(self.dir / "hub.json"), *flags]
        if parent_pipe:
            pipe, fds = leftovers.parent_pipe(root)
            argv += ["--parent-pipe", str(pipe)]
        else:                   # no pipe to read: a keeper stops it when this test process is gone
            argv, fds = leftovers.while_this_test_runs(argv)
        out = open(root / "out.txt", "w+")
        self.addCleanup(out.close)
        started = subprocess.Popen(argv, pass_fds=fds, stdout=out, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, cwd=leftovers.ROOT, env=dict(os.environ, HOME=str(root)))
        self.addCleanup(started.wait, 60)
        self.addCleanup(started.terminate)
        return started, f"http://127.0.0.1:{port}", root / "out.txt"

    def test_a_hub_of_a_test_or_of_the_self_test_never_takes_hub_json(self):
        """C2b-M1, with real hubs: selftest.py starts its hubs with `python3 -m hub` on the hub's own machine, and
        each took root's hub.json: it became a cloud hub that refused its own /ui routes (so the self-test failed and
        the release went back) and went for the owner's socket. A hub with --parent-pipe or --no-cloud-config reads no
        hub.json and answers its owner; the fleet's own hub, with neither, takes it, and the live socket stays."""
        before = os.lstat(self.dir / "hub.sock")
        hubs = {"--parent-pipe": self.second_hub(parent_pipe=True), "--no-cloud-config":
                self.second_hub("--no-cloud-config"), "the fleet's own": self.second_hub()}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 180       # a start compiles hub.py: long on a loaded test server
        for name, (started, base, out) in hubs.items():
            while True:
                self.assertIsNone(started.poll(), f"{name}: the hub ended: {out.read_text()[-3000:]}")
                try:
                    with opener.open(base + "/health", timeout=5):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        self.fail(f"{name}: no answer to /health: {out.read_text()[-3000:]}")
                    time.sleep(0.2)
        for name, (started, base, out) in hubs.items():
            request = urllib.request.Request(base + "/ui/health", headers={"X-Fleet-Client": "founderizer-swift/1/t"})
            try:
                with opener.open(request, timeout=10) as answer:
                    status, said = answer.status, json.load(answer)
            except urllib.error.HTTPError as answer:
                status, said = answer.code, json.load(answer)
            if name == "the fleet's own":
                self.assertEqual((status, said.get("auth")), (403, "cloud_tcp"), out.read_text()[-3000:])
            else:               # the owner's check passed, and no db was sent
                self.assertEqual((status, said.get("auth")), (409, None), (name, said, out.read_text()[-3000:]))
        after = os.lstat(self.dir / "hub.sock")
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(self.cloud("GET", "/ui/state", self.owner, OWNER_KEY)[0], 200)


class TeamRules(unittest.TestCase):
    def test_a_cloud_team_json_passes_the_rules_in_a_process_with_no_hub_json(self):
        """C2b-M2 (G2): verify.py, releases.py and join.sh import hub and call team_problem with an empty CFG, where
        a cloud team.json failed: `fleet.py verify` said team, each release went back, and a worker's join.sh stopped
        before cloud_done, again every 30 seconds. The owner's and the devices' cloud words are no address, so they
        pass on every hub; "" is no device's address, and neither word is another machine's."""
        team = json.loads(json.dumps(TEAM))
        team["addresses"]["worker-1"] = "10.77.0.11"
        team["owner_devices"] = {"iphone": {"label": "iPhone", "address": hub.CLOUD_DEVICE_ADDRESS},
                                 "pc": {"label": "PC", "address": hub.CLOUD_DEVICE_ADDRESS}}
        with patch.dict(hub.CFG, clear=True):
            self.assertFalse(hub.cloud_mode())
            self.assertIsNone(hub.team_problem(team))
            for where, name, value, said in (("owner_devices", "iphone", "", "owner's device (iphone)"),
                                             ("owner_devices", "pc", hub.CLOUD_OWNER, "owner's device (pc)"),
                                             ("addresses", "owner", "", "network address for owner"),
                                             ("addresses", "worker-1", hub.CLOUD_OWNER, "network address for worker-1"),
                                             ("addresses", "worker-1", hub.CLOUD_DEVICE_ADDRESS,
                                              "network address for worker-1")):
                bad = json.loads(json.dumps(team))
                if where == "owner_devices":
                    bad[where][name]["address"] = value
                else:
                    bad[where][name] = value
                self.assertIn(said, hub.team_problem(bad) or "", (where, name, value))


class StepC(CloudHub):
    def test_step_c_s_look_runs_whole_on_a_cloud_hub(self):
        """C2b-M3: step (c) holds on a cloud hub from its start, but its time was never kept, so each look raised
        TypeError on float(None): a fault of the hub each minute (the card "The hub hit an error", an early error
        report), and the check of the vault program after it never ran. A look with no time raises nothing and checks
        the vault program; the start keeps the time, and the next look writes the mark with it."""
        self.addCleanup(hub.CODE_KEYED.update, dict(hub.CODE_KEYED))
        t0 = time.time()
        hub.kv_set(hub.CODE_KEYED_ONLY, None)
        hub.kv_set(hub.CODE_VAULT_TOLD, None)
        with patch.object(hub, "config_keyed_revert", return_value=True), \
                patch.object(hub, "config_daemon_off", return_value="off"), \
                patch.object(hub, "config_keyed_sessions_after"), \
                patch.object(hub, "config_repo_mark_kept") as kept, \
                patch.object(hub, "config_hub_vault", return_value="git"):
            hub.CODE_KEYED["at"] = None
            hub.config_keyed_look(t0)
            self.assertEqual(float(hub.kv_get(hub.CODE_VAULT_TOLD)), t0)
            kept.assert_not_called()
            hub.config_keyed_start(t0)
            self.assertEqual(float(hub.kv_get(hub.CODE_KEYED_ONLY)), t0)
            hub.CODE_KEYED["at"] = None
            hub.config_keyed_look(t0 + 120)
            self.assertEqual(kept.call_args.args[1], t0)


class FleetId(CloudHub):
    def test_records_of_another_fleet_keep_the_socket_shut_and_no_id_is_made_up(self):
        """C2b-S2: the fleet id check ran after the hub's threads began, and fleet_id() made a random id for the first
        one that asked (central_read, vault_view): that id then kept the socket shut for good, and the log blamed
        bootstrap-owner.json. A cloud hub never makes one: with none kept it keeps hub.json's, with another kept it
        refuses, and the log names the fault. The timers' reads of the id take that refusal (N2 of round 2): each of
        their passes raised it, a hub fault every few seconds."""
        hub.cloud_stop()
        hub.kv_set("fleet_id", None)
        logged = []
        with patch.object(hub.releases, "new_fleet_id", side_effect=AssertionError("a random fleet id")):
            self.assertEqual(hub.fleet_id(), FLEET)
            self.assertEqual(hub.kv_get("fleet_id"), FLEET)
            hub.kv_set("fleet_id", "fedcba9876543210")
            with self.assertRaisesRegex(ValueError, "fleet id mismatch"):
                hub.fleet_id()
            with patch.object(hub, "log", side_effect=lambda *said: logged.append(" ".join(map(str, said)))):
                self.assertIsNone(hub.cloud_start())
            with patch.object(hub, "central_call", return_value={"central": True, "pins": {}, "fleet": FLEET}), \
                    patch.object(hub, "central_down_news"), patch.dict(hub.CENTRAL, hub.CENTRAL_START, clear=True):
                self.assertIsNone(hub.central_read())
                self.assertIn("fleet id mismatch", hub.CENTRAL["error"])
            with hub.LOCK:
                self.assertIsNone(hub.vault_view()["fleet"])
            self.assertFalse(hub.config_repo_mark_kept(str(self.dir / "origin.git"), 1.0))
        self.assertFalse((self.dir / "hub.sock").exists())
        self.assertTrue(any("fleet id mismatch" in line for line in logged), logged)
        self.assertFalse(any("bootstrap-owner.json" in line for line in logged), logged)


class OwnerWait(CloudHub):
    def test_the_socket_opens_once_bootstrap_owner_json_brings_a_live_owner(self):
        """C2b-S3: root's first boot writes hub.json before bootstrap-owner.json, and a hub that started in between
        opened its socket with no owner: the gate's first health read passed, and the owner got cloud_cert_unknown
        until a restart. With no owner certificate at all the socket stays shut, and the hub reads the file again
        until it comes."""
        hub.cloud_stop()
        hub.q("DELETE FROM cloud_device_certs")
        hub.kv_set(hub.CLOUD_BOOTSTRAP_TAKEN, None)
        (self.dir / "bootstrap-owner.json").unlink()
        with patch.object(hub, "CLOUD_OWNER_EVERY", 0.05):
            self.assertIsNone(hub.cloud_start())
            time.sleep(0.3)                     # the waiter's looks, with no file yet
            self.assertFalse((self.dir / "hub.sock").exists())
            self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)
            owner = self.issue("owner-2")
            owner_json(self.dir, owner, OWNER_KEY)
            deadline = time.monotonic() + 10
            while not hub.CLOUD_SOCKET_ACTIVE and time.monotonic() < deadline:
                time.sleep(0.05)
        self.assertTrue(hub.CLOUD_SOCKET_ACTIVE)
        self.assertEqual(self.cloud("GET", "/ui/state", owner, OWNER_KEY)[0], 200)

    def test_an_owner_certificate_that_ended_keeps_the_socket_open_for_the_phones_after_a_restart(self):
        """N1 of round 2: the socket waited for a live owner certificate at each start, so when the owner's Mac stayed
        closed past its certificate's end, the next restart (each release) cut off every phone: 502 at the gate, and
        no renewal. Only the first boot waits; once the records hold an owner certificate, live or not, the socket
        opens, a phone with a live certificate reaches the hub and renews itself, and the ended one gets nothing."""
        phone = self.pair()
        hub.cloud_stop()
        hub.q("UPDATE cloud_device_certs SET not_after=? WHERE role='owner'", (time.time() - 60,))
        self.assertFalse(hub.cloud_owner_live())
        self.assertIsNotNone(hub.cloud_start())
        self.assertTrue(hub.CLOUD_SOCKET_ACTIVE)
        self.assertEqual(self.cloud("GET", "/ui/state", phone, phone["device_key"])[0], 200)
        status, issued = self.renew(phone)
        self.assertEqual(status, 200, issued)
        self.assertEqual(self.cloud("GET", "/ui/state", issued, phone["device_key"])[0], 200)
        status, said = self.cloud("GET", "/ui/state", self.owner, OWNER_KEY)
        self.assertEqual((status, said.get("auth")), (403, "cloud_cert_expired"))


class Revoke(CloudHub):
    def revoke(self, **which):
        return self.cloud("POST", "/ui/cloud/certs/revoke", self.owner, OWNER_KEY, dict(db="test-generation", **which))

    def test_a_revoke_ends_each_certificate_that_the_revoked_one_renewed_into(self):
        """C2b-S6: a revoke by tbs_sha256 left each renewal of that certificate live, so a thief who renewed a stolen
        phone's certificate kept the renewal; so did a digest that root's cloud-reclaim wrote. The chain goes with
        it, into revoked.txt, and the owner's own certificate stays."""
        paired = self.pair()
        _, child = self.renew(paired)
        _, grandchild = self.renew(child)
        status, said = self.revoke(tbs_sha256=paired["tbs_sha256"])
        self.assertEqual((status, said.get("revoked_count")), (200, 3), said)
        chain = {paired["tbs_sha256"], child["tbs_sha256"], grandchild["tbs_sha256"]}
        self.assertEqual(self.revoked(), chain)
        for cert in (child, grandchild):
            status, said = self.cloud("GET", "/ui/state", cert, paired["device_key"])
            self.assertEqual((status, said.get("auth")), (403, "cloud_cert_revoked"))
        other = self.pair(kind="windows")
        _, renewed = self.renew(other)
        (self.dir / "revoked.txt").write_text("".join(f"{d}\n" for d in sorted(chain | {other["tbs_sha256"]}))
                                              + "# end\n")
        hub.cloud_sync_revocations(best_effort=False)
        self.assertEqual(self.revoked(), chain | {other["tbs_sha256"], renewed["tbs_sha256"]})
        self.assertEqual(self.cloud("GET", "/ui/state", self.owner, OWNER_KEY)[0], 200)

    def test_a_revoke_of_a_renewal_ends_each_certificate_that_it_renewed_from_and_their_chain(self):
        """Backlog 46 M1: a renewal keeps the certificate that renewed valid until its own end, and a revoke by
        tbs_sha256 went forward along renewed_from alone: a revoke of a stolen phone's newest certificate left the one
        that it renewed from live, which renewed again. The revoke ends each live certificate that the revoked one
        renewed from, and each renewal of those, into revoked.txt; another device and the owner stay."""
        paired = self.pair()
        _, child = self.renew(paired)
        _, sibling = self.renew(paired)
        _, grandchild = self.renew(child)
        other = self.pair(kind="windows")
        status, said = self.revoke(tbs_sha256=grandchild["tbs_sha256"])
        self.assertEqual((status, said.get("revoked_count")), (200, 4), said)
        chain = {cert["tbs_sha256"] for cert in (paired, child, sibling, grandchild)}
        self.assertEqual(self.revoked(), chain)
        for cert in (paired, child, sibling, grandchild):
            status, said = self.cloud("GET", "/ui/state", cert, paired["device_key"])
            self.assertEqual((status, said.get("auth")), (403, "cloud_cert_revoked"), cert["cn"])
        self.assertEqual(self.cloud("GET", "/ui/state", other, other["device_key"])[0], 200)
        self.assertEqual(self.cloud("GET", "/ui/state", self.owner, OWNER_KEY)[0], 200)
        _, renewed = self.renew(self.owner)       # the owner's renewal: its parent is the last other live owner's
        status, said = self.revoke(tbs_sha256=renewed["tbs_sha256"])
        self.assertEqual((status, said.get("code")), (409, "last_owner_cert"), said)
        self.assertEqual(self.revoked(), chain)

    def test_the_last_live_owner_certificate_is_never_revoked(self):
        """C2b-S6: a revoke of the device `owner`, or of the owner's one certificate and its renewals, locked the cloud
        owner out for good: no SSH, and no other way in but the operator's reclaim. It is refused and changes
        nothing; once another owner certificate is live, the old one goes."""
        _, renewed = self.renew(self.owner)
        for which in ({"device": "owner"}, {"tbs_sha256": self.owner["tbs_sha256"]}):
            status, said = self.revoke(**which)
            self.assertEqual((status, said.get("code")), (409, "last_owner_cert"), which)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM cloud_device_certs WHERE revoked_at IS NOT NULL")["n"], 0)
        self.assertEqual(self.revoked(), set())
        status, second = self.cloud("POST", "/ui/cloud/certs/enroll", self.owner, OWNER_KEY,
                                    {"db": "test-generation", "role": "owner", "device": "owner", "cn": "owner-mac-2",
                                     "csr_pem": self.csr()})
        self.assertEqual(status, 200, second)
        status, said = self.revoke(tbs_sha256=self.owner["tbs_sha256"])
        self.assertEqual((status, said.get("revoked_count")), (200, 2), said)
        self.assertEqual(self.revoked(), {self.owner["tbs_sha256"], renewed["tbs_sha256"]})
        self.assertEqual(self.cloud("GET", "/ui/state", second, OWNER_KEY)[0], 200)


class Restore(CloudHub):
    def test_a_cloud_hub_takes_no_copy_back(self):
        """C2b-S7: a copy older than the owner's last renewal knows no certificate that the owner holds now, and the
        apps drop the old key at the swap, so POST /ui/restore locked the owner out. A cloud hub answers
        cloud_managed, after it read the body, and takes nothing."""
        before = hub.kv_get("db_id")
        status, said = self.cloud("POST", "/ui/restore?db=test-generation", self.owner, OWNER_KEY,
                                  b"PK\x03\x04" + b"0" * 4096)
        self.assertEqual((status, said.get("code")), (409, "cloud_managed"), said)
        self.assertEqual(said["error"], hub.CLOUD_MANAGED)
        self.assertEqual(hub.kv_get("db_id"), before)

    def test_a_cloud_hub_offers_no_restore_and_everything_else_as_before(self):
        """The apps offer to put a copy back wherever `ui_features` names `restore`. A hub that refuses it does not."""
        status, state = self.cloud("GET", "/ui/state", self.owner, OWNER_KEY)
        self.assertEqual(status, 200)
        self.assertNotIn("restore", state["ui_features"])
        with patch.dict(hub.CFG, cloud_mode=False):
            anywhere_else = hub.ui_features()
        self.assertIn("restore", anywhere_else)
        self.assertEqual(hub.ui_features(), [name for name in anywhere_else if name != "restore"])


def load_tests(loader, _tests, _pattern):
    """This module's own tests alone: CloudHub is a test_ui_api.OwnerAPI, whose own tests run in test_ui_api."""
    suite = unittest.TestSuite()
    for case in (GateVersions, Bootstrap, HubConfig, RevokedLock, TcpPort, Renewal, Pairing, CloudJoin, Launch,
                 OneHubTakesHubJson, TeamRules, StepC, FleetId, OwnerWait, Revoke, Restore):
        suite.addTests(case(name) for name in sorted(vars(case)) if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
