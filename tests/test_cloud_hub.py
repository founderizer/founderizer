"""Tests for cloud_hub.py and Hub Cloud Unix-Socket Auth, CA & Atomic Revocation (Track B · B1).

Strictly local (Unix domain socket + loopback 127.0.0.1 in a temporary directory, zero network access).
One focused behavior per test method covering every B1 security boundary and Fable R1 catch (M1-M3, S1-S8).

python3 -m unittest -v test_cloud_hub
"""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import uuid

import cloud_hub
import hub
import hubsetup
import test_ui_api

CLOUD_HOST = "fleet-1.cloud.example.com"


def _openssl(*args, cwd):
    res = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {res.stderr.decode('utf-8', 'replace')}")
    return res.stdout


def _make_p256_csr(folder, name, subj="/CN=ignored-by-hub", extra_ext=None):
    key = folder / f"{name}.key"
    csr = folder / f"{name}.csr"
    _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key), cwd=folder)
    if extra_ext:
        cfg = folder / f"{name}.cnf"
        cfg.write_text(
            f"[req]\nprompt = no\ndistinguished_name = dn\nreq_extensions = ext\n"
            f"[dn]\nCN = {subj.split('=', 1)[-1]}\n[ext]\n{extra_ext}\n",
            encoding="ascii",
        )
        _openssl("req", "-new", "-key", str(key), "-config", str(cfg), "-out", str(csr), cwd=folder)
    else:
        _openssl("req", "-new", "-key", str(key), "-subj", subj, "-out", str(csr), cwd=folder)
    return key, csr.read_text(encoding="ascii")


def _tamper_csr_signature(csr_pem):
    """Flip the last byte of a PKCS#10 CSR's signature so proof-of-possession fails."""
    der = bytearray(cloud_hub.csr_pem_to_der(csr_pem))
    der[-1] ^= 0xFF
    b64 = base64.encodebytes(bytes(der)).decode("ascii")
    return f"-----BEGIN CERTIFICATE REQUEST-----\n{b64}-----END CERTIFICATE REQUEST-----\n"


def _openssl_tbs_sha256_pem(cert_pem, cwd):
    crt = cwd / "oracle.crt"
    tbs = cwd / "oracle.tbs.der"
    crt.write_text(cert_pem, encoding="ascii")
    parsed = _openssl("asn1parse", "-in", str(crt), cwd=cwd).decode("ascii", "replace")
    offset = next(int(line.split(":", 1)[0].strip()) for line in parsed.splitlines() if "d=1" in line and "SEQUENCE" in line)
    _openssl("asn1parse", "-in", str(crt), "-strparse", str(offset), "-out", str(tbs), "-noout", cwd=cwd)
    return hashlib.sha256(tbs.read_bytes()).hexdigest()


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _unix_request(sock_path, method, path, headers=None, body=None):
    conn = UnixHTTPConnection(sock_path, timeout=5)
    try:
        hdrs = dict(headers or {})
        hdrs.setdefault("Host", CLOUD_HOST)
        payload = json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else body
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=payload, headers=hdrs)
        except (BrokenPipeError, ConnectionResetError):
            # The hub can answer a refused request (hub/http_server.py _cloud_gate_route, S2/S6) and close before it
            # reads the body, while http.client writes the body in a second send (http/client.py _send_output). Its
            # answer is already in this socket: read it, so the test asserts the real refusal. A request that the hub
            # never answered still fails below, in getresponse().
            pass
        resp = conn.getresponse()
        raw = resp.read()
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            parsed = raw.decode("utf-8", "replace")
        return resp.status, parsed
    finally:
        conn.close()


class UnixRequestClientTests(unittest.TestCase):
    def test_answer_sent_before_the_body_was_read_is_still_returned(self):
        tmp = Path(tempfile.mkdtemp(prefix="fz-cloud-hub-pipe-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = str(tmp / "s.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(sock_path)
        srv.listen(1)
        answer = b'{"error": "refused"}'

        def serve():        # reads the headers only, answers 403 and closes, as the hub's S6 refusal does
            peer, _ = srv.accept()
            with peer:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = peer.recv(65536)
                    if not chunk:
                        return
                    data += chunk
                peer.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
                             b"Connection: close\r\n\r\n%s" % (len(answer), answer))

        server = threading.Thread(target=serve, daemon=True)
        server.start()
        # a body far larger than the socket's buffer: its write is still going when the server closes, every time
        st, body = _unix_request(sock_path, "POST", "/ui/owner/enroll", body=b"x" * (16 << 20))
        server.join(5)
        self.assertEqual(st, 403)
        self.assertEqual(body, {"error": "refused"})


class CloudCATests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fz-cloud-hub-ca-"))
        os.chmod(self.tmp, 0o700)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ca_init_is_idempotent_logged_and_refuses_partial_ca_directory(self):
        ca_dir = self.tmp / "ca"
        logs = []
        info = cloud_hub.init_ca(ca_dir, log=logs.append)
        self.assertTrue(info["created"])
        self.assertEqual(len(logs), 1)
        self.assertEqual(stat.S_IMODE(os.stat(info["key_path"]).st_mode), 0o600)
        first_ca = Path(info["cert_path"]).read_text(encoding="ascii")
        self.assertFalse(cloud_hub.init_ca(ca_dir, log=logs.append)["created"])
        self.assertEqual(Path(info["cert_path"]).read_text(encoding="ascii"), first_ca)
        ca_text = _openssl("x509", "-in", info["cert_path"], "-text", "-noout", cwd=self.tmp).decode()
        self.assertIn("CA:TRUE", ca_text)
        self.assertIn("pathlen:0", ca_text)

        # Deleting one of the two CA files must fail closed rather than silently creating a mismatched CA (S4).
        Path(info["cert_path"]).unlink()
        with self.assertRaises(ValueError):
            cloud_hub.init_ca(ca_dir, log=logs.append)

    def test_csr_signing_strips_hostile_extensions_and_matches_openssl_oracle(self):
        ca_dir = self.tmp / "ca"
        _, hostile_csr = _make_p256_csr(
            self.tmp, "hostile", subj="/CN=forged-admin",
            extra_ext="basicConstraints = critical,CA:TRUE\nextendedKeyUsage = serverAuth\n",
        )
        issued = cloud_hub.issue_device_cert(ca_dir, hostile_csr, cn="mac-owner-1", days=30)
        self.assertEqual(issued["cn"], "mac-owner-1")
        self.assertEqual(issued["tbs_sha256"], _openssl_tbs_sha256_pem(issued["cert_pem"], self.tmp))
        cert_file = self.tmp / "issued.crt"
        cert_file.write_text(issued["cert_pem"], encoding="ascii")
        _openssl("verify", "-CAfile", str(ca_dir / "hub-ca.crt"), str(cert_file), cwd=self.tmp)
        cert_text = _openssl("x509", "-in", str(cert_file), "-text", "-noout", cwd=self.tmp).decode()
        self.assertIn("CN=mac-owner-1", cert_text.replace(" = ", "="))
        self.assertNotIn("forged-admin", cert_text)
        self.assertIn("CA:FALSE", cert_text)
        self.assertNotIn("CA:TRUE", cert_text)
        self.assertIn("TLS Web Client Authentication", cert_text)
        self.assertNotIn("TLS Web Server Authentication", cert_text)

    def test_csr_rejects_spoofed_subject_rsa_and_tampered_pop_signature(self):
        ca_dir = self.tmp / "ca"
        # M3a: RSA-2048 CSR whose CN tries to spoof "ASN1 OID: prime256v1" MUST be rejected by ASN.1 DER SPKI parser.
        rsa_key, rsa_csr = self.tmp / "rsa.key", self.tmp / "rsa.csr"
        _openssl("genrsa", "-out", str(rsa_key), "2048", cwd=self.tmp)
        _openssl("req", "-new", "-key", str(rsa_key), "-subj", "/CN=ASN1 OID: prime256v1", "-out", str(rsa_csr), cwd=self.tmp)
        with self.assertRaises(ValueError):
            cloud_hub.issue_device_cert(ca_dir, rsa_csr.read_text(encoding="ascii"), cn="mac-rsa")

        # M3b: P-256 CSR with a flipped signature bit MUST be rejected on both LibreSSL and OpenSSL 3.
        _, good_csr = _make_p256_csr(self.tmp, "good")
        bad_sig_csr = _tamper_csr_signature(good_csr)
        with self.assertRaises(ValueError):
            cloud_hub.issue_device_cert(ca_dir, bad_sig_csr, cn="mac-bad-sig")

        # Multi-CSR PEM, invalid CN, and out-of-range days are also refused.
        with self.assertRaises(ValueError):
            cloud_hub.issue_device_cert(ca_dir, good_csr + good_csr, cn="mac-owner-1")
        with self.assertRaises(ValueError):
            cloud_hub.issue_device_cert(ca_dir, good_csr, cn="Bad CN With Spaces")
        with self.assertRaises(ValueError):
            cloud_hub.issue_device_cert(ca_dir, good_csr, cn="mac-owner-1", days=400)

    def worker_ca(self):
        """The worker CA's folder, as root's first boot makes it on a hub (hubsetup.cloud_worker_ca)."""
        folder = self.tmp / "worker-ca"
        self.assertEqual(hubsetup.cloud_ca(str(folder), stem="worker-ca", cn=hubsetup.CLOUD_WORKER_CA_NAME), "made")
        return folder

    def test_a_worker_and_a_device_certificate_are_each_of_their_own_ca_alone(self):
        """Bug: one CA signs both, or the two have one key: a server's certificate is then an owner device's at the
        gate, and an owner device's is a server's."""
        owner_ca, worker_ca = self.tmp / "ca", self.worker_ca()
        _, csr = _make_p256_csr(self.tmp, "same-key")
        device = cloud_hub.issue_device_cert(owner_ca, csr, cn="mac-owner-1")
        worker = cloud_hub.issue_worker_cert(worker_ca, csr, "worker-1")
        self.assertNotEqual(device["ca_pem"], worker["ca_pem"])
        self.assertEqual(worker["ca_pem"], (worker_ca / "worker-ca.crt").read_text(encoding="ascii"))
        for name, issued, own, other in (("device", device, owner_ca / "hub-ca.crt", worker_ca / "worker-ca.crt"),
                                         ("worker", worker, worker_ca / "worker-ca.crt", owner_ca / "hub-ca.crt")):
            with self.subTest(name=name):
                crt = self.tmp / f"{name}.crt"
                crt.write_text(issued["cert_pem"], encoding="ascii")
                _openssl("verify", "-purpose", "sslclient", "-CAfile", str(own), str(crt), cwd=self.tmp)
                with self.assertRaises(RuntimeError):
                    _openssl("verify", "-purpose", "sslclient", "-CAfile", str(other), str(crt), cwd=self.tmp)
        self.assertEqual(sorted(p.name for p in worker_ca.iterdir()), [".ca-init.lock", "worker-ca.crt", "worker-ca.key"])

    def test_a_worker_certificate_takes_its_name_from_the_caller_and_lives_90_days_at_most(self):
        """Bug: a server's CSR chooses its own name, CA:TRUE or serverAuth, or a certificate outlives 90 days."""
        worker_ca = self.worker_ca()
        _, csr = _make_p256_csr(self.tmp, "greedy", subj="/CN=worker-2",
                                extra_ext="basicConstraints = critical,CA:TRUE\nextendedKeyUsage = serverAuth\n")
        issued = cloud_hub.issue_worker_cert(worker_ca, csr, "worker-1")
        self.assertEqual((issued["cn"], issued["tbs_sha256"]),
                         ("worker-1", _openssl_tbs_sha256_pem(issued["cert_pem"], self.tmp)))
        crt = self.tmp / "issued.crt"
        crt.write_text(issued["cert_pem"], encoding="ascii")
        subject = _openssl("x509", "-in", str(crt), "-noout", "-subject", cwd=self.tmp).decode()
        self.assertEqual(subject.replace(" ", "").strip(), "subject=CN=worker-1")
        text = _openssl("x509", "-in", str(crt), "-noout", "-text", cwd=self.tmp).decode()
        for part in ("CA:FALSE", "TLS Web Client Authentication"):
            self.assertIn(part, text)
        for part in ("CA:TRUE", "TLS Web Server Authentication", "worker-2"):
            self.assertNotIn(part, text)
        not_before, not_after = hubsetup.cert_validity(cloud_hub.ssl.PEM_cert_to_DER_cert(issued["cert_pem"]))
        self.assertEqual((not_after - not_before, issued["not_after"]), (90 * 86400, float(not_after)))
        for days in (0, 91, 365, True, "90", 1.0):
            with self.subTest(days=days), self.assertRaises(ValueError):
                cloud_hub.issue_worker_cert(worker_ca, csr, "worker-1", days=days)
        # an RSA key whose name says P-256 is refused by the key itself
        rsa_key, rsa_csr = self.tmp / "rsa.key", self.tmp / "rsa.csr"
        _openssl("genrsa", "-out", str(rsa_key), "2048", cwd=self.tmp)
        _openssl("req", "-new", "-key", str(rsa_key), "-subj", "/CN=ASN1 OID: prime256v1", "-out", str(rsa_csr), cwd=self.tmp)
        with self.assertRaises(ValueError):
            cloud_hub.issue_worker_cert(worker_ca, rsa_csr.read_text(encoding="ascii"), "worker-1")
        for name in ("hub", "owner", "door", "Worker-1", "worker_1", "w", "1-worker", "worker-1\n", "a/CN=b", "", None,
                     "w" * 32):
            with self.subTest(name=name), self.assertRaises(ValueError):
                cloud_hub.issue_worker_cert(worker_ca, csr, name)
        with self.assertRaises(ValueError):
            cloud_hub.issue_worker_cert(worker_ca, _tamper_csr_signature(csr), "worker-1")

    def test_a_worker_certificate_needs_the_worker_ca_that_root_made(self):
        """Bug: the hub makes a worker CA of its own, which the gate never gets; or it signs a server's certificate
        with the owner devices' CA when it is given that folder."""
        _, csr = _make_p256_csr(self.tmp, "early")
        owner_ca, missing, half = self.tmp / "ca", self.tmp / "missing", self.worker_ca()
        cloud_hub.init_ca(owner_ca)
        (half / "worker-ca.crt").unlink()
        for folder in (owner_ca, missing, half):
            before = sorted(p.name for p in folder.iterdir()) if folder.exists() else None
            with self.subTest(folder=folder.name), self.assertRaisesRegex(ValueError, "not complete"):
                cloud_hub.issue_worker_cert(folder, csr, "worker-1")
            self.assertEqual(sorted(p.name for p in folder.iterdir()) if folder.exists() else None, before)

    def test_atomic_revocation_writer_keeps_24h_skew_grace_and_socket_refuses_unsafe_modes(self):
        rev_path = self.tmp / "revoked.txt"
        now_ts = time.time()
        d1, d2, d3 = "a" * 64, "b" * 64, "c" * 64
        # d2 expired 1 hour ago -> still KEPT inside the 24h clock-skew grace window (S8).
        # d3 expired 25 hours ago -> pruned.
        count = cloud_hub.write_revocation_list(
            rev_path,
            [(d1, now_ts + 3600), (d2, now_ts - 3600), (d3, now_ts - 25 * 3600)],
            now_ts=now_ts,
        )
        self.assertEqual(count, 2)
        self.assertEqual(rev_path.read_text(encoding="ascii"), f"{d1}\n{d2}\n# end\n")
        self.assertEqual(cloud_hub.read_revocation_list(rev_path), {d1, d2})
        self.assertEqual(stat.S_IMODE(os.stat(rev_path).st_mode), 0o644)

        regular = self.tmp / "regular.txt"
        regular.write_text("keep", encoding="ascii")
        with self.assertRaises(ValueError):
            cloud_hub.create_cloud_socket(self.tmp / "bad.sock", hub.CloudUnixHandler, mode=0o666)
        with self.assertRaises(ValueError):
            cloud_hub.create_cloud_socket(regular, hub.CloudUnixHandler, mode=0o600)


class CloudUnixAuthBase(test_ui_api.OwnerAPI):
    def setUp(self):
        super().setUp()
        self.cloud_dir = Path(tempfile.mkdtemp(prefix="fz-cloud-unix-"))
        os.chmod(self.cloud_dir, 0o700)
        self.ca_dir = self.cloud_dir / "ca"
        self.revoked_path = self.cloud_dir / "revoked.txt"
        self.sock_path = str(self.cloud_dir / "hub.sock")
        self.owner_token = "owner-secret-token-" + "a" * 32
        self.device_token = "iphone-secret-token-" + "b" * 32

        self._orig_cfg = dict(hub.CFG)
        hub.CFG["cloud_ca_dir"] = str(self.ca_dir)
        hub.CFG["cloud_revoked_path"] = str(self.revoked_path)
        hub.CFG["cloud_socket"] = self.sock_path
        hub.CFG["owner_key_dir"] = str(self.cloud_dir)
        hub.keep_owner_key(hashlib.sha256(self.owner_token.encode()).hexdigest())

        hub.TEAM["owner_devices"] = {"iphone-1": {"label": "iPhone", "address": "100.64.0.99"}}
        with hub.transaction():
            hub.DB.execute(
                "INSERT INTO owner_devices(device, sha256, created, last_seen, kind) VALUES(?, ?, ?, NULL, ?)",
                ("iphone-1", hashlib.sha256(self.device_token.encode()).hexdigest(), time.time(), "iphone"),
            )

        self.cloud_server = cloud_hub.create_cloud_socket(self.sock_path, hub.CloudUnixHandler, mode=0o600, allow_uid=os.getuid())
        self.cloud_server.cloud_hosts = frozenset({CLOUD_HOST, f"{CLOUD_HOST}:443"})
        self._orig_cloud_active = hub.CLOUD_SOCKET_ACTIVE
        hub.CLOUD_SOCKET_ACTIVE = True
        self.cloud_thread = threading.Thread(target=self.cloud_server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.cloud_thread.start()

        db_id = hub.kv_get("db_id")
        _, mac_csr = _make_p256_csr(self.cloud_dir, "mac")
        _, phone_csr = _make_p256_csr(self.cloud_dir, "phone")
        code, self.mac_cert = self.request(
            "/ui/cloud/certs/enroll",
            {"db": db_id, "role": "owner", "device": "owner", "cn": "mac-owner-1", "csr_pem": mac_csr},
            headers=self._owner_headers(),
        )
        self.assertEqual(code, 200, self.mac_cert)
        code, self.phone_cert = self.request(
            "/ui/cloud/certs/enroll",
            {"db": db_id, "role": "device", "device": "iphone-1", "cn": "iphone-1", "csr_pem": phone_csr},
            headers=self._owner_headers(),
        )
        self.assertEqual(code, 200, self.phone_cert)

    def tearDown(self):
        hub.CLOUD_SOCKET_ACTIVE = self._orig_cloud_active
        self.cloud_server.shutdown()
        self.cloud_server.server_close()
        self.cloud_thread.join(timeout=3)
        hub.CFG.clear()
        hub.CFG.update(self._orig_cfg)
        with hub.PRESENT_LOCK:
            hub.PRESENT.clear()
        shutil.rmtree(self.cloud_dir, ignore_errors=True)
        super().tearDown()

    def _owner_headers(self):
        return {
            "Content-Type": "application/json",
            "X-Fleet-Client": "founderizer-swift/1/test",
            "Authorization": f"Bearer {self.owner_token}",
        }

    def _cloud_headers(self, tbs, cn, token=None, extra=None):
        h = {
            "Host": CLOUD_HOST,
            "X-Cloud-Gate-Version": "1",
            "X-Cloud-Device-TBS-SHA256": tbs,
            "X-Cloud-Device-CN": cn,
            "X-Cloud-Source": "198.51.100.7",
        }
        if token is not None:
            h["Authorization"] = f"Bearer {token}"
        if extra:
            h.update(extra)
        return h


class CloudUnixAuthTests(CloudUnixAuthBase):
    def test_owner_vs_device_boundary_presence_draws_and_dynamic_feature_flag(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.sock_path).st_mode), 0o600)
        db_id = hub.kv_get("db_id")

        with hub.PRESENT_LOCK:
            hub.PRESENT.clear()
        phone_hdrs = self._cloud_headers(
            self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token,
            extra={hub.PRESENCE_HEADER: "1", hub.DRAWS_HEADER: "need_steps"},
        )
        st, state = _unix_request(self.sock_path, "GET", "/ui/state", headers=phone_hdrs)
        self.assertEqual(st, 200, state)
        self.assertIn("cloud_mtls", state["ui_features"])
        self.assertEqual(hub.owner_present_until(), 0.0, "phone over cloud socket must NEVER set owner presence")
        draws_row = hub.q1("SELECT app, names FROM app_draws WHERE app=?", ("device/iphone-1",))
        self.assertIsNotNone(draws_row)
        self.assertIsNone(hub.q1("SELECT app FROM app_draws WHERE app=?", (hub.DRAWS_COMPUTER,)))

        # Companion device is refused on Mac-only routes and without its own bearer token.
        self.assertEqual(_unix_request(self.sock_path, "GET", f"/ui/cloud/certs?db={db_id}", headers=phone_hdrs)[0], 403)
        self.assertEqual(_unix_request(self.sock_path, "GET", f"/ui/team?db={db_id}", headers=phone_hdrs)[0], 403)
        self.assertEqual(_unix_request(self.sock_path, "GET", "/ui/state",
                                       headers=self._cloud_headers(self.phone_cert["tbs_sha256"], "iphone-1"))[0], 403)

        # Owner Mac cert + owner bearer token reaches Mac-only routes and sets owner presence.
        mac_hdrs = self._cloud_headers(
            self.mac_cert["tbs_sha256"], "mac-owner-1", token=self.owner_token,
            extra={hub.PRESENCE_HEADER: "1"},
        )
        self.assertEqual(_unix_request(self.sock_path, "GET", "/ui/state", headers=mac_hdrs)[0], 200)
        self.assertGreater(hub.owner_present_until(), time.time())
        st, listed = _unix_request(self.sock_path, "GET", f"/ui/cloud/certs?db={db_id}", headers=mac_hdrs)
        self.assertEqual(st, 200, listed)
        self.assertEqual(len(listed["certs"]), 2)
        self.assertEqual(_unix_request(self.sock_path, "GET", "/ui/state",
                                       headers=self._cloud_headers(self.mac_cert["tbs_sha256"], "mac-owner-1"))[0], 403)

        # Dynamic cloud_mtls feature flag disappears when cloud_socket is not configured (S1).
        hub.CFG.pop("cloud_socket", None)
        self.assertNotIn("cloud_mtls", hub.ui_features())

    def test_m2_device_routes_identify_cloud_phone_by_cert_not_client_address(self):
        db_id = hub.kv_get("db_id")
        # Cloud phone can register its own push token AND sees this_device=True on /ui/owner/devices (M2).
        phone_hdrs = self._cloud_headers(
            self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token,
            extra={"X-Fleet-Client": "founderizer-swift/1/forged-mac-ua"},
        )
        st, devs = _unix_request(self.sock_path, "GET", f"/ui/owner/devices?db={db_id}", headers=phone_hdrs)
        self.assertEqual(st, 200, devs)
        self.assertTrue(devs["devices"][0]["this_device"])

        st, push_ans = _unix_request(
            self.sock_path, "POST", "/ui/owner/devices/iphone-1/push",
            headers=phone_hdrs,
            body={"request_id": str(uuid.uuid4()), "db": db_id, "token": "a" * 64, "environment": "production"},
        )
        self.assertEqual(st, 200, push_ans)

        # Cloud phone sending need talk with iOS client label gets device force (hand=None) because
        # request_device() identifies "iphone-1" (without M2, founderizer-ios/1 would fall back to "other").
        with hub.transaction():
            cur = hub.DB.execute(
                "INSERT INTO needs(title, why, todo, raised, by) VALUES('Proceed?', 'Check', 'Decide', ?, 'manager')",
                (time.time(),),
            )
            need_id = cur.lastrowid
        ios_hdrs = self._cloud_headers(
            self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token,
            extra={"X-Fleet-Client": "founderizer-ios/1"},
        )
        st, talk = _unix_request(
            self.sock_path, "POST", f"/ui/needs/{need_id}/talk",
            headers=ios_hdrs,
            body={"request_id": str(uuid.uuid4()), "db": db_id, "text": "Proceed from iPhone"},
        )
        self.assertEqual(st, 200, talk)
        talk_row = hub.q1("SELECT hand FROM need_talk WHERE need=? ORDER BY id DESC LIMIT 1", (need_id,))
        self.assertIsNotNone(talk_row)
        self.assertIsNone(talk_row["hand"])

        # Conversely, a cloud phone forging the Mac release-job label MUST NOT get hand="job" (only "other").
        forged_job_hdrs = self._cloud_headers(
            self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token,
            extra={"X-Fleet-Client": "founderizer-release/1"},
        )
        st, talk2 = _unix_request(
            self.sock_path, "POST", f"/ui/needs/{need_id}/talk",
            headers=forged_job_hdrs,
            body={"request_id": str(uuid.uuid4()), "db": db_id, "text": "Forged release job"},
        )
        self.assertEqual(st, 200, talk2)
        talk_row2 = hub.q1("SELECT hand FROM need_talk WHERE need=? ORDER BY id DESC LIMIT 1", (need_id,))
        self.assertIsNotNone(talk_row2)
        self.assertEqual(talk_row2["hand"], "other")

    def test_m1_removed_from_team_json_and_s5_restore_merge_and_s6_open_routes_blocked(self):
        db_id = hub.kv_get("db_id")
        phone_hdrs = self._cloud_headers(self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token)
        mac_hdrs = self._cloud_headers(self.mac_cert["tbs_sha256"], "mac-owner-1", token=self.owner_token)

        # S6: unauthenticated /ui/* route (/ui/owner/enroll) refuses unknown cert pre-dispatch on the cloud socket.
        st, _ = _unix_request(
            self.sock_path, "POST", "/ui/owner/enroll",
            headers=self._cloud_headers("f" * 64, "mac-owner-1"),
            body={"code": "AAAA-BBBB"},
        )
        self.assertEqual(st, 403)

        # S2: mismatched peer UID on cloud Unix socket is refused with 403.
        self.cloud_server.cloud_gate_uid = os.getuid() + 12345
        try:
            st, body = _unix_request(self.sock_path, "GET", "/ui/state", headers=mac_hdrs)
            self.assertEqual(st, 403)
            self.assertEqual(body.get("auth"), "cloud_peer_uid")
        finally:
            self.cloud_server.cloud_gate_uid = os.getuid()

        # M1: removing iphone-1 directly from hub.TEAM (simulating git edit / reload / restore) immediately blocks cloud access.
        hub.TEAM["owner_devices"] = {}
        st, body = _unix_request(self.sock_path, "GET", "/ui/state", headers=phone_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(body.get("auth"), "cloud_cert_removed")
        self.assertEqual(hub.cloud_cert_prune_removed_devices(), 1)
        self.assertIn(self.phone_cert["tbs_sha256"], self.revoked_path.read_text(encoding="ascii"))

        # S5: simulate restoring an older DB snapshot where phone_cert was NOT revoked yet, then run startup merge.
        hub.TEAM["owner_devices"] = {"iphone-1": {"label": "iPhone", "address": "100.64.0.99"}}
        with hub.transaction():
            hub.DB.execute("UPDATE cloud_device_certs SET revoked_at=NULL WHERE tbs_sha256=?",
                           (self.phone_cert["tbs_sha256"],))
        hub.cloud_merge_revocation_file(self.revoked_path)
        st, body = _unix_request(self.sock_path, "GET", "/ui/state", headers=phone_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(body.get("auth"), "cloud_cert_revoked")
        self.assertEqual(self.revoked_path.read_text(encoding="ascii"), f"{self.phone_cert['tbs_sha256']}\n# end\n")

        # Expired cert is refused fail-closed, and forged X-Cloud-* headers on normal TCP port are ignored.
        with hub.transaction():
            hub.DB.execute("UPDATE cloud_device_certs SET not_after=? WHERE tbs_sha256=?",
                           (time.time() - 5, self.mac_cert["tbs_sha256"]))
        st, body = _unix_request(self.sock_path, "GET", "/ui/state", headers=mac_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(body.get("auth"), "cloud_cert_expired")

        tcp_spoof = dict(mac_hdrs)
        tcp_spoof.pop("Host")
        self.assertEqual(self.request("/ui/state", headers=tcp_spoof, source="198.51.100.7")[0], 403)
        for blocked_path in ("/mcp/manager/gen/standing/1", "/bridge/claim", "/helper/status", "/server/box/status"):
            self.assertEqual(_unix_request(self.sock_path, "GET", blocked_path, headers=mac_hdrs)[0], 404, blocked_path)
        self.assertEqual(_unix_request(self.sock_path, "GET", "/ui/state", headers=dict(mac_hdrs, Host="other.example.com"))[0], 421)
        self.assertEqual(_unix_request(self.sock_path, "GET", "/ui/state", headers=dict(mac_hdrs, Origin="https://evil.example"))[0], 403)

    def test_n1_cloud_sync_revocations_never_deadlocks_with_hub_lock(self):
        """Canonical lock order LOCK -> CLOUD_REVOKE_LOCK prevents AB/BA deadlock between LOCK holders and revoke sync."""
        barrier = threading.Barrier(2, timeout=5)
        errors, unconfirmed = [], []

        def holder():
            try:
                with hub.LOCK:
                    barrier.wait()
                    time.sleep(0.05)
                    try:
                        hub.cloud_sync_revocations(self.revoked_path, best_effort=False)
                    except TimeoutError as e:   # the syncer held revoked.lock: a retry writes it (PR 284 review)
                        unconfirmed.append(e)
            except BaseException as e:
                errors.append(e)

        def syncer():
            try:
                barrier.wait()
                hub.cloud_sync_revocations(self.revoked_path, best_effort=False)
            except BaseException as e:
                errors.append(e)

        t1 = threading.Thread(target=holder)
        t2 = threading.Thread(target=syncer)
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)
        self.assertFalse(t1.is_alive(), "LOCK holder deadlocked with cloud_sync_revocations")
        self.assertFalse(t2.is_alive(), "cloud_sync_revocations deadlocked with LOCK holder")
        self.assertEqual(errors, [])
        if unconfirmed:                 # a strict sync that could not confirm its write raised, and left a retry
            later = hub.CLOUD.get("revoked_retry")
            self.assertIsNotNone(later)
            later.join(timeout=15)
            self.assertFalse(later.is_alive(), "the retry of an unconfirmed strict sync deadlocked")

    def test_m2r_cloud_phone_can_send_messages_and_answer_needs_until_revoked(self):
        """Cloud phone POST /ui/messages and POST /ui/needs/<id> succeed while active and refuse 403 once revoked."""
        db_id = hub.kv_get("db_id")
        phone_hdrs = self._cloud_headers(
            self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token,
            extra={"X-Fleet-Client": "founderizer-ios/1"},
        )
        st, msg = _unix_request(
            self.sock_path, "POST", "/ui/messages",
            headers=phone_hdrs,
            body={"request_id": str(uuid.uuid4()), "db": db_id, "recipient": "manager", "text": "Hello from cloud phone"},
        )
        self.assertEqual(st, 200, msg)

        with hub.transaction():
            cur = hub.DB.execute(
                "INSERT INTO needs(title, why, todo, raised, by) VALUES('Ship now?', 'Ready', 'Approve', ?, 'manager')",
                (time.time(),),
            )
            need_id = cur.lastrowid
        st, ans = _unix_request(
            self.sock_path, "POST", f"/ui/needs/{need_id}",
            headers=phone_hdrs,
            body={"request_id": str(uuid.uuid4()), "db": db_id, "answer": "Approved from cloud phone"},
        )
        self.assertEqual(st, 200, ans)

        # Once revoked, phone_submit_once under LOCK refuses fail-closed with 403.
        hub.cloud_cert_revoke_tbs(self.phone_cert["tbs_sha256"])
        code, body = hub.phone_submit(
            {"request_id": str(uuid.uuid4()), "db": db_id, "recipient": "manager", "text": "After revoke"},
            "founderizer-ios/1",
            None,
            None,
            device="iphone-1",
            cloud_tbs=self.phone_cert["tbs_sha256"],
        )
        self.assertEqual(code, 403, body)

    def test_m2r_stream_authorized_checks_live_cert_and_drops_on_revoke(self):
        """stream_authorized() accepts active cloud owner & phone certs and drops immediately upon revoke or removal."""
        class FakeCloudHandler(hub.CloudUnixHandler):
            def __init__(self, cert, device, token):
                self._cloud_cert = cert
                self.ui_device = device
                self._token = token
                self.client_address = ("cloud-unix", 0)
            def bearer(self):
                return self._token

        phone_h = FakeCloudHandler(
            {"tbs_sha256": self.phone_cert["tbs_sha256"], "device": "iphone-1", "role": "device"},
            "iphone-1", self.device_token,
        )
        mac_h = FakeCloudHandler(
            {"tbs_sha256": self.mac_cert["tbs_sha256"], "device": "owner", "role": "owner"},
            None, self.owner_token,
        )
        self.assertTrue(phone_h.stream_authorized())
        self.assertTrue(mac_h.stream_authorized())

        # Revoking the cert drops stream_authorized() immediately without modifying cached _cloud_cert.
        hub.cloud_cert_revoke_tbs(self.phone_cert["tbs_sha256"])
        self.assertFalse(phone_h.stream_authorized())
        self.assertTrue(mac_h.stream_authorized())
        hub.cloud_cert_revoke_tbs(self.mac_cert["tbs_sha256"])
        self.assertFalse(mac_h.stream_authorized())

    def test_sr1_apply_team_and_place_cleared_revoke_removed_and_reused_device_certs(self):
        """place_cleared() and apply_team() revoke cloud certs of removed/reused devices and update revoked.txt."""
        # S-R3: cloud_mtls feature flag is gated on active cloud socket.
        hub.CLOUD_SOCKET_ACTIVE = False
        try:
            self.assertNotIn("cloud_mtls", hub.ui_features())
        finally:
            hub.CLOUD_SOCKET_ACTIVE = True
        self.assertIn("cloud_mtls", hub.ui_features())

        # S-R1: place_cleared() revokes active certs bound to a reused device name.
        with hub.transaction():
            hub.place_cleared("iphone-1")
        row = hub.q1("SELECT revoked_at FROM cloud_device_certs WHERE tbs_sha256=?",
                     (self.phone_cert["tbs_sha256"],))
        self.assertIsNotNone(row["revoked_at"])

        # Re-enroll a second cert on iphone-1, then drop iphone-1 via apply_team() (as reload/restore/devices_off_machines do).
        _, csr2 = _make_p256_csr(self.cloud_dir, "phone2")
        code, cert2 = self.request(
            "/ui/cloud/certs/enroll",
            {"db": hub.kv_get("db_id"), "role": "device", "device": "iphone-1", "cn": "iphone-1", "csr_pem": csr2},
            headers=self._owner_headers(),
        )
        self.assertEqual(code, 200, cert2)
        new_team = dict(hub.TEAM)
        new_team["owner_devices"] = {}
        hub.apply_team(new_team)
        self.assertIn(cert2["tbs_sha256"], self.revoked_path.read_text(encoding="ascii"))

    def test_sr2_take_restore_startup_merge_keeps_revoked_certs_revoked(self):
        """A real take_restore() of an older DB followed by startup cloud_merge_revocation_file() never un-revokes certs."""
        import sqlite3
        backup_dir = self.cloud_dir / "restore_test"
        backup_dir.mkdir()
        db_file = backup_dir / "hub.db"
        staged_file = Path(str(db_file) + hub.RESTORE_SUFFIX)
        marker_file = Path(str(db_file) + hub.RESTORE_SUFFIX + ".json")

        # Create a clean backup SQLite DB where phone_cert was NOT revoked yet.
        with sqlite3.connect(str(staged_file)) as conn:
            conn.execute(
                "CREATE TABLE cloud_device_certs(tbs_sha256 TEXT PRIMARY KEY, device TEXT NOT NULL, "
                "role TEXT NOT NULL, cn TEXT NOT NULL, not_after REAL NOT NULL, created REAL NOT NULL, revoked_at REAL)"
            )
            conn.execute(
                "INSERT INTO cloud_device_certs VALUES(?, 'iphone-1', 'device', 'iphone-1', ?, ?, NULL)",
                (self.phone_cert["tbs_sha256"], time.time() + 3600, time.time() - 60),
            )
            conn.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)")
            conn.execute("INSERT INTO kv VALUES('fleet_id', 'test-fleet')")
            conn.commit()
        marker_file.write_text(json.dumps({"fleet_id": "test-fleet", "keep_replaced": False}), encoding="utf-8")

        # Current live DB + revoked.txt have phone_cert revoked.
        hub.cloud_cert_revoke_tbs(self.phone_cert["tbs_sha256"])
        hub.cloud_sync_revocations(self.revoked_path, best_effort=False)
        self.assertIn(self.phone_cert["tbs_sha256"], self.revoked_path.read_text(encoding="ascii"))

        taken, _ = hub.take_restore(str(db_file))
        self.assertTrue(taken)
        orig_db = hub.DB
        restored_conn = sqlite3.connect(str(db_file), check_same_thread=False)
        restored_conn.row_factory = sqlite3.Row
        try:
            hub.DB = restored_conn
            hub.cloud_configure(socket_path="", revoked_path=str(self.revoked_path))
            self.assertIsNone(hub.cloud_start())
            row = hub.q1("SELECT revoked_at FROM cloud_device_certs WHERE tbs_sha256=?",
                         (self.phone_cert["tbs_sha256"],))
            self.assertIsNotNone(row["revoked_at"], "take_restore + cloud_start() merge must keep cert revoked")
            self.assertIn(self.phone_cert["tbs_sha256"], self.revoked_path.read_text(encoding="ascii"))
        finally:
            hub.DB = orig_db
            restored_conn.close()

    def test_b2b_cloud_start_merges_revocations_serves_unix_socket_and_cleanly_stops(self):
        """Track B · B2b: cloud_start() merges revocations, binds AF_UNIX, sets cloud_socket/CLOUD_SOCKET_ACTIVE, and stops cleanly."""
        sock2 = self.cloud_dir / "hub-b2b.sock"
        rev2 = self.cloud_dir / "revoked-b2b.txt"
        self.addCleanup(hub.cloud_stop)
        self.addCleanup(lambda: hub.CFG.update(
            cloud_socket=self.sock_path, cloud_revoked_path=str(self.revoked_path), cloud_hosts=None,
            cloud_gate_uid=None, cloud_socket_mode=0o600,
        ))
        self.addCleanup(lambda: hub.CLOUD.update(revoked_dirty=None))

        # Break-first for F1: remove cloud_socket completely so ONLY cloud_configure() + cloud_start() can enable cloud_mtls!
        hub.CFG.pop("cloud_socket", None)
        hub.CFG.pop("cloud_revoked_path", None)
        self.assertIsNone(hub.cloud_start())
        self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)

        # Missing cloud_hosts, missing cloud_revoked_path, or group mode without gate_uid MUST fail closed
        hub.cloud_configure(socket_path=str(sock2), revoked_path=str(rev2), hosts=[], gate_uid=os.getuid())
        self.assertIsNone(hub.cloud_start())
        self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)
        self.assertFalse(sock2.exists())

        hub.cloud_configure(socket_path=str(sock2), revoked_path="", hosts=["hub-b2b.costastudio.com"])
        self.assertIsNone(hub.cloud_start())
        self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)

        hub.CFG["cloud_gate_uid"] = None
        hub.cloud_configure(
            socket_path=str(sock2), revoked_path=str(rev2),
            hosts=["hub-b2b.costastudio.com"], socket_mode=0o660,
        )
        self.assertIsNone(hub.cloud_start())
        self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)
        self.assertFalse(sock2.exists())

        # Seed rev2 with phone_cert revoked, then start cloud_start(): rev2 merges into SQLite & socket goes live
        rev2.write_text(f"{self.phone_cert['tbs_sha256']}\n# end\n", encoding="ascii")
        hub.cloud_configure(
            socket_path=str(sock2), revoked_path=str(rev2),
            hosts=["hub-b2b.costastudio.com"], gate_uid=os.getuid(), socket_mode=0o600,
        )
        srv = hub.cloud_start()
        self.assertIsNotNone(srv)
        self.assertTrue(hub.CLOUD_SOCKET_ACTIVE)
        self.assertEqual(stat.S_IMODE(os.lstat(sock2).st_mode), 0o600)

        # Live /health succeeds for configured host; revoked phone cert is blocked; live owner cert succeeds & sees cloud_mtls
        st, body = _unix_request(str(sock2), "GET", "/health", headers={"Host": "hub-b2b.costastudio.com"})
        self.assertEqual(st, 200, body)
        phone_hdrs = self._cloud_headers(self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token)
        phone_hdrs["Host"] = "hub-b2b.costastudio.com"
        st, body = _unix_request(str(sock2), "GET", "/ui/state", headers=phone_hdrs)
        self.assertEqual(st, 403)
        self.assertEqual(body.get("auth"), "cloud_cert_revoked")

        mac_hdrs = self._cloud_headers(self.mac_cert["tbs_sha256"], "mac-owner-1", token=self.owner_token)
        mac_hdrs["Host"] = "hub-b2b.costastudio.com"
        st, body = _unix_request(str(sock2), "GET", "/ui/state", headers=mac_hdrs)
        self.assertEqual(st, 200, body)
        self.assertIn("cloud_mtls", body.get("ui_features", []))

        # Inode safety (Nit #3): if sock2 is replaced by a different socket inode, cloud_stop() MUST NOT unlink the replacement!
        replacement = self.cloud_dir / "replacement.sock"
        rep_srv = cloud_hub.create_cloud_socket(str(replacement), hub.CloudUnixHandler, mode=0o600, allow_uid=os.getuid())
        self.addCleanup(rep_srv.server_close)
        os.replace(replacement, sock2)
        hub.cloud_stop()
        self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)
        self.assertTrue(sock2.exists(), "cloud_stop must not unlink a replacement socket with a different inode")
        sock2.unlink()

        # Verify hub.main() AST invokes cloud_start() strictly AFTER hub_server() (Nit #1 & B1 R4 Nit #3)
        import ast
        import inspect
        tree = ast.parse(inspect.getsource(hub.main))
        calls = [
            node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id in ("hub_server", "cloud_start")
        ]
        self.assertIn("hub_server", calls)
        self.assertIn("cloud_start", calls)
        self.assertGreater(calls.index("cloud_start"), calls.index("hub_server"))

    def test_b2b_corrupt_or_truncated_revoked_file_disables_cloud_socket_only(self):
        """B1 R4 nit #4 & B2b nit #6: bad revoked.txt refuses ONLY cloud socket AND refuses later overwrites until fixed."""
        sock2 = self.cloud_dir / "hub-failclosed.sock"
        bad_rev = self.cloud_dir / "revoked-bad.txt"
        self.addCleanup(hub.cloud_stop)
        self.addCleanup(lambda: hub.CFG.update(
            cloud_socket=self.sock_path, cloud_revoked_path=str(self.revoked_path), cloud_hosts=None,
            cloud_gate_uid=None, cloud_socket_mode=0o600,
        ))
        self.addCleanup(lambda: hub.CLOUD.update(revoked_dirty=None))
        hub.cloud_configure(
            socket_path=str(sock2), revoked_path=str(bad_rev),
            hosts=["hub-b2b.costastudio.com"], gate_uid=os.getuid(),
        )
        for payload in (
            b"\xff\xfe\x00not-ascii\n",                     # UnicodeDecodeError
            f"{self.phone_cert['tbs_sha256']}\n".encode(),  # Truncated (missing # end)
            b"not-a-valid-hex-digest\n# end\n",             # Corrupted digest line
            f"{self.phone_cert['tbs_sha256']}\n# end\ntrailing\n".encode(),  # Data after # end
        ):
            bad_rev.write_bytes(payload)
            self.assertIsNone(hub.cloud_start())
            self.assertFalse(hub.CLOUD_SOCKET_ACTIVE)
            self.assertFalse(sock2.exists())
            # Later sync MUST NOT overwrite the unmerged corrupt file (Nit #6)!
            self.assertIsNone(hub.cloud_sync_revocations(str(bad_rev), best_effort=True))
            with self.assertRaises(OSError):
                hub.cloud_sync_revocations(str(bad_rev), best_effort=False)
            self.assertEqual(bad_rev.read_bytes(), payload)

        # Once the operator repairs revoked.txt, cloud_start() clears dirty flag and starts cleanly
        bad_rev.write_text("# end\n", encoding="ascii")
        self.assertIsNotNone(hub.cloud_start())
        self.assertTrue(hub.CLOUD_SOCKET_ACTIVE)
        hub.cloud_stop()

    def test_b2b_save_owner_device_save_path_syncs_revocations(self):
        """B1 R4 nit #1: save_owner_device() non-delete path syncs revoked stale certs to revoked.txt."""
        stale_tbs = "f" * 64
        hub.cloud_cert_register(stale_tbs, "iphone-new", "device", "iphone-new", time.time() + 3600)
        self.assertNotIn(stale_tbs, self.revoked_path.read_text(encoding="ascii") if self.revoked_path.exists() else "")
        from unittest.mock import patch
        with patch.object(hub, "save_integration", return_value={"ok": True, "sha256": "0" * 64}):
            hub.save_owner_device({
                "device": "iphone-new", "label": "New iPhone", "address": "100.64.0.105",
                "base_sha256": "0" * 64, "delete": False,
            })
        self.assertIn(stale_tbs, self.revoked_path.read_text(encoding="ascii"))

    def test_b2b_enroll_recheck_rejects_device_rekey_during_openssl_window(self):
        """B1 R4 nit #2: if device key changes while OpenSSL signs CSR, enroll returns 409 and stores no cert."""
        from unittest.mock import patch
        _, csr = _make_p256_csr(self.cloud_dir, "rekey-race")
        real_issue = cloud_hub.issue_device_cert
        before_count = hub.q1("SELECT COUNT(*) AS c FROM cloud_device_certs")["c"]

        def issue_while_rekeyed(*args, **kwargs):
            out = real_issue(*args, **kwargs)
            # Simulate owner re-keying iphone-1 in the milliseconds OpenSSL was signing
            with hub.transaction():
                hub.DB.execute("UPDATE owner_devices SET sha256=? WHERE device=?", ("9" * 64, "iphone-1"))
            return out

        with patch.object(cloud_hub, "issue_device_cert", side_effect=issue_while_rekeyed):
            code, body = self.request(
                "/ui/cloud/certs/enroll",
                {"db": hub.kv_get("db_id"), "role": "device", "device": "iphone-1", "cn": "iphone-1", "csr_pem": csr},
                headers=self._owner_headers(),
            )
        self.assertEqual(code, 409, body)
        self.assertEqual(hub.q1("SELECT COUNT(*) AS c FROM cloud_device_certs")["c"], before_count)

    def test_r3_m1_cloud_phone_can_approve_signed_door_call(self):
        """R3-M1: a cloud phone approving a door call runs pre-LOCK phone_signed() and succeeds (never 503)."""
        from unittest.mock import patch
        db_id = hub.kv_get("db_id")
        phone_hdrs = self._cloud_headers(
            self.phone_cert["tbs_sha256"], "iphone-1", token=self.device_token,
            extra={"X-Fleet-Client": "founderizer-ios/1"},
        )
        door_hash = "d" * 64
        with hub.transaction():
            cur = hub.DB.execute(
                "INSERT INTO needs(title, why, todo, raised, by, options, door_call) "
                "VALUES('Run migration?', 'Deploy', 'Approve', ?, 'manager', ?, ?)",
                (time.time(), json.dumps(["Approve", "Reject"]), door_hash),
            )
            need_id = cur.lastrowid

        seen_calls = []

        def fake_phone_signed(device, statement, signature, ask=True):
            seen_calls.append((device, ask))
            if ask:
                return True
            # Under LOCK (ask=False): only returns True if pre-LOCK ask=True ran for this device!
            return True if (device, True) in seen_calls else None

        stmt = json.dumps(
            {"v": 1, "kind": "door-call", "fleet": hub.fleet_id(), "need": need_id,
             "call": door_hash, "at": int(time.time())},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
        with patch.object(hub, "door_call_known", return_value=("app-1", "op")), \
             patch.object(hub, "phone_signed", side_effect=fake_phone_signed):
            st, ans = _unix_request(
                self.sock_path, "POST", f"/ui/needs/{need_id}",
                headers=phone_hdrs,
                body={
                    "request_id": str(uuid.uuid4()), "db": db_id, "choice": 0,
                    "statement": stmt, "signature": "MEUCIQDummySig==",
                },
            )
        self.assertEqual(st, 200, ans)
        self.assertIn(("iphone-1", True), seen_calls, "pre-LOCK phone_signed(ask=True) must run for cloud phone")
        self.assertIn(("iphone-1", False), seen_calls, "under-LOCK phone_signed(ask=False) must check pre-LOCK result")


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromTestCase(UnixRequestClientTests))
    suite.addTests(loader.loadTestsFromTestCase(CloudCATests))
    for name in (
        "test_owner_vs_device_boundary_presence_draws_and_dynamic_feature_flag",
        "test_m2_device_routes_identify_cloud_phone_by_cert_not_client_address",
        "test_m1_removed_from_team_json_and_s5_restore_merge_and_s6_open_routes_blocked",
        "test_n1_cloud_sync_revocations_never_deadlocks_with_hub_lock",
        "test_m2r_cloud_phone_can_send_messages_and_answer_needs_until_revoked",
        "test_m2r_stream_authorized_checks_live_cert_and_drops_on_revoke",
        "test_sr1_apply_team_and_place_cleared_revoke_removed_and_reused_device_certs",
        "test_sr2_take_restore_startup_merge_keeps_revoked_certs_revoked",
        "test_b2b_cloud_start_merges_revocations_serves_unix_socket_and_cleanly_stops",
        "test_b2b_corrupt_or_truncated_revoked_file_disables_cloud_socket_only",
        "test_b2b_save_owner_device_save_path_syncs_revocations",
        "test_b2b_enroll_recheck_rejects_device_rekey_during_openssl_window",
        "test_r3_m1_cloud_phone_can_approve_signed_door_call",
    ):
        suite.addTest(CloudUnixAuthTests(name))
    return suite


if __name__ == "__main__":
    unittest.main()
