"""Tests for cloud_gate.py (Track B · B0: Founderizer Cloud TLS 1.3 mTLS Door).

Runs strictly on loopback (127.0.0.1:0) with an ephemeral Unix domain socket stand-in hub and ephemeral P-256
certificates created via openssl inside a temporary directory. Zero external network access.

Covers: TLS 1.3 mTLS enforcement (including EKU rejection of server certs), TBS-certificate digest invariance under
real P-256 ECDSA `s -> n - s` malleability, live / post-body / mid-stream revocation with fail-closed `# end`
sentinel and refusal logging, pre-handshake per-address & global caps, handshake deadline reclamation, header
allowlist & exact non-spoofing, strict framing/limits/slowloris/trailer timeouts, hub-down 502, no 502 after relayed
bytes, the longer hub wait of `GET /ui/backup`, no `POST /ui/restore` through the gate, hub route & body limit parity,
CLI flags & `--tbs-sha256`, and strict AST verification of stdlib-only & Unix-socket-only connections.

python3 -m unittest -v test_cloud_gate
"""

import ast
import contextlib
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

import cloud_gate
import hub

HOST = "fleet-1.cloud.example.com"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class StandInHub(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path):
        self.seen = []
        self.connections = 0        # each one that was taken, also one that says nothing and goes
        self.stream_release = threading.Event()
        super().__init__(path, SeenHandler)

    def verify_request(self, request, client_address):
        self.connections += 1
        return True


class SeenHandler(http.server.BaseHTTPRequestHandler):
    def handle_one(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(size) if size else b""
        # Keep exact header list (preserving duplicates!) so spoofing tests catch any extra/forged headers.
        self.server.seen.append({
            "method": self.command,
            "path": self.path,
            "headers": list(self.headers.items()),
            "body": body,
        })
        if self.path == "/ui/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                self.wfile.write(b"data: hello\n\n")
                self.wfile.flush()
                self.server.stream_release.wait(timeout=10)
                self.wfile.write(b"data: after\n\n")
                self.wfile.flush()
            except OSError:
                pass
            return
        out = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = handle_one

    def address_string(self):
        return "hub.sock"

    def log_message(self, *args):
        pass


def _openssl(*args, cwd):
    res = subprocess.run(["openssl", *args], cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {res.stderr.decode('utf-8', 'replace')}")


def _make_ca(folder, prefix, cn):
    key = folder / f"{prefix}.key"
    crt = folder / f"{prefix}.crt"
    cfg = folder / f"{prefix}.cnf"
    cfg.write_text(
        f"[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n"
        f"[dn]\nCN = {cn}\n"
        f"[ext]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n",
        encoding="ascii",
    )
    _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key), cwd=folder)
    _openssl("req", "-x509", "-new", "-key", str(key), "-sha256", "-days", "2", "-config", str(cfg), "-out", str(crt), cwd=folder)
    return key, crt


def _openssl_tbs_sha256(crt_path, cwd):
    """Independent OpenSSL oracle for a certificate's signed `tbsCertificate` SHA-256."""
    parsed = subprocess.run(["openssl", "asn1parse", "-in", str(crt_path)], cwd=cwd, check=True, capture_output=True, text=True).stdout
    offset = None
    for line in parsed.splitlines():
        if "d=1" in line and "SEQUENCE" in line:
            offset = int(line.split(":", 1)[0].strip())
            break
    if offset is None:
        raise RuntimeError(f"could not locate tbsCertificate offset in {crt_path}")
    tbs_path = Path(str(crt_path) + ".tbs.der")
    try:
        _openssl("asn1parse", "-in", str(crt_path), "-strparse", str(offset), "-out", str(tbs_path), "-noout", cwd=cwd)
        return hashlib.sha256(tbs_path.read_bytes()).hexdigest()
    finally:
        tbs_path.unlink(missing_ok=True)


def _issue_cert(folder, ca_key, ca_crt, prefix, cn, ext_text):
    key = folder / f"{prefix}.key"
    csr = folder / f"{prefix}.csr"
    crt = folder / f"{prefix}.crt"
    ext = folder / f"{prefix}.ext"
    ext.write_text(ext_text, encoding="ascii")
    _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key), cwd=folder)
    _openssl("req", "-new", "-key", str(key), "-subj", f"/CN={cn}", "-out", str(csr), cwd=folder)
    _openssl(
        "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(crt), "-days", "2", "-sha256", "-extfile", str(ext), cwd=folder,
    )
    der = subprocess.run(["openssl", "x509", "-in", str(crt), "-outform", "DER"], check=True, capture_output=True).stdout
    return key, crt, der, _openssl_tbs_sha256(crt, cwd=folder)


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag, val):
    return bytes([tag]) + _der_len(len(val)) + val


def _der_int(x):
    b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(0x02, b)


def _flip_ecdsa_cert_s(cert_der):
    """Rewrite a P-256 X.509 certificate's ECDSA signature from (r, s) to (r, n - s): still cryptographically valid
    under the same CA, but with a different whole-certificate SHA-256."""
    _, outer_val, outer_end = cloud_gate._der_read_tlv(cert_der, 0, 0x30)
    _, _, tbs_end = cloud_gate._der_read_tlv(cert_der, outer_val, 0x30)
    _, _, alg_end = cloud_gate._der_read_tlv(cert_der, tbs_end, 0x30)
    _, bit_val, bit_end = cloud_gate._der_read_tlv(cert_der, alg_end, 0x03)
    assert bit_end == outer_end and cert_der[bit_val] == 0
    sig_der = cert_der[bit_val + 1:bit_end]
    _, sig_val, _ = cloud_gate._der_read_tlv(sig_der, 0, 0x30)
    _, r_val, r_end = cloud_gate._der_read_tlv(sig_der, sig_val, 0x02)
    _, s_val, _ = cloud_gate._der_read_tlv(sig_der, r_end, 0x02)
    r = int.from_bytes(sig_der[r_val:r_end], "big")
    s = int.from_bytes(sig_der[s_val:], "big")
    new_sig = _der_tlv(0x30, _der_int(r) + _der_int(P256_ORDER - s))
    new_bit = _der_tlv(0x03, b"\x00" + new_sig)
    return _der_tlv(0x30, cert_der[outer_val:alg_end] + new_bit)


def _client_ctx(ca_crt, cert=None, key=None, tls12_only=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_crt))
    if tls12_only:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if cert and key:
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return ctx


def _send_tls(port, ctx, raw, timeout=5):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
            s.settimeout(timeout)
            s.sendall(raw)
            out = b""
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        return out
                    out += chunk
            except (ConnectionResetError, BrokenPipeError, ssl.SSLError, socket.timeout):
                return out


def _status(answer):
    return int(answer.split(b" ", 2)[1]) if answer.startswith(b"HTTP/1.") else None


def _write_revoked(path, digests):
    tmp = Path(str(path) + ".tmp")
    body = "".join(f"{d}\n" for d in digests) + "# end\n"
    tmp.write_text(body, encoding="ascii")
    os.replace(tmp, path)


def _raw_hub(path, answer):
    """A Unix-socket stand-in hub: for each connection it reads the request head and calls `answer(conn, head)`."""
    Path(path).unlink(missing_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(8)

    def one(c):
        with c, contextlib.suppress(OSError):
            c.settimeout(5)
            answer(c, c.recv(65536))

    def serve():
        with contextlib.suppress(OSError):
            while True:
                c, _ = srv.accept()
                threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


class CloudGateBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="fz-cloud-gate-"))
        cls.ca_key, cls.ca_crt = _make_ca(cls.tmp, "hub-ca", "hub-ca")
        cls.other_ca_key, cls.other_ca_crt = _make_ca(cls.tmp, "other-ca", "other-ca")
        cls.srv_key, cls.srv_crt, _, _ = _issue_cert(
            cls.tmp, cls.ca_key, cls.ca_crt, "server", HOST,
            f"subjectAltName=DNS:{HOST},IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
        )
        cls.mac_key, cls.mac_crt, cls.mac_der, cls.mac_tbs = _issue_cert(
            cls.tmp, cls.ca_key, cls.ca_crt, "mac", "mac-owner-1",
            "extendedKeyUsage=clientAuth\n",
        )
        # Flipped-s malleable copy of mac_crt: valid under hub-ca, different whole-cert SHA-256, same TBS SHA-256.
        cls.mac_malleated_der = _flip_ecdsa_cert_s(cls.mac_der)
        cls.mac_malleated_crt = cls.tmp / "mac-malleated.crt"
        subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-outform", "PEM", "-out", str(cls.mac_malleated_crt)],
            input=cls.mac_malleated_der, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        cls.badcn_key, cls.badcn_crt, _, _ = _issue_cert(
            cls.tmp, cls.ca_key, cls.ca_crt, "badcn", "Bad CN With Spaces",
            "extendedKeyUsage=clientAuth\n",
        )
        cls.foreign_key, cls.foreign_crt, _, _ = _issue_cert(
            cls.tmp, cls.other_ca_key, cls.other_ca_crt, "foreign", "foreign-1",
            "extendedKeyUsage=clientAuth\n",
        )
        # Certificate signed by a device's own key (device acting as CA) + chain: must be rejected by mTLS verify.
        cls.sub_key, cls.sub_crt, _, _ = _issue_cert(
            cls.tmp, cls.mac_key, cls.mac_crt, "sub", "sub-device-1",
            "extendedKeyUsage=clientAuth\n",
        )
        cls.sub_chain = cls.tmp / "sub-chain.pem"
        cls.sub_chain.write_text(
            cls.sub_crt.read_text(encoding="ascii") + cls.mac_crt.read_text(encoding="ascii"),
            encoding="ascii",
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def start_gate(self, **kwargs):
        self.run_dir = Path(tempfile.mkdtemp(prefix="fz-cg-run-"))
        self.sock_path = str(self.run_dir / "hub.sock")
        self.revoked_file = self.run_dir / "revoked.txt"
        _write_revoked(self.revoked_file, [])
        self.hub = StandInHub(self.sock_path)
        self.hub_thread = threading.Thread(target=self.hub.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.hub_thread.start()
        self.logs = []
        defaults = dict(
            cert_path=str(self.srv_crt),
            key_path=str(self.srv_key),
            ca_path=str(self.ca_crt),
            socket_path=self.sock_path,
            listen="127.0.0.1",
            port=0,
            revoked_path=str(self.revoked_file),
            per_source=6,
            revoke_check_every=0.1,
            log=self.logs.append,
        )
        defaults.update(kwargs)
        self.gate = cloud_gate.CloudGate(HOST, **defaults)
        self.gate_thread = threading.Thread(target=self.gate.serve_forever, daemon=True)
        self.gate_thread.start()

    def wait_sources(self, expected, timeout=3.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self.gate.counting:
                total = sum(self.gate.sources.values())
            if total == expected:
                return
            time.sleep(0.02)
        with self.gate.counting:
            got = dict(self.gate.sources)
        self.assertEqual(sum(got.values()), expected, f"sources={got}")

    def wait_log(self, needle, timeout=2.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if any(needle in line for line in list(self.logs)):
                return
            time.sleep(0.02)
        self.fail(f"expected log containing {needle!r}, got {self.logs!r}")

    def tearDown(self):
        if hasattr(self, "hub"):
            self.hub.stream_release.set()
        if hasattr(self, "gate"):
            self.gate.close()
        if hasattr(self, "hub"):
            self.hub.shutdown()
            self.hub.server_close()
        if hasattr(self, "run_dir"):
            shutil.rmtree(self.run_dir, ignore_errors=True)


class AuthAndRevocation(CloudGateBase):
    def setUp(self):
        self.start_gate()

    def test_valid_mtls_forwards_exact_headers_strips_spoofing_and_blocks_browser_headers(self):
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        raw = (
            f"GET /ui/pages/PG-42/files/report.pdf?v=1 HTTP/1.1\r\n"
            f"Host: {HOST}\r\n"
            f"X-Cloud-Device-TBS-SHA256: {'0' * 64}\r\n"
            f"X-Cloud-Device-SHA256: {'1' * 64}\r\n"
            f"X-Cloud-Device-CN: forged-admin\r\n"
            f"X-Cloud-Source: 10.0.0.1\r\n"
            f"X-Gate-Version: 99\r\n"
            f"X-Forwarded-For: 127.0.0.1\r\n"
            f"X-Fleet-Caller-User: root\r\n"
            f"Tailscale-Funnel-Request: 1\r\n"
            f"User-Agent: Founderizer-Mac/1.2\r\n"
            f"X-Request-Id: req-1\r\n"
            f"X-Fleet-Client: mac-app-1\r\n"
            f"X-Fleet-Request-Id: 00000000-0000-0000-0000-000000000001\r\n"
            f"X-Fleet-Name: report.pdf\r\n"
            f"X-Fleet-Session: sess-1\r\n"
            f"X-Fleet-Draws: 7\r\n"
            f"X-Fleet-Present: 1\r\n"
            f"X-Fleet-From-Card: 1\r\n\r\n"
        ).encode("ascii")
        ans = _send_tls(self.gate.port, ctx, raw)
        self.assertEqual(_status(ans), 200)
        self.assertEqual(len(self.hub.seen), 1)
        self.assertEqual(self.hub.seen[0]["path"], "/ui/pages/PG-42/files/report.pdf?v=1")
        # Exact header list: no forged duplicates, no X-Gate-*, no X-Forwarded-For, no X-Fleet-Caller-User, no Funnel.
        self.assertEqual(self.hub.seen[0]["headers"], [
            ("Host", HOST),
            ("User-Agent", "Founderizer-Mac/1.2"),
            ("X-Request-Id", "req-1"),
            ("X-Fleet-Client", "mac-app-1"),
            ("X-Fleet-Request-Id", "00000000-0000-0000-0000-000000000001"),
            ("X-Fleet-Name", "report.pdf"),
            ("X-Fleet-Session", "sess-1"),
            ("X-Fleet-Draws", "7"),
            ("X-Fleet-Present", "1"),
            ("X-Fleet-From-Card", "1"),
            ("X-Cloud-Gate-Version", cloud_gate.VERSION),
            ("X-Cloud-Device-TBS-SHA256", self.mac_tbs),
            ("X-Cloud-Device-CN", "mac-owner-1"),
            ("X-Cloud-Source", "127.0.0.1"),
            ("Content-Length", "0"),
            ("Connection", "close"),
        ])
        self.wait_log("200 GET /ui/pages/PG-42/files/report.pdf dev=mac-owner-1 from=127.0.0.1")

        # HEAD /health works.
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, f"HEAD /health HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())), 200)
        # Browser CSRF headers (Origin, Sec-Fetch-Site) are refused at the door with 403 and logged.
        before = len(self.hub.seen)
        for hdr in ("Origin: https://evil.example", "Sec-Fetch-Site: cross-site"):
            req = f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n{hdr}\r\n\r\n".encode("ascii")
            self.assertEqual(_status(_send_tls(self.gate.port, ctx, req)), 403, hdr)
        self.assertEqual(len(self.hub.seen), before)
        self.wait_log("403 GET /ui/state dev=mac-owner-1 from=127.0.0.1")

    def test_rejects_tls12_missing_cert_foreign_ca_server_eku_device_ca_and_session_resumption(self):
        req = f"GET /health HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii")
        with self.assertRaises((ssl.SSLError, OSError)):
            _send_tls(self.gate.port, _client_ctx(self.ca_crt, self.mac_crt, self.mac_key, tls12_only=True), req)
        # Missing client cert, foreign CA cert, gate's own serverAuth cert, AND a cert signed by a device's key
        # must all be rejected by TLS 1.3 mTLS verification and never reach the hub.
        for bad_ctx in (
            _client_ctx(self.ca_crt),
            _client_ctx(self.ca_crt, self.foreign_crt, self.foreign_key),
            _client_ctx(self.ca_crt, self.srv_crt, self.srv_key),
            _client_ctx(self.ca_crt, self.sub_chain, self.sub_key),
        ):
            try:
                ans = _send_tls(self.gate.port, bad_ctx, req)
            except (ssl.SSLError, OSError):
                ans = b""
            self.assertIsNone(_status(ans))
        self.assertEqual(self.hub.seen, [])
        self.wait_log("tls refused from=127.0.0.1")

        # TLS 1.3 session tickets are disabled so a second connection cannot resume and bypass certificate verification.
        if hasattr(self.gate.tls, "num_tickets"):
            self.assertEqual(self.gate.tls.num_tickets, 0)
        good_ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        sessions = []
        for prev in (None, "use_first"):
            sess_arg = sessions[0] if prev == "use_first" else None
            with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
                with good_ctx.wrap_socket(raw_sock, server_hostname=HOST, session=sess_arg) as s:
                    s.settimeout(5)
                    s.sendall(req)
                    out = b""
                    while True:
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        out += chunk
                    self.assertEqual(_status(out), 200)
                    if prev is None:
                        sessions.append(s.session)
                    else:
                        self.assertFalse(s.session_reused)

    def test_ecdsa_malleability_revocation_sentinel_rules_and_logged_refusals(self):
        # Verify the TBS digest matches both the independent OpenSSL asn1parse oracle AND the ECDSA-malleated cert.
        self.assertEqual(cloud_gate.tbs_sha256(self.mac_der), self.mac_tbs)
        self.assertNotEqual(hashlib.sha256(self.mac_der).hexdigest(), hashlib.sha256(self.mac_malleated_der).hexdigest())
        self.assertEqual(cloud_gate.tbs_sha256(self.mac_malleated_der), self.mac_tbs)
        _openssl("verify", "-CAfile", str(self.ca_crt), str(self.mac_malleated_crt), cwd=self.tmp)

        req = f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii")
        # Bad CN is rejected with 403 and logged.
        self.assertEqual(_status(_send_tls(self.gate.port, _client_ctx(self.ca_crt, self.badcn_crt, self.badcn_key), req)), 403)
        self.wait_log("403 - - dev=- from=127.0.0.1")
        self.assertEqual(self.hub.seen, [])

        # Before revocation, original cert passes.
        good_ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        mal_ctx = _client_ctx(self.ca_crt, self.mac_malleated_crt, self.mac_key)
        self.assertEqual(_status(_send_tls(self.gate.port, good_ctx, req)), 200)

        # Revoke by TBS digest (atomic swap); BOTH original and ECDSA-malleated certs get 403 AND log revoked=...
        _write_revoked(self.revoked_file, [self.mac_tbs])
        self.assertEqual(_status(_send_tls(self.gate.port, good_ctx, req)), 403)
        self.assertEqual(_status(_send_tls(self.gate.port, mal_ctx, req)), 403)
        self.assertEqual(len(self.hub.seen), 1)
        self.wait_log(f"403 - - dev=mac-owner-1 from=127.0.0.1 revoked={self.mac_tbs[:12]}")

        # Naive append after `# end` (`echo <digest> >> revoked.txt`) MUST fail closed (503) with logged reason!
        self.revoked_file.write_text(f"# end\n{self.mac_tbs}\n", encoding="ascii")
        os.utime(self.revoked_file, (time.time() + 1, time.time() + 1))
        self.assertEqual(_status(_send_tls(self.gate.port, good_ctx, req)), 503)
        self.wait_log("revocation-error=trailing data after # end sentinel")

        # Truncated revocation file (missing `# end` sentinel) fails closed (503) with logged reason.
        self.revoked_file.write_text("", encoding="ascii")
        os.utime(self.revoked_file, (time.time() + 2, time.time() + 2))
        self.assertEqual(_status(_send_tls(self.gate.port, good_ctx, req)), 503)
        self.wait_log("revocation-error=revocation file missing # end sentinel")

        # Malformed digest fails closed (503).
        self.revoked_file.write_text("not-a-digest\n# end\n", encoding="ascii")
        os.utime(self.revoked_file, (time.time() + 3, time.time() + 3))
        self.assertEqual(_status(_send_tls(self.gate.port, good_ctx, req)), 503)
        self.wait_log("revocation-error=malformed digest in revocation file")

        # Missing revocation file fails closed (503).
        self.revoked_file.unlink()
        self.assertEqual(_status(_send_tls(self.gate.port, good_ctx, req)), 503)
        self.wait_log("revocation-error=FileNotFoundError")
        self.assertEqual(len(self.hub.seen), 1)

    def test_revocation_during_trickled_body_blocks_write_before_hub(self):
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(3)
                s.sendall(f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 10\r\n\r\nhello".encode("ascii"))
                time.sleep(0.1)
                _write_revoked(self.revoked_file, [self.mac_tbs])
                s.sendall(b"world")
                ans = s.recv(4096)
        self.assertEqual(_status(ans), 403)
        self.assertEqual(self.hub.seen, [])
        self.wait_log(f"403 POST /ui/messages dev=mac-owner-1 from=127.0.0.1 revoked={self.mac_tbs[:12]}")

    def test_mid_stream_revocation_expiry_and_broken_list_cut_active_stream_promptly(self):
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        # Case 1: device revoked while SSE stream is idle (stand-in hub waits 10s on stream_release).
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(2.0)
                s.sendall(f"GET /ui/stream HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii"))
                first = s.recv(4096)
                self.assertIn(b"200 OK", first)
                t0 = time.monotonic()
                _write_revoked(self.revoked_file, [self.mac_tbs])
                rest, saw_eof = b"", False
                while time.monotonic() - t0 < 2.0:
                    chunk = s.recv(4096)
                    if not chunk:
                        saw_eof = True
                        break
                    rest += chunk
                elapsed = time.monotonic() - t0
        self.assertTrue(saw_eof, "revoked stream did not reach EOF promptly")
        self.assertLess(elapsed, 1.5)
        self.assertNotIn(b"data: after", rest)
        self.wait_log(f"stream cut revoked={self.mac_tbs[:12]} dev=mac-owner-1 from=127.0.0.1")

        # Case 2: certificate expires mid-stream -> stream cut promptly with cert-expired logged.
        _write_revoked(self.revoked_file, [])
        real_peer_identity = cloud_gate.peer_identity

        def soon_expiring(ssl_conn):
            digest, cn, _ = real_peer_identity(ssl_conn)
            return digest, cn, time.time() + 0.15

        cloud_gate.peer_identity = soon_expiring
        try:
            with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                    s.settimeout(2.0)
                    s.sendall(f"GET /ui/stream HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii"))
                    self.assertIn(b"200 OK", s.recv(4096))
                    t0 = time.monotonic()
                    saw_eof = False
                    while time.monotonic() - t0 < 2.0:
                        if not s.recv(4096):
                            saw_eof = True
                            break
                    elapsed = time.monotonic() - t0
        finally:
            cloud_gate.peer_identity = real_peer_identity
        self.assertTrue(saw_eof, "expired-cert stream did not reach EOF promptly")
        self.assertLess(elapsed, 1.5)
        self.wait_log("stream cut cert-expired dev=mac-owner-1 from=127.0.0.1")

        # Case 3: revocation file truncated mid-stream -> stream cut promptly with error logged.
        _write_revoked(self.revoked_file, [])
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(2.0)
                s.sendall(f"GET /ui/stream HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii"))
                self.assertIn(b"200 OK", s.recv(4096))
                t0 = time.monotonic()
                self.revoked_file.write_text("", encoding="ascii")
                os.utime(self.revoked_file, (time.time() + 5, time.time() + 5))
                saw_eof = False
                while time.monotonic() - t0 < 2.0:
                    if not s.recv(4096):
                        saw_eof = True
                        break
                elapsed = time.monotonic() - t0
        self.assertTrue(saw_eof, "stream with corrupted revocation file did not reach EOF promptly")
        self.assertLess(elapsed, 1.5)
        self.wait_log("stream cut revocation-error=revocation file missing # end sentinel dev=mac-owner-1 from=127.0.0.1")


class FramingLimitsAndDoS(CloudGateBase):
    def test_chunked_duplicate_headers_routes_trailers_and_limits(self):
        self.start_gate()
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)

        # Valid chunked body with chunk extensions and dropped trailer forwards with exact Content-Length.
        chunked = (
            f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n"
            f"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: drop\r\n\r\n"
        ).encode("ascii")
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, chunked)), 200)
        self.assertEqual(self.hub.seen[-1]["body"], b"hello world")
        self.assertEqual(dict(self.hub.seen[-1]["headers"])["Content-Length"], "11")
        self.assertNotIn("X-Trailer", [k for k, _ in self.hub.seen[-1]["headers"]])

        # Attachment upload larger than ordinary BODY_MAX passes POST /ui/attachments (25 MiB cap).
        big_att = b"A" * (cloud_gate.BODY_MAX + 16)
        att_req = f"POST /ui/attachments HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len(big_att)}\r\n\r\n".encode() + big_att
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, att_req)), 200)
        self.assertEqual(len(self.hub.seen[-1]["body"]), len(big_att))
        before = len(self.hub.seen)

        # Forbidden, trailing-slash, and traversal routes -> 404.
        for method, bad_target in (
            ("GET", "/bridge/claim"), ("GET", "/helper/status"), ("GET", "/git/info/refs"),
            ("GET", "/ui/../bridge/claim"), ("GET", "/ui/%2e%2e/bridge/claim"),
            ("GET", "/ui//state"), ("GET", "/ui/state\\x"), ("GET", "/ui/state/"),
            ("POST", "/health"), ("PATCH", "/ui/state"),
        ):
            req = f"{method} {bad_target} HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii")
            self.assertEqual(_status(_send_tls(self.gate.port, ctx, req)), 404, (method, bad_target))

        # Duplicate headers that may appear at most once -> 400.
        for hdr in ("Host", "Authorization", "Content-Type", "X-Request-Id", "X-Fleet-Client", "X-Fleet-Request-Id", "X-Fleet-Session"):
            extra = f"{hdr}: a\r\n{hdr}: b\r\n" if hdr != "Host" else f"Host: {HOST}\r\n"
            req = f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n{extra}\r\n".encode("ascii")
            self.assertEqual(_status(_send_tls(self.gate.port, ctx, req)), 400, hdr)

        # Chunked body over BODY_MAX -> 413; trailers over TRAILERS_MAX -> 431.
        over_hex = format(cloud_gate.BODY_MAX + 1, "x").encode("ascii")
        chunked_over = f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n".encode() + over_hex + b"\r\n"
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, chunked_over)), 413)
        big_trailers = (
            f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".encode()
            + (b"X-T: " + b"a" * 93 + b"\r\n") * 200 + b"\r\n"
        )
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, big_trailers)), 431)

        # Broken framing and size limits -> 400 / 501 / 421 / 414 / 431 / 413.
        cases = [
            (400, f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n".encode()),
            (400, f"GET /ui/state HTTP/1.1\nHost: {HOST}\r\n\r\n".encode()),
            (400, f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\nX-Bad: a\x00b\r\n\r\n".encode()),
            (400, f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n folded: yes\r\n\r\n".encode()),
            (501, f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: gzip\r\n\r\n".encode()),
            (421, b"GET /ui/state HTTP/1.1\r\nHost: other.example.com\r\n\r\n"),
            (414, f"GET /ui/{'a' * (cloud_gate.LINE_MAX + 5)} HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()),
            (431, f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\nX-Big: {'a' * (cloud_gate.LINE_MAX + 5)}\r\n\r\n".encode()),
            (413, f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {cloud_gate.BODY_MAX + 1}\r\n\r\n".encode()),
            (413, f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 1\r\n\r\nx".encode()),
        ]
        for expected, raw in cases:
            self.assertEqual(_status(_send_tls(self.gate.port, ctx, raw)), expected)
        self.assertEqual(len(self.hub.seen), before)

    def test_pre_handshake_per_source_cap_and_handshake_deadline_reclaims_while_open(self):
        self.start_gate(per_source=2, connections=8, handshake_time=0.4, head_time=0.3, body_time=0.3)
        # Hold 2 silent raw TCP sockets OPEN past handshake_time (never closing them early!) so the handshake
        # timeout itself must reclaim both slots.
        silent = [socket.create_connection(("127.0.0.1", self.gate.port), timeout=2) for _ in range(2)]
        try:
            self.wait_sources(2)
            # A 3rd connection from the same IP is dropped before handshake; global slots remain free for other IPs.
            self.assertIsNone(self.gate.try_take_source("127.0.0.1"))
            other = self.gate.try_take_source("198.51.100.2")
            self.assertIsNotNone(other)
            self.gate.give_source(other)
            # While the two silent sockets remain open, handshake_time expires and reclaims gate.sources to {}.
            self.wait_sources(0, timeout=2.5)
            self.assertEqual(self.gate.sources, {})
        finally:
            for s in silent:
                s.close()

    def test_global_connections_cap_drops_excess_and_logs_once(self):
        self.start_gate(per_source=4, connections=2, handshake_time=0.5)
        silent = [socket.create_connection(("127.0.0.1", self.gate.port), timeout=2) for _ in range(2)]
        try:
            self.wait_sources(2)
            extra = socket.create_connection(("127.0.0.1", self.gate.port), timeout=2)
            try:
                extra.settimeout(1.0)
                self.assertEqual(extra.recv(1024), b"")
            finally:
                extra.close()
            self.wait_log("all places are full: dropped connection before handshake")
            self.assertEqual(self.logs.count("all places are full: dropped connection before handshake"), 1)
        finally:
            for s in silent:
                s.close()
        self.wait_sources(0, timeout=2.5)

    def test_refusal_with_body_in_flight_drains_cleanly_without_tcp_reset(self):
        self.start_gate()
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        head = (
            f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\n"
            f"Content-Length: {cloud_gate.BODY_MAX + 1}\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(5)
                s.sendall(head + b"x" * 65536)
                answer = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    answer += chunk
                self.assertEqual(_status(answer), 413)
                # RFC 9112 §9.6: gate must drain body bytes in flight and close with TCP FIN, not ConnectionResetError.
                self.assertEqual(socket.socket.recv(s, 1), b"")
        self.wait_sources(0)
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, f"GET /health HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())), 200)
        self.wait_sources(0)

    def test_failing_logger_releases_slots_and_sources(self):
        def broken_log(_line):
            raise BrokenPipeError(32, "Broken pipe")

        self.start_gate(per_source=3, connections=3, log=broken_log)
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        req = f"GET /health HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii")
        for _ in range(3):
            self.assertEqual(_status(_send_tls(self.gate.port, ctx, req)), 200)
        self.wait_sources(0)
        # Every global slot and per-source counter must have been released so a 4th request succeeds.
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, req)), 200)
        self.wait_sources(0)

    def test_mute_hub_returns_502_and_slow_reader_is_cut_and_logged(self):
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        # Part 1: hub accepts and closes with 0 bytes -> client gets 502 and gate logs both cut and 502.
        mute_path = str(self.tmp / "mute-hub.sock")
        Path(mute_path).unlink(missing_ok=True)
        mute = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        mute.bind(mute_path)
        mute.listen(4)

        def serve_mute():
            with contextlib.suppress(OSError):
                while True:
                    c, _ = mute.accept()
                    with contextlib.suppress(OSError):
                        c.settimeout(2)
                        c.recv(65536)
                    c.close()

        threading.Thread(target=serve_mute, daemon=True).start()
        try:
            self.start_gate(socket_path=mute_path)
            ans = _send_tls(self.gate.port, ctx, f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
            self.assertEqual(_status(ans), 502)
            self.wait_sources(0)
            self.wait_log("hub closed without answering dev=mac-owner-1 from=127.0.0.1")
            self.wait_log("502 GET /ui/state dev=mac-owner-1 from=127.0.0.1")
        finally:
            self.tearDown()
            mute.close()
            Path(mute_path).unlink(missing_ok=True)

        # Part 2: slow/non-reading client on large response loses its place after write_time and is logged.
        flood_path = str(self.tmp / "flood-hub.sock")
        Path(flood_path).unlink(missing_ok=True)
        flood = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        flood.bind(flood_path)
        flood.listen(4)

        def serve_flood():
            with contextlib.suppress(OSError):
                while True:
                    c, _ = flood.accept()
                    with contextlib.suppress(OSError):
                        c.settimeout(5)
                        c.recv(65536)
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
                        block = b"z" * 65536
                        for _ in range(512):
                            c.sendall(block)
                    c.close()

        threading.Thread(target=serve_flood, daemon=True).start()
        try:
            self.start_gate(socket_path=flood_path, write_time=0.4)
            with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                    s.sendall(f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii"))
                    self.wait_sources(0, timeout=4.0)
            self.wait_log("stream cut client-write-error=")
        finally:
            self.tearDown()
            flood.close()
            Path(flood_path).unlink(missing_ok=True)

    def test_split_status_line_is_relayed_with_no_502_after_it(self):
        """B0 R4 L1: a hub answer whose status line spans two hub reads reaches the client byte for byte. The gate
        writes no 502 after relayed bytes, at the hub's close or at its silence, and logs "-" for such an answer."""
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        answer = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        first_seen, quiet = threading.Event(), threading.Event()
        self.addCleanup(first_seen.set)
        self.addCleanup(quiet.set)

        def split(c, head):
            c.sendall(answer[:3])
            (quiet if b"/ui/silent " in head else first_seen).wait(5)
            if not quiet.is_set():
                c.sendall(answer[3:])

        hub_path = str(self.tmp / "split-hub.sock")
        srv = _raw_hub(hub_path, split)
        self.addCleanup(Path(hub_path).unlink, missing_ok=True)
        self.addCleanup(srv.close)
        self.start_gate(socket_path=hub_path, hub_time=0.6)

        # The hub sends "HTT", and the rest only after the client has "HTT", then closes: the client gets exactly
        # the hub's bytes.
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(5)
                s.sendall(f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii"))
                got = s.recv(65536)
                self.assertEqual(got, b"HTT")
                first_seen.set()
                while chunk := s.recv(65536):
                    got += chunk
        self.assertEqual(got, answer)
        self.wait_log("- GET /ui/state dev=mac-owner-1 from=127.0.0.1")
        # The hub sends "HTT" and then nothing for longer than hub_time: the client gets "HTT" and the end, no 502.
        self.assertEqual(_send_tls(self.gate.port, ctx, f"GET /ui/silent HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()), b"HTT")
        self.wait_log("stream cut hub-timeout dev=mac-owner-1 from=127.0.0.1")
        self.wait_log("- GET /ui/silent dev=mac-owner-1 from=127.0.0.1")
        self.assertFalse([line for line in self.logs if line.startswith("502 ") or "hub closed without answering" in line])
        self.wait_sources(0)

    def test_backup_waits_past_hub_time_other_routes_get_502_and_revocation_still_cuts(self):
        """Q5: the hub packs the fleet copy before the first byte of GET /ui/backup, so only that route waits up to
        backup_hub_time; another route gets 502 at hub_time, and a revoked device is cut during the long wait."""
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        released, held, hold_arrived = threading.Event(), threading.Event(), threading.Event()
        self.addCleanup(released.set)
        self.addCleanup(held.set)
        self.addCleanup(hold_arrived.set)

        def late(c, head):
            # The hub answers when the test releases it; a request with "?hold" signals arrival then holds.
            if b"?hold " in head:
                hold_arrived.set()
                held.wait(10)
            else:
                released.wait(10)
            c.sendall(answer)

        hub_path = str(self.tmp / "late-hub.sock")
        srv = _raw_hub(hub_path, late)
        self.addCleanup(Path(hub_path).unlink, missing_ok=True)
        self.addCleanup(srv.close)
        self.start_gate(socket_path=hub_path, hub_time=0.3, backup_hub_time=3.0)

        t0 = time.monotonic()
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())), 502)
        self.assertLess(time.monotonic() - t0, 1.5)
        self.wait_log("502 GET /ui/state dev=mac-owner-1 from=127.0.0.1")
        # The hub is silent for 0.8 s, more than hub_time, before it answers GET /ui/backup?db=x.
        timer = threading.Timer(0.8, released.set)
        self.addCleanup(timer.cancel)
        timer.start()
        self.assertEqual(_send_tls(self.gate.port, ctx, f"GET /ui/backup?db=x HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()), answer)
        self.wait_log("200 GET /ui/backup dev=mac-owner-1 from=127.0.0.1")

        # A device revoked while its GET /ui/backup waits is cut: it gets the end and no byte, not a 502 later.
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(2.0)
                s.sendall(f"GET /ui/backup?hold HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode("ascii"))
                self.assertTrue(hold_arrived.wait(2.0), "hub never received GET /ui/backup?hold")
                _write_revoked(self.revoked_file, [self.mac_tbs])
                self.assertEqual(s.recv(4096), b"")
        self.wait_log(f"stream cut revoked={self.mac_tbs[:12]} dev=mac-owner-1 from=127.0.0.1")

    def test_the_fleet_copy_alone_waits_an_hour_for_the_hub_s_first_byte(self):
        """The hub packs the whole copy before the first byte of GET /ui/backup, and a large fleet takes longer than
        the 600 s that the gate waited: its owner got a 502 and no copy. The gate waits 3,600 s now, as the Mac app
        does (FleetCopy.takeCopy). start_gate names no wait, as cloud_gate.main names none, so these are the
        service's own. Each other request still ends after 60 s of silence."""
        self.start_gate()
        self.assertEqual(self.gate.hub_timeout_for("GET", "/ui/backup"), 3600)
        for method, path in (("HEAD", "/ui/backup"), ("POST", "/ui/backup"), ("POST", "/ui/backup/confirm"),
                             ("GET", "/ui/state"), ("POST", "/ui/restore"), ("GET", "/health")):
            with self.subTest(method=method, path=path):
                self.assertEqual(self.gate.hub_timeout_for(method, path), 60)

    def test_slow_headers_slow_body_rate_and_hub_down(self):
        self.start_gate(head_time=0.45, body_time=0.6, body_rate=2000)
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)

        # Slow header -> 408.
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=2) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(2)
                s.sendall(b"GET /ui/state ")
                self.assertEqual(_status(s.recv(4096)), 408)

        # Body at or above body_rate passes even past initial body_time.
        body = b"x" * 2000
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(3)
                s.sendall(f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 2000\r\n\r\n".encode())
                time.sleep(0.35)
                s.sendall(body[:1200])          # extends budget by 0.6s
                time.sleep(0.4)
                s.sendall(body[1200:])          # past initial 0.6s, within rate-extended budget
                self.assertEqual(_status(s.recv(4096)), 200)

        # Stalled body -> 408.
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=HOST) as s:
                s.settimeout(3)
                s.sendall(f"POST /ui/messages HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 100\r\n\r\nab".encode())
                self.assertEqual(_status(s.recv(4096)), 408)

        # Reader cap unit check: trailers/trickle bytes never push deadline past cap.
        class FakeConn:
            def settimeout(self, _s):
                pass

            def recv(self, _n):
                return b"x"

        reader = cloud_gate.Reader(FakeConn(), time.monotonic() + 100)
        reader.data += b"y" * 500
        reader.budget(2, 100, 100)
        self.assertLessEqual(reader.deadline, reader.cap)
        for _ in range(20):
            reader.more()
            self.assertLessEqual(reader.deadline, reader.cap)

        # Hub socket down -> 502 and logged.
        self.hub.shutdown()
        self.hub.server_close()
        os.unlink(self.sock_path)
        self.assertEqual(_status(_send_tls(self.gate.port, ctx, f"GET /ui/state HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())), 502)
        self.wait_log("502 GET /ui/state dev=mac-owner-1 from=127.0.0.1")

    def test_source_key_ipv4_ipv6_and_cli_flags(self):
        self.assertEqual(cloud_gate.source_key("2001:db8::1"), "2001:db8::/64")
        self.assertEqual(cloud_gate.source_key("2001:db8::ffff"), "2001:db8::/64")
        self.assertEqual(cloud_gate.source_key("2001:db8:0:1::1"), "2001:db8:0:1::/64")
        self.assertEqual(cloud_gate.source_key("::ffff:198.51.100.7"), "198.51.100.7")
        self.assertEqual(cloud_gate.source_key("198.51.100.7"), "198.51.100.7")
        self.assertEqual(cloud_gate.source_key(None), "-")
        self.assertEqual(cloud_gate.source_key("not-an-ip"), "-")

        base_args = ["--name", HOST, "--cert", str(self.srv_crt), "--key", str(self.srv_key), "--ca", str(self.ca_crt)]
        # Missing --revoked / --no-revocation -> argparse SystemExit(2).
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            cloud_gate.main(base_args)
        self.assertEqual(cm.exception.code, 2)
        # Passing both --revoked and --no-revocation -> argparse SystemExit(2).
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            cloud_gate.main(base_args + ["--revoked", str(self.tmp / "none.txt"), "--no-revocation"])
        self.assertEqual(cm.exception.code, 2)
        # Missing/broken --revoked fails fast on startup with code 1.
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cloud_gate.main(base_args + ["--revoked", str(self.tmp / "does-not-exist.txt")]), 1)
        # Bad --name returns 1.
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cloud_gate.main(["--name", "hub-1", "--cert", str(self.srv_crt), "--key", str(self.srv_key),
                                              "--ca", str(self.ca_crt), "--no-revocation"]), 1)
        # Operator --tbs-sha256 prints identical digest for both original and malleated certs,
        # and REFUSES PEM chain files holding more than one certificate so operators never revoke the wrong cert.
        for crt in (self.mac_crt, self.mac_malleated_crt):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cloud_gate.main(["--tbs-sha256", str(crt)]), 0)
            self.assertEqual(out.getvalue().strip(), self.mac_tbs)
        chain_pem = self.tmp / "two-certs.pem"
        chain_pem.write_text(
            self.ca_crt.read_text(encoding="ascii") + self.mac_crt.read_text(encoding="ascii"),
            encoding="ascii",
        )
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cloud_gate.main(["--tbs-sha256", str(chain_pem)]), 1)
        with self.assertRaises(ValueError):
            cloud_gate.tbs_sha256_pem_file(str(chain_pem))


class RestoreAndBackupFormat(CloudGateBase):
    """No copy comes back through the gate of a Cloud hub, and the word for the format of a backup goes through."""

    def ask(self, text, timeout=5):
        ctx = _client_ctx(self.ca_crt, self.mac_crt, self.mac_key)
        return _send_tls(self.gate.port, ctx, text.replace("\n", "\r\n").encode("ascii"), timeout=timeout)

    def test_a_restore_gets_403_before_its_body_and_the_hub_hears_no_connection(self):
        """The hub refuses a restore itself, so "nothing was restored" is true with an open gate too: what counts is
        that the hub hears nothing. Most bodies here are announced and never sent, and a gate that reads them waits
        30 seconds."""
        self.start_gate(body_time=30)
        asked = (
            ("a whole small body", "/ui/restore?db=x&replace=yes", "Content-Length: 4\n\nfile"),
            ("a small body that never comes", "/ui/restore?db=x", "Content-Length: 10\n"),
            ("a body over every limit of the gate", "/ui/restore?db=x", "Content-Length: 3221225472\n"),
            ("a body in chunks", "/ui/restore", "Transfer-Encoding: chunked\n"),
            ("no body", "/ui/restore", ""),
            ("keys in its head", "/ui/restore", "X-Fleet-Backup-Key: " + "A" * 44 + "\nContent-Length: 10\n"),
        )
        for name, target, more in asked:
            with self.subTest(name):
                answer = self.ask(f"POST {target} HTTP/1.1\nHost: {HOST}\n{more}\n")
                self.assertEqual(_status(answer), 403, answer[:80])
        # The hub takes connections one after another: one that a restore had opened would stand before this one.
        self.assertEqual(_status(self.ask(f"GET /health HTTP/1.1\nHost: {HOST}\n\n")), 200)
        self.assertEqual(self.hub.connections, 1, "the hub heard a connection of a restore")
        self.assertEqual([one["path"] for one in self.hub.seen], ["/health"])
        self.wait_log("403 POST /ui/restore dev=mac-owner-1 from=127.0.0.1")
        self.assertFalse([line for line in self.logs if "A" * 44 in line], "a key of the head stands in the log")

    def test_only_the_restore_of_a_copy_is_refused(self):
        self.start_gate()
        for method, target in (("POST", "/ui/notes/ada/restore"), ("GET", "/ui/backup"), ("POST", "/ui/messages")):
            with self.subTest(target):
                answer = self.ask(f"{method} {target} HTTP/1.1\nHost: {HOST}\nContent-Length: 0\n\n")
                self.assertEqual(_status(answer), 200, answer[:80])
        self.assertEqual(self.hub.connections, 3)

    def test_the_format_of_a_backup_reaches_the_hub(self):
        """A hub that never hears this header would tell the newest app to update."""
        self.start_gate()
        for sent, heard in ((("x-fleet-backup-format: 2",), ["2"]), ((), [])):
            answer = self.ask("\n".join(("GET /ui/backup HTTP/1.1", f"Host: {HOST}", *sent, "", "")))
            self.assertEqual(_status(answer), 200)
            self.assertEqual([v for k, v in self.hub.seen[-1]["headers"] if k == "X-Fleet-Backup-Format"], heard)
        twice = self.ask(f"GET /ui/backup HTTP/1.1\nHost: {HOST}\n" + "X-Fleet-Backup-Format: 2\n" * 2 + "\n")
        self.assertEqual(_status(twice), 400)
        self.assertEqual(len(self.hub.seen), 2)


class HubParityAndAST(unittest.TestCase):
    def tree(self):
        return ast.parse(Path(cloud_gate.__file__).read_text(encoding="utf-8"))

    def test_routes_and_body_limits_pin_hub_contract(self):
        # Every canonical route in hub.DEVICE_PATHS (exact + subpath, including HEAD for GET) must pass route_allowed.
        for path, methods in hub.DEVICE_PATHS:
            for method in methods:
                self.assertTrue(cloud_gate.route_allowed(method, path), (method, path))
                self.assertTrue(cloud_gate.route_allowed(method, path + "/123"), (method, path + "/123"))
                if method == "GET":
                    self.assertTrue(cloud_gate.route_allowed("HEAD", path), ("HEAD", path))
        # Representative paths for all five hub device patterns + /ui/stream + /ui/blobs + /health.
        sample_routes = [
            ("GET", "/health"),
            ("HEAD", "/health"),
            ("GET", "/ui/stream"),
            ("POST", "/ui/owner/devices/iphone-1/push"),
            ("POST", "/ui/owner/devices/iphone-1/recovery/held"),
            ("POST", "/ui/attachments"),
            ("GET", "/ui/attachments/att-123"),
            ("POST", "/ui/needs/42"),
            ("POST", "/ui/needs/42/secret"),
            ("POST", "/ui/needs/42/talk"),
            ("POST", "/ui/needs/42/later"),
            ("GET", "/ui/pages"),
            ("GET", "/ui/pages/PG-42"),
            ("GET", "/ui/pages/PG-42/rows"),
            ("GET", "/ui/pages/PG-42/wait"),
            ("GET", "/ui/pages/PG-42/files/sub/report_v1.pdf"),
            ("POST", "/ui/pages/PG-42/rows"),
            ("PUT", f"/ui/blobs/{'a' * 64}"),
            ("GET", f"/ui/blobs/{'a' * 64}"),
        ]
        for method, path in sample_routes:
            self.assertTrue(cloud_gate.route_allowed(method, path), (method, path))
            if path not in ("/health", f"/ui/blobs/{'a' * 64}"):
                self.assertTrue(hub.device_may(path, method), (method, path))

        # Hub /ui/* headers that the hub reads directly must stay in KEPT. COPY_ZIP64: without it a client that reads
        # Zip64 gets a cloud fleet's copy of records over 2 GiB with none of the tasks' files (a packed copy).
        for hdr in (hub.DRAWS_HEADER, hub.PRESENCE_HEADER, hub.TOKEN_FROM_CARD, hub.COPY_ZIP64, "User-Agent"):
            self.assertEqual(cloud_gate.KEPT.get(hdr.lower()), hdr, hdr)

        # Body limits pin hub.py's exact constants (POST /ui/restore has no limit of its own: the gate refuses it before
        # its body, so it never allocates memory for a copy of a fleet).
        self.assertEqual(cloud_gate.UPLOAD_BODY_MAX, hub.ATTACH_MAX)
        self.assertEqual(cloud_gate.BLOB_BODY_MAX, hub.BLOB_MAX)
        self.assertGreaterEqual(cloud_gate.KNOWLEDGE_BODY_MAX, hub.KNOWLEDGE_LIMITS["owner"][1])
        self.assertGreaterEqual(cloud_gate.BODY_MAX, 65536)
        self.assertEqual(cloud_gate.body_limit("POST", "/ui/attachments"), hub.ATTACH_MAX)
        self.assertEqual(cloud_gate.body_limit("PUT", f"/ui/blobs/{'a' * 64}"), hub.BLOB_MAX)
        self.assertEqual(cloud_gate.body_limit("POST", "/ui/knowledge"), cloud_gate.KNOWLEDGE_BODY_MAX)
        self.assertEqual(cloud_gate.body_limit("POST", "/ui/messages"), cloud_gate.BODY_MAX)
        self.assertEqual(cloud_gate.body_limit("POST", "/ui/restore"), cloud_gate.BODY_MAX)
        for m in ("GET", "HEAD", "DELETE"):
            self.assertEqual(cloud_gate.body_limit(m, "/ui/state"), 0)

    def test_standard_library_exact_imports_no_import_from_and_no_outbound_tcp(self):
        tree = self.tree()
        import_froms = [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        self.assertEqual(import_froms, [], "cloud_gate.py must not use from-imports")
        imports = [n for n in ast.walk(tree) if isinstance(n, ast.Import)]
        names = set()
        for node in imports:
            for alias in node.names:
                self.assertIsNone(alias.asname, f"import alias not allowed: {alias.name} as {alias.asname}")
                names.add(alias.name.split(".")[0])
        # pwd and os.geteuid: the servers' gate looks up which user it is, because it may be neither root nor the owner's gate's.
        self.assertEqual(names, {"argparse", "hashlib", "ipaddress", "os", "pwd", "re", "socket", "ssl", "sys", "threading", "time"})

        functions = {f.name: f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)}

        def inside(node):
            return [name for name, f in functions.items() if any(n is node for n in ast.walk(f))]

        banned_attrs = {
            "exec", "eval", "__import__", "__builtins__", "__getattribute__", "__class__", "modules",
            "getattr", "setattr", "delattr", "vars", "globals", "locals", "__dict__",
            "SocketType", "create_connection", "connect_ex", "sendto", "sendmsg", "socketpair", "fromfd",
            "HTTPConnection", "HTTPSConnection", "urlopen", "getaddrinfo", "getnameinfo",
            "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getfqdn", "create_server",
            "SOCK_DGRAM", "SOCK_RAW", "AF_PACKET", "get_server_certificate",
            "system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle",
            "execlp", "execlpe", "posix_spawn", "posix_spawnp", "fork", "forkpty", "spawnv", "spawnve",
        }
        banned_names = banned_attrs | {"compile"}
        allowed_dunders = {"__init__", "__name__", "__main__"}
        call_funcs = {n.func for n in ast.walk(tree) if isinstance(n, ast.Call)}
        sockets, connects, os_attrs = [], [], set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Name):
                self.assertNotIn(n.id, banned_names, f"cloud_gate.py uses banned name {n.id}")
                if n.id.startswith("__") and n.id.endswith("__"):
                    self.assertIn(n.id, allowed_dunders, f"cloud_gate.py uses unapproved dunder name {n.id}")
            if isinstance(n, ast.Attribute):
                self.assertNotIn(n.attr, banned_attrs, f"cloud_gate.py uses banned attribute {n.attr}")
                if n.attr.startswith("__") and n.attr.endswith("__"):
                    self.assertIn(n.attr, allowed_dunders, f"cloud_gate.py uses unapproved dunder attr {n.attr}")
                if n.attr == "socket" and not (isinstance(n.value, ast.Name) and n.value.id == "args" and inside(n) == ["main"]):
                    self.assertIn(n, call_funcs, "socket.socket must be called directly, never aliased")
                if n.attr == "compile":
                    self.assertTrue(isinstance(n.value, ast.Name) and n.value.id == "re",
                                    "only re.compile is permitted")
                if isinstance(n.value, ast.Name) and n.value.id == "os":
                    os_attrs.add(n.attr)
                if n.attr == "connect":
                    connects.append(inside(n))
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "socket":
                family = n.args[0] if n.args else None
                self.assertIsInstance(family, ast.Attribute, "a socket without a named family")
                sockets.append((family.attr, inside(n)))
        self.assertEqual(os_attrs, {"stat", "geteuid"})
        self.assertEqual(sorted(sockets), [
            ("AF_INET", ["listening_socket"]),
            ("AF_INET6", ["listening_socket"]),
            ("AF_UNIX", ["hub_connection"]),
        ])
        self.assertEqual(connects, [["hub_connection"]])


if __name__ == "__main__":
    unittest.main()
