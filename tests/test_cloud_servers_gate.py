"""Tests for the servers' gate: `cloud_gate.py --servers` (B-588).

Nothing starts this mode yet, but cloud_gate.py is published, so its tests and the table that they read are too.

The gate, the owner's gate and a stand-in hub run in this process, on loopback, with certificates that openssl makes in a
temporary folder. Loopback is no private network, so the tests add it to SERVERS_NETWORKS; `Start` tests the real list. An
address of 127.0.1.0/24 plays the caller from another network. No byte leaves the machine.

Some machines (the fleet's own servers are such) pass each loopback connection through a relay of their own: every caller then
seems to come from 127.0.0.1, and a reset arrives as a plain end. There the tests that need another address are skipped with
that reason, and a cut may look like either; in CI on Linux such a loopback is a failure (`setUpModule`).

python3 -B -m unittest test_cloud_servers_gate
"""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

import cloud_gate
import test_cloud_gate as base
from leftovers import ROOT

NAME = "workers.founderizer.internal"
CLIENT, SERVER = "extendedKeyUsage=clientAuth\n", "extendedKeyUsage=serverAuth\n"
MIB = 1024 * 1024
M = None                                # the certificates of this module, made once


class Material:
    """Both CAs, the certificates of both gates, and those of the callers: `cert[name]` is (key, crt, TBS digest)."""
    def __init__(self):
        self.plain = plain_loopback()
        self.dir = Path(tempfile.mkdtemp(prefix="fz-servers-gate-"))
        self.hub_ca = base._make_ca(self.dir, "hub-ca", "Fleet Hub CA")
        self.worker_ca = base._make_ca(self.dir, "worker-ca", "Fleet worker CA")
        self.other_ca = base._make_ca(self.dir, "other-ca", "Fleet worker CA")
        self.cert = {}
        self.issue("gate", self.hub_ca, NAME, f"subjectAltName=DNS:{NAME}\n" + SERVER)
        self.issue("owners-gate", self.hub_ca, base.HOST, f"subjectAltName=DNS:{base.HOST}\n" + SERVER)
        self.issue("mac", self.hub_ca, "mac-owner-1", CLIENT)
        self.issue("one", self.worker_ca, "worker-1", CLIENT)
        self.issue("two", self.worker_ca, "worker-2", CLIENT)
        self.issue("named-as-device", self.worker_ca, "mac-owner-1", CLIENT)
        self.issue("of-other-ca", self.other_ca, "worker-1", CLIENT)
        self.issue("server-use", self.worker_ca, "worker-1", SERVER)
        for name in ("owner", "hub", "door", "Server_1", "a", "worker.1"):
            self.issue("cn-" + name, self.worker_ca, name, CLIENT)

    def issue(self, name, ca, cn, ext):
        key, crt, _, tbs = base._issue_cert(self.dir, ca[0], ca[1], name, cn, ext)
        self.cert[name] = key, crt, tbs


def end_listener(sock, thread):
    """A close alone does not wake a thread that waits in accept(): it would stay, with its socket, to the end of the run."""
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
    sock.close()
    thread.join(5)


def plain_loopback():
    """Does a caller's address, and a reset, come through on loopback as they are?"""
    with socket.create_server(("127.0.0.1", 0)) as srv:
        try:
            caller = socket.create_connection(srv.getsockname(), timeout=5, source_address=("127.0.0.2", 0))
        except OSError:
            return False
        with caller:
            conn, peer = srv.accept()
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))      # a close is a reset now
            conn.close()
            try:
                caller.recv(1)
            except ConnectionResetError:
                return peer == caller.getsockname()
    return False


def setUpModule():
    global M
    M = Material()
    if os.environ.get("GITHUB_ACTIONS") == "true" and sys.platform == "linux" and not M.plain:
        raise RuntimeError("loopback is not plain here, so the addresses and the resets would go untested")


def tearDownModule():
    shutil.rmtree(M.dir, ignore_errors=True)


def head(method, path, *headers, host=NAME, length=None):
    lines = [f"{method} {path} HTTP/1.1"] + ([f"Host: {host}"] if host else []) + list(headers)
    if length is not None:
        lines.append(f"Content-Length: {length}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


class Hub:
    """The hub's socket. It keeps each request's head; `answer(conn, call)` may take over what comes after it."""
    def __init__(self, path):
        self.calls, self.answer = [], None
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(64)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        with contextlib.suppress(OSError):
            while True:
                conn, _ = self.srv.accept()
                threading.Thread(target=self.one, args=(conn,), daemon=True).start()

    def one(self, conn):
        with conn, contextlib.suppress(OSError):
            conn.settimeout(10)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                data += chunk
            top, rest = data.split(b"\r\n\r\n", 1)
            line, *lines = top.decode("ascii").split("\r\n")
            call = {"line": line, "headers": [tuple(x.split(": ", 1)) for x in lines], "body": len(rest), "ended": False,
                    "sha": hashlib.sha256(rest)}
            call["size"] = int(dict(call["headers"])["Content-Length"])
            self.calls.append(call)
            if self.answer:
                self.answer(conn, call)
                return
            self.read_body(conn, call)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    @staticmethod
    def read_body(conn, call):
        while call["body"] < call["size"]:
            chunk = conn.recv(65536)
            if not chunk:
                call["ended"] = True
                raise ConnectionResetError
            call["body"] += len(chunk)
            call["sha"].update(chunk)

    def close(self):
        end_listener(self.srv, self.thread)


def was_reset(conn):
    """Did the other side end the connection by a reset? The ssl module of some Pythons reports one as a plain end, so this
    asks the kernel: after a reset the connection is closed (7), after a plain end it still waits for our own close (8)."""
    known = getattr(socket, "TCP_INFO", None)
    return known is not None and conn.getsockopt(socket.IPPROTO_TCP, known, 1) == b"\x07"


class Reply:
    """What a caller got: `end` is "clean" (a TLS close), "reset", "eof" (no TLS close), "alert" or "open" (still there)."""
    def __init__(self):
        self.raw, self.end, self.seconds = b"", "open", 0.0

    def read(self, conn, until=None):
        start = time.monotonic()
        try:
            while until is None or until not in self.raw:
                chunk = conn.recv(65536)
                if not chunk:
                    self.end = "clean"
                    break
                self.raw += chunk
        except ssl.SSLEOFError:
            self.end = "reset" if was_reset(conn) else "eof"
        except ssl.SSLError as e:
            self.end = "alert" if "ALERT" in str(e).upper() else f"tls {e}"
        except (ConnectionResetError, BrokenPipeError):
            self.end = "reset"
        except socket.timeout:
            pass
        self.seconds = time.monotonic() - start
        return self

    @property
    def status(self):
        return base._status(self.raw)

    @property
    def headers(self):
        lines = self.raw.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")[1:]
        return [(name.lower(), value) for name, _, value in (line.partition(": ") for line in lines)]

    @property
    def mark(self):
        found = [value for name, value in self.headers if name == "x-cloud-gate-answer"]
        return found[0] if len(found) == 1 else found or None

    @property
    def body(self):
        return self.raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in self.raw else b""


class GateCase(unittest.TestCase):
    options = {}

    def setUp(self):
        loopback = cloud_gate.ipaddress.IPv4Network("127.0.0.0/8")
        for patch in (mock.patch.object(cloud_gate, "SERVERS_NETWORKS", cloud_gate.SERVERS_NETWORKS + (loopback,)),
                      mock.patch.object(cloud_gate.os, "geteuid", return_value=54321)):
            patch.start()
            self.addCleanup(patch.stop)
        self.run_dir = Path(tempfile.mkdtemp(prefix="fz-sg-"))
        self.addCleanup(shutil.rmtree, self.run_dir, True)
        self.socket_path, self.revoked, self.logs = str(self.run_dir / "hub.sock"), self.run_dir / "revoked.txt", []
        base._write_revoked(self.revoked, [])
        self.hub = Hub(self.socket_path)
        self.addCleanup(self.hub.close)
        self.gate = self.start(**self.options)

    def start(self, **options):
        known = dict(revoked_path=str(self.revoked), listen="127.0.0.1", port=0, socket_path=self.socket_path, log=self.logs.append)
        gate = cloud_gate.ServersGate(str(M.cert["gate"][1]), str(M.cert["gate"][0]), str(M.worker_ca[1]), str(M.hub_ca[1]),
                                      base.HOST, **{**known, **options})
        return self.serve(gate)

    def serve(self, gate):
        gate.thread = threading.Thread(target=gate.serve_forever, daemon=True)
        gate.thread.start()
        self.addCleanup(self.stop, gate)
        return gate

    @staticmethod
    def stop(gate):
        gate.stopped = True
        end_listener(gate.sock, gate.thread)

    @contextlib.contextmanager
    def connect(self, cert="one", source="127.0.0.1", port=None, timeout=8.0):
        """A TLS connection to the servers' gate, or to another port. A cut is never taken for a clean end."""
        key, crt, _ = M.cert[cert] if cert else (None, None, None)
        ctx = base._client_ctx(M.hub_ca[1], crt, key)
        with socket.create_connection(("127.0.0.1", port or self.gate.port), timeout=timeout, source_address=(source, 0)) as raw:
            with ctx.wrap_socket(raw, server_hostname=NAME, suppress_ragged_eofs=False) as conn:
                yield conn

    def call(self, raw, cert="one", **options):
        try:
            with self.connect(cert, **options) as conn:
                with contextlib.suppress(ConnectionResetError, BrokenPipeError):
                    conn.sendall(raw)
                return Reply().read(conn)
        except (OSError, ssl.SSLError) as e:
            out = Reply()
            out.end = "alert" if "ALERT" in str(e).upper() else "reset"
            return out

    def refused(self, reply, status, mark="refused"):
        self.assertEqual((reply.status, reply.mark, reply.end), (status, mark, "clean"), reply.raw[:300])

    def wait_for(self, what, seconds=3.0):
        end = time.monotonic() + seconds
        while not what() and time.monotonic() < end:
            time.sleep(0.01)
        self.assertTrue(what())

    @staticmethod
    def after(conn, piece=b"", most=5.0):
        """What the caller sees after a part of a head: it says no more, or sends `piece` every tenth of a second."""
        reply, start = Reply(), time.monotonic()
        while piece and not reply.raw and reply.end == "open" and time.monotonic() - start < most:
            with contextlib.suppress(OSError):
                conn.sendall(piece)
            conn.settimeout(0.1)
            reply.read(conn)
        if reply.end == "open":
            conn.settimeout(most)
            reply.read(conn)
        reply.seconds = time.monotonic() - start
        return reply

    def was_cut(self, reply):
        self.assertIn(reply.end, ("reset",) if M.plain else ("reset", "eof"))

    @staticmethod
    def needs_other_addresses():
        if not M.plain:
            raise unittest.SkipTest("on this machine every loopback caller seems to come from 127.0.0.1")

    def free(self):
        return not (self.gate.places.held or self.gate.servers.held or self.gate.busy.held)


class Start(unittest.TestCase):
    """When it must stay off: one line, and no socket is ever opened."""
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="fz-sg-start-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.revoked = self.dir / "revoked.txt"
        base._write_revoked(self.revoked, [])
        self.user = 54321

    def run_main(self, drop=(), more=(), **change):
        """(what main returned, its lines, the addresses that it opened). `serve_forever` returns at once here."""
        flags = {"--listen": "10.1.2.3", "--owner-name": base.HOST, "--owner-ca": M.hub_ca[1], "--ca": M.worker_ca[1],
                 "--cert": M.cert["gate"][1], "--key": M.cert["gate"][0], "--revoked": self.revoked}
        flags.update({"--" + name.replace("_", "-"): value for name, value in change.items()})
        argv = ["--servers"] + [str(x) for pair in flags.items() if pair[0] not in drop for x in pair] + list(more)
        opened, err = [], io.StringIO()

        def listening(address, port):
            opened.append((address, port))
            return mock.Mock(getsockname=lambda: (address, port))

        with mock.patch.object(cloud_gate, "listening_socket", listening), contextlib.redirect_stderr(err), \
                mock.patch.object(cloud_gate.os, "geteuid", return_value=self.user), \
                mock.patch.object(cloud_gate.pwd, "getpwnam", side_effect=self.getpwnam), \
                mock.patch.object(cloud_gate.ServersGate, "serve_forever", lambda gate: setattr(self, "gate", gate)):
            try:
                code = cloud_gate.main(argv)
            except SystemExit as e:
                code = e.code
        return code, err.getvalue(), opened

    def getpwnam(self, name):
        self.assertEqual(name, "founderizer-gate")
        return mock.Mock(pw_uid=991)

    def stays_off(self, words, code=1, **options):
        got, said, opened = self.run_main(**options)
        self.assertEqual((got, opened), (code, []), said)
        self.assertIn(words, said)
        if code == 1:
            self.assertEqual(said.count("\n"), 1, said)

    def test_it_starts_on_each_kind_of_private_address_and_says_whom_it_serves(self):
        for address, network in (("10.1.2.3", "10.1.2.0/24"), ("172.31.255.9", "172.31.255.0/24"), ("192.168.0.1", "192.168.0.0/24")):
            with self.subTest(address=address):
                code, said, opened = self.run_main(listen=address)
                self.assertEqual((code, opened), (0, [(address, 8443)]), said)
                self.assertIn(f"version 2 on {address}:8443 for {NAME}", said)
                self.assertIn(f"servers of {network} only", said)
                self.assertEqual((str(self.gate.network), self.gate.socket_path), (network, "/run/founderizer-cloud-servers/hub.sock"))

    def test_it_stays_off_on_every_address_that_is_not_private(self):
        for address in ("203.0.113.7", "8.8.8.8", "0.0.0.0", "127.0.0.1", "169.254.1.1", "100.64.0.1", "172.32.0.1", "192.169.0.1",
                        "11.0.0.1", "::1", "fd00::1", "::ffff:10.0.0.1"):
            with self.subTest(address=address):
                self.stays_off("is no private address", listen=address)
        self.stays_off("does not appear to be an IPv4 or IPv6 address", listen="hub.internal")

    def test_it_stays_off_when_the_two_cas_are_not_two(self):
        key, crt = M.worker_ca
        both = self.dir / "both.crt"
        both.write_text(crt.read_text() + M.hub_ca[1].read_text())
        self.stays_off("exactly one certificate", ca=both)
        self.stays_off("same name or the same key", ca=M.hub_ca[1])
        # The same key under another name, and the same name (in other capitals) with another key.
        config = self.dir / "again.cnf"
        for cn, signing in (("Another CA", M.hub_ca[0]), ("FLEET hub ca", key)):
            with self.subTest(cn=cn):
                config.write_text(f"[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN={cn}\n"
                                  "[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
                base._openssl("req", "-x509", "-new", "-key", str(signing), "-days", "2", "-config", str(config),
                              "-out", str(self.dir / "again.crt"), cwd=self.dir)
                self.stays_off("same name or the same key", ca=self.dir / "again.crt")
        self.stays_off("holds no CA certificate", ca=M.cert["one"][1])
        self.stays_off("holds no CA certificate", owner_ca=M.cert["mac"][1])

    def test_it_stays_off_as_root_and_as_the_owners_gates_user(self):
        for user in (0, 991):
            with self.subTest(user=user):
                self.user = user
                self.stays_off("a user of its own")

    def test_it_stays_off_when_the_owners_gate_has_its_name(self):
        for name in (NAME, "Workers.Founderizer.INTERNAL", NAME + "."):
            with self.subTest(name=name):
                self.stays_off("the owner's gate may not have the name", owner_name=name)

    def test_it_stays_off_without_a_whole_list_of_revoked_certificates(self):
        self.stays_off("No such file", revoked=self.dir / "none")
        self.revoked.write_text("a" * 64 + "\n")
        self.stays_off("missing # end")

    def test_each_flag_is_needed_and_none_of_the_two_modes_takes_the_others(self):
        for flag in ("--listen", "--owner-name", "--owner-ca", "--ca", "--cert", "--key", "--revoked"):
            with self.subTest(flag=flag):
                self.stays_off(f"missing required argument(s): {flag}", code=2, drop=(flag,))
        self.stays_off("neither --name nor --no-revocation", code=2, more=("--name", base.HOST))
        self.stays_off("neither --name nor --no-revocation", code=2, more=("--no-revocation",), drop=("--revoked",))
        for flag in ("--owner-ca", "--owner-name"):
            with self.subTest(owners_mode=flag), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                cloud_gate.main(["--name", base.HOST, "--cert", "c", "--key", "k", "--ca", "a", "--no-revocation", flag, "x"])
            self.assertIn("go with --servers", err.getvalue())


class Certificates(GateCase):
    def start_owners_gate(self, **options):
        path = str(self.run_dir / "owner.sock")
        hub = Hub(path)
        self.addCleanup(hub.close)
        gate = cloud_gate.CloudGate(base.HOST, str(M.cert["owners-gate"][1]), str(M.cert["owners-gate"][0]), str(M.hub_ca[1]),
                                    socket_path=path, port=0, revoked_path=str(self.revoked), log=self.logs.append, **options)
        return self.serve(gate), hub

    def test_a_servers_certificate_reaches_the_hub_with_its_name_and_digest(self):
        self.assertEqual(self.call(head("GET", "/health"), "two").body, b"ok")
        got = dict(self.hub.calls[0]["headers"])
        self.assertEqual((got["X-Cloud-Device-CN"], got["X-Cloud-Device-TBS-SHA256"]), ("worker-2", M.cert["two"][2]))

    def test_an_owners_certificate_never_gets_in_here(self):
        for cert in ("mac", "of-other-ca", "server-use", None):
            with self.subTest(cert=cert):
                reply = self.call(head("GET", "/health"), cert)
                self.assertEqual((reply.raw, reply.end), (b"", "alert"))
        self.assertEqual(self.hub.calls, [])

    def test_a_servers_certificate_never_gets_in_at_the_owners_gate(self):
        gate, hub = self.start_owners_gate()
        for cert in ("one", "named-as-device"):
            for path in ("/ui/state", "/health"):
                with self.subTest(cert=cert, path=path):
                    reply = self.call(head("GET", path, host=base.HOST), cert, port=gate.port)
                    self.assertEqual(reply.raw, b"")
                    self.assertIn(reply.end, ("alert", "reset"))
        self.assertEqual(hub.calls, [])
        self.assertEqual(self.call(head("GET", "/ui/state", host=base.HOST), "mac", port=gate.port).status, 200)

    def test_a_name_that_is_no_servers_name_gets_the_answer_of_the_gate_itself(self):
        for name in ("owner", "hub", "door", "Server_1", "a", "worker.1"):
            with self.subTest(name=name):
                self.refused(self.call(head("GET", "/health"), "cn-" + name), 403, "cert-invalid")
        self.assertEqual(self.hub.calls, [])

    def test_the_owner_still_gets_in_when_this_side_is_full_stuck_or_stopped(self):
        """Both gates run in one process here, with 6 places on this side: each has its own socket, places, CA and hub socket.
        That they are two processes with two users is a matter of the install, and `Start` tests the users."""
        small = self.start(connections=6, each=6)
        owners, _ = self.start_owners_gate()

        def owner_gets_in(why):
            with self.subTest(why=why):
                self.assertEqual(self.call(head("GET", "/ui/state", host=base.HOST), "mac", port=owners.port).status, 200)

        silent = [socket.create_connection(("127.0.0.1", small.port)) for _ in range(40)]
        try:
            self.wait_for(lambda: small.places.held.get("127.0.0.1") == 6)
            owner_gets_in("each place is in a handshake that never ends")
        finally:
            for one in silent:
                one.close()
        self.hub.close()
        owner_gets_in("the servers' socket of the hub is gone")
        self.stop(small)
        owner_gets_in("the servers' gate is stopped")


class Network(GateCase):
    def test_a_caller_from_another_network_is_closed_before_the_handshake(self):
        self.needs_other_addresses()
        for source in ("127.0.1.1", "127.1.0.1"):
            with self.subTest(source=source):
                with socket.create_connection(("127.0.0.1", self.gate.port), timeout=3, source_address=(source, 0)) as raw:
                    self.assertEqual(raw.recv(1), b"")
                self.assertIsNone(self.call(head("GET", "/health"), source=source).status)
        self.assertEqual(self.hub.calls, [])
        self.wait_for(lambda: any("from=127.0.1.1 (another network)" in line for line in self.logs))
        self.assertEqual(self.call(head("GET", "/health"), source="127.0.0.200").status, 200)

    def test_a_caller_outside_the_gates_own_network_is_closed_before_the_handshake(self):
        """The same with the other side changed: it needs no second address on loopback."""
        self.gate.network = cloud_gate.ipaddress.ip_network("127.0.1.0/24")
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=3) as raw:
            self.assertEqual(raw.recv(1), b"")
        self.assertIsNone(self.call(head("GET", "/health")).status)
        self.assertEqual(self.hub.calls, [])
        self.wait_for(lambda: any("from=127.0.0.1 (another network)" in line for line in self.logs))

    def test_a_forwarded_address_changes_nothing(self):
        """The address comes from the connection alone, and that address goes to the hub."""
        source = "127.0.0.9" if M.plain else "127.0.0.1"
        forged = ("X-Forwarded-For: 127.0.1.1", "X-Real-IP: 127.0.1.1", "Forwarded: for=127.0.1.1", "X-Cloud-Source: 127.0.1.1")
        self.assertEqual(self.call(head("GET", "/health", *forged), source=source).status, 200)
        self.assertEqual([v for k, v in self.hub.calls[0]["headers"] if k == "X-Cloud-Source"], [source])
        self.assertNotIn("127.0.1.1", str(self.hub.calls[0]["headers"]))


SAMPLES = ((cloud_gate._AGENT, "ada"), (cloud_gate._SERVER, "worker-1"), (cloud_gate._LINK, "T" * 43), (cloud_gate._REPO, "fleet"),
           (cloud_gate._ID, "T-7"), (cloud_gate._NUMBER, "5"), (cloud_gate._SHA, "a" * 64)) if hasattr(cloud_gate, "_AGENT") else ()


def sample(route):
    """A path of this row, with its query when it needs one."""
    path = re.sub(r"\(\?:([^()]*(?:\([^()]*\)[^()]*)*)\)\?", "", route.path.replace(cloud_gate._AGENT, "ada").replace(cloud_gate._SERVER, "worker-1"))
    for pattern, text in SAMPLES:
        path = path.replace(pattern, text)
    return path + (f"?{route.query}" if route.query else "")


class Fed:
    """A connection that gives these bytes and then ends."""
    def __init__(self, data):
        self.data = data

    def settimeout(self, _):
        pass

    def recv(self, size):
        out, self.data = self.data[:size], self.data[size:]
        return out


def judge(raw):
    """(status, method list) of one request by the rules for a head alone; 0 when it may go on."""
    try:
        cloud_gate.ServersRequest(cloud_gate.Reader(Fed(raw), time.monotonic() + 5))
        return 0, ""
    except cloud_gate.Answer as e:
        return e.status, e.allow


CALLER = "X-Fleet-Caller: agent ada"


class Routes(GateCase):
    def test_the_table_is_the_agreed_file(self):
        table = json.loads((Path(ROOT) / "cloud_worker_routes.json").read_text(encoding="ascii"))
        mine = []
        for r in cloud_gate.SERVERS_ROUTES:
            row = {"id": r.id, "methods": list(r.methods), "path": r.path, "who": r.who, "mark": r.mark, "body": r.body, "line": r.line,
                   "hub_silence": r.hub_silence, "reader_silence": r.reader_silence}
            mine.append({**row, "query": r.query} if r.query else row)
        self.assertEqual(mine, table["routes"])
        self.assertEqual((list(cloud_gate.NEVER_AGENTS), list(cloud_gate.SERVERS_HEADERS), table["version"]),
                         (table["never_agent"], table["headers"], 1))

    def test_every_row_passes_with_each_of_its_methods_and_the_path_as_it_came(self):
        for route in cloud_gate.SERVERS_ROUTES:
            for method in route.methods:
                with self.subTest(row=route.id, method=method):
                    self.hub.calls.clear()
                    reply = self.call(head(method, sample(route), CALLER))
                    self.assertEqual((reply.status, reply.body, reply.mark, reply.end), (200, b"ok", None, "clean"))
                    self.assertEqual([c["line"] for c in self.hub.calls], [f"{method} {sample(route)} HTTP/1.1"])

    def test_every_other_path_is_refused_with_each_method(self):
        paths = ["/", "/board", "/board.txt", "/records", "/leakcheck", "/say", "/needs/5", "/secrets", "/cases", "/evidence", "/door/sealed",
                 "/door/sealed/5", "/door/release", "/door/peer-policy", "/door/approvals", "/bridge/config", "/bridge/out/5",
                 "/bridge/inbound", "/bridge/status", "/mac-setup/" + "T" * 43, "/authorize", "/token", "/register", "/revoke",
                 "/.well-known/x", "/mcp", "/join", "/worker-enroll", "/helper/key/ada", "/keys/ada", "/site/blue", "/api/price", "/outbox",
                 "/ui", "/ui/state", "/ui/restore", "/worker/install/ada", "/server/worker-1/setup", "/server/worker-1/needs",
                 "/mcp/join/a/b/c", "/mcp/ada/x", "/code/x/git-receive-pack", "/place/x", "/Helper/status/ada", "/metrics", "*"]
        for path in paths:
            for method in ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                with self.subTest(path=path, method=method):
                    self.assertEqual(judge(head(method, path, CALLER)), (400 if path == "*" else 404, ""))
        self.refused(self.call(head("GET", "/ui/state")), 404)
        self.refused(self.call(head("POST", "/join", length=2) + b"{}"), 404)
        self.assertEqual(self.hub.calls, [])

    def test_no_row_takes_its_path_in_another_spelling(self):
        for route in cloud_gate.SERVERS_ROUTES:
            path = sample(route).split("?")[0]
            query = f"?{route.query}" if route.query else ""
            first, last = path[1:].split("/", 1)[0], path.rsplit("/", 1)[1]
            for other in (path + "/", "/" + path, path + "/.", path + "/..", f"/x/..{path}", f"/./{path[1:]}", path + "%00", path + ";x",
                          path + "%2e", path.replace(first, first.upper(), 1), path.replace(last, f"%{ord(last[0]):02x}{last[1:]}"),
                          "/%2e%2e" + path, path.replace("/", "\\", 2), path + "\u00e9", path + "%0a", "http://x" + path):
                for method in route.methods:
                    with self.subTest(row=route.id, path=other, method=method):
                        self.assertIn(judge(head(method, other + query, CALLER))[0], (400, 404))

    def test_a_method_that_the_path_does_not_take_gets_405_and_the_list(self):
        for route in cloud_gate.SERVERS_ROUTES:
            path = sample(route)
            taken = {m for r in cloud_gate.SERVERS_ROUTES if r.whole.fullmatch(path.split("?")[0]) for m in r.methods}
            for method in {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"} - taken:
                with self.subTest(row=route.id, method=method):
                    self.assertEqual(judge(head(method, path, CALLER)), (405, ", ".join(sorted(taken))))
        reply = self.call(head("PUT", "/mcp/ada"))
        self.refused(reply, 405)
        self.assertIn(("allow", "DELETE, GET, POST"), reply.headers)

    def test_the_reserved_names_are_no_agents(self):
        for route in cloud_gate.SERVERS_ROUTES:
            for name in ("owner", "join"):
                if cloud_gate._AGENT in route.path:
                    with self.subTest(row=route.id, name=name):
                        path = sample(route).replace("/ada", f"/{name}", 1)
                        self.assertEqual({judge(head(m, path))[0] for m in ("GET", "POST", "PUT", "DELETE")}, {404})

    def test_code_is_read_alone_with_its_one_query_and_a_caller(self):
        refs = "/code/fleet/info/refs"
        for query in ("", "?", "?service=git-receive-pack", "?service=git-upload-pack&x=1", "?x=1&service=git-upload-pack",
                      "?service=git-upload-pack#", "?service=git%2dupload-pack"):
            with self.subTest(query=query):
                self.assertEqual(judge(head("GET", refs + query, CALLER))[0], 404)
        for caller, status in (("server", 0), ("agent ada", 0), ("agent owner", 403), ("agent join", 403), ("agent", 403), ("agent  ada", 403),
                               ("Server", 403), ("server ada", 403), ("agent Ada", 403), ("owner", 403), ("", 403), (None, 403)):
            lines = [] if caller is None else [f"X-Fleet-Caller: {caller}"]
            for method, path in (("GET", refs + "?service=git-upload-pack"), ("POST", "/code/fleet/git-upload-pack")):
                with self.subTest(caller=caller, method=method):
                    self.assertEqual(judge(head(method, path, *lines))[0], status)


class Heads(GateCase):
    def test_the_hub_gets_the_gates_own_five_headers_once_whatever_the_caller_sends(self):
        own = {"X-Cloud-Gate-Version": "2", "X-Cloud-CA": "worker", "X-Cloud-Device-TBS-SHA256": M.cert["one"][2],
               "X-Cloud-Device-CN": "worker-1", "X-Cloud-Source": "127.0.0.1"}
        forged = []
        for name, value in (("X-Cloud-Gate-Version", "1"), ("X-Cloud-CA", "owner"), ("X-Cloud-Device-TBS-SHA256", "b" * 64),
                            ("X-Cloud-Device-CN", "mac-owner-1"), ("X-Cloud-Source", "10.0.0.1"), ("X-Cloud-Other", "1"),
                            ("X-Cloud-Gate-Answer", "busy"), ("X-Cloud-Cert-Refused", "revoked"), ("X-Forwarded-For", "10.0.0.1"),
                            ("X_Cloud_CA", "owner"), ("Tailscale-User-Login", "x"), ("Connection", "X-Cloud-CA"), ("Cookie", "x")):
            forged += [f"{name}: {value}", f"{name.lower()}: {value}", f"{name.upper()}: {value}"]
        kept = [f"{name}: v{i}" for i, name in enumerate(cloud_gate.SERVERS_HEADERS)]
        self.assertEqual(self.call(head("GET", "/health", *forged, *kept)).status, 200)
        got = self.hub.calls[0]["headers"]
        self.assertEqual([(k, v) for k, v in got if k.lower().startswith("x-cloud")], list(own.items()))
        self.assertEqual([k for k, _ in got], ["Host", *cloud_gate.SERVERS_HEADERS, *own, "Content-Length", "Connection"])
        self.assertEqual([v for k, v in got if k in ("Host", "Content-Length", "Connection")], [NAME, "0", "close"])

    def test_each_rule_of_a_head_at_its_edge_and_over_it(self):
        status = "/helper/status/ada"
        line = lambda n, path: head("GET", path + "?" + "q" * (n - len(f"GET {path}? HTTP/1.1")))
        field = lambda n: "X-Any: " + "v" * (n - 7)
        full = [field(4094)] * 3                        # 4,096 bytes each with the line end; Host makes the rest
        host = len(f"Host: {NAME}\r\n")
        cases = (
            (0, line(4096, "/health")), (414, line(4097, "/health")), (0, line(16384, "/events/ada")), (414, line(16385, "/events/ada")),
            (404, line(4096, "/none")), (414, line(4097, "/none")), (414, b"G" * 20000),
            (0, head("GET", "/health", field(4096))), (431, head("GET", "/health", field(4097))), (431, b"GET /health HTTP/1.1\r\n" + b"x" * 5000),
            (0, head("GET", "/health", *full, field(4096 - host - 2))), (431, head("GET", "/health", *full, field(4096 - host - 1))),
            (400, b"GET /health\r\n\r\n"), (400, b"get /health HTTP/1.1\r\n\r\n"), (400, b"GET /health HTTP/2.0\r\n\r\n"), (400, b"\r\n\r\n"),
            (400, b"GET  /health HTTP/1.1\r\n\r\n"), (400, head("GET", "/health").replace(b"\r\n", b"\n")),
            (400, head("GET", "/health", "A: 1").replace(b"1\r\n", b"1\n")), (400, head("GET", "/health", "no colon")),
            (400, head("GET", "/health", "A : 1")), (400, head("GET", "/health", "A: 1", " folded")), (400, head("GET", "/health", "A: \x00")),
            (400, head("GET", "/health", "A: \u00e9")), (400, head("GET", "/health", "A: 1\rB: 2")), (400, head("GET", "/health", ": 1")),
            (403, head("GET", "/health", "Origin: x")), (403, head("GET", "/health", "Sec-Fetch-Site: none")),
            (400, head("GET", "/health", host=None)), (400, head("GET", "/health", f"Host: {NAME}")),
            (0, head("GET", "/health", host=NAME.upper())),
            (421, head("GET", "/health", host=NAME + ":8443")), (421, head("GET", "/health", host=base.HOST)), (421, head("GET", "/health", host="10.0.0.2")),
            (0, head("POST", status)), (0, head("POST", status, length=1048576)), (413, head("POST", status, length=1048577)),
            (413, head("GET", "/health", length=1)), (0, head("GET", "/health", length=0)),
            (411, head("POST", status, "Transfer-Encoding: chunked")), (411, head("POST", status, "Transfer-Encoding: x", length=5)),
            (400, head("POST", status, length="+5")), (400, head("POST", status, length="")), (400, head("POST", status, length="5, 5")),
            (400, head("POST", status, length="0x5")), (413, head("POST", status, length="9" * 4000)),
            (400, head("POST", status, "Content-Length: 5", length=5)),
        )
        for i, (want, raw) in enumerate(cases):
            with self.subTest(i=i, raw=raw[:90]):
                self.assertEqual(judge(raw)[0], want)
        for name in ("Authorization", "X-Fleet-Caller", "X-Fleet-Reader", "X-Fleet-Caller-User"):
            with self.subTest(twice=name):
                self.assertEqual(judge(head("GET", "/health", f"{name}: a"))[0], 0)
                self.assertEqual(judge(head("GET", "/health", f"{name}: a", f"{name.lower()}: a"))[0], 400)

    def test_the_first_broken_rule_gives_the_status(self):
        """One request that breaks all twelve rules, repaired from the top, one rule at a time."""
        steps = [(414, "Q", "q" * 5000), (431, "BIG", "X: " + "v" * 5000), (400, "BAD", "no colon"), (403, "WEB", "Origin: x"),
                 (400, "TWICE", "Authorization: a\r\nAuthorization: b"), (421, "HOST", "other"), (404, "PATH", "/none"), (405, "METHOD", "PUT"),
                 (403, "CALLER", "X-Fleet-Caller: owner"), (411, "CODING", "Transfer-Encoding: chunked"), (400, "LENGTH", "x"), (413, "LENGTH2", "1048577")]
        good = {"Q": "", "BIG": "A: 1", "BAD": "B: 1", "WEB": "C: 1", "TWICE": "Authorization: a", "HOST": NAME,
                "PATH": "/code/fleet/git-upload-pack", "METHOD": "POST", "CALLER": CALLER, "CODING": "D: 1"}
        now = {key: bad for _, key, bad in steps}
        for status, key, _ in steps:
            length = now.get("LENGTH", now.get("LENGTH2", "5"))
            raw = "{METHOD} {PATH}?{Q} HTTP/1.1\r\n{BIG}\r\n{BAD}\r\n{WEB}\r\n{TWICE}\r\nHost: {HOST}\r\n{CALLER}\r\n{CODING}\r\n"
            raw = (raw.format(**{**good, **now}) + f"Content-Length: {length}\r\n\r\n").encode("ascii")
            with self.subTest(rule=key):
                self.assertEqual(judge(raw)[0], status)
            del now[key]
        self.refused(self.call(raw.replace(b"1048577", b"0").replace(b"POST", b"PUT")), 405)

    def test_each_rows_largest_body(self):
        for route in cloud_gate.SERVERS_ROUTES:
            for method in route.methods:
                with self.subTest(row=route.id, method=method):
                    self.assertEqual(judge(head(method, sample(route), CALLER, length=route.body))[0], 0)
                    self.assertEqual(judge(head(method, sample(route), CALLER, length=route.body + 1))[0], 413)

    def test_a_refusal_reaches_a_caller_that_is_still_sending(self):
        self.refused(self.call(head("POST", "/helper/status/ada", length=1048577) + b"x" * 600000), 413)
        self.refused(self.call(head("POST", "/join", length=600000) + b"x" * 600000), 404)
        self.assertEqual(self.hub.calls, [])


class Bodies(GateCase):
    options = dict(head_time=0.8, body_silence=1.0, hub_takes=0.6, check_every=0.1)

    def test_a_body_goes_on_as_it_comes_and_only_as_far_as_its_length(self):
        with self.connect() as conn:
            conn.sendall(head("POST", "/helper/status/ada", length=6) + b"abc")
            self.wait_for(lambda: self.hub.calls and self.hub.calls[0]["body"] == 3)
            conn.sendall(b"defGET /health HTTP/1.1\r\n\r\n")
            self.assertEqual(Reply().read(conn).status, 200)
        self.assertEqual((len(self.hub.calls), self.hub.calls[0]["body"]), (1, 6))
        self.assertEqual(self.hub.calls[0]["sha"].hexdigest(), hashlib.sha256(b"abcdef").hexdigest())

    def test_the_largest_body_never_lies_in_memory(self):
        size, piece = 50 * MIB, b"\x5a" * MIB
        whole = hashlib.sha256()
        with self.connect(timeout=60, port=self.start().port) as conn:
            tracemalloc.start()
            try:
                conn.sendall(head("POST", "/google/file/" + "T" * 43, length=size))
                for _ in range(50):
                    conn.sendall(piece)
                    whole.update(piece)
                reply = Reply().read(conn)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertEqual((reply.status, self.hub.calls[0]["body"]), (200, size))
        self.assertEqual(self.hub.calls[0]["sha"].hexdigest(), whole.hexdigest())
        self.assertLess(peak, 4 * MIB)

    def test_a_slow_head_gets_408_and_a_silent_connection_gets_nothing(self):
        with self.connect() as conn:
            conn.sendall(b"GET /health HTTP/1.1\r\n")
            reply = Reply().read(conn)
        self.refused(reply, 408, "slow-request")
        self.assertLess(reply.seconds, 1.5)
        with self.connect() as conn:
            reply = Reply().read(conn)
        self.assertEqual(reply.raw, b"")
        self.assertNotEqual(reply.end, "open")
        self.wait_for(self.free)

    def test_a_look_at_the_certificate_gives_a_head_no_new_time(self):
        for name, piece in (("it stops", b""), ("it trickles", b"a")):
            with self.subTest(name=name):
                start = time.monotonic()
                with self.connect() as conn:
                    conn.sendall(b"GET /health HTTP/1.1\r\nX-A: ")
                    reply = self.after(conn, piece)
                self.refused(reply, 408, "slow-request")
                self.assertGreaterEqual(time.monotonic() - start, 0.8)
                self.assertLess(reply.seconds, 1.5)
        self.wait_for(self.free)

    def test_the_handshake_counts_in_the_time_of_the_head(self):
        with socket.create_connection(("127.0.0.1", self.gate.port), timeout=5) as raw:
            start = time.monotonic()
            self.assertEqual(raw.recv(1), b"")
            self.assertLess(time.monotonic() - start, 1.5)
        self.wait_for(self.free)

    def test_a_body_that_stops_or_trickles_gets_408(self):
        with self.connect() as conn:
            conn.sendall(head("POST", "/helper/status/ada", length=10) + b"abc")
            reply = Reply().read(conn)
        self.refused(reply, 408, "slow-request")
        self.assertTrue(0.8 < reply.seconds < 2.5, reply.seconds)
        self.gate.body_time = -1                        # with the one second for the first 16 KiB: 0 for a small body
        with self.connect() as conn:
            conn.sendall(head("POST", "/helper/status/ada", length=16384) + b"abc")
            reply = Reply().read(conn)
        self.refused(reply, 408, "slow-request")
        self.assertLess(reply.seconds, 0.4)
        self.wait_for(lambda: all(c["ended"] for c in self.hub.calls))

    def test_the_time_of_a_whole_body_grows_with_its_length(self):
        self.gate.body_time = 0
        start = time.monotonic()
        with self.connect() as conn:
            conn.sendall(head("POST", "/helper/status/ada", length=16385))
            with contextlib.suppress(OSError):
                while time.monotonic() - start < 4:
                    conn.sendall(b"x")
                    time.sleep(0.1)
                    conn.settimeout(0.01)
                    with contextlib.suppress(socket.timeout):
                        if conn.recv(1):
                            break
                    conn.settimeout(5)
        self.assertTrue(1.8 < time.monotonic() - start < 3.2, time.monotonic() - start)

    def test_a_hub_that_takes_nothing_is_away_and_that_is_no_fault_of_the_caller(self):
        stop = threading.Event()
        self.addCleanup(stop.set)
        self.hub.answer = lambda conn, call: stop.wait(5)
        start = time.monotonic()
        reply = self.call(head("POST", "/hook/permission/ada/T-7", length=8 * MIB) + b"x" * (900 * 1024))
        self.refused(reply, 502, "hub-away")
        self.assertLess(time.monotonic() - start, 4)    # the hub of this test closes after 5 seconds: that is no proof

    def test_a_refusal_reads_what_is_still_on_its_way(self):
        """A close with unread bytes is a reset, which can take the answer from a caller that still sends. Over a pair of
        sockets, because a relay on this machine's loopback can hide a reset."""
        ours, its = socket.socketpair()
        self.addCleanup(its.close)
        self.addCleanup(ours.close)
        ours.settimeout(8)
        self.assertTrue(self.gate.places.take("127.0.0.1"))
        one = threading.Thread(target=self.gate.one, args=(its, "127.0.0.1", self.gate.places), daemon=True)
        one.start()
        key, crt, _ = M.cert["one"]
        with base._client_ctx(M.hub_ca[1], crt, key).wrap_socket(ours, server_hostname=NAME, suppress_ragged_eofs=False) as conn:
            conn.sendall(head("POST", "/helper/status/ada", length=1048577) + b"x" * 100_000)
            self.refused(Reply().read(conn), 413)
            one.join(5)
            self.assertEqual((one.is_alive(), conn.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)), (False, 0))

    def test_the_hubs_early_no_reaches_the_caller(self):
        def early(conn, call):
            conn.sendall(b"HTTP/1.1 409 Conflict\r\nContent-Length: 5\r\n\r\nearly")

        self.hub.answer = early
        reply = self.call(head("POST", "/hook/permission/ada/T-7", length=900 * 1024) + b"x" * (900 * 1024))
        self.assertEqual((reply.status, reply.body, reply.mark), (409, b"early", None))


class Answers(GateCase):
    options = dict(check_every=0.1)

    def said(self, raw, wait=0.0):
        """The caller's reply to a hub that says exactly this and closes."""
        def answer(conn, call):
            Hub.read_body(conn, call)
            for piece in raw if isinstance(raw, list) else [raw]:
                conn.sendall(piece)
                time.sleep(wait)

        self.hub.answer = answer
        return self.call(head("GET", "/health"))

    def test_an_answer_comes_unchanged_but_for_the_hubs_own_marks(self):
        chunked = b"4\r\nab\r\n\r\n0\r\nT: 1\r\n\r\n"
        for name, top, body in (
                ("length", b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\nX-A: 1\r\nX-A: 2", b"abcd"),
                ("chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", chunked),
                ("until the end", b"HTTP/1.0 200 OK\r\nContent-Type: text/event-stream", b"data: x\n\n" * 3),
                ("no body", b"HTTP/1.1 204 No Content", b""), ("none", b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9", b""),
                ("the hub's 403", b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2", b"no")):
            marks = b"\r\nX-Cloud-Anything: 1\r\nx-cloud-gate-answer: busy\r\nKeep-Alive: 5\r\nConnection: keep-alive\r\n\r\n"
            raw = top + marks + body
            for pieces in ([raw], [raw[i:i + 1] for i in range(len(raw))]):
                with self.subTest(name=name, pieces=len(pieces)):
                    reply = self.said(pieces)
                    self.assertEqual((reply.raw, reply.end), (top + b"\r\nConnection: close\r\n\r\n" + body, "clean"))

    def test_an_answer_that_the_hub_did_not_finish_never_looks_whole(self):
        for name, raw in (("length", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"),
                          ("chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"),
                          ("chunk cut", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab"),
                          ("bad chunk", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nzz\r\n")):
            with self.subTest(name=name):
                reply = self.said([raw[:-1], raw[-1:]], wait=0.05)
                self.assertEqual(reply.status, 200)
                self.was_cut(reply)

    def test_the_hubs_word_on_a_certificate_becomes_the_gates_answer(self):
        for word in ("invalid", "unknown", "revoked", "expired", "removed"):
            with self.subTest(word=word):
                reply = self.said(f"HTTP/1.1 403 Forbidden\r\nX-Cloud-Cert-Refused: {word}\r\nContent-Length: 6\r\n\r\nsecret".encode())
                self.refused(reply, 403, "cert-" + word)
                self.assertNotIn(b"secret", reply.raw)

    def test_a_hub_that_answers_badly_is_away(self):
        for raw in (b"", b"HTTP/1.1 200 OK\r\n", b"nonsense\r\n\r\n", b"HTTP/1.1 100 Continue\r\n\r\n", b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", b"HTTP/1.1 200 OK\r\nA: 1\nB: 2\r\n\r\n",
                    b"HTTP/1.1 200 OK\r\nA: " + b"v" * 70000,
                    b"HTTP/1.1 403 Forbidden\r\nX-Cloud-Cert-Refused: other\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-Cloud-Cert-Refused: revoked\r\n\r\n",
                    b"HTTP/1.1 403 No\r\nX-Cloud-Cert-Refused: revoked\r\nX-Cloud-Cert-Refused: revoked\r\n\r\n"):
            with self.subTest(raw=raw[:80]):
                self.refused(self.said(raw), 502, "hub-away")

    def test_a_hub_that_is_silent_too_long_is_away_and_later_that_is_a_cut(self):
        route = next(r for r in cloud_gate.SERVERS_ROUTES if r.id == "health")
        with mock.patch.object(route, "hub_silence", 0.6):
            self.hub.answer = lambda conn, call: time.sleep(1.5)
            self.refused(self.call(head("GET", "/health")), 502, "hub-away")
            reply = self.said([b"HTTP/1.1 200 OK\r\n\r\nabc", b"d"], wait=1.0)
            self.assertEqual(reply.body, b"abc")
            self.was_cut(reply)
            reply = self.said([b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"] + [b"x"] * 6, wait=0.15)
            self.assertEqual((reply.body, reply.end), (b"x" * 6, "clean"))

    def test_a_reader_that_takes_nothing_is_cut(self):
        route = next(r for r in cloud_gate.SERVERS_ROUTES if r.id == "health")

        def endless(conn, call):
            with contextlib.suppress(OSError):
                while True:
                    conn.sendall(b"x" * 65536)

        self.hub.answer = lambda conn, call: (conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n"), endless(conn, call))
        with mock.patch.object(route, "reader_silence", 0.4), self.connect() as conn:
            conn.sendall(head("GET", "/health"))
            self.wait_for(lambda: any("cut=reader-gone" in line for line in self.logs), 6.0)
            self.was_cut(Reply().read(conn))
        self.wait_for(self.free)

    def test_a_server_that_leaves_gives_its_place_back_and_ends_the_call_at_the_hub(self):
        """A forwarder that starts again leaves its long waits behind: they may not hold its places until the hub answers."""
        for name, first in (("before the answer", b""), ("in the answer", b"HTTP/1.1 200 OK\r\n\r\nabc")):
            with self.subTest(name=name):
                ended = threading.Event()

                def answer(conn, call):
                    conn.sendall(first)
                    if conn.recv(1) == b"":
                        ended.set()

                self.hub.answer = answer
                with self.connect() as conn:
                    conn.sendall(head("GET", "/events/ada"))
                    self.wait_for(lambda: self.hub.calls)
                    if first:
                        Reply().read(conn, until=b"abc")
                self.assertTrue(ended.wait(2.0))
                self.wait_for(self.free)
                self.hub.calls.clear()

    def test_no_hub_is_away(self):
        self.hub.close()
        Path(self.socket_path).unlink()
        self.refused(self.call(head("GET", "/health")), 502, "hub-away")

    def test_the_log_names_the_row_and_nothing_of_the_request(self):
        for row, method, path in (("attachment-get", "GET", "/attachment/file/" + "S" * 43), ("google-get", "GET", "/google/file/" + "S" * 43),
                                  ("sealed-open", "GET", "/sealed/SSSS?agent=SSSS")):
            with self.subTest(row=row):
                self.logs.clear()
                self.assertEqual(self.call(head(method, path, "Authorization: SSSS")).status, 200)
                self.wait_for(lambda: self.logs)
                self.assertRegex(self.logs[0], rf"^200 {method} {row} server=worker-1 \d+\.\ds$")
                self.assertNotIn("SSSS", " ".join(self.logs))
        self.logs.clear()
        self.call(head("GET", "/SSSS", "Cookie: SSSS"))
        self.wait_for(lambda: self.logs)
        self.assertRegex(self.logs[0], r"^404 - - server=worker-1 \d+\.\ds gate=refused$")


class Revocation(GateCase):
    def stream(self, conn, call):
        with contextlib.suppress(OSError):
            conn.sendall(b"HTTP/1.1 200 OK\r\n\r\nfirst")
            self.release.wait(6)
            conn.sendall(b"after")

    def setUp(self):
        super().setUp()
        self.release = threading.Event()
        self.addCleanup(self.release.set)

    def open_answer(self, then, cert="one"):
        """Open an answer that does not end, do `then`, and give what the caller sees after it."""
        self.hub.answer = self.stream
        with self.connect(cert) as conn:
            conn.sendall(head("GET", "/events/ada"))
            self.assertEqual(Reply().read(conn, until=b"first").status, 200)
            then()
            return Reply().read(conn)

    def broken(self):
        self.revoked.write_text(M.cert["one"][2] + "\n", encoding="ascii")

    def test_the_next_request_of_a_revoked_server_gets_its_mark_and_the_others_go_on(self):
        base._write_revoked(self.revoked, [M.cert["one"][2]])
        self.refused(self.call(head("GET", "/health")), 403, "cert-revoked")
        self.refused(self.call(head("GET", "/none")), 403, "cert-revoked")
        self.assertEqual(self.hub.calls, [])
        self.assertEqual(self.call(head("GET", "/health"), "two").status, 200)

    def test_an_open_answer_is_cut_within_two_seconds(self):
        """With the real times of the gate."""
        for name, then, word in (("revoked", lambda: base._write_revoked(self.revoked, [M.cert["one"][2]]), "cert-revoked"),
                                 ("the list is cut short", self.broken, "revocation-unavailable"),
                                 ("the list is gone", self.revoked.unlink, "revocation-unavailable")):
            with self.subTest(name=name):
                base._write_revoked(self.revoked, [])
                reply = self.open_answer(then)
                self.assertEqual(reply.raw, b"")
                self.was_cut(reply)
                self.assertLess(reply.seconds, 2.0)
                self.wait_for(lambda: any(f"cut={word}" in line for line in self.logs))

    def test_an_open_answer_of_another_server_is_not_cut(self):
        reply = self.open_answer(lambda: (base._write_revoked(self.revoked, [M.cert["one"][2]]), time.sleep(1.5), self.release.set()), "two")
        self.assertEqual((reply.raw, reply.end), (b"after", "clean"))

    def test_a_list_that_cannot_be_read_stops_every_request(self):
        for name, then in (("cut short", self.broken), ("gone", self.revoked.unlink)):
            with self.subTest(name=name):
                base._write_revoked(self.revoked, [])
                then()
                reply = self.call(head("GET", "/health"), "two")
                self.refused(reply, 503, "revocation-unavailable")
                self.assertIn(("retry-after", "2"), reply.headers)
        self.assertEqual(self.hub.calls, [])

    def test_a_server_that_is_revoked_after_its_handshake_gets_no_request_through(self):
        with self.connect() as conn:
            self.wait_for(lambda: self.gate.servers.held)
            base._write_revoked(self.revoked, [M.cert["one"][2]])
            conn.sendall(head("GET", "/health"))
            self.refused(Reply().read(conn), 403, "cert-revoked")
        self.assertEqual(self.hub.calls, [])

    def test_a_server_that_is_revoked_while_it_sends_never_completes_a_write(self):
        with self.connect() as conn:
            conn.sendall(head("POST", "/helper/status/ada", length=6) + b"abc")
            self.wait_for(lambda: self.hub.calls and self.hub.calls[0]["body"] == 3)
            base._write_revoked(self.revoked, [M.cert["one"][2]])
            conn.sendall(b"def")
            self.refused(Reply().read(conn), 403, "cert-revoked")
        self.wait_for(lambda: self.hub.calls[0]["ended"])
        self.assertEqual(self.hub.calls[0]["body"], 3)

    def unfinished(self, sent, piece, then):
        """Send a part of a head, do `then` while the gate waits for the rest, and give what the caller sees after it."""
        with self.connect() as conn:
            conn.sendall(sent)
            self.wait_for(lambda: self.gate.servers.held)
            then()
            reply = self.after(conn, piece)
        self.wait_for(self.free)
        self.assertEqual(self.hub.calls, [])
        return reply

    def test_a_head_that_is_not_whole_is_refused_within_two_seconds(self):
        """With the real times of the gate: a head has 20 seconds, and the certificate is looked at every second."""
        def revoke():
            base._write_revoked(self.revoked, [M.cert["one"][2]])

        whole = head("GET", "/health")
        for name, sent, piece, then, status, word in (
                ("one byte", whole[:1], b"", revoke, 403, "cert-revoked"),
                ("one line", b"GET /health HTTP/1.1\r\n", b"", revoke, 403, "cert-revoked"),
                ("all but its last line", whole[:-2], b"", revoke, 403, "cert-revoked"),
                ("it trickles", b"GET /health HTTP/1.1\r\nX-A: ", b"a", revoke, 403, "cert-revoked"),
                ("the list is cut short", whole[:-2], b"", self.broken, 503, "revocation-unavailable"),
                ("the list is gone", whole[:-2], b"", self.revoked.unlink, 503, "revocation-unavailable")):
            with self.subTest(name=name):
                base._write_revoked(self.revoked, [])
                reply = self.unfinished(sent, piece, then)
                self.refused(reply, status, word)
                self.assertLess(reply.seconds, 2.0)

    def test_a_revoked_server_that_sends_nothing_is_closed_within_two_seconds(self):
        reply = self.unfinished(b"", b"", lambda: base._write_revoked(self.revoked, [M.cert["one"][2]]))
        self.assertEqual(reply.raw, b"")
        self.assertNotEqual(reply.end, "open")
        self.assertLess(reply.seconds, 2.0)

    def certificate_that_ends(self, seconds):
        """The certificate of each caller ends in so many seconds from now."""
        real, end = cloud_gate.peer_identity, time.time() + seconds

        def soon(conn):
            digest, name, _ = real(conn)
            return digest, name, end

        return mock.patch.object(cloud_gate, "peer_identity", soon)

    def test_the_end_of_the_certificate_ends_the_wait_for_its_head(self):
        with self.certificate_that_ends(1.0):
            reply = self.unfinished(b"GET /health HTTP/1.1\r\n", b"", lambda: None)
        self.refused(reply, 403, "cert-expired")
        self.assertLess(reply.seconds, 2.5)

    def test_the_end_of_the_certificate_ends_its_answers(self):
        with self.certificate_that_ends(1.0):
            reply = self.open_answer(lambda: None)
            self.assertEqual(reply.raw, b"")
            self.was_cut(reply)
            self.assertLess(reply.seconds, 2.5)
            self.refused(self.call(head("GET", "/health")), 403, "cert-expired")

    def test_a_connection_carries_one_request_and_no_ticket(self):
        with self.connect() as conn:
            conn.sendall(head("GET", "/health") + head("GET", "/health"))
            self.assertEqual(Reply().read(conn).status, 200)
            self.assertFalse(conn.session and conn.session.has_ticket)
        self.assertEqual(len(self.hub.calls), 1)


class FullPlaces(GateCase):
    options = dict(connections=4, each=2, head_time=3)

    def test_the_real_numbers(self):
        gate = self.start(connections=cloud_gate.SERVERS_CONNECTIONS, each=cloud_gate.SERVERS_EACH)
        self.assertEqual((gate.places.whole, gate.places.each, gate.servers.each, gate.busy.whole, gate.busy.each), (512, 128, 128, 16, 4))
        self.assertEqual((gate.head_time, gate.body_silence, gate.body_time, gate.hub_takes), (20, 25, 130, 15))

    def held(self, count, **options):
        """Hold places with connections that send nothing after their handshake."""
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for _ in range(count):
            stack.enter_context(self.connect(**options))
        return stack

    def test_a_server_that_holds_its_places_is_busy_and_another_one_is_not(self):
        stack = self.held(2)
        self.wait_for(lambda: self.gate.servers.held.get("worker-1") == 2)
        reply = self.call(head("GET", "/health"))
        self.refused(reply, 503, "busy")
        self.assertIn(("retry-after", "2"), reply.headers)
        if M.plain:                     # from another address the count by its name still holds, and another server gets in
            self.refused(self.call(head("GET", "/health"), source="127.0.0.2"), 503, "busy")
            self.assertEqual(self.call(head("GET", "/health"), "two", source="127.0.0.2").status, 200)
        stack.close()
        self.wait_for(self.free)
        self.assertEqual(self.call(head("GET", "/health")).status, 200)

    def test_places_have_an_end_in_all_and_for_each_key(self):
        places = cloud_gate.Places(3, 2)
        self.assertEqual([places.take(key) for key in "aaabb"], [True, True, False, True, False])
        places.give("a")
        self.assertEqual([places.take(key) for key in "bb"], [True, False])
        self.assertEqual(places.held, {"a": 1, "b": 2})

    def test_all_places_together_have_an_end(self):
        self.needs_other_addresses()
        self.held(2)
        self.held(2, cert="two", source="127.0.0.2")
        self.wait_for(lambda: sum(self.gate.places.held.values()) == 4)
        self.refused(self.call(head("GET", "/health"), source="127.0.0.3"), 503, "busy")

    def test_busy_never_hides_a_no_to_the_certificate(self):
        self.held(2)
        self.wait_for(lambda: self.gate.servers.held.get("worker-1") == 2)
        base._write_revoked(self.revoked, [M.cert["one"][2]])
        self.refused(self.call(head("GET", "/health")), 403, "cert-revoked")

    def test_the_places_to_say_busy_have_an_end_too(self):
        raws = [socket.create_connection(("127.0.0.1", self.gate.port), timeout=3) for _ in range(6)]
        try:
            self.wait_for(lambda: self.gate.busy.held.get("127.0.0.1") == 4)
            with socket.create_connection(("127.0.0.1", self.gate.port), timeout=3) as one:
                start = time.monotonic()
                self.assertEqual(one.recv(1), b"")
                self.assertLess(time.monotonic() - start, 1.0)
        finally:
            for raw in raws:
                raw.close()
        self.wait_for(self.free)

    def test_every_place_comes_back_after_each_kind_of_end(self):
        self.gate.log = mock.Mock(side_effect=RuntimeError)     # a log that fails must not cost a place either
        for raw in (head("GET", "/health"), head("GET", "/none"), b"", b"\x00" * 50):
            for cert in ("one", "mac", "cn-owner"):
                self.call(raw, cert, timeout=0.3)
        self.wait_for(self.free, 6.0)
        with mock.patch.object(cloud_gate, "ServersRequest", side_effect=RuntimeError("fault")):
            self.assertEqual(self.call(head("GET", "/health")).raw, b"")
        def no_close(conn, **_):
            conn.close()
            raise OSError("no close")

        with mock.patch.object(cloud_gate, "close_tls", no_close), \
                mock.patch.object(threading, "excepthook") as fault:
            self.assertEqual(self.call(head("GET", "/health")).status, 200)
            self.wait_for(lambda: fault.called)
        self.wait_for(self.free)
        with mock.patch.object(cloud_gate.threading, "Thread", side_effect=RuntimeError("no thread")):
            self.assertEqual(self.call(head("GET", "/health")).raw, b"")
        self.wait_for(self.free)


if __name__ == "__main__":
    unittest.main()
