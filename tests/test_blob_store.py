"""The hub's blob store and its git writes (R15 of the Architecture 100x plan, 1 December 2026): the owner's knowledge
files and the tasks' delivered files are sealed blobs of the hub's own store, read and written in pieces, and the
configuration ref is written with git's plumbing straight into the bare repository, with no temporary clone.
In-process hub, temporary git repositories and the hub's own routes on 127.0.0.1; no fleet or AI calls."""
import contextlib
import hashlib
import http.client
import io
import json
import os
import random
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

import atrest
import hub
from leftovers import scratch_home
from test_ui_api import OwnerAPI, SourceHandler

MIB = 1024 * 1024
VPS = "127.0.0.3"          # the machine of the agent vps (Deliveries)


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: OwnerAPI carries its own."""
    suite = unittest.TestSuite()
    for cls in (Store, Deliveries, Copies, KitWrites):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def repository(root, files):
    """origin.git (bare) with `main` and `config` from one seed commit, and the hub's checkout `kit` on `config`."""
    seed = root / "seed"
    for path, data in files.items():
        (seed / path).parent.mkdir(parents=True, exist_ok=True)
        (seed / path).write_bytes(data if isinstance(data, bytes) else data.encode())
    git("init", "-q", str(seed))
    git("add", "-A", cwd=seed)
    git("commit", "-q", "-m", "seed", cwd=seed)
    git("branch", hub.CONFIG_BRANCH, cwd=seed)
    git("clone", "-q", "--bare", str(seed), str(root / "origin.git"))
    git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(root / "origin.git"), str(root / "kit"))
    return root / "kit"


TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []}}}


class OldCipher:
    """The `cryptography` package's ChaCha20Poly1305 as its releases before 40 are (3.4.8 of Ubuntu 22.04, 38.0.4 of
    Debian 12): utils._check_bytes refuses a nonce, data or associated bytes of another type than bytes, a memoryview
    too. It seals and opens with this machine's package, or with atrest's own code where it has none."""
    FAST = atrest._fast()

    def __init__(self, key):
        self.key = key

    @staticmethod
    def checked(*parts):
        for part in parts:
            if type(part) is not bytes:
                raise TypeError("data must be bytes")

    def encrypt(self, nonce, data, aad):
        self.checked(nonce, data, aad)
        if self.FAST:
            return self.FAST[0](self.key).encrypt(nonce, data, aad)
        return atrest.encrypt(self.key, data, aad, nonce)[len(nonce):]

    def decrypt(self, nonce, data, aad):
        self.checked(nonce, data, aad)
        if self.FAST:
            return self.FAST[0](self.key).decrypt(nonce, data, aad)
        return atrest.decrypt(self.key, nonce + data, aad)


OLD_CIPHER = (OldCipher, OldCipher.FAST[1] if OldCipher.FAST else atrest.Unopened)     # atrest._FAST's form


class Blobs(OwnerAPI):
    """The fixture of Store and Deliveries: the store's files and its routes. It holds no test of its own."""

    def blob_files(self):
        root = Path(hub.blob_dir())
        return sorted(p for p in root.rglob("*") if p.is_file() and p.parent != root)

    def put(self, path, data, sha=None, method="PUT", length=None, source=None):
        """The owner's computer sends a blob (PUT /ui/blobs/<sha256>), or a helper from its machine `source` (PUT
        /helper/blobs/<agent>/<sha256>): (status, answer)."""
        sha = sha or hashlib.sha256(data).hexdigest()
        headers = {"Content-Type": "application/octet-stream", "X-Fleet-Client": "founderizer-swift/1/test",
                   "Content-Length": str(len(data) if length is None else length)}
        if source:
            headers["X-Test-Source"] = source       # the caller's address (test_ui_api.SourceHandler)
        body = data if isinstance(data, (io.IOBase,)) else io.BytesIO(data)
        req = urllib.request.Request(self.base + path.format(sha=sha), data=body, method=method, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=120) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def get(self, sha, db="test-generation"):
        """GET /ui/blobs/<sha256>: (status, bytes), read in pieces."""
        req = urllib.request.Request(f"{self.base}/ui/blobs/{sha}?db={db}",
                                     headers={"X-Fleet-Client": "founderizer-swift/1/test"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=120) as r:
                return r.status, b"".join(iter(lambda: r.read(MIB), b""))
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read()

    def name(self, sha, task=1, path="outputs/T-1/data.bin"):
        """A row names the blob, as a delivery's does, so that the owner's read gives it."""
        hub.q("INSERT INTO task_output_files(task, path, sha256, size, updated_at) VALUES(?,?,?,?,?)",
              (task, path, sha, hub.blob_size(sha), hub.now()))


class Store(Blobs):
    """The store itself: what lies on the disk, what a read and a write hold in memory, and the names it takes."""

    def test_a_blob_on_the_disk_holds_no_plain_byte_and_a_changed_or_cut_one_does_not_open(self):
        """The bug: a stored file in the clear on the hub's disk, or one that a change of its bytes reads as another
        text."""
        text = b"# Plan\n\nThe launch date is the 4th of May. " + os.urandom(64).hex().encode() * 40
        sha = hub.blob_put(text)
        files = self.blob_files()
        self.assertEqual([p.name for p in files], [sha])
        raw = files[0].read_bytes()
        for part in (text[:16], b"launch date", text[-32:]):
            self.assertNotIn(part, raw)
        self.assertEqual(hub.blob_bytes(sha), text)
        key = Path(hub.blob_dir(), hub.BLOB_KEY_FILE).read_text()     # the store's key is sealed too
        self.assertIn('"sealed"', key)
        self.assertNotIn(hub.blob_key().hex(), key)
        changed = bytearray(raw)
        changed[hub.BLOB_HEAD + 20] ^= 1
        files[0].write_bytes(bytes(changed))
        with self.assertRaises(hub.BlobFault) as fault:
            hub.blob_bytes(sha)
        self.assertEqual(fault.exception.status, 500)
        files[0].write_bytes(raw[:-1])
        with self.assertRaises(hub.BlobFault):
            hub.blob_bytes(sha)

    def test_a_piece_of_one_blob_does_not_open_in_another(self):
        """The pieces are bound to their blob, their place and the last mark: a piece moved or a last piece cut off
        fails, never reads as a shorter or another file."""
        one, two = os.urandom(2 * hub.BLOB_PIECE + 10), os.urandom(2 * hub.BLOB_PIECE + 10)
        a, b = hub.blob_put(one), hub.blob_put(two)
        pa, pb = Path(hub.blob_path(a)), Path(hub.blob_path(b))
        sealed = atrest.NONCE_BYTES + hub.BLOB_PIECE + atrest.TAG_BYTES
        ra, rb = pa.read_bytes(), pb.read_bytes()
        pa.write_bytes(ra[:hub.BLOB_HEAD] + rb[hub.BLOB_HEAD:hub.BLOB_HEAD + sealed] + ra[hub.BLOB_HEAD + sealed:])
        with self.assertRaises(hub.BlobFault):
            hub.blob_bytes(a)
        swapped = ra[:hub.BLOB_HEAD] + ra[hub.BLOB_HEAD + sealed:hub.BLOB_HEAD + 2 * sealed] + \
            ra[hub.BLOB_HEAD:hub.BLOB_HEAD + sealed] + ra[hub.BLOB_HEAD + 2 * sealed:]
        pa.write_bytes(swapped)
        with self.assertRaises(hub.BlobFault):
            hub.blob_bytes(a)
        pa.write_bytes(ra)
        self.assertEqual(hub.blob_bytes(a), one)

    def test_the_fast_cipher_and_the_rfc_code_give_and_open_the_same_bytes(self):
        """atrest.seal takes the `cryptography` package or OpenSSL's libcrypto where the machine has one: its bytes must
        be encrypt's, or a hub that gains or loses one of them can no longer open its own store. test_atrest holds each
        of these ways by itself."""
        key, nonce, aad = atrest.new_key(), os.urandom(12), b"founderizer blob\x01\x00" + os.urandom(32)
        plain = os.urandom(3000)
        self.assertEqual(atrest.seal(key, plain, aad, nonce), atrest.encrypt(key, plain, aad, nonce))
        self.assertEqual(atrest.unseal(key, atrest.encrypt(key, plain, aad), aad), plain)
        self.assertEqual(atrest.decrypt(key, atrest.seal(key, plain, aad), aad), plain)
        with self.assertRaises(atrest.Unopened):
            atrest.unseal(key, atrest.seal(key, plain, aad), aad + b"x")
        # the package before 40 takes bytes alone: the round 2 unseal gave it memoryviews, and no stored file opened
        with patch.object(atrest, "_FAST", [OLD_CIPHER]):
            sealed = atrest.seal(key, plain, aad)
            for given in (sealed, bytearray(sealed), memoryview(sealed)):
                self.assertEqual(atrest.unseal(key, given, aad), plain)

    def test_a_name_that_is_no_sha256_never_becomes_a_path(self):
        """The bug: a blob's name in a route that leaves the store's folder (path traversal)."""
        for name in ("../../../etc/passwd", "A" * 64, "0" * 63, "0" * 65, "..%2F" * 10, "0" * 62 + "/x"):
            with self.assertRaises(hub.BlobFault) as fault:
                hub.blob_path(name)
            self.assertEqual(fault.exception.status, 400, name)
        for path in ("/ui/blobs/..%2F..%2Fetc%2Fpasswd", "/ui/blobs/" + "A" * 64, "/ui/blobs/" + "0" * 63):
            self.assertIn(self.get(path[len("/ui/blobs/"):])[0], (400, 404), path)
        code, data = self.put("/ui/blobs/" + "../x", b"abc", method="PUT")
        self.assertIn(code, (400, 404), data)
        self.assertEqual(self.blob_files(), [])

    def test_a_24_mib_file_goes_in_and_out_in_pieces_under_8_mib_of_memory(self):
        """The bug: a delivery of 24 MiB that the hub held whole, base64 and JSON around it (34 MiB), in memory."""
        data = os.urandom(24 * MIB)
        sha = hashlib.sha256(data).hexdigest()
        folder = Path(tempfile.mkdtemp(dir=self.tmp.name))
        (folder / "big.bin").write_bytes(data)
        tracemalloc.start()
        try:
            with open(folder / "big.bin", "rb") as body:
                code, answer = self.put("/ui/blobs/{sha}", body, sha=sha, length=len(data))
            self.assertEqual((code, answer), (200, {"sha256": sha, "bytes": len(data), "stored": True}))
            _, peak_in = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            self.name(sha)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            digest, size = hashlib.sha256(), 0
            with opener.open(f"{self.base}/ui/blobs/{sha}?db=test-generation", timeout=120) as r:
                self.assertEqual(int(r.headers["Content-Length"]), len(data))
                for piece in iter(lambda: r.read(MIB), b""):
                    digest.update(piece)
                    size += len(piece)
            _, peak_out = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual((size, digest.hexdigest()), (len(data), sha))
        self.assertLess(peak_in, 8 * MIB)
        self.assertLess(peak_out, 8 * MIB)

    def test_an_upload_that_is_not_its_name_or_is_cut_keeps_nothing(self):
        data = b"x" * 1000
        code, answer = self.put("/ui/blobs/{sha}", data, sha="0" * 64)
        self.assertEqual(code, 400, answer)
        code, _ = self.put("/ui/blobs/{sha}", b"", length=hub.BLOB_MAX + 1)
        self.assertEqual(code, 413)
        self.assertEqual(self.blob_files(), [])
        self.assertEqual([p for p in Path(hub.blob_dir()).rglob(".part-*")], [])

    def test_a_blobs_body_takes_a_place_of_the_uploads_and_comes_whole_in_its_time(self):
        """R11 on R15's route: a blob's bytes are a file's body. The bug: they took no place of the uploads
        (HubServer.upload_slots) and only a silence of COPY_IDLE ended them, so clients that sent blobs a byte now and
        then held every place of the hub, busy, for as long as they went on. Now a blob that finds each place taken gets
        the full hub's 503 at once, and one that does not come whole in its time (BODY_MOST) ends: neither keeps a
        byte, and its place comes back."""
        self.server.shutdown()          # the hub's own server, with its places of the uploads
        self.server.server_close()
        self.thread.join()
        self.server = hub.HubServer(("127.0.0.1", 0), SourceHandler)
        self.server.socket.settimeout(1)      # as in OwnerAPI.setUp
        self.server.busy, self.server.idle = 0, threading.Condition()
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        places, most, data = self.server.upload_slots, self.server.upload_limit, b"notes " * 1000

        def put(body):
            raw = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=10)
            raw.sendall(f"PUT /ui/blobs/{hashlib.sha256(data).hexdigest()} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{self.server.server_port}\r\nX-Fleet-Client: founderizer-swift/1/test\r\n"
                        f"Content-Length: {len(data)}\r\n\r\n".encode() + body)
            return raw
        for _ in range(most):
            places.acquire()            # each place of the uploads is taken
        try:
            with put(data) as raw:
                answer = http.client.HTTPResponse(raw)
                answer.begin()
                self.assertEqual((answer.status, json.loads(answer.read())), (503, hub.BUSY_SAID))
        finally:
            for _ in range(most):
                places.release()
        with patch.object(hub, "BODY_MOST", 1), put(data[:10]) as raw:
            deadline = time.monotonic() + 10
            while places._value == most and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(places._value, most - 1)       # it holds a place while it comes
            try:
                self.assertEqual(raw.recv(65536), b"")          # it ended in its time, with no answer
            except ConnectionResetError:
                pass
        deadline = time.monotonic() + 10
        while places._value != most and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual((places._value, self.blob_files()), (most, []))

    def test_the_owner_reads_only_a_blob_that_a_row_names_and_a_stranger_reads_none(self):
        """GET /ui/blobs: the owner's computer, with the generation; never a blob that only a helper sent and no row
        names yet, and no other address."""
        sha = hub.blob_put(b"report")
        self.assertEqual(self.get(sha)[0], 404)
        self.name(sha)
        self.assertEqual(self.get(sha), (200, b"report"))
        self.assertEqual(self.get(sha, db="old")[0], 409)
        self.assertEqual(self.request(f"/ui/blobs/{sha}?db=test-generation", source="127.0.0.9")[0], 403)

    def test_two_writes_of_the_same_bytes_at_once_leave_one_whole_blob(self):
        data = os.urandom(3 * hub.BLOB_PIECE)
        sha, done = hashlib.sha256(data).hexdigest(), []

        def write():
            stream = io.BytesIO(data)
            done.append(hub.blob_put_stream(stream.read, len(data), sha))
        threads = [threading.Thread(target=write) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(done, [sha] * 4)
        self.assertEqual(hub.blob_bytes(sha), data)
        self.assertEqual([p.name for p in self.blob_files()], [sha])

    def test_the_sweep_takes_a_blob_that_no_row_names_after_its_hour_only(self):
        named, loose = hub.blob_put(b"named"), hub.blob_put(b"loose")
        self.name(named)
        hub.blob_sweep(hub.now())                   # both are new: nothing goes
        self.assertEqual(len(self.blob_files()), 2)
        old = time.time() - hub.BLOB_SWEEP_AFTER - 60
        for p in self.blob_files():
            os.utime(p, (old, old))
        hub.kv_set("blob_sweep_at", 0)
        with hub.blob_pinned([loose]):              # a copy reads it: it stays
            hub.blob_sweep(hub.now())
        self.assertEqual(len(self.blob_files()), 2)
        hub.kv_set("blob_sweep_at", 0)
        hub.blob_sweep(hub.now())
        self.assertEqual([p.name for p in self.blob_files()], [named])

    def test_the_stores_key_moves_with_the_hubs_sealed_files(self):
        """The bug: the hub's own key file goes when the central vault takes the key (google_key_drop), and a store key
        sealed with it, which the move did not take, leaves every blob with no key."""
        hub.blob_put(b"x")
        found, reason = hub.sealed_hub_files()
        self.assertIsNone(reason)
        self.assertIn(hub.BLOB_KEY_NAME, [name for _, name, _ in found])
        key = hub.blob_key()
        vault = atrest.new_key()
        target = ("vault", atrest.key_id(vault))
        with patch.dict(hub.GOOGLE_OPENED, {"vault": vault, "key": None}):
            self.assertIsNone(hub.sealed_hub_files_moved(target))
            envelope = json.loads(Path(hub.blob_dir(), hub.BLOB_KEY_FILE).read_text())
            self.assertEqual((envelope["key"], envelope["key_id"]), target)
            hub.BLOB_KEY.update(key=None, dir=None)
            self.assertEqual(hub.blob_key(), key)

    def sealed_by_a_vault(self):
        """The store's key sealed by the central vault's key, as a hub reads it first after its start: it holds
        neither. Returns (the store's key, the vault's key)."""
        key, vault = hub.blob_key(), atrest.new_key()
        with patch.dict(hub.GOOGLE_OPENED, {"vault": vault, "key": None}):
            self.assertIsNone(hub.sealed_hub_files_moved(("vault", atrest.key_id(vault))))
        hub.BLOB_KEY.update(key=None, dir=None)
        status = {"central": True, "hub_keys": True, "hub_key_ids": {"google": atrest.key_id(vault)}}
        for p in (patch.dict(hub.GOOGLE_OPENED, {"vault": None, "key": None, "before": {}}),
                  patch.dict(hub.CENTRAL, {"status": status, "read_at": hub.now(), "error": None})):
            p.start()
            self.addCleanup(p.stop)
        return key, vault

    def test_the_first_read_of_the_stores_key_never_waits_for_a_write_that_waits_for_it(self):
        """The bug (B-666): the first read after a start asked the central vault while it held BLOB_KEY_LOCK, and the
        vault's key is kept under LOCK. A write that held LOCK and stored a blob waited for BLOB_KEY_LOCK at that
        moment: each waited for the other, and every call of the hub waited for LOCK."""
        key, vault = self.sealed_by_a_vault()
        asked, writing, got = threading.Event(), threading.Event(), {}

        def vault_answers(op, fields=None):
            self.assertEqual((op, fields), ("hub_key", {"name": "google"}))
            asked.set()
            writing.wait(10)                    # the answer comes while the write holds LOCK
            return {"ok": True, "key": vault.hex()}

        def reads():
            with contextlib.suppress(RuntimeError):         # the cleanup below may have released its lock
                got["read"] = hub.blob_key()

        def writes():
            asked.wait(10)
            with hub.LOCK:
                writing.set()
                time.sleep(0.2)                 # the reader has the vault's answer now, and waits for LOCK
                try:
                    got["write"] = hub.blob_key()
                except hub.BlobFault as e:      # LOCK never asks the vault: refused until the hub holds its key
                    got["write"] = e.status
        threads = [threading.Thread(target=run, daemon=True) for run in (reads, writes)]
        with patch.object(hub, "central_call", side_effect=vault_answers):
            for one in threads:
                one.start()
            for one in threads:
                one.join(10)
            stuck = [one for one in threads if one.is_alive()]
            if stuck:                           # end the wait, so that the other tests run
                hub.BLOB_KEY_LOCK.release()
                for one in threads:
                    one.join(10)
        self.assertEqual(stuck, [])
        self.assertEqual(got, {"read": key, "write": 503})
        with hub.LOCK:
            self.assertEqual(hub.blob_key(), key)

    def test_the_stores_key_that_moves_while_it_is_read_still_opens(self):
        """A read that found the file before the move to the vault's key, and its key file gone after it, reads the
        file once more. It asks the vault for nothing while it holds BLOB_KEY_LOCK."""
        old = Path(hub.blob_dir(), hub.BLOB_KEY_FILE)
        hub.blob_key()
        before = old.read_bytes()
        key, vault = self.sealed_by_a_vault()
        os.remove(hub.google_key_path())
        real, reads = hub.owner_file_bytes, []

        def file_bytes(path):
            reads.append(path)
            return (before, None) if len(reads) == 1 else real(path)

        def vault_answers(_op, _fields=None):
            self.assertFalse(hub.BLOB_KEY_LOCK.locked())
            return {"ok": True, "key": vault.hex()}
        with patch.object(hub, "owner_file_bytes", side_effect=file_bytes), \
                patch.object(hub, "central_call", side_effect=vault_answers):
            self.assertEqual(hub.blob_key(), key)
        self.assertEqual(reads, [str(old)] * 2)


class Deliveries(Blobs):
    """A task's delivery the way that a helper of R15 sends it: each file's bytes to PUT /helper/blobs/vps/<sha256>,
    from vps's machine, then the folder's list by SHA-256 to POST /helper/outputs/vps."""

    def setUp(self):
        super().setUp()
        hub.TEAM["addresses"]["vps"] = VPS
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        self.task = hub.ins("INSERT INTO tasks(title,owner,requester,state,created,attempt) VALUES('Report','vps',"
                            "'manager','working',?,1)", (hub.now(),))
        self.ref = f"T-{self.task}"
        self.addCleanup(hub.BLOB_HELD.pop, "vps", None)
        self.addCleanup(hub.BLOB_SENT.pop, "vps", None)

    def send(self, data):
        """vps's helper sends one file's bytes: (status, answer)."""
        return self.put("/helper/blobs/vps/{sha}", data, source=VPS)

    def waiting(self):
        """A delivery of the task that waits for its files (deliver_outputs): its token."""
        token = secrets.token_urlsafe(16)
        hub.OUTPUTS[token] = {"agent": "vps", "task": self.task, "answer": None, "gave_up": False, "late": False}
        self.addCleanup(hub.OUTPUTS.pop, token, None)
        return token

    @patch.object(atrest, "_FAST", [OLD_CIPHER])
    def test_a_delivery_of_three_files_of_8_mib_holds_less_than_8_mib_of_the_hubs_memory(self):
        self.three_files_of_8_mib()

    @unittest.skipUnless(sys.platform.startswith("linux"), "atrest looks for libcrypto on Linux alone")
    def test_the_same_delivery_holds_no_more_with_openssls_libcrypto(self):
        """What a hub that our installer set up seals with: it has no `cryptography` package."""
        with patch.object(atrest, "_FAST", [atrest._libcrypto()]):
            self.three_files_of_8_mib()

    def three_files_of_8_mib(self):
        """R15's acceptance: a delivery of 24 MiB (3 files of 8 MiB, the most) through the helper's real path, the
        bytes of each (PUT /helper/blobs) and then the list (POST /helper/outputs). The bug (the R15 validator's
        finding 3): the check of the list read each blob back whole and kept all of them, and their texts, until the
        delivery took them, 24 MiB and more. A file whose middle holds a registered login is left out and named as
        before, and the other two are kept by their SHA-256. With the `cryptography` package of Ubuntu 22.04 and
        Debian 12 (OldCipher): the round 2 store gave it memoryviews, and no stored file opened there (the R15
        validator's round 2, finding 1)."""
        salt, value = "salt", "Synthetic-Secret-Value-123"
        hub.ins("INSERT INTO secrets(label,salt,hash,len) VALUES(?,?,?,?)",
                ("Synthetic label", salt, hashlib.sha256((salt + value).encode()).hexdigest(), len(value)))
        rng = random.Random(15)

        def text(login=""):             # 8 MiB of UTF-8 words with letters outside ASCII, the login in its middle
            words = ["report", "caf\u00e9", "\u5bc6\u7801", "line\n", "2026", "\u00fcber", "data,"]
            half = " ".join(rng.choice(words) for _ in range(700000)).encode()[:4 * MIB - 100]
            half = half.decode("utf-8", "ignore").encode()
            body = half + f" {login} ".encode() + half
            return body + b" " * (8 * MIB - len(body))
        folder = Path(tempfile.mkdtemp(dir=self.tmp.name))
        names = {"shot.bin": rng.randbytes(8 * MIB), "notes.txt": text(), "keys.txt": text(value)}
        files = []
        for name, data in names.items():
            (folder / name).write_bytes(data)
            files.append((f"outputs/{self.ref}/{name}", folder / name, hashlib.sha256(data).hexdigest()))
        self.assertEqual(sum(len(data) for data in names.values()), hub.OUTPUTS_TOTAL_MAX)
        del names, data
        token = self.waiting()
        tracemalloc.start()
        try:
            for path, full, sha in files:
                with open(full, "rb") as body:
                    self.assertEqual(self.put("/helper/blobs/vps/{sha}", body, sha=sha, length=8 * MIB, source=VPS),
                                     (200, {"sha256": sha, "bytes": 8 * MIB, "stored": True}))
            _, peak_in = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            answer = self.request("/helper/outputs/vps", {"outputs": token, "task": self.ref, "files": [
                {"path": path, "sha256": sha} for path, _, sha in files]}, source=VPS)
            _, peak_check = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(answer, (200, {"taken": True}))
        got = hub.OUTPUTS[token]["answer"]
        self.assertEqual(got["files"], {path: {"sha256": sha, "size": 8 * MIB} for path, _, sha in files[:2]})
        self.assertEqual(got["skipped"], [{"path": files[2][0], "why": "it holds a registered secret"}])
        self.assertLess(peak_in, 8 * MIB)
        self.assertLess(peak_check, 8 * MIB)
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (self.task,))
        hub.commit_outputs("vps", t, got["files"])          # the delivery keeps them by their SHA-256 alone
        self.assertEqual(hub.outputs_rows(self.task), {path: (sha, 8 * MIB) for path, _, sha in files[:2]})
        for path, full, sha in files[:2]:
            digest = hashlib.sha256()
            for piece in hub.blob_pieces(sha):
                digest.update(piece)
            self.assertEqual(digest.hexdigest(), sha)

    def test_a_send_keeps_no_row_of_a_blob_that_left_the_store_and_a_new_time_for_one_that_is_there(self):
        """A send names its files by SHA-256 (commit_outputs), and the sweep takes a blob that no row names an hour
        after its write. The bug (the R15 second reader's L2): a row named a blob that the sweep had removed before the
        row came, so read_output failed on that file for ever. A blob that is gone refuses the keep (503: the helper
        sends it again), and one that is there gets a new time before its row comes."""
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (self.task,))
        kept, gone = b"# Report\n", b"# Gone\n"
        old = time.time() - hub.BLOB_SWEEP_AFTER - 60
        for data in (kept, gone):
            os.utime(hub.blob_path(hub.blob_put(data)), (old, old))
        os.remove(hub.blob_path(hashlib.sha256(gone).hexdigest()))
        files = {f"outputs/{self.ref}/{name}": {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
                 for name, data in (("report.md", kept), ("gone.md", gone))}
        with self.assertRaises(hub.KitFault) as fault:
            hub.commit_outputs("vps", t, files)
        self.assertEqual(fault.exception.status, 503)
        self.assertEqual(hub.outputs_rows(self.task), {})
        del files[f"outputs/{self.ref}/gone.md"]
        hub.commit_outputs("vps", t, files)
        self.assertGreater(os.path.getmtime(hub.blob_path(hashlib.sha256(kept).hexdigest())), old + 60)
        hub.kv_set("blob_sweep_at", 0)
        hub.blob_sweep(hub.now())
        self.assertEqual(hub.blob_bytes(hashlib.sha256(kept).hexdigest()), kept)
        # an older helper's file, its bytes in the list, is pinned too while its row comes: an owner's change that
        # drops the same bytes at that moment (blob_drop) keeps it (the R15 second reader's B2-3, round 2)
        put, older = hub.blob_put, b"# Older helper\n"

        def put_then_dropped(data):
            sha = put(data)
            hub.blob_drop([sha])
            return sha
        with patch.object(hub, "blob_put", put_then_dropped):
            hub.commit_outputs("vps", t, dict(files, **{f"outputs/{self.ref}/older.md": older}))
        self.assertEqual(hub.blob_bytes(hashlib.sha256(older).hexdigest()), older)

    def test_an_upload_says_nothing_of_whether_the_hub_holds_its_bytes(self):
        """The bug (the R15 second reader's M1): an upload of bytes that the store held answered "stored": false,
        counted no room and wrote nothing, so a worker's shell could confirm a guess of the whole text of an owner's
        knowledge file that its profile does not list, or of another task's file, one guess an upload. Every upload
        is sealed and written, counts towards the room, and answers the same; so a blob that a lost key sealed, or
        that the sweep would take, is whole and new again."""
        owner = b"# Pricing\n\nNever sell below 41 EUR a seat.\n"
        hub.blob_put(owner)
        hub.owner_store_write({"knowledge/owner/pricing.md": owner}, "owner")
        other = hub.ins("INSERT INTO tasks(title,owner,requester,state,created) VALUES('Other','manager','manager',"
                        "'working',?)", (hub.now(),))
        theirs = b"# Contract\n\nThe supplier contract number is 55-ACME-9917.\n"
        hub.commit_outputs("manager", hub.q1("SELECT * FROM tasks WHERE id=?", (other,)),
                           {f"outputs/T-{other}/contract.md": theirs})
        fresh = b"# Guess\n\nNever sell below 42 EUR a seat.\n"
        old = time.time() - hub.BLOB_SWEEP_AFTER - 60
        os.utime(hub.blob_path(hashlib.sha256(owner).hexdigest()), (old, old))
        answers = []
        for data in (owner, theirs, fresh):
            code, said = self.send(data)
            answers.append((code, said.pop("sha256") == hashlib.sha256(data).hexdigest(), said))
        self.assertEqual(answers, [(200, True, {"bytes": len(owner), "stored": True}),
                                   (200, True, {"bytes": len(theirs), "stored": True}),
                                   (200, True, {"bytes": len(fresh), "stored": True})])
        self.assertGreater(os.path.getmtime(hub.blob_path(hashlib.sha256(owner).hexdigest())), old + 60)
        # the room: the same 429 for bytes that the hub holds as for new ones
        with patch.object(hub, "BLOB_SENT_MOST", 2 * len(fresh) - 1):
            for data in (owner, fresh + b"!"):
                hub.BLOB_SENT.pop("vps", None)
                self.assertEqual([self.send(data)[0] for _ in range(2)], [200, 429], data)
        # a blob that another key sealed (a lost .key) is whole again after its next upload
        hub.BLOB_SENT.pop("vps", None)
        with patch.dict(hub.BLOB_KEY, {"key": atrest.new_key(), "dir": hub.blob_dir()}):
            sha = hub.blob_put(theirs)
        with self.assertRaises(hub.BlobFault):
            hub.blob_bytes(sha)
        self.assertEqual(self.send(theirs)[0], 200)
        self.assertEqual(hub.blob_bytes(sha), theirs)


class Copies(OwnerAPI):
    """A copy of the fleet holds the tasks' files of the store, and a restore puts them back into the store."""

    def setUp(self):
        super().setUp()
        root = Path(tempfile.mkdtemp(dir=self.tmp.name))
        kit = repository(root, {"team.json": json.dumps(TEAM), "profiles/manager.md": "# Profile\n"})
        hub.CFG.update(team_path=str(kit / "team.json"), artifact_repo=str(kit))
        self.addCleanup(hub.CFG.pop, "team_path", None)
        self.addCleanup(hub.CFG.pop, "artifact_repo", None)
        self.addCleanup(hub.BLOB_KEY.update, key=None, dir=None)
        hub.kv_set("fleet_id", "fleet-test")

    def delivered(self, files):
        """A task of the manager whose delivery the hub kept: its id. files: {name: bytes} of its folder."""
        tid = hub.ins("INSERT INTO tasks(title,owner,requester,state,created) VALUES('Report','manager','manager',"
                      "'working',?)", (hub.now(),))
        hub.commit_outputs("manager", hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)),
                           {f"outputs/T-{tid}/{name}": data for name, data in files.items()})
        return tid

    def test_a_copy_holds_the_stored_outputs_whole_and_a_restore_takes_them_into_a_new_store(self):
        tid = self.delivered({"report.md": b"# Report\n\nDone.\n", "shot.png": os.urandom(5000)})
        files = {path: hub.blob_bytes(sha) for path, (sha, _) in hub.outputs_rows(tid).items()}
        path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        with zipfile.ZipFile(path) as zf:
            for name, data in files.items():
                self.assertEqual(zf.read(name), data)
                self.assertEqual(manifest["files"][name]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(manifest["outputs"], {"files": 2, "bytes": sum(map(len, files.values())), "left": 0})
        other = Path(tempfile.mkdtemp(dir=self.tmp.name))
        with patch.dict(hub.CFG, {"blob_dir": str(other / "blobs")}):
            hub.BLOB_KEY.update(key=None, dir=None)
            bundle = hub.read_bundle(path, str(other / "records"))
            for data in files.values():
                self.assertEqual(hub.blob_bytes(hashlib.sha256(data).hexdigest()), data)
        hub.BLOB_KEY.update(key=None, dir=None)
        self.assertNotIn(f"outputs/T-{tid}/report.md", bundle["config"])

    def test_a_copy_states_the_size_of_the_bytes_that_the_store_gives_and_not_the_one_of_the_files_row(self):
        """The size in a file's row is the one of the stored file's head, read once at its delivery (blob_size). A disk
        that gave one other bit there, and reported no fault, made a row with a wrong size. fleet.json stated it; the
        client kept the copy, because its zip is whole; and a restore on a new machine refused it, and each later one.
        The hub reads the file whole for the copy, so fleet.json states what it counted, here in three pieces."""
        text = b"# Report\n\nDone.\n" * (hub.BLOB_PIECE // 7)
        tid = self.delivered({"report.md": text})
        name = f"outputs/T-{tid}/report.md"
        for wrong in (len(text) - 1, len(text) + 1):
            with self.subTest(wrong=wrong):
                hub.q("UPDATE task_output_files SET size=? WHERE path=?", (wrong, name))
                path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
                self.assertEqual((manifest["files"][name]["bytes"], manifest["outputs"]),
                                 (len(text), {"files": 1, "bytes": len(text), "left": 0}))
                other = Path(tempfile.mkdtemp(dir=self.tmp.name))
                with patch.dict(hub.CFG, {"blob_dir": str(other / "blobs")}):
                    hub.BLOB_KEY.update(key=None, dir=None)
                    hub.read_bundle(path, str(other / "records"))
                    self.assertEqual(hub.blob_bytes(hashlib.sha256(text).hexdigest()), text)
                hub.BLOB_KEY.update(key=None, dir=None)

    def test_a_copy_made_after_a_removal_does_not_hold_the_file_and_its_restore_says_that_it_went(self):
        """remove_outputs (B-538). The bugs: a copy of the fleet made after the removal that still holds the file, by
        its name, its bytes or its SHA-256's blob; one that is refused, because a row names a blob that is gone."""
        secret = b"Qu, Ana; 14 Elm Street\n"
        tid = self.delivered({"ana-qu.csv": secret, "report.md": b"# Report\n\nDone.\n"})
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (tid,))
        name = f"outputs/T-{tid}/ana-qu.csv"
        before, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        self.assertIn(name, manifest["files"])
        gone, _ = hub.outputs_remove("manager", tid, [name], "It holds an address.")
        self.assertEqual(set(gone), {name})
        kept, left = hub.backup_outputs({}, {}, None)
        self.assertEqual(([p for p, _, _ in kept], left), ([f"outputs/T-{tid}/report.md"], 0))
        path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        self.assertEqual((manifest["outputs"]["files"], manifest["outputs"]["left"]), (1, 0))
        with zipfile.ZipFile(path) as zf:
            self.assertFalse([n for n in zf.namelist() if "ana-qu" in n])
            self.assertFalse([n for n in zf.namelist() if secret in zf.read(n)])
        other = Path(tempfile.mkdtemp(dir=self.tmp.name))
        with patch.dict(hub.CFG, {"blob_dir": str(other / "blobs")}):
            hub.BLOB_KEY.update(key=None, dir=None)
            bundle = hub.read_bundle(path, str(other / "records"))
            self.assertFalse(os.path.exists(hub.blob_path(hashlib.sha256(secret).hexdigest())))
        # the copy's own records: the removal is in them, and the row of the file that stays is the only one
        with contextlib.closing(sqlite3.connect(f"file:{other / 'records'}?mode=ro", uri=True)) as records:
            self.assertEqual(records.execute("SELECT task, sha256, size, by, why FROM task_output_removals").fetchall(),
                             [(tid, hashlib.sha256(secret).hexdigest(), len(secret), "manager",
                               "It holds an address.")])
            self.assertEqual(records.execute("SELECT task, path FROM task_output_files").fetchall(),
                             [(tid, f"outputs/T-{tid}/report.md")])
        self.assertNotIn(b"ana-qu", (other / "records").read_bytes())
        hub.BLOB_KEY.update(key=None, dir=None)
        self.assertNotIn(name, bundle["config"])
        hub.outputs_not_copied(True)            # a restored hub's start: the removed file is no "lost" one
        self.assertEqual((hub.outputs_lost(tid), sorted(hub.outputs_rows(tid))),
                         (set(), [f"outputs/T-{tid}/report.md"]))
        self.assertIn("1 file of this folder was removed by the manager on ", hub.outputs_removed_words(tid))

    def test_a_copy_is_refused_while_an_owner_file_of_the_store_cannot_be_read(self):
        """The bug (the R15 second reader's M2): a copy left out an owner's knowledge file whose blob or key the store
        could not read at that moment, and said nothing; its restore, which makes the copy's files the store's whole,
        then deleted that file for good. The copy is refused (503), as one with a task's file that cannot be read is
        (backup_packed); a restore's own look at this hub reads such a file as one that the copy replaces."""
        hub.commit_kit_file("knowledge/owner/plan.md", b"# Plan\n\nShip in May.\n", "Owner added a file")
        self.assertEqual(hub.owner_files()["knowledge/owner/plan.md"], b"# Plan\n\nShip in May.\n")
        sha = hub.read_row("SELECT sha256 FROM owner_knowledge WHERE path=?", ("knowledge/owner/plan.md",))["sha256"]
        os.remove(hub.blob_path(sha))
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        with self.assertRaises(hub.Refusal) as refused:
            hub.backup_bundle(folder)
        self.assertEqual((refused.exception.status, str(refused.exception)),
                         (503, "the owner's knowledge file knowledge/owner/plan.md cannot be read now, so no copy "
                               "was made"))
        self.assertFalse(os.path.exists(os.path.join(folder, hub.COPY_ZIP)))
        self.assertIs(hub.owner_files(copy=False)["knowledge/owner/plan.md"], hub.OWNER_FILE_UNREAD)

    def test_a_restore_marks_the_files_that_its_copy_left_out_and_a_later_copy_is_made(self):
        """A copy holds the newest tasks' files only (backup_outputs), and its records name every file. The bug (the
        R15 second reader's M2): a row of a file that the copy left out named a blob that no store would ever hold, so
        read_output said "Try again in a minute" for ever, and every later copy of the restored hub was refused (503),
        because it could not read that file."""
        old = self.delivered({"old.md": b"# Old\n"})
        new = self.delivered({"new.md": b"# New\n"})
        with patch.object(hub, "BACKUP_OUTPUTS_FILES", 1):
            path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        self.assertEqual(manifest["outputs"], {"files": 1, "bytes": 6, "left": 1})
        other = Path(tempfile.mkdtemp(dir=self.tmp.name))
        with patch.dict(hub.CFG, {"blob_dir": str(other / "blobs")}):
            hub.BLOB_KEY.update(key=None, dir=None)
            hub.read_bundle(path, str(other / "records"))
            hub.outputs_not_copied(True)        # the start that takes the copy's records, which name both files
            self.assertEqual((hub.outputs_lost(old), hub.outputs_lost(new)), ({f"outputs/T-{old}/old.md"}, set()))
            _, again = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
            self.assertEqual(again["outputs"], {"files": 1, "bytes": 6, "left": 1})
            # the owner's list of a task's files leaves a lost file out, where it was a 503 for good (task_artifacts;
            # the R15 validator's round 2)
            found = {}
            for tid, name in ((old, "old.md"), (new, "new.md")):
                hub.q("UPDATE tasks SET accepted=1, where_=? WHERE id=?", (f"See outputs/T-{tid}/{name}", tid))
                found[name] = [a["path"] for a in hub.task_artifacts(hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)))]
            self.assertEqual(found, {"old.md": [], "new.md": [f"outputs/T-{new}/new.md"]})

    def test_a_task_file_that_the_store_lost_for_good_is_left_out_and_a_key_that_cannot_be_read_refuses_the_copy(self):
        """The bug (the R15 second reader's B2-2, round 2): one task's file whose blob was gone or damaged for good
        refused every later copy (503), and nothing cleared it. Such a file is left out and counted in `left`, as one
        that the copy has no room for is (its restore marks it lost); a store whose key cannot be read now still
        refuses the copy, because that fault passes and a copy without those files would lose them."""
        tid = self.delivered({"report.md": b"# Report\n", "gone.md": b"# Gone\n", "shot.bin": os.urandom(3 * MIB)})
        rows = hub.outputs_rows(tid)
        os.remove(hub.blob_path(rows[f"outputs/T-{tid}/gone.md"][0]))
        damaged = Path(hub.blob_path(rows[f"outputs/T-{tid}/shot.bin"][0]))
        raw = bytearray(damaged.read_bytes())
        raw[-100] ^= 1                  # in its last piece, after two that open
        damaged.write_bytes(bytes(raw))
        with patch.object(hub, "blob_key", side_effect=hub.BlobFault(503, "the key cannot be read now")):
            with self.assertRaises(hub.Refusal) as refused:
                hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        self.assertEqual(refused.exception.status, 503)
        path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        self.assertEqual(manifest["outputs"], {"files": 1, "bytes": 9, "left": 2})
        with zipfile.ZipFile(path) as zf:
            self.assertEqual([n for n in zf.namelist() if n.startswith("outputs/")], [f"outputs/T-{tid}/report.md"])
        self.assertEqual(dict(hub.BLOB_PINS), {})      # backup_read's pins end with the copy, also a refused one

    def test_a_copy_holds_the_stores_files_from_the_moment_that_it_reads_their_rows(self):
        """The bug (the R15 second reader's B2-4, round 2): a copy pinned the store's files only after it wrote the
        records, with LOCK free; a new send of a task in between left the old file's blob with no row, and the sweep or
        a drop could take it, so the copy was refused (503)."""
        tid = self.delivered({"report.md": b"# Report v1\n"})
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        with hub.LOCK:
            read = hub.backup_read(folder)
        hub.commit_outputs("manager", hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)),
                           {f"outputs/T-{tid}/report.md": b"# Report v2\n"})
        first = hashlib.sha256(b"# Report v1\n").hexdigest()
        old = time.time() - hub.BLOB_SWEEP_AFTER - 60
        os.utime(hub.blob_path(first), (old, old))
        hub.kv_set("blob_sweep_at", 0)
        hub.blob_sweep(hub.now())
        hub.blob_drop([first])
        path, _ = hub.backup_packed(read, folder)
        with zipfile.ZipFile(path) as zf:
            self.assertEqual(zf.read(f"outputs/T-{tid}/report.md"), b"# Report v1\n")
        hub.kv_set("blob_sweep_at", 0)
        hub.blob_sweep(hub.now())
        self.assertFalse(hub.blob_there(first))         # and once the copy ended, the sweep takes it

    def many_files(self, count, name):
        """`count` delivered files of 100 tasks each, as rows of the store whose blobs blob_pieces gives (stubbed, for
        speed: the bytes of each are its path): {sha256: bytes}. name(i): the path of the i-th file in its folder."""
        blobs, rows = {}, []
        for i in range(count):
            path = f"outputs/T-{1000 + i // 100}/{name(i)}"
            sha = hashlib.sha256(path.encode()).hexdigest()
            blobs[sha] = path.encode()
            rows.append((1000 + i // 100, path, sha, len(path.encode()), hub.now()))
        with hub.write_tx():
            hub.DB.executemany("INSERT INTO task_output_files(task,path,sha256,size,updated_at) VALUES(?,?,?,?,?)", rows)
        patcher = patch.object(hub, "blob_pieces", side_effect=lambda sha: iter([blobs[sha]]))
        patcher.start()
        self.addCleanup(patcher.stop)
        return blobs

    def newest_first(self):
        return [r["path"] for r in hub.read_rows("SELECT path FROM task_output_files ORDER BY task DESC, path")]

    def test_a_copy_of_10000_files_stops_before_its_fleet_json_passes_what_a_restore_reads(self):
        """The bug (UP-553): a copy took up to 10,000 delivered files and counted only their bytes, but each file adds
        some 150 bytes to fleet.json, so from some 7,000 files every copy passed BACKUP_MANIFEST_MAX and was refused
        (copy_over_restore: "the copy's fleet.json is larger than 1 MiB"). It now stops before that bound, newest task
        first, and counts the files that it left out."""
        self.many_files(10_000, lambda i: f"reports/2026-12/section-{i:05d}-summary.md")
        path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        self.assertIsNone(hub.copy_over_restore(path, manifest))
        kept = [name for name in manifest["files"] if name.startswith("outputs/")]
        order = self.newest_first()
        self.assertEqual(sorted(kept), sorted(order[:len(kept)]))      # the newest, with none skipped
        self.assertEqual(manifest["outputs"]["left"], 10_000 - len(kept))
        size = len(hub.manifest_bytes(manifest))
        self.assertLessEqual(size, hub.BACKUP_MANIFEST_MAX)
        # and full: the next file would pass the bound, beside the few bytes of margin (backup_outputs' stand-ins)
        following = order[len(kept)]
        more = hub.manifest_file_bytes(following, hashlib.sha256(following.encode()).hexdigest(), len(following))
        self.assertGreater(size + more, hub.BACKUP_MANIFEST_MAX - 32)
        self.assertGreater(len(kept), 6000)

    def test_a_copy_of_long_paths_stops_before_its_central_directory_passes_what_a_restore_reads(self):
        """As above, for the central directory (BACKUP_DIRECTORY_MAX). Each file adds more to fleet.json than to the
        directory, so with the real bounds the manifest's is passed first: the directory's is lowered here to be the
        one that binds. Its count is exact: the directory that the restore reads (zip_file_shape) is the sum of
        copy_member_bytes over the copy's members, and the next file would pass it."""
        self.many_files(10_000, lambda i: f"{'long-folder-name/' * 12}résumé-{i:05d}.md")
        with patch.object(hub, "BACKUP_DIRECTORY_MAX", 256 * 1024):
            path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
            self.assertIsNone(hub.copy_over_restore(path, manifest))
        with open(path, "rb") as f:
            _, directory = hub.zip_file_shape(f)
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
        self.assertEqual(directory, sum(hub.copy_member_bytes(name) for name in names))
        kept = [name for name in names if name.startswith("outputs/")]
        order = self.newest_first()
        self.assertEqual(kept, order[:len(kept)])
        self.assertEqual(manifest["outputs"]["left"], 10_000 - len(kept))
        self.assertLessEqual(directory, 256 * 1024)
        self.assertGreater(directory + hub.copy_member_bytes(order[len(kept)]), 256 * 1024)
        self.assertLess(len(hub.manifest_bytes(manifest)), hub.BACKUP_MANIFEST_MAX)       # the directory bound it

    def test_a_member_of_a_copy_that_can_have_zip64_is_counted_with_the_largest_extra_field_that_zipfile_writes(self):
        """A copy whose files can pass ZIP64_LIMIT can have Zip64 extra fields in its central directory, for a member
        whose size, packed size or place passes it, which is known only as the copy is written: copy_member_bytes
        counts the largest such field for each of its members, and no more than zipfile then writes."""
        name = "outputs/T-1000/report.md"
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            zf.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), b"# Report\n")
            info = zf.getinfo(name)         # as if it stood past the bound, with sizes past it
            info.file_size = info.compress_size = info.header_offset = zipfile.ZIP64_LIMIT + 1
        self.assertEqual(hub.zip_file_shape(data), (1, hub.copy_member_bytes(name, True)))
        self.assertEqual(hub.copy_member_bytes(name, True) - hub.copy_member_bytes(name), 28)

    def test_a_copy_under_both_bounds_keeps_every_file_as_before(self):
        """A fleet whose files fit keeps every one, and its copy is the copy of before, byte for byte: the same as with
        the two bounds out of the way."""
        self.many_files(3_000, lambda i: f"reports/section-{i:05d}.md")
        copies = []
        with patch.object(hub, "now", return_value=1_800_000_000.0):
            for bounds in ((hub.BACKUP_MANIFEST_MAX, hub.BACKUP_DIRECTORY_MAX), (2 ** 40, 2 ** 40)):
                with patch.multiple(hub, BACKUP_MANIFEST_MAX=bounds[0], BACKUP_DIRECTORY_MAX=bounds[1]):
                    path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
                copies.append((Path(path).read_bytes(), manifest))
        self.assertEqual(copies[0][1]["outputs"], {"files": 3_000, "bytes": copies[0][1]["outputs"]["bytes"], "left": 0})
        self.assertEqual(copies[0], copies[1])


class KitWrites(OwnerAPI):
    """commit_kit_file writes the configuration ref with git's plumbing in the bare repository: no clone, nested
    folders and removals, a check of every move of the checkout (lifecycle.may_take), and a ref that moves only from
    where the write found it."""

    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(dir=self.tmp.name))
        self.kit = repository(self.root, {
            "team.json": json.dumps(TEAM), "profiles/manager.md": "# Profile: manager\n",
            "skills/manager/old-job/SKILL.md": "---\nname: old-job\n---\n", "knowledge/notes.md": "# Notes\n"})
        self.origin = self.root / "origin.git"
        hub.CFG.update(team_path=str(self.kit / "team.json"), artifact_repo=str(self.kit))
        self.addCleanup(hub.CFG.pop, "team_path", None)
        self.addCleanup(hub.CFG.pop, "artifact_repo", None)
        hub._revision_cache.update(at=0.0, value=None)

    def ref(self):
        return git("rev-parse", f"refs/heads/{hub.CONFIG_BRANCH}", cwd=self.origin)

    def tree(self, rev=None):
        return set(git("ls-tree", "-r", "--name-only", rev or self.ref(), cwd=self.origin).split("\n"))

    def test_a_write_of_nested_files_and_removals_moves_the_bare_ref_and_the_checkout_with_no_clone(self):
        """The bug: six git processes and a `git clone --shared` working tree for each write, which hold the hub's
        lock for seconds (R15 slice 4)."""
        ran, real_popen = [], subprocess.Popen

        def popen(argv, *a, **k):           # each process, subprocess.run's too, starts here
            ran.append(list(map(str, argv)))
            return real_popen(argv, *a, **k)
        before = self.ref()
        with patch.object(hub.subprocess, "Popen", popen):
            commit = hub.commit_kit_file("skills/manager/new-job/SKILL.md", b"---\nname: new-job\n---\n",
                                         "Owner wrote a skill", more={"skills/manager/old-job/SKILL.md": None,
                                                                      "profiles/manager.md": b"# Profile: v2\n"})
        self.assertEqual([a for a in ran if {"clone", "worktree", "--shared"} & set(a)], [])
        self.assertEqual(self.ref(), commit)
        self.assertEqual(git("rev-parse", f"{commit}^", cwd=self.origin), before)
        self.assertEqual(self.tree(), {"team.json", "profiles/manager.md", "knowledge/notes.md",
                                       "skills/manager/new-job/SKILL.md"})
        self.assertEqual(git("show", f"{commit}:profiles/manager.md", cwd=self.origin), "# Profile: v2")
        self.assertEqual(git("log", "-1", "--format=%an <%ae>|%s", commit, cwd=self.origin),
                         "Fleet owner <owner@fleet.invalid>|Owner wrote a skill")
        self.assertEqual(hub.kit_revision(fresh=True), commit)      # the checkout took it, under may_take
        self.assertEqual((self.kit / "profiles/manager.md").read_text(), "# Profile: v2\n")
        self.assertFalse((self.kit / "skills/manager/old-job").exists())
        self.assertIsNone(hub.lifecycle.may_take(str(self.kit), commit))
        # the checkout moved by a fast-forward of its own: clean, on its branch, with no other work tree
        self.assertEqual((git("status", "--porcelain", cwd=self.kit), git("rev-parse", "HEAD", cwd=self.kit),
                          git("symbolic-ref", "--short", "HEAD", cwd=self.kit)), ("", commit, hub.CONFIG_BRANCH))
        self.assertEqual(len(git("worktree", "list", "--porcelain", cwd=self.kit).split("\n\n")), 1)
        self.assertEqual(hub.commit_kit_file("profiles/manager.md", b"# Profile: v2\n", "again"), commit)

    def test_the_bare_write_runs_one_git_process_for_each_object_and_takes_little_more_than_their_starts(self):
        """The write of the bare repository itself (kit_tree_commit and kit_ref_move, inside commit_kit_file): git
        cat-file, hash-object for the file and for each folder on its way, cat-file again, which reads them all back
        (kit_whole), commit-tree and update-ref, one process each, and no clone and no work tree. Its time is the start
        of those processes and 20 ms more: 8 times the middle start of `git --version` here (kit_git's git and its
        environment: 12 ms on a Mac's /usr/bin/git, 2 ms on Linux), and a clone of before was some 50 processes' worth.
        And the time of this disk for the about 15 files and folders that the write forces to it (sync_path, and git's
        own): 15 times the middle time of one. The best of 3 tries, each with its own measures, so a busy machine fails
        no write that git's own start or the disk explains."""
        program, env = hub.kit_git()
        ran, real_popen = [], subprocess.Popen

        def popen(argv, *a, **k):           # each process, subprocess.run's too, starts here
            ran.append(argv)
            return real_popen(argv, *a, **k)
        where, rev = ["--git-dir", str(self.origin)], self.ref()
        with patch.object(hub.subprocess, "Popen", popen):
            commit = hub.kit_tree_commit(where, rev, {"profiles/a/b/c.md": b"deep\n",
                                                      "skills/manager/old-job/SKILL.md": None}, "One write")
            hub.kit_ref_move(str(self.origin), hub.CONFIG_BRANCH, commit, rev)
        self.assertEqual([a[a.index(str(self.origin)) + 1] for a in ran],
                         ["cat-file", "hash-object", *["hash-object"] * 4, "cat-file", "commit-tree", "update-ref"])
        self.assertEqual([a for a in ran if {"clone", "worktree", "--shared"} & set(map(str, a))], [])
        self.assertEqual(self.ref(), commit)
        self.assertIn("profiles/a/b/c.md", self.tree())
        self.assertNotIn("skills/manager/old-job/SKILL.md", self.tree())
        tries = []
        for n in range(3):
            starts, syncs = [], []
            for one in range(5):
                t0 = time.perf_counter()
                subprocess.run([program, "--version"], capture_output=True, env=env, check=True)
                starts.append((time.perf_counter() - t0) * 1000)
                t0 = time.perf_counter()
                (self.root / f"probe-{n}-{one}").write_bytes(b"x")
                hub.sync_path(str(self.root / f"probe-{n}-{one}"))
                syncs.append((time.perf_counter() - t0) * 1000)
            rev = self.ref()
            t0 = time.perf_counter()
            commit = hub.kit_tree_commit(where, rev, {f"profiles/n{n}/x.md": b"%d\n" % n,
                                                      f"profiles/n{n - 1}/x.md": None}, "One write")
            hub.kit_ref_move(str(self.origin), hub.CONFIG_BRANCH, commit, rev)
            took, start, sync = (time.perf_counter() - t0) * 1000, sorted(starts)[2], sorted(syncs)[2]
            tries.append(f"{took:.1f} ms for a start of {start:.1f} ms and a sync of {sync:.1f} ms")
            if took < 8 * start + 15 * sync + 20.0:
                break
        else:
            self.fail(f"the bare write takes more than 8 git starts, 15 syncs and 20 ms: {tries}")

    def test_the_ref_moves_only_from_where_the_write_found_it(self):
        """The bug: a write made on an older commit lands over another write that came first (a CAS that does not
        hold)."""
        rev = self.ref()
        mine = hub.kit_tree_commit(["--git-dir", str(self.origin)], rev, {"profiles/x.md": b"x\n"}, "mine")
        theirs = hub.kit_tree_commit(["--git-dir", str(self.origin)], rev, {"profiles/y.md": b"y\n"}, "theirs")
        hub.kit_ref_move(str(self.origin), hub.CONFIG_BRANCH, theirs, rev)
        with self.assertRaises(hub.KitRace):
            hub.kit_ref_move(str(self.origin), hub.CONFIG_BRANCH, mine, rev)
        self.assertEqual(self.ref(), theirs)

    def test_a_name_that_git_would_not_keep_as_given_is_refused(self):
        for path in ("knowledge/./x.md", "knowledge//x.md", "knowledge/.git/x.md", "knowledge/.GIT./x.md"):
            with self.assertRaises(hub.Refusal) as refused:
                hub.kit_tree_commit(["--git-dir", str(self.origin)], self.ref(), {path: b"x"}, "x")
            self.assertEqual(refused.exception.status, 422, path)
        with self.assertRaises(hub.Refusal) as refused:   # an agent's new name that differs only in case
            hub.kit_tree_commit(["--git-dir", str(self.origin)], self.ref(), {"knowledge/NOTES.md": b"x"}, "x",
                                named=True)
        self.assertIn("knowledge/notes.md, so write that name", str(refused.exception))
        with self.assertRaises(hub.Refusal):              # a file whose place is a file's folder
            hub.kit_tree_commit(["--git-dir", str(self.origin)], self.ref(), {"team.json/x.md": b"x"}, "x")

    def test_the_hubs_own_commit_that_the_checkout_never_took_is_undone_with_no_clone(self):
        rev = self.ref()
        pushed = hub.kit_tree_commit(["--git-dir", str(self.origin)], rev, {"profiles/manager.md": b"# Pushed\n"},
                                     "Owner changed the manager profile")
        hub.kit_ref_move(str(self.origin), hub.CONFIG_BRANCH, pushed, rev)
        hub.kv_set(hub.KIT_PUSHED, pushed)
        git("fetch", "-q", "origin", cwd=self.kit)
        self.assertIsNone(hub.undo_kit_push(pushed))
        undo = self.ref()
        self.assertEqual(git("rev-parse", f"{undo}^", cwd=self.origin), pushed)
        self.assertEqual(git("rev-parse", f"{undo}^{{tree}}", cwd=self.origin),
                         git("rev-parse", f"{rev}^{{tree}}", cwd=self.origin))
        self.assertEqual(git("log", "-1", "--format=%s", undo, cwd=self.origin),
                         'Revert "Owner changed the manager profile"')
        self.assertIsNone(hub.kv_get(hub.KIT_PUSHED))
        # a move of the undo that another program came before: commit-tree wrote the undo into the origin, and its mark
        # stayed, so a program that can write the origin could set the ref onto it as the hub's own (reader 1 of
        # 3 December, S1)
        rev = self.ref()
        pushed = hub.kit_tree_commit(["--git-dir", str(self.origin)], rev, {"profiles/manager.md": b"# Again\n"},
                                     "Owner changed the manager profile again")
        hub.kit_ref_move(str(self.origin), hub.CONFIG_BRANCH, pushed, rev)
        hub.kit_mark_own(pushed)
        hub.kv_set(hub.KIT_PUSHED, pushed)
        git("fetch", "-q", "origin", cwd=self.kit)
        own, real = set(hub.kit_own_listed()), hub.kit_ref_move

        def first(bare, branch, commit, old):       # another program moves the ref, then the undo's move
            other = git("--git-dir", bare, "commit-tree", f"{old}^{{tree}}", "-p", old, "-m", "another")
            git("--git-dir", bare, "update-ref", f"refs/heads/{branch}", other)
            return real(bare, branch, commit, old)
        with patch.object(hub, "kit_ref_move", first):
            self.assertIn("failed", hub.undo_kit_push(pushed))
        self.assertEqual(set(hub.kit_own_listed()) - own, set())

    def test_a_refused_undo_to_a_checkout_on_this_machine_takes_its_mark_back(self):
        """Both readers of 80b8964ed (NIT 1, N2): an origin that is no bare repository of this machine refuses a push to
        the branch of its work tree (GIT_RECEIVE_PACK), and receive-pack took the undo's objects in before it judged
        the ref. The undo's mark stayed, so a program that can write that origin could set the ref onto it as the
        hub's own: the undo took no mark back at a refused push, and kit_ref_lacks read the work tree as a git folder
        (an exit 128, which is no word). A refused undo takes its mark back, as a refused write does."""
        work = self.root / "work-origin"
        git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(self.origin), str(work))
        (work / "profiles/manager.md").write_text("# Pushed\n")
        git("commit", "-q", "-am", "Owner changed the manager profile", cwd=work)
        pushed = git("rev-parse", "HEAD", cwd=work)
        git("remote", "set-url", "origin", str(work), cwd=self.kit)
        git("fetch", "-q", "origin", cwd=self.kit)
        hub.kit_mark_own(pushed)
        hub.kv_set(hub.KIT_PUSHED, pushed)
        own = set(hub.kit_own_listed())
        self.assertIn("failed", hub.undo_kit_push(pushed))
        self.assertEqual((set(hub.kit_own_listed()) - own, git("rev-parse", "HEAD", cwd=work)), (set(), pushed))


if __name__ == "__main__":
    unittest.main()
