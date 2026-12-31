"""The owner takes one copy of his fleet and puts it back on another machine (owner API 1.5).

A copy nobody has ever put back is not a copy, so this file does the whole thing and not a piece of it: a hub with
real work in it serves `GET /ui/backup`; a second, empty hub on another address takes that file through
`POST /ui/restore`; and then a **real hub process** starts on those records and is asked what it is. What it must
be is the first fleet — the same `fleet_id`, the same tasks, goals and duties, the same profiles and the same
owner knowledge — standing on the new machine's own addresses, with a new generation so that nothing from before
the restore can act on it.

Git is real throughout, because the owner's own configuration lives on the configuration ref and a restore that
did not write it would leave the new machine with a stranger's team. Nothing here reaches the network, and no AI
call is made.
"""
import contextlib
import errno
import fcntl
import functools
import hashlib
import http.client
import inspect
import io
import itertools
import json
import os
import re
import select
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import types
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

import hub
import releases
from test_servers import git_v2_session
from test_ui_api import PATIENCE, OwnerAPI, parent_pipe, quick
from leftovers import ROOT

KIT = ROOT
OWNER = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
         "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                    "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"],
                            "vault": "broker", "vault_recipient": "age1" + "q" * 58}},
         "hub": {"machine": "hub", "port": 8765}}
KEPT_X = "bws://a1111111-2222-4333-8444-55555555555b"     # design B1: secrets of the live catalog that a copy lacks
KEPT_Y = "bws://b1111111-2222-4333-8444-55555555555b"
KEPT_Z = "bws://c1111111-2222-4333-8444-55555555555b"
PROFILE = "# Profile: vps\n\n**Character.** Careful.\n"
BRAND = "# Brand\n\nBlue, and the owner's own.\n"

# A copy of records over 2 GiB with a small task file, as this hub serves it (its zeros pack to 2 MB, and git packs those
# to some 60 KB). The Mac's two form checks read the same bytes (Zip64CopyTests.swift). Written again with
# `python3 test_backup_restore.py --zip64-fixture`, from the copy of the test of records over 2 GiB.
ZIP64_FIXTURE = os.path.join(ROOT, "app", "Tests", "FleetOwnerAPITests", "Fixtures", "hub-zip64-copy.zip")
ZIP64_FIXTURE_WRITE = "--zip64-fixture"
LARGE_RECORDS = (1 << 31) + (64 << 20)
TASK_FILE = ("outputs/T-4/report.md", b"# October report\n\nTen orders, and no complaint.\n")
# What the owner reads when the disk gave other bytes of a copy's file than those that its fleet.json states
OTHER_BYTES = ("Your server's disk gave wrong data while Founderizer made this backup, so no backup was made. Try "
               "again. If it happens again, the disk may be failing.")
# and the hub's log, whole: the file's name in the copy, its size on the disk, and the size that the disk gave
OTHER_BYTES_LOG = ("WARNING: no copy of the fleet was made: the disk gave other bytes of {} than fleet.json states "
                   "(stated: {} bytes, read: {} bytes).\n")


def start_sleeps(sleep):
    """`sleep` in the place of the hub's own waits (once_the_disk_does), and not of the short ones in which subprocess
    looks whether git has ended."""
    return patch.object(hub, "time", types.SimpleNamespace(**{**vars(time), "sleep": sleep}))


def start_sleeps(sleep):
    """`sleep` in the place of the hub's own waits (once_the_disk_does), and not of the short ones in which subprocess
    looks whether git has ended."""
    return patch.object(hub, "time", types.SimpleNamespace(**{**vars(time), "sleep": sleep}))


# What a used hub holds in `~/.fleet`, and what no copy of it may ever carry. Every one of these is the shape of
# a real credential, and `HubOnly.test_no_value_of_the_hub_s_own_files_reaches_the_copy` asks the zip, member by
# member, whether it carries one. A later change that decided to be helpful and put these in the copy fails there.
MARKERS = {"google_refresh": "1//0gREFRESHnhdQ0hOdJRKt7Txxxxxxxxxxxxxxxxxxxx",
           "google_secret": "GOCSPX-cLiEnTsEcReTxxxxxxxxxx",
           "github_key": "MIIEowIBAAKCAQEAxPRIVATExKEYxBODYxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
           "mcp_refresh": "mcp-refresh-token-xxxxxxxxxxxxxxxxxxxxxxxx",
           "mcp_secret": "mcp-client-secret-xxxxxxxxxxxx",
           "attachment": "the owner's own file and nobody else's business"}


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (Copy, HubOnly, Restore, ByHand, RecordsFile):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def git(*args, cwd=None):
    done = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main",
                           *args], cwd=cwd, capture_output=True, text=True, timeout=120)
    if done.returncode:
        raise AssertionError(f"git {' '.join(args)}: {done.stderr}")
    return done.stdout.strip()


def make_checkout(root, name, team, profiles=(("vps", PROFILE),), brand=BRAND):
    """A machine's own checkout on the configuration ref, with the bare repository the hub pushes to."""
    seed, bare, kit = os.path.join(root, name + "-seed"), os.path.join(root, name + ".git"), os.path.join(root, name)
    os.makedirs(os.path.join(seed, "profiles"))
    os.makedirs(os.path.join(seed, "knowledge", "owner"))
    with open(os.path.join(seed, "team.json"), "w") as f:
        json.dump(team, f, indent=2)
    for agent, text in profiles:
        with open(os.path.join(seed, "profiles", agent + ".md"), "w") as f:
            f.write(text)
    with open(os.path.join(seed, "knowledge", "owner", "brand.md"), "w") as f:
        f.write(brand)
    git("init", "-q", seed)
    git("add", "-A", cwd=seed)
    git("commit", "-q", "-m", "the fleet's own configuration", cwd=seed)
    git("branch", hub.CONFIG_BRANCH, cwd=seed)
    git("clone", "-q", "--bare", seed, bare)
    git("clone", "-q", "-b", hub.CONFIG_BRANCH, bare, kit)
    return kit


def many_entries(count, comment=0, counts=None, zip64=False):
    """A ZIP of a fleet.json of {} whose central directory names it `count` times more, each entry with `comment`
    bytes of comment: entries that zipfile's constructor reads one by one, for some 500 bytes of memory each. counts:
    the two entry counts of its end record. zip64: a Zip64 end record and its locator before an end record that states
    a directory of 46 bytes; zipfile reads the Zip64 one."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as package:
        package.writestr("fleet.json", "{}")
    head = buffer.getvalue()
    at, end = head.find(b"PK\x01\x02"), head.rfind(b"PK\x05\x06")
    entry = bytearray(head[at:end])
    struct.pack_into("<H", entry, 32, comment)
    directory = (bytes(entry) + bytes(comment)) * (count + 1)
    record = bytearray(head[end:])
    struct.pack_into("<HHII", record, 8, *(counts or (min(count + 1, 65535),) * 2), len(directory), at)
    if not zip64:
        return head[:at] + directory + bytes(record)
    struct.pack_into("<HHI", record, 8, 1, 1, 46)
    record64 = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, count + 1, count + 1, len(directory), at)
    locator = struct.pack("<IIQI", 0x07064B50, 0, at + len(directory), 1)
    return head[:at] + directory + record64 + locator + bytes(record)


def stated_as(data, name, size):
    """The copy `data` with the size of its member `name` in its fleet.json stated as `size`, packed again."""
    old = zipfile.ZipFile(io.BytesIO(data))
    members = {member: old.read(member) for member in old.namelist()}
    manifest = json.loads(members["fleet.json"])
    manifest["files"][name] = dict(manifest["files"][name], bytes=size)
    members["fleet.json"] = json.dumps(manifest).encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for member, body in members.items():
            zf.writestr(member, body)
    return buffer.getvalue()


def zip64_package():
    """A ZIP of two entries with a Zip64 end record and its locator, written by zipfile as a hub writes a copy whose
    records pass ZIP64_LIMIT (here a limit of 16 bytes, so that a few bytes need it)."""
    buffer = io.BytesIO()
    with patch.object(zipfile, "ZIP64_LIMIT", 16), zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fleet.json", "{}" + " " * 64)
        zf.writestr("RESTORE.md", "# Restore\n" * 8)
    return buffer.getvalue()


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Fixture(OwnerAPI):
    """The owner's hub, on a checkout of its own, with the restart turned off: a restore asks for one, and in a
    test nothing may run `systemctl`."""

    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(OWNER))
        self.kit = make_checkout(self.tmp.name, "kit", hub.TEAM)
        hub.CFG["team_path"] = os.path.join(self.kit, "team.json")
        hub.CFG["db_path"] = self.path
        hub.CFG["hub_restart"] = []
        hub._revision_cache.update(at=0.0, value=None)
        self.addCleanup(hub.CFG.pop, "hub_restart", None)
        self.addCleanup(hub.CFG.pop, "team_path", None)
        self.addCleanup(hub.CFG.pop, "db_path", None)
        # A hub machine's own `~/.fleet`, here and never the one this developer is running on: the manifest
        # counts what is on that disk, and a test that read the real folder would count his Google accounts.
        self.fleet_home = os.path.join(self.tmp.name, "fleet-home")
        os.makedirs(self.fleet_home, mode=0o700)
        for key, name in (("google_file", "google.json"), ("mcp_file", "mcp.json"),
                          ("github_app", "github-app.pem"), ("attachment_dir", "attachments")):
            hub.CFG[key] = os.path.join(self.fleet_home, name)
            self.addCleanup(hub.CFG.pop, key, None)
        # The key of the Google file, outside `~/.fleet` as on a hub machine (UI-API.md 1.202)
        self.google_key = os.path.join(self.tmp.name, "config-home", "google-file.key")
        hub.CFG["google_key"] = self.google_key
        self.addCleanup(hub.CFG.pop, "google_key", None)
        opened = patch.dict(hub.GOOGLE_OPENED, {"last": None, "key": None, "vault": None, "asked_for": None,
                                                "said": None, "dropped_for": None, "before": {}})
        opened.start()
        self.addCleanup(opened.stop)

    def hub_that_has_been_used(self, google=2, mcp=1, attachments=3, sealed=False):
        """The three sign-ins and the attachments folder that a hub picks up in use, with a marker where each
        real value would be. Nothing here is in a copy, and these tests are what keeps it that way. sealed: the
        Google file as a hub of 1.202 and later writes it, sealed with the key of its key file; else as a hub from
        before wrote it, in the plain form."""
        if google:
            accounts = {f"owner{n}@example.com": {"refresh_token": MARKERS["google_refresh"] + str(n),
                                                  "scopes": ["https://www.googleapis.com/auth/drive"]}
                        for n in range(google)}
            saved = {"client_id": "9.apps.googleusercontent.com", "client_secret": MARKERS["google_secret"],
                     "accounts": accounts}
            if sealed:
                hub.google_store(saved)
            else:
                self.write_hub_file("google.json", json.dumps(saved))
        if mcp:
            servers = {f"crm{n}": {"token_endpoint": "https://crm.example.com/token", "client_id": "fleet",
                                   "client_secret": MARKERS["mcp_secret"],
                                   "refresh_token": MARKERS["mcp_refresh"] + str(n)} for n in range(mcp)}
            self.write_hub_file("mcp.json", json.dumps({"servers": servers}))
        self.write_hub_file("github-app.pem", "app_id=112233\n-----BEGIN RSA PRIVATE KEY-----\n"
                            + MARKERS["github_key"] + "\n-----END RSA PRIVATE KEY-----\n")
        folder = os.path.join(self.fleet_home, "attachments")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        for n in range(attachments):
            with open(os.path.join(folder, f"{n:064x}.txt"), "w", encoding="utf-8") as f:
                f.write(MARKERS["attachment"] + f" ({n})\n")

    def write_hub_file(self, name, text):
        """One of the hub's own files, as the hub writes them: mode 600, in `~/.fleet`."""
        path = os.path.join(self.fleet_home, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, 0o600)
        return path

    def work(self):
        """What a fleet that has run for a while holds: tasks and their results, a goal, a duty and its case."""
        hub.q("INSERT INTO tasks(id,title,owner,requester,state,created,done_when) "
              "VALUES(4,'Write the October report','vps','manager','completed',1,'the report is in outputs')")
        hub.q("INSERT INTO notes(task,agent,ts,text) VALUES(4,'vps',2,'the report is written')")
        hub.q("INSERT INTO goals(id,title,text,state,revision,limits,created,updated,request_id) "
              "VALUES(2,'Sell the first ten','text','open',1,'{}',1,1,?)", (str(uuid.uuid4()),))
        hub.q("INSERT INTO responsibilities(id,agent,text,"
              "state,revision,created,updated,created_by,request_id) "
              "VALUES(3,'vps','The shop stays up. Fix what breaks.','active',1,1,1,"
              "'manager',?)", (str(uuid.uuid4()),))

    def download(self, db="test-generation", zip64=False):
        """GET /ui/backup, with X-Fleet-Zip64: 1 when `zip64` (a client that reads Zip64, F14 piece 8)."""
        req = urllib.request.Request(self.base + "/ui/backup?db=" + db, headers={
            "X-Fleet-Client": "founderizer-swift/1/test", **({"X-Fleet-Zip64": "1"} if zip64 else {})})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers), e.read()

    def bundle(self, data):
        """hub.read_bundle of a copy's bytes, as a restore reads the file that it wrote: the records go to a file of
        this test, whose bytes the answer gives as `records`."""
        path, into = os.path.join(self.tmp.name, "read.zip"), os.path.join(self.tmp.name, "read.records")
        with open(path, "wb") as f:
            f.write(data)
        bundle = hub.read_bundle(path, into)
        with open(into, "rb") as f:
            return dict(bundle, records=f.read())

    def opened(self, records):
        """The records of a copy (the bytes of its member), opened as a restore opens them (hub.records_opened)."""
        fd, path = tempfile.mkstemp(dir=self.tmp.name)
        with os.fdopen(fd, "wb") as f:
            f.write(records)
        opening = hub.records_opened(path)
        conn = opening.__enter__()
        self.addCleanup(opening.__exit__, None, None, None)
        return conn

    def records_of(self, mib):
        """`mib` MiB more of records that do not pack: random bytes, in rows of 64 KiB."""
        hub.DB.execute("CREATE TABLE ballast(x BLOB)")
        for _ in range(mib * 16):
            hub.DB.execute("INSERT INTO ballast VALUES(?)", (os.urandom(64 * 1024),))
        hub.DB.commit()

    def download_in_pieces(self, zip64=False):
        """GET /ui/backup as the Mac app takes it: into a file, in pieces, with its SHA-256 read as it comes, and with
        X-Fleet-Zip64: 1 when `zip64`. (status, headers, bytes, SHA-256, the file). The hub sends nothing until the
        copy is packed, 2 GiB of it in one test: the wait is the app's own, 600 s."""
        req = urllib.request.Request(self.base + "/ui/backup?db=test-generation", headers={
            "X-Fleet-Client": "founderizer-swift/1/test", **({"X-Fleet-Zip64": "1"} if zip64 else {})})
        path, digest, size = os.path.join(self.tmp.name, "taken.zip"), hashlib.sha256(), 0
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=600) as r, \
                open(path, "wb") as f:
            for piece in iter(lambda: r.read(1 << 20), b""):
                digest.update(piece)
                size += len(piece)
                f.write(piece)
            return r.status, dict(r.headers), size, digest.hexdigest(), path

    @staticmethod
    @contextlib.contextmanager
    def other_bytes(name, turn, short=False):
        """A disk that gives other bytes at one read and reports no fault. The hub's read number `turn` of the file
        `name` in a copy's folder has another last byte than the file, or with `short` no last byte, and each other read
        has the file's own. Gives the list of these reads, for a test that asks whether the fault was there: of each one
        the file's size and the size that it gave."""
        reads, real = [], open

        def opened(file, mode="r", *args, **kwargs):
            if mode == "rb" and os.path.basename(str(file)) == name:
                size = os.path.getsize(file)
                reads.append((size, size))
                if len(reads) == turn:
                    with real(file, "rb") as f:
                        data = f.read()
                    data = data[:-1] + (b"" if short else bytes([data[-1] ^ 1]))
                    reads[-1] = size, len(data)
                    return io.BytesIO(data)
            return real(file, mode, *args, **kwargs)
        with patch.object(hub, "open", opened, create=True):
            yield reads

    @staticmethod
    def room(free, asked=None):
        """The disks of this Mac said to have `free` bytes for this user (os.statvfs), and each folder asked put in
        `asked`."""
        def statvfs(path):
            if asked is not None:
                asked.append(os.path.abspath(path))
            return os.statvfs_result((1, 1, 1 << 40, free, free, 0, 0, 0, 0, 255))
        return patch.object(os, "statvfs", statvfs)

    def copy_files(self):
        """The passing folders of a copy or of an upload beside the records (hub.copy_folder), once the copy that went
        out or came in has ended: none. The client reads the last byte before the hub's thread removes the folder and
        lets BACKUP_LOCK or RESTORE_LOCK go."""
        self.assertTrue(self.copy_ended(), "a copy's answer did not end")
        return sorted(name for name in os.listdir(os.path.dirname(self.path)) if name.startswith(hub.COPY_PART))

    @staticmethod
    def copy_ended(within=30):
        """True once no copy is in the making, on its way out or on its way back (BACKUP_LOCK and RESTORE_LOCK are
        free), within `within` seconds."""
        deadline = time.monotonic() + within
        while (hub.BACKUP_LOCK.locked() or hub.RESTORE_LOCK.locked()) and time.monotonic() < deadline:
            time.sleep(0.02)
        return not (hub.BACKUP_LOCK.locked() or hub.RESTORE_LOCK.locked())

    def send(self, data, query="", request_id=None, client="founderizer-swift/1/test", timeout=20):
        req = urllib.request.Request(self.base + "/ui/restore?db=test-generation" + query, data=data, method="POST",
                                     headers={"Content-Type": "application/zip", "X-Fleet-Client": client,
                                              "X-Fleet-Request-Id": request_id or str(uuid.uuid4())})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as r:
                self.answer_headers = dict(r.headers)
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            with e:
                self.answer_headers = dict(e.headers)
                return e.code, json.load(e)


# ---------------------------------------------------------------- what the owner gets

class Copy(Fixture):
    def test_the_copy_is_the_records_and_the_owner_s_own_configuration(self):
        """The database alone is not the fleet: `team.json`, the profiles and the owner's knowledge live only in
        the checkout, whose bare repository is on the same disk. The records are copied page by page, so each row
        keeps its row id: ui_requests is a table whose row id is a key, with no INTEGER PRIMARY KEY, and a copy made
        row by row (a dump, or VACUUM INTO, which SQLite's documentation lets renumber) gives a later row an id of an
        earlier one that was deleted."""
        self.work()
        for n in range(6):
            hub.q("INSERT INTO ui_requests(request_id,kind,event_id,created,client) VALUES(?,'message',?,1,'t')",
                  (f"request-{n}", n))
        hub.q("INSERT INTO ui_requests(rowid,request_id,kind,event_id,created,client) "
              "VALUES(-4,'request-below','message',9,1,'t')")          # some rows have a row id below 0
        hub.q("DELETE FROM ui_requests WHERE request_id IN ('request-0','request-1','request-2')")
        rows = [tuple(r) for r in hub.q("SELECT rowid, request_id FROM ui_requests ORDER BY rowid")]
        self.assertEqual([r[0] for r in rows], [-4, 4, 5, 6])
        code, headers, data = self.download()
        self.assertEqual(code, 200)
        self.assertEqual(headers["Content-Type"], "application/zip")
        self.assertEqual(headers["X-Fleet-Backup-SHA256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(int(headers["Content-Length"]), len(data))
        zf = zipfile.ZipFile(io.BytesIO(data))
        self.assertEqual(sorted(zf.namelist()),
                         ["RESTORE.md", "config/knowledge/owner/brand.md", "config/profiles/vps.md",
                          "config/team.json", "fleet.json", "fleet.sqlite3"])
        self.assertEqual(zf.read("config/profiles/vps.md").decode(), PROFILE)
        self.assertEqual(json.loads(zf.read("config/team.json")), OWNER)
        records = self.opened(zf.read("fleet.sqlite3"))
        self.assertEqual(records.execute("SELECT title FROM tasks").fetchone()[0], "Write the October report")
        self.assertEqual([tuple(r) for r in records.execute("SELECT rowid, request_id FROM ui_requests "
                                                            "ORDER BY rowid")], rows)

    def test_the_copy_names_the_machines_whose_vault_it_cannot_carry(self):
        """The one thing a copy cannot hold: each store key is in a folder only that machine's vault user can
        open, and a second key would leave every saved value unreadable. So it is named, not hidden."""
        manifest = json.loads(zipfile.ZipFile(io.BytesIO(self.download()[2])).read("fleet.json"))
        self.assertEqual(manifest["vault"], {"vps": {"machine": "vps", "mode": "broker",
                                                     "recipient": OWNER["agents"]["vps"]["vault_recipient"]}})
        notes = zipfile.ZipFile(io.BytesIO(self.download()[2])).read("RESTORE.md").decode()
        self.assertIn("vault store keys", notes)
        self.assertIn("vps on vps (broker)", notes)
        self.assertIn("python3 -m hub --restore", notes)

    def test_the_copy_names_the_key_that_the_mac_app_can_add_to_it(self):
        """RESTORE.md says that no key is in the copy as the hub made it, and names the one that the Mac app can add
        after it, owner-access.key, root on each server that its holder reaches (VAULT.md, the copy's key). Bug: the
        notes tell the owner that a copy which opens root on their servers is safe to keep with their own files."""
        notes = zipfile.ZipFile(io.BytesIO(self.download()[2])).read("RESTORE.md").decode()
        self.assertIn("**One exception: `owner-access.key`.**", notes)
        self.assertIn("can hold that file", notes)
        self.assertIn("logs in there as", notes)

    def test_the_copy_says_to_read_the_open_tasks_before_they_run_again(self):
        """Records from an hour ago hold tasks that were open an hour ago, and their agents cannot know what the
        old machine did afterwards. That is rule 9, and after a restore it is the owner's to apply."""
        notes = zipfile.ZipFile(io.BytesIO(self.download()[2])).read("RESTORE.md").decode()
        self.assertIn("rule 9", notes)
        self.assertIn("check before repeating", notes)

    def test_the_copy_carries_no_clock_of_its_own_in_its_entries(self):
        """Every entry has one fixed date, so two copies differ only where the fleet differs, and the zip says
        nothing about the hub machine's time zone."""
        zf = zipfile.ZipFile(io.BytesIO(self.download()[2]))
        self.assertEqual({one.date_time for one in zf.infolist()}, {(1980, 1, 1, 0, 0, 0)})

    def test_a_skill_file_of_a_copy_s_key_name_from_an_older_copy_is_left_out_of_the_restore(self):
        """A copy taken before such names were refused (lifecycle.COPY_KEY_NAMES) can list a skill file named
        owner-access.key under config/: the restore leaves that one member out and takes the rest, so the owner's
        older copy still restores, and no file of that name comes back onto the configuration ref."""
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        old = zipfile.ZipFile(io.BytesIO(data))
        members = {name: old.read(name) for name in old.namelist()}
        planted, body = "config/skills/vps/deploy/Owner-Access.Key", b"not the key\n"
        members[planted] = body
        manifest = json.loads(members["fleet.json"])
        manifest["files"][planted] = {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        members["fleet.json"] = json.dumps(manifest).encode()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, member in members.items():
                zf.writestr(name, member)
        config = self.bundle(buffer.getvalue())["config"]
        self.assertNotIn(planted[len(hub.BACKUP_CONFIG):], config)
        self.assertIn("team.json", config)

    def test_each_copy_that_the_hub_serves_is_one_that_a_restore_takes(self):
        """A restore takes at most BACKUP_ENTRIES_MAX entries and BACKUP_DIRECTORY_MAX of central directory, and reads
        at most BACKUP_MANIFEST_MAX of its fleet.json. A fleet could state more in a small copy, and the owner would
        learn it only at the restore, when the old machine is gone. So the backup refuses such a copy at once (413),
        with the limits of the restore, which refuses it too. For a client without X-Fleet-Zip64 (the Mac app of an
        older release), the restore unpacks at most RESTORE_UNPACK of a copy's files, and records of more than
        COPY_FORMAT_MAX bytes would need Zip64, which it does not read: they go into it as a packed member, which a
        restore takes (hub.records_packed). A client with the header gets neither: the room on the disk of its restore
        bounds the files (F14 piece 8; Restore's test of the room on its disk). The bugs that it catches: a copy over
        2 GiB sent to the old app, which refuses it each hour; a new client refused for its size."""
        self.work()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        package = zipfile.ZipFile(io.BytesIO(data))
        files = sum(entry["bytes"] for entry in json.loads(package.read("fleet.json"))["files"].values())
        self.bundle(data)
        for limit, value, words in (
                ("RESTORE_UNPACK", files // 2, r"^the copy holds [\d,]+ MiB of files, and a restore unpacks at most "
                                               r"[\d,]+ MiB$"),
                ("BACKUP_ENTRIES_MAX", len(package.infolist()) - 1,
                 r"^the copy holds more than [\d,]+ files, and a restore takes at most [\d,]+$"),
                ("BACKUP_DIRECTORY_MAX", hub.zip_directory_bytes(data) - 1,
                 r"^the copy's list of files is larger than \d+ MiB, and a restore reads at most \d+ MiB$"),
                ("BACKUP_MANIFEST_MAX", package.getinfo("fleet.json").file_size // 2,
                 r"^the copy's fleet.json is larger than \d+ MiB, and a restore reads at most \d+ MiB$")):
            with self.subTest(limit), patch.object(hub, limit, value):
                code, _headers, body = self.download()
                self.assertEqual(code, 413)
                self.assertRegex(json.loads(body)["error"], words)
                if limit != "RESTORE_UNPACK":       # the hub's own restore: the room on its disk bounds the files
                    with self.assertRaises(hub.Refusal):
                        self.bundle(data)
                code, _headers, body = self.download(zip64=True)
                if limit == "RESTORE_UNPACK":
                    self.assertEqual(code, 200)
                    self.bundle(body)
                else:
                    self.assertEqual(code, 413)
                    self.assertRegex(json.loads(body)["error"], words)
        with patch.object(hub, "COPY_FORMAT_MAX", package.getinfo("fleet.sqlite3").file_size - 1):
            for zip64 in (False, True):
                with self.subTest("COPY_FORMAT_MAX", zip64=zip64):
                    code, _headers, body = self.download(zip64=zip64)
                    self.assertEqual(code, 200)
                    self.assertEqual(hub.BACKUP_DB_PACKED in zipfile.ZipFile(io.BytesIO(body)).namelist(), not zip64)
                    self.bundle(body)
        self.assertEqual(self.copy_files(), [])

    def test_records_that_need_zip64_are_refused_to_a_client_without_it(self):
        """A client without X-Fleet-Zip64 gets no copy with Zip64: records past ZIP64_LIMIT that copy_fits did not
        refuse (a caller of backup_bundle), and records inside it that deflate makes larger than it, are refused with
        copy_over_format, as before F14 piece 8, and nothing stays on the disk. The bug that it catches: the old Mac app
        sent a copy that it refuses as "not a copy of a fleet", each hour (CopyKeeper's retry)."""
        self.work()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        size = zipfile.ZipFile(io.BytesIO(data)).getinfo("fleet.sqlite3").file_size
        real = zipfile._get_compressor

        def stored_blocks(compress_type, compresslevel=None):
            if compress_type == zipfile.ZIP_DEFLATED:
                return zlib.compressobj(0, zlib.DEFLATED, -15)
            return real(compress_type, compresslevel)
        with patch.object(zipfile, "ZIP64_LIMIT", size), patch.object(zipfile, "_get_compressor", stored_blocks):
            code, _headers, body = self.download()
        self.assertEqual((code, json.loads(body)["code"]), (413, "copy_over_format"))
        self.assertEqual(self.copy_files(), [])
        with patch.object(zipfile, "ZIP64_LIMIT", 16 * 1024):
            with self.assertRaises(hub.Refusal) as refused, hub.LOCK:
                hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
            self.assertEqual((refused.exception.status, refused.exception.extra["code"]),
                             (413, "copy_over_format"))
            with hub.LOCK:
                path, _manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name), zip64=True)
        self.assertGreater(zipfile.ZipFile(path).getinfo("fleet.sqlite3").file_size, 16 * 1024)

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "app")),
                         "the apps' folder app/ is not in this tree (the published repository has none)")
    def test_the_hub_takes_what_the_mac_app_takes_of_a_copy(self):
        """The Mac app reads a copy before it sends it to a restore (FleetRestore.swift), and refuses one of more
        entries or more bytes of central directory than its limits, or with a larger fleet.json. The hub's backup and
        restore have the same three limits, so that each copy that the hub serves is one that both restore: a limit
        that changed on one side alone would serve copies that the other refuses."""
        with open(os.path.join(ROOT, "app", "Sources", "FleetCore", "FleetRestore.swift"), encoding="utf-8") as f:
            source = f.read()
        found = {limit: re.findall(pattern, source) for limit, pattern in (
            ("BACKUP_ENTRIES_MAX", r"guard count <= ([\d_]+), size <= \d+ << \d+, offset <= total,"),
            ("BACKUP_DIRECTORY_MAX", r"size <= (\d+ << \d+), offset <= total, size <= total - offset"),
            ("BACKUP_MANIFEST_MAX", r"FleetManifest\.manifestMember, in: file, limit: (\d+ << \d+)\)"))}
        for limit, values in found.items():
            self.assertEqual(len(values), 1, (limit, values))           # one place in the app's source says it
            first, _, shift = values[0].replace("_", "").partition(" << ")
            self.assertEqual(int(first) << int(shift or 0), getattr(hub, limit), limit)

    def test_the_hub_holds_its_lock_while_it_reads_a_copy_and_not_while_it_packs_it(self):
        """While LOCK is held the hub answers nobody, and the sums and the compression of a copy take seconds: 7.4
        for 358 MB of records (measured on 17 November 2026). So the route holds the lock for the reads only, which
        must be of one moment. And it makes and sends one copy at a time, under a lock of its own (BACKUP_LOCK): two
        requests at the same time hold two copies on the hub's disk.

        Where the records have a read connection (WAL mode, readers_for), that connection holds their moment, and the
        records' file is written from it with LOCK free: on this Mac the file of 420 MB of records took 1.1 s, where
        DB.serialize() under the lock took 0.26 s. A write that comes after the moment is not in the copy, which is
        then of one moment with its configuration. While it is made and sent it is a copy on its way, which holds an
        update's start (copies_going)."""
        calls, folders = [], []     # each call of the parts, in order: a second pack inside the lock is seen too

        def watched(name, then=None):
            real = getattr(hub, name)

            def call(*args):        # LOCK: of the thread that serves the request; BACKUP_LOCK: of this one request
                calls.append((name, hub.LOCK._is_owned(), hub.BACKUP_LOCK.locked(), args[0] is hub.DB) if
                             name == "records_file" else (name, hub.LOCK._is_owned(), hub.BACKUP_LOCK.locked()))
                if name == "records_file":      # a new folder of mode 700 beside the records, and of no other disk
                    folders.append((os.path.dirname(args[1]), os.stat(args[1]).st_mode & 0o777))
                if then:
                    then()
                return real(*args)
            return patch.object(hub, name, call)
        with watched("backup_read"), watched("backup_packed"), watched("records_file"):
            self.assertEqual(self.download()[0], 200)
        self.assertEqual(calls, [("backup_read", True, True), ("records_file", True, True, True),
                                 ("backup_packed", False, True)])
        self.assertTrue(self.copy_ended())
        self.assertEqual(hub.wal_on(), (True, None))
        hub.readers_for(self.path)
        self.addCleanup(hub.readers_for, None)
        calls.clear()
        later = lambda: hub.q("INSERT INTO notes(task,agent,ts,text) VALUES(1,'vps',2,'a write after the moment')")
        with watched("backup_read"), watched("backup_packed", then=later), watched("records_file"):
            code, _headers, data = self.download()
        self.assertEqual(code, 200)
        self.assertEqual(calls, [("backup_read", True, True), ("backup_packed", False, True),
                                 ("records_file", False, True, False)])
        self.assertEqual(hub.q1("SELECT count(*) n FROM notes WHERE text='a write after the moment'")["n"], 1)
        self.assertEqual(folders, [(os.path.dirname(self.path), 0o700)] * 2)
        going = []
        with watched("backup_packed", then=lambda: going.append(hub.copies_going())):
            self.assertEqual(self.download()[0], 200)
        self.assertEqual(going, [["a copy goes to the owner's computer"]])
        self.assertTrue(self.copy_ended())
        self.assertEqual(hub.copies_going(), [])
        records = self.opened(zipfile.ZipFile(io.BytesIO(data)).read("fleet.sqlite3"))
        self.assertEqual(records.execute("SELECT count(*) FROM notes WHERE text='a write after the moment'")
                         .fetchone()[0], 0)
        self.assertEqual(self.copy_files(), [])

    def test_a_copy_of_records_in_wal_mode_is_records_that_a_restore_opens(self):
        """The hub keeps its records in WAL mode since 11 November 2026 (hub.wal_on), and DB.serialize() copies the
        header of that mode, which SQLite opens from no image in memory: a restore refused such a copy as records that
        "cannot be opened". The copy has the header of rollback mode, and a restore reads it."""
        self.assertEqual(hub.wal_on(), (True, None))
        self.work()
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(20)[18:20], b"\x02\x02")       # the hub's own records, in WAL mode
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        records = zipfile.ZipFile(io.BytesIO(data)).read("fleet.sqlite3")
        self.assertEqual(records[18:20], b"\x01\x01")
        self.assertEqual(self.bundle(data)["manifest"]["fleet_id"], hub.fleet_id())
        # the image itself, in memory, as a hub from before 22 November 2026 reads it where its Python can hold one
        if hasattr(sqlite3.Connection, "deserialize"):
            copy = sqlite3.connect(":memory:")
            self.addCleanup(copy.close)
            copy.deserialize(records)
            self.assertEqual(copy.execute("SELECT title FROM tasks").fetchone()[0], "Write the October report")

    def test_a_copy_made_after_text_was_cleared_does_not_hold_it(self):
        """A person's removal clears their words where they stand and deletes their messages (hub.person_remove), and
        SQLite leaves cleared text in the pages of its file unless secure_delete is on. A copy of the records has
        those pages as they are. So the hub turns the setting on at its start (hub.secure_delete_on), whatever its
        build of SQLite does by itself: a copy that the owner saves after a removal holds none of the removed words."""
        def copy_after_clearing(marker):
            ids = [hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(1,'vps',?,?)", (hub.now(), "x" * 300 + marker))
                   for _ in range(2)]
            hub.q("UPDATE notes SET text='cleared' WHERE id=?", (ids[0],))
            hub.q("DELETE FROM notes WHERE id=?", (ids[1],))
            code, _headers, data = self.download()
            self.assertEqual(code, 200)
            return zipfile.ZipFile(io.BytesIO(data)).read("fleet.sqlite3")
        hub.DB.execute("PRAGMA secure_delete=OFF")
        self.assertIn(b"Calle-Zafiro-7781", copy_after_clearing("Calle-Zafiro-7781"))      # SQLite, left to itself
        self.assertTrue(hub.secure_delete_on())
        self.assertNotIn(b"Calle-Zafiro-9431", copy_after_clearing("Calle-Zafiro-9431"))
        self.assertIn("secure_delete_on()", inspect.getsource(hub.main))    # each start of the hub turns it on

    def test_a_copy_whose_records_say_wal_mode_is_read_too(self):
        """Records with the header of WAL mode in a copy (a hub's file put in a zip by hand) pass the check of a
        restore all the same, and read_bundle hands them on unchanged: the hub that starts on them opens a file, which
        SQLite opens in either mode."""
        self.work()
        zf = zipfile.ZipFile(io.BytesIO(self.download()[2]))
        members = {name: zf.read(name) for name in zf.namelist()}
        walled = members["fleet.sqlite3"][:18] + b"\x02\x02" + members["fleet.sqlite3"][20:]
        manifest = json.loads(members["fleet.json"])
        manifest["files"]["fleet.sqlite3"] = {"bytes": len(walled), "sha256": hashlib.sha256(walled).hexdigest()}
        members.update({"fleet.sqlite3": walled, "fleet.json": json.dumps(manifest).encode()})
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as out:
            for name, body in members.items():
                out.writestr(name, body)
        self.assertEqual(self.bundle(buffer.getvalue())["records"], walled)
        # and its check wrote nothing beside them: no WAL and no shared memory file (hub.records_opened, immutable)
        self.assertEqual([name for name in os.listdir(self.tmp.name) if name.startswith("read.records")],
                         ["read.records"])

    def test_a_copy_goes_out_through_files_and_never_whole_in_memory(self):
        """The hub built a whole copy in its memory and sent it as one block, so it refused one of more than 256 MiB
        (the owner, 22 November 2026: "why is there a backup limit? it shouldn't?"), and the copy of 358 MB of records
        held 950 MB more. Now the records go to a file beside them, are packed as they are read, and the zip goes out
        in pieces: a copy of 24 MiB of records that do not pack is made and sent with a peak of Python's memory of a
        few MiB, to a client that reads it in pieces too, and the folder of its files is gone when the answer ends.
        The bug that it catches: a later change reads the records' file or the zip whole again."""
        self.work()
        self.records_of(24)
        tracemalloc.start()
        try:
            status, headers, size, digest, path = self.download_in_pieces()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(status, 200)
        self.assertGreater(size, 24 << 20)
        self.assertEqual((int(headers["Content-Length"]), headers["X-Fleet-Backup-SHA256"]), (size, digest))
        self.assertLess(peak, 8 << 20)
        self.assertEqual(self.copy_files(), [])
        self.assertEqual(hub.served_copies()[-1]["bytes"], size)
        bundle = hub.read_bundle(path, os.path.join(self.tmp.name, "read.records"))
        self.assertEqual(bundle["records_bytes"], json.loads(zipfile.ZipFile(path).read("fleet.json"))["files"]
                         ["fleet.sqlite3"]["bytes"])
        with hub.records_opened(bundle["records"]) as records:
            self.assertEqual(records.execute("SELECT count(*), sum(length(x)) FROM ballast").fetchone(),
                             (384, 24 << 20))

    def test_no_file_of_a_copy_stays_when_its_client_goes_or_its_hub_was_killed(self):
        """The owner's rule of 18 October 2026: no copy stays on a host. A client that goes in the middle of a copy
        ends its answer, its folder goes with it, and the next copy can start. A hub that was killed while it made or
        sent one leaves its folder, and the next start removes it before it takes its records; a file or a link of
        that name, and any other folder, stay where they are."""
        self.work()
        self.records_of(24)         # more than the two sides of a socket hold on this Mac, so the hub is still sending
        port = self.server.server_port
        with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
            s.sendall(f"GET /ui/backup?db=test-generation HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                      f"X-Fleet-Client: founderizer-swift/1/test\r\n\r\n".encode())
            got = b""
            while len(got) < 1 << 16:
                piece = s.recv(1 << 16)
                self.assertTrue(piece, got[:200])
                got += piece
            self.assertTrue(got.startswith(b"HTTP/1.1 200 "), got[:200])
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))     # a reset: the client is gone
        self.assertEqual(self.copy_files(), [])
        self.assertEqual(self.download()[0], 200)
        self.assertTrue(self.copy_ended(), "a copy's answer did not end")  # its folder goes after its last byte
        self.assertEqual(self.copy_files(), [])     # that copy's folder went too (after the client's last byte)
        # what a hub that was killed in the middle of a copy leaves, and what has a name like it and stays
        here = os.path.dirname(self.path)
        left = os.path.join(here, hub.COPY_PART + "k1ll3d")
        os.makedirs(left, mode=0o700)
        with open(os.path.join(left, hub.COPY_ZIP), "wb") as f:
            f.write(b"PK\x03\x04 half a copy")
        elsewhere = os.path.join(self.tmp.name, "elsewhere")
        os.makedirs(elsewhere)
        with open(os.path.join(elsewhere, "kept.txt"), "w") as f:
            f.write("not a copy")
        os.symlink(elsewhere, os.path.join(here, hub.COPY_PART + "link"))
        with open(os.path.join(here, hub.COPY_PART + "file"), "w") as f:
            f.write("not a folder")
        os.makedirs(os.path.join(here, "founderizer-records-x"))
        self.assertEqual(hub.copy_leftovers_gone(self.path), 1)
        self.assertEqual(self.copy_files(), [hub.COPY_PART + "file", hub.COPY_PART + "link"])
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "kept.txt")))
        self.assertTrue(os.path.isdir(os.path.join(here, "founderizer-records-x")))
        source = inspect.getsource(hub.main)        # each start, after it holds the records and before it takes them
        self.assertLess(source.index("hub_lock(db_path)"), source.index("copy_leftovers_gone(db_path)"))
        self.assertLess(source.index("copy_leftovers_gone(db_path)"), source.index("take_restore(db_path)"))

    def test_a_copy_that_the_hub_s_disk_has_no_room_for_is_refused_before_anything_is_written(self):
        """A copy takes up to two times the records on the hub's disk for a moment, and a full disk stops the hub
        itself, so 256 MiB stay free beside the copy's files. With less room than that on the disk of the records, the
        hub refuses with its code, says the sizes as the Mac app writes them, writes nothing and records no copy as
        served. And with that room it makes the copy, also on a disk with less than DISK_LOW free: the copy was made in
        memory before, with no room on the disk at all, so a reserve of 2 GiB took the daily copy from a hub whose disk
        is nearly full. The bugs that it catches: a copy that fills the hub's disk; a copy refused on a disk that has
        room for it; words that say a copy needs 2 GiB more than it does; words near the bound that say that the disk
        has what the copy needs (free rounded down, need rounded up: the validator's finding W1)."""
        self.work()
        records = hub.q1("PRAGMA page_count")[0] * hub.q1("PRAGMA page_size")[0]
        need, asked = 2 * records + (256 << 20), []      # the copy's two files and its own reserve
        room = functools.partial(self.room, asked=asked)
        with room(need - 1):
            code, _headers, body = self.download()
        self.assertEqual(code, 507)
        self.assertEqual(json.loads(body), {
            "code": "copy_no_room",
            "names": {"free": hub.size_words(need - 1, "down"), "need": hub.size_words(need, "up")},
            "error": f"Your server has {hub.size_words(need - 1, 'down')} of free space. Founderizer needs "
                     f"{hub.size_words(need, 'up')} to create a backup."})
        self.assertLess(need, 300 << 20)                # some 256 MB for these small records, never 2 GB and more
        self.assertEqual(asked, [os.path.dirname(self.path)])
        self.assertEqual(self.copy_files(), [])
        self.assertIsNone(hub.kv_get("backup_served"))
        with room(need):
            self.assertEqual(self.download()[0], 200)
        with room(int(1.2 * (1 << 30))):                # room for the copy, and less than DISK_LOW: the copy is made
            self.assertLess(int(1.2 * (1 << 30)), hub.DISK_LOW)
            self.assertEqual(self.download()[0], 200)
        self.assertEqual(self.copy_files(), [])
        bound = int(1.13 * (1 << 30))                   # a copy that needs some 1.1 GB, and 1 MiB less free
        with patch.object(hub, "COPY_RESERVE", bound - 2 * records), room(bound - (1 << 20)):
            code, _headers, body = self.download()
        self.assertEqual((code, json.loads(body)["names"]), (507, {"free": "1.1 GB", "need": "1.2 GB"}))

    def test_the_end_record_is_found_as_far_as_python_3_10_finds_it(self):
        """zipfile of Python 3.10 and 3.11 (Ubuntu 22.04's, Debian 12's) looks for a ZIP's end record in its last 65,536
        bytes and 22, one more than 3.12 and later, which refuse a record that stands there. The hub reads a copy's
        directory before zipfile does (zip_end_record, zip_file_shape), so it looks as far as that zipfile: else a copy
        whose end record stands 65,558 bytes from its end reads as no ZIP here, and zipfile of 3.10 then reads its
        directory of 5 MiB whole. The value of the hub's own function is checked, because this Python's zipfile refuses
        such a file by itself (a finding of Fable's read of 22 November 2026). The bug that it catches: a search that
        stops one byte short."""
        data = many_entries(15_000, comment=300) + bytes(1 << 16)
        end = len(data) - (1 << 16) - 22
        stated = struct.unpack_from("<I", data, end + 12)[0]
        self.assertEqual(data[end:end + 4], b"PK\x05\x06")
        self.assertGreater(stated, hub.BACKUP_DIRECTORY_MAX)
        self.assertEqual(hub.zip_end_record(data), (end, stated))
        self.assertEqual(hub.zip_directory_bytes(data), stated)
        self.assertEqual(hub.zip_file_shape(io.BytesIO(data)), (0, stated))     # refused before zipfile reads it

    def test_a_zip64_end_record_is_read_only_in_the_form_that_the_hub_writes(self):
        """F14 piece 8: a copy whose records pass ZIP64_LIMIT ends with zipfile's Zip64 end record and its locator, and
        the hub reads its central directory from that record before zipfile does (zip_file_shape). zipfile of Python
        3.10 and 3.11 reads the record of 56 bytes right before the locator, and 3.12 and later the one where the
        locator says, with data of its own between them: so the hub takes only the form in which both are the same
        record, on one disk, with one count, and a directory that ends where it begins; each other form reads as a
        directory of 0xFFFFFFFF, which no copy has, and is refused before zipfile reads it. The bugs that it catches: a
        copy of the hub's own that its restore refuses; a reader that takes a field that it does not bound."""
        data = zip64_package()
        record, locator = len(data) - 22 - 20 - 56, len(data) - 22 - 20
        self.assertEqual((data[record:record + 4], data[locator:locator + 4]), (b"PK\x06\x06", b"PK\x06\x07"))
        directory = struct.unpack_from("<Q", data, record + 40)[0]
        self.assertEqual(hub.zip_file_shape(io.BytesIO(data)), (2, directory))
        self.assertEqual(zipfile.ZipFile(io.BytesIO(data)).namelist(), ["fleet.json", "RESTORE.md"])
        self.assertEqual(hub.zip_directory_bytes(data), 0xFFFFFFFF)     # an Office file's reader takes no Zip64

        def changed(at, form, value, *more):
            out = bytearray(data)
            struct.pack_into(form, out, at, value)
            if more:
                struct.pack_into(*more[1:2], out, more[0], *more[2:])
            return io.BytesIO(bytes(out))
        for name, broken in (("a locator of two disks", changed(locator + 16, "<I", 2)),
                             ("a locator on another disk", changed(locator + 4, "<I", 1)),
                             ("a locator that names another place", changed(locator + 8, "<Q", record - 1)),
                             # 3.12 reads the record a byte earlier, after a directory that ends there: 3.11 another
                             ("a locator and a directory a byte earlier", changed(locator + 8, "<Q", record - 1,
                                                                                  record + 48, "<Q",
                                                                                  record - directory - 1)),
                             ("a record with data of its own", changed(record + 4, "<Q", 45)),
                             ("a record on another disk", changed(record + 16, "<I", 1)),
                             ("a directory on another disk", changed(record + 20, "<I", 1)),
                             ("two counts that differ", changed(record + 24, "<Q", 3)),
                             ("a directory that ends before the record", changed(record + 48, "<Q",
                                                                                 record - directory - 1)),
                             ("a record that is not one", changed(record, "<I", 0x06064B51))):
            with self.subTest(name):
                self.assertEqual(hub.zip_file_shape(broken)[0], 0)
                self.assertGreater(hub.zip_file_shape(broken)[1], hub.BACKUP_DIRECTORY_MAX)
        self.assertEqual(hub.zip_file_shape(io.BytesIO(data[record + 1:])), (0, 0xFFFFFFFF))   # no room for the record

    def test_the_end_record_after_a_zip64_record_states_what_zipfile_writes_there(self):
        """zipfile writes in the end record after its Zip64 end record each number of the Zip64 record, or 0xFFFF and
        0xFFFFFFFF where it does not fit, and disks 0. zipfile reads the Zip64 record's numbers and a reader without
        Zip64 those of the end record, so a copy whose two records differ is read two ways; the hub takes it in no
        other form (reader A of T-7364). The bug that it catches: such a copy passes zip_file_shape."""
        data = zip64_package()
        end = len(data) - 22
        self.assertEqual(hub.zip_file_shape(io.BytesIO(data))[0], 2)
        for name, at, form, value in (("a disk of 1", 4, "<H", 1), ("the directory's disk 1", 6, "<H", 1),
                                      ("a count here of 3", 8, "<H", 3), ("a count of 3", 10, "<H", 3),
                                      ("a directory a byte larger", 12, "<I",
                                       struct.unpack_from("<I", data, end + 12)[0] + 1),
                                      ("a directory a byte later", 16, "<I",
                                       struct.unpack_from("<I", data, end + 16)[0] + 1)):
            with self.subTest(name):
                out = bytearray(data)
                struct.pack_into(form, out, end + at, value)
                self.assertEqual(hub.zip_file_shape(io.BytesIO(bytes(out))), (0, 0xFFFFFFFF))

    def test_a_copy_inside_the_zip64_bound_is_the_copy_of_before(self):
        """F14 piece 8: the hub writes Zip64 only where a size or an offset of the copy passes ZIP64_LIMIT, so a copy
        inside it keeps the one form that a hub wrote before, the only form that the released Mac app and take_backup
        read: no extra field, no Zip64 record, version 2.0 in each entry. The bug that it catches: Zip64 written into
        every copy, which the Mac app of today cannot put back and take_backup refuses."""
        self.work()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        self.assertNotIn(b"PK\x06\x06", data[-200:])
        self.assertNotIn(b"PK\x06\x07", data[-200:])
        for info in zipfile.ZipFile(io.BytesIO(data)).infolist():
            self.assertEqual((info.extra, info.extract_version, info.create_version), (b"", 20, 20), info.filename)
        self.bundle(data)

    def test_a_copy_has_the_bytes_that_zipfile_writes_of_its_files(self):
        """A copy that is no packed one is, byte for byte, the zip that each hub wrote before: its files in one order,
        each with the date of 1980 and packed at zlib's usual level, and Zip64 only where zipfile itself needs it. So
        the test writes the zip again with zipfile alone, from files that it compares first: fleet.json with its facts
        as sorted JSON, RESTORE.md with the text that the hub makes of them, and each other one with its size and
        SHA-256 there. The bugs that it catches: a piece of the records that is written twice, changed or not at all; a
        member that is stored, in another place or with another date; the records, an owner's file or a delivered file
        packed at another level."""
        self.work()
        outputs = ["outputs/T-4/report.md", "outputs/T-4/table.md"]
        for path in outputs[::-1]:
            text = (f"# {path}\n" + " ".join(str(n * n) for n in range(2000))).encode()     # other bytes at each level
            hub.q("INSERT INTO task_output_files(task, path, sha256, size, updated_at) VALUES(4,?,?,?,?)",
                  (path, hub.blob_put(text), len(text), hub.now()))
        hub.commit_kit_file("knowledge/owner/brand.md", text, "a longer text")      # and an owner's file of that kind
        vault = {"store": "sealed"}, {"in": hub.CENTRAL_MEMBER, "vault": True}
        order = ["fleet.json", "RESTORE.md", "fleet.sqlite3", *("config/" + path for path in hub.owner_files()),
                 "vault/central.json", *outputs]
        for zip64, limit in ((False, zipfile.ZIP64_LIMIT), (True, zipfile.ZIP64_LIMIT), (True, 16 * 1024)):
            with self.subTest(zip64=zip64, limit=limit), patch.object(zipfile, "ZIP64_LIMIT", limit), \
                    patch.object(hub, "central_backup", lambda: vault):
                code, _headers, data = self.download(zip64=zip64)
                self.assertEqual(code, 200, data[:300])
                again = io.BytesIO()
                with zipfile.ZipFile(io.BytesIO(data)) as zf, zipfile.ZipFile(again, "w") as other:
                    self.assertEqual(zf.namelist(), order)
                    self.assertGreater(zf.getinfo("fleet.sqlite3").file_size, hub.COPY_PIECE)
                    manifest = json.loads(zf.read("fleet.json"))
                    self.assertEqual((zf.read("fleet.json"), zf.read("RESTORE.md")),
                                     (json.dumps(manifest, indent=2, sort_keys=True).encode(),
                                      hub.restore_notes(manifest).encode()))
                    stated = manifest["files"]
                    self.assertEqual(sorted(stated), sorted(order[2:]))
                    for name in order:
                        body, info = zf.read(name), zipfile.ZipInfo(name)       # its date is that of 1980
                        if name in stated:
                            self.assertEqual({"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()},
                                             stated[name], name)
                        info.compress_type = zipfile.ZIP_DEFLATED
                        other.writestr(info, body)
                self.assertTrue(again.getvalue() == data, "the copy is not the zip that zipfile writes of its files")

    def test_a_copy_whose_records_the_disk_gives_differently_is_refused(self):
        """fleet.json comes first in the zip and states the SHA-256 of the records, so the hub reads their file two
        times: for that sum, and into the zip. A disk can give other bytes the second time and report no fault. The zip
        of them is whole, so the app kept that copy, and each restore refused it: the owner learned it on the day when
        the old machine was gone. Now there is no copy, nothing of it stays, and the next one is whole. In the second
        case the disk gives a byte less, so the log's two sizes differ. The third case is a copy that is packed once
        more, with Zip64, which reads the records a third time. The bugs that it catches: no look at the bytes that go
        into the zip; one at their size alone, or at the file once more after the zip has them; none at the second
        packing; a log that states the one size for the other."""
        self.work()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        self.bundle(data)
        served, real, written = hub.kv_get("backup_served"), zipfile._get_compressor, hub.records_file

        def stored_blocks(compress_type, compresslevel=None):       # records that pack to more than they are
            if compress_type == zipfile.ZIP_DEFLATED:
                return zlib.compressobj(0, zlib.DEFLATED, -15)
            return real(compress_type, compresslevel)

        def at_the_bound(source, folder):       # and the bound is their own size, whatever rows the copies before added
            path = written(source, folder)
            zipfile.ZIP64_LIMIT = os.path.getsize(path)
            return path
        for zip64, turn, short, packs, writes in ((False, 2, False, real, written), (True, 2, True, real, written),
                                                  (True, 3, False, stored_blocks, at_the_bound)):
            with self.subTest(zip64=zip64, turn=turn), patch.object(zipfile, "ZIP64_LIMIT", zipfile.ZIP64_LIMIT), \
                    patch.object(zipfile, "_get_compressor", packs), patch.object(hub, "records_file", writes):
                with self.other_bytes("records", turn, short) as reads, \
                        contextlib.redirect_stdout(io.StringIO()) as said:
                    code, _headers, body = self.download(zip64=zip64)
                self.assertEqual((len(reads), reads[-1][0] - reads[-1][1]), (turn, short))
                self.assertEqual(code, 503, body[:300])
                self.assertEqual(json.loads(body), {"error": OTHER_BYTES})
                self.assertEqual(said.getvalue(), OTHER_BYTES_LOG.format("fleet.sqlite3", *reads[-1]))
                self.assertEqual((self.copy_files(), hub.kv_get("backup_served")), ([], served))
                with contextlib.redirect_stdout(io.StringIO()) as said:
                    code, _headers, data = self.download(zip64=zip64)
                self.assertEqual((code, said.getvalue()), (200, ""))
                self.bundle(data)
                served = hub.kv_get("backup_served")

    def test_no_copy_is_asked_for_inside_a_write(self):
        """SQLite's backup answers "busy" to a source that is in a write, and Python asks it again for ever."""
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        with hub.transaction():
            hub.DB.execute("INSERT OR REPLACE INTO kv(k,v) VALUES('a write','that waits')")
            with self.assertRaisesRegex(RuntimeError, "outside a transaction"):
                hub.records_file(hub.DB, folder)
        self.assertEqual(os.listdir(folder), [])


# ---------------------------------------------------------------- what it cannot carry, and what to do then

class HubOnly(Fixture):
    """The copy holds the records and the owner's own configuration. Four things live on the hub machine's own
    disk and go with it: the Google tokens, the GitHub App key, the MCP credentials and the attachments. None of
    them is in a copy and none of them may ever be, so the copy's job is to say so — about this hub, with its
    own counts, and with the step that puts each one back."""

    def manifest(self):
        return json.loads(zipfile.ZipFile(io.BytesIO(self.download()[2])).read("fleet.json"))

    def notes(self):
        return zipfile.ZipFile(io.BytesIO(self.download()[2])).read("RESTORE.md").decode()

    def test_the_manifest_says_what_this_hub_had_on_its_own_disk(self):
        self.hub_that_has_been_used(google=2, mcp=1, attachments=3)
        self.assertEqual(self.manifest()["hub_only"], {
            "google": {"present": True, "accounts": 2, "client": True},
            "github_app": {"present": True},
            "mcp": {"present": True, "servers": 1},
            "attachments": {"present": True, "files": 3, "bytes": 3 * (len(MARKERS["attachment"]) + 5)}})

    def test_the_manifest_of_a_hub_that_has_none_of_them_says_that_too(self):
        """A hub with no Google, no App and no server is the ordinary new fleet, and the copy must not tell its
        owner to go and reconnect four things he never had."""
        self.assertEqual(self.manifest()["hub_only"], {
            "google": {"present": False}, "github_app": {"present": False}, "mcp": {"present": False},
            "attachments": {"present": False, "files": 0, "bytes": 0}})
        notes = self.notes()
        self.assertIn("**Nothing else.**", notes)
        self.assertNotIn("github-app.pem", notes)
        self.assertNotIn("Connect Google again", notes)

    def test_the_manifest_holds_counts_and_nothing_that_could_be_a_value(self):
        """The one property that makes this copy safe to keep beside the owner's own files. A count of accounts
        can never become a token; a name, a path or a fingerprint is the beginning of one, so none is recorded."""
        self.hub_that_has_been_used()
        for name, one in self.manifest()["hub_only"].items():
            for key, value in one.items():
                self.assertIsInstance(value, (bool, int), f"hub_only.{name}.{key} is not a count: {value!r}")

    def test_no_value_of_the_hub_s_own_files_reaches_the_copy(self):
        """**The test that matters.** The owner keeps this copy where he keeps his own files, which is right
        only while there is no credential in it. So: plant a hub with every one of its own files full, take a
        copy, and read every member of it — the manifest, the notes, the records, the configuration, and the
        raw zip under them — looking for anything that was in those files. Nothing may be found.

        A later change that decided it would be kind to carry the Google tokens, the App key or the attachments
        fails here, and should."""
        self.work()
        self.hub_that_has_been_used(google=2, mcp=2, attachments=3)
        data = self.download()[2]
        zf = zipfile.ZipFile(io.BytesIO(data))
        members = {name: zf.read(name) for name in zf.namelist()}
        for name, marker in MARKERS.items():
            self.assertNotIn(marker.encode(), data, f"the {name} of the hub is in the zip itself")
            for member, body in members.items():
                self.assertNotIn(marker.encode(), body, f"the {name} of the hub is in {member}")
        # And no member that is not one of the two things a copy is: the records, and the owner's own files.
        for name in members:
            self.assertTrue(name in ("fleet.json", "RESTORE.md", hub.BACKUP_DB) or name.startswith("config/"),
                            f"{name} is in this copy and is not the records or a file of the owner's")

    def test_a_sealed_google_file_is_counted_and_neither_its_key_nor_its_tokens_reach_the_copy(self):
        """Since 1.202 the Google file is sealed, and its key is in a file of its own outside `~/.fleet`. The copy
        counts the accounts as before, through the hub's own reader, and carries neither the key nor anything that
        the file holds: a copy and a key would open the file of a disk that somebody kept."""
        self.work()
        self.hub_that_has_been_used(google=2, mcp=0, attachments=0, sealed=True)
        with open(os.path.join(self.fleet_home, "google.json"), "rb") as f:
            self.assertNotIn(MARKERS["google_refresh"].encode(), f.read())
        self.assertEqual(self.manifest()["hub_only"]["google"],
                         {"present": True, "accounts": 2, "client": True, "sealed": True, "vault": False})
        notes = self.notes()
        self.assertIn("the 2 Google accounts you connected", notes)
        self.assertIn("It is sealed with the key in `~/.config/founderizer/google-file.key` on the same machine, which "
                      "this copy does not hold either: the file is of no use without it.", " ".join(notes.split()))
        with open(self.google_key, encoding="ascii") as f:
            key = f.read().strip()
        data = self.download()[2]
        zf = zipfile.ZipFile(io.BytesIO(data))
        for body in [data] + [zf.read(name) for name in zf.namelist()]:
            for value in (key, key.upper(), MARKERS["google_refresh"], MARKERS["google_secret"]):
                self.assertNotIn(value.encode(), body)
            self.assertNotIn(bytes.fromhex(key), body)
        # A copy taken while the key cannot be read counts the file as there, and claims no number.
        os.chmod(self.google_key, 0o644)
        hub.GOOGLE_OPENED.update(last=None, key=None)
        self.assertEqual(self.manifest()["hub_only"]["google"], {"present": True, "sealed": True, "vault": False})
        self.assertIn("holds the Google accounts you connected.", self.notes())
        # Sealed with the central vault's key: the copy says that the vault keeps it, and a plain file has no key.
        os.chmod(self.google_key, 0o600)
        hub.GOOGLE_OPENED["vault"] = bytes(32)
        hub.google_store(hub.google_saved()[0])
        self.assertEqual(self.manifest()["hub_only"]["google"],
                         {"present": True, "accounts": 2, "client": True, "sealed": True, "vault": True})
        self.assertIn("It is sealed with a key that the hub's central vault keeps, which this copy does not hold "
                      "either: the file is of no use without it.", " ".join(self.notes().split()))
        self.hub_that_has_been_used(google=2, mcp=0, attachments=0)         # plain, as a hub from before wrote it
        self.assertNotIn("sealed", self.manifest()["hub_only"]["google"])
        self.assertNotIn("It is sealed", self.notes())

    def test_the_copy_tells_him_what_stops_working_and_what_to_go_and_find(self):
        """The whole point of the manifest's counts: the file says what *this* hub had, what each loss costs
        him, and the step that puts it back — the GitHub key first, because it is one file and it unblocks
        every task that touches code."""
        self.hub_that_has_been_used(google=2, mcp=1, attachments=3)
        notes = self.notes()
        self.assertIn("`~/.fleet/github-app.pem`", notes)
        self.assertIn("the 2 Google accounts you connected", notes)
        self.assertIn("the one MCP server you connected", notes)
        self.assertIn("held 3 files", notes)
        self.assertIn("no agent reads or writes any repository", notes)      # what it costs him, not what it is
        # and where he goes for it, as whole links, also to the Apps of an organization (until 21 November 2026 the
        # step said "github.com/settings/apps", a personal account's page with no https://)
        self.assertIn("make a new one on your App's page on GitHub: https://github.com/settings/apps lists the Apps of "
                      "your own account, and https://github.com/organizations/YOUR-ORGANIZATION/settings/apps, with "
                      "your organization's name in it, those of an organization.", " ".join(notes.split()))
        self.assertIn("https://github.com/organizations/YOUR-ORGANIZATION/settings/apps", notes)    # whole on its line
        self.assertIn("1. **Founderizer for Mac is at https://founderizer.com.**", notes)
        steps = notes[notes.index("## Putting it back"):]
        self.assertLess(steps.index("GitHub App key back"), steps.index("Connect Google again"), steps)
        self.assertIn("6. **Put a GitHub App key back.**", steps)
        # the places the apps have now (D-4): MCP servers are a group of Settings › Apps, and Restore is under Backup
        self.assertIn("in the app under Settings › Apps, MCP servers", steps)
        self.assertIn("**Restore copy**, in the app under Settings › Backup, and give it this file.", steps)
        for gone in ("Settings > MCPs", "System status", "under Details"):
            self.assertNotIn(gone, notes)

    def test_the_new_server_gets_the_lost_hub_s_address_before_the_install(self):
        """Each folder of the fleet names the hub by its address, so after a restore at another address each join ends
        well and no agent comes back. Bug: the page gives the install first or leaves the address out, or a try on a
        spare machine takes the address of a hub that works."""
        notes = " ".join(self.notes().split())
        step = notes[notes.index(" 2. **"):notes.index(" 3. **Restore copy**")]
        said = ["2. **A new small Linux server becomes the hub, one that has run no hub before.**",
                "**Before the install, give the new server the lost hub's address.**",
                "https://login.tailscale.com/admin/machines", "Choose Add device, then Linux server.",
                "Write down the lost hub's address. Then remove the lost hub from the list.",
                "change its IPv4 address to the one that you wrote down.", "**Then install the hub.**"]
        for words in said:
            self.assertIn(words, step)
        self.assertEqual(said, sorted(said, key=step.index))
        self.assertIn("While your hub still works, leave out the address part of step 2", notes)
        page = " ".join(Path(KIT, "HUB-INSTALL.md").read_text(encoding="utf-8").split())
        self.assertIn("Take a new server that has run no hub before, and give it the old hub's Tailscale address before "
                      "this line", page)

    def test_a_file_that_holds_nothing_yet_asks_him_to_put_nothing_back(self):
        """An `mcp.json` with no server in it is a file that is there and holds nothing. The manifest says both
        — it counts what it finds — and the notes say nothing, because "the 0 MCP servers you connected" is
        the kind of sentence that makes a man stop reading the one file he needs to read."""
        self.write_hub_file("mcp.json", json.dumps({"servers": {}}))
        self.write_hub_file("google.json", json.dumps({"client_id": "9.apps.googleusercontent.com",
                                                       "client_secret": MARKERS["google_secret"], "accounts": {}}))
        found = self.manifest()["hub_only"]
        self.assertEqual(found["mcp"], {"present": True, "servers": 0})
        self.assertEqual(found["google"], {"present": True, "accounts": 0, "client": True})
        notes = self.notes()
        self.assertNotIn("0 MCP servers", notes)
        self.assertNotIn("0 Google accounts", notes)
        # A client alone is nothing to put back since owner API 1.185: a new hub connects with Founderizer's own
        # Google client (its release brings the ID, founderizer.com the secret), so no step sends him to find a client
        # file. With the empty mcp.json, this hub had nothing at all to put back.
        self.assertIn("**Nothing else.**", notes)
        self.assertNotIn("client file", notes)
        self.assertNotIn("Connect Google again", notes)

    def test_a_file_the_hub_itself_would_refuse_is_counted_as_there_and_not_counted(self):
        """A `google.json` whose mode is wrong is one the hub will not read either. The copy says it is there,
        because that is true and he needs to know, and claims no number it does not have."""
        self.hub_that_has_been_used()
        os.chmod(os.path.join(self.fleet_home, "google.json"), 0o644)
        found = self.manifest()["hub_only"]
        self.assertEqual(found["google"], {"present": True})
        self.assertIn("holds the Google accounts you connected.", self.notes())


# ---------------------------------------------------------------- putting it back

class Restore(Fixture):
    """Fleet A's copy, onto a second machine that is empty."""

    def setUp(self):
        super().setUp()
        self.real_hubs = []

    def tearDown(self):
        # The real hubs end before OwnerAPI.tearDown removes the folder that they write in: a cleanup runs after
        # tearDown, and a file written during the removal made it fail with "Directory not empty".
        try:
            for proc in self.real_hubs:
                self.stop(proc)
        finally:
            super().tearDown()

    def copy_of_a_fleet(self):
        """What the owner saved from the hub he no longer has."""
        self.work()
        fleet = hub.fleet_id()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        return fleet, data

    def new_machine(self):
        """The hub the owner installed to stand in for the dead one: a fresh database, a fresh checkout and its
        own address, with the owner's Mac already claimed."""
        hub.DB.close()
        self.path = os.path.join(self.tmp.name, "new.db")
        self.connect()
        hub.kv_set("db_id", "test-generation")
        hub.TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.9"},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []}},
                    "hub": {"machine": "hub", "port": 8765}}
        self.kit = make_checkout(self.tmp.name, "new-kit", hub.TEAM, profiles=(("manager", "# Profile: manager\n"),),
                                 brand="# Brand\n\nNothing yet.\n")
        hub.CFG["team_path"] = os.path.join(self.kit, "team.json")
        hub.CFG["db_path"] = self.path
        hub._revision_cache.update(at=0.0, value=None)

    def start_real_hub(self):
        """The restart the hub asks for, done here: a real process on the staged records."""
        port = free_port()
        pipe, fds = parent_pipe(self.tmp.name)
        proc = subprocess.Popen([sys.executable, "-m", "hub", "--host", "127.0.0.1",
                                 "--port", str(port), "--db", self.path,
                                 "--team", os.path.join(self.kit, "team.json"),
                                 "--chat-apps", os.path.join(self.tmp.name, "chat-apps"), "--parent-pipe", str(pipe)],
                                pass_fds=fds, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=KIT,
                                env=dict(os.environ, HOME=self.tmp.name))     # its timer sweeps ~/.fleet/attachments
        self.real_hubs.append(proc)         # tearDown stops it
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 120         # until it answers or ends: a start on a loaded machine is slow
        while True:
            if proc.poll() is not None:
                self.fail("the restored hub did not start: " + proc.stdout.read())
            try:
                opener.open(f"http://127.0.0.1:{port}/health", timeout=PATIENCE).read()
                return proc, f"http://127.0.0.1:{port}"
            except (urllib.error.URLError, OSError):
                if time.monotonic() > deadline:
                    self.fail("the restored hub never answered in 120 seconds")
                time.sleep(0.2)

    @staticmethod
    def stop(proc):
        proc.kill()
        proc.wait(timeout=20)
        proc.stdout.close()

    def records(self):
        opened = sqlite3.connect(self.path)
        self.addCleanup(opened.close)
        opened.row_factory = sqlite3.Row
        return opened

    def test_a_copy_from_after_step_c_is_closed_before_its_configuration_reaches_the_ref(self):
        """Door's SHOULD of round 7 (UI-API.md 1.401): a copy whose records hold step (c)'s mark, put back onto a new
        machine whose repository has no mark, closes the configuration before the restore commits it to the ref: the
        repository's mark with the copy's fleet id, git daemon's setting off and the mark in the running hub's records,
        so neither /code/ nor git:// gives it with no key before the start that takes the copy. The bug: the restore
        commits the configuration while the running hub, with no mark, serves it to anyone until it restarts."""
        self.work()
        hub.kv_set(hub.CODE_KEYED_ONLY, hub.now() - 600)
        fleet = hub.fleet_id()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        self.new_machine()
        for patcher in (patch.dict(os.environ, {"HOME": self.tmp.name}),    # the git service's base path
                        patch.dict(hub._SERVED, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        served = os.path.join(self.tmp.name, hub.served_repository())
        self.assertEqual(served, os.path.join(self.tmp.name, "new-kit.git"))
        self.assertFalse(hub.config_keyed_only())
        seen, real = [], hub.commit_kit_file

        def commit(*args, **kw):
            seen.append((hub.config_keyed_only(), hub.config_daemon_said(served), hub.config_repo_mark(served)))
            return real(*args, **kw)
        with patch.object(hub, "commit_kit_file", commit):
            code, answer = self.send(data)
        self.assertEqual(code, 200, answer)
        self.assertEqual(seen[0][:2], (True, "false"))
        self.assertEqual(seen[0][2][1], fleet)

    def copy_from_after_step_c(self):
        """A copy of a fleet whose records hold step (c)'s mark, and a new machine to put it back on, whose git service
        serves its own repository (new-kit.git): (the copy, the served repository's path, the copy's fleet id)."""
        self.work()
        hub.kv_set(hub.CODE_KEYED_ONLY, hub.now() - 600)
        fleet = hub.fleet_id()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        self.new_machine()
        for patcher in (patch.dict(os.environ, {"HOME": self.tmp.name}),    # the git service's base path
                        patch.dict(hub._SERVED, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        return data, os.path.join(self.tmp.name, hub.served_repository()), fleet

    def keyed_state(self, served):
        """(step (c) on in the running hub's records, git daemon's setting, the repository's mark, a restore's row)."""
        return (hub.config_keyed_only(), hub.config_daemon_said(served), hub.config_repo_mark(served),
                hub.kv_get(hub.CODE_RESTORING))

    def test_a_copy_from_after_step_c_whose_staging_is_refused_leaves_step_c_as_it_was(self):
        """The reader's SHOULD of round 8 and Door's tests of round 9 (UI-API.md 1.401): when the staging of a copy from
        after step (c) does not finish (here the commit of its configuration is refused) and the configuration ref did
        not move, the values from before its close go back, each one as it was: a hub not in step (c) is not left in
        it, and a hub that was in it keeps its own time, setting and mark. No look of step (c) runs in that time. The
        bug: a refused restore that leaves a hub in step (c) for ever, before the fleet's own rule held."""
        data, served, fleet = self.copy_from_after_step_c()
        t1 = hub.now() - 60
        for was_on in (False, True):
            with self.subTest(was_on=was_on):
                if was_on:              # a hub in step (c) of its own
                    hub.kv_set(hub.CODE_KEYED_ONLY, t1)
                    git("--git-dir", served, "config", "daemon.uploadpack", "false")
                    hub.config_repo_mark_kept(served, t1)
                was = self.keyed_state(served)
                seen = []

                def refused(*args, **kw):
                    seen.append((hub.config_keyed_only(), hub.config_daemon_said(served), hub.CODE_KEYED_LOOK.locked()))
                    raise hub.Conflict("the configuration moved while the copy was put back")
                with patch.object(hub, "commit_kit_file", refused):
                    code, answer = self.send(data)
                self.assertEqual(code, 409, answer)
                self.assertEqual(seen, [(True, "false", True)])
                self.assertEqual(self.keyed_state(served), was)
                self.assertEqual(hub.kv_get(hub.CODE_KEYED_ONLY), str(t1) if was_on else None)
                self.assertFalse(hub.CODE_KEYED_LOOK.locked())

    def test_a_copy_from_after_step_c_keeps_step_c_on_when_its_configuration_reached_the_ref(self):
        """Door's MUST 7 of round 9: commit_kit_file can fail after its push landed, and a write after the commit can
        fail too. Then the copy's configuration is on the ref, so nothing is put back: step (c) stays on with the
        copy's time, git daemon serves the repository no more, and the log says why. The bug: an undo that opens the
        restored configuration to a fetch with no key."""
        data, served, fleet = self.copy_from_after_step_c()
        real = hub.commit_kit_file

        def landed(*args, **kw):
            real(*args, **kw)
            raise hub.KitFault(502, "the push answered late")
        with patch.object(hub, "commit_kit_file", landed):
            code, answer = self.send(data)
        self.assertEqual(code, 502, answer)
        on, daemon, mark, row = self.keyed_state(served)
        self.assertEqual((on, daemon, row), (True, "false", None))
        self.assertEqual(mark[1], fleet)
        said = [r["what"] for r in hub.q("SELECT what FROM log")]
        self.assertIn("a restore did not finish after its push started, so step (c) stays on: the copy's configuration "
                      "may be on the configuration ref", said)

    def test_a_restore_reads_each_value_first_and_keeps_a_put_back_that_failed(self):
        """Door's MUST 8 of round 9: a restore of a copy from after step (c) refuses before any write while git gives
        no answer about a value that it may have to put back (503, run it again), and a put-back that git cannot write
        stays in kv and goes back at the next look, with no step (c) in between; after three tries a new restore's
        refusal gives git's error and the way out, with no Retry-After (Door's SHOULD 3 of round 11). The bug: a value
        that was never read "put back" as a guess, or a failed put-back that nobody tries again or explains; and a
        refusal after those tries whose status the owner's app sends again and again (Door's NIT of round 13: a 422,
        which its RestoreRefusal.beforeAnyWrite holds)."""
        data, served, fleet = self.copy_from_after_step_c()
        real, commits, origin = hub.code_git, [], hub.config_kit_origin
        for read in ("daemon.uploadpack", hub.CODE_REPO_SINCE, hub.CODE_REPO_FLEET, "origin"):
            with self.subTest(read=read):
                def no_answer(*args, **kw):
                    return (128, "", "fatal: no answer") if read in args else real(*args, **kw)
                with patch.object(hub, "code_git", no_answer), patch.object(hub, "commit_kit_file",
                                                                             lambda *a, **k: commits.append(a)), \
                        patch.object(hub, "config_kit_origin", (lambda: None) if read == "origin" else origin):
                    code, answer = self.send(data)
                self.assertEqual(code, 503, answer)
                self.assertIn(hub.CODE_RESTORE_UNREAD, json.dumps(answer))
                self.assertEqual(self.answer_headers.get("Retry-After"), str(hub.CODE_RESTORE_RETRY))
                self.assertEqual((commits, self.keyed_state(served)), ([], (False, "", False, None)))

        def stuck(*args, **kw):         # the put-back of git daemon's setting fails
            return (255, "", "could not lock config file") if args[-2:] == ("--unset-all", "daemon.uploadpack") else \
                real(*args, **kw)

        def refused(*args, **kw):
            raise hub.Conflict("the configuration moved while the copy was put back")
        with patch.object(hub, "code_git", stuck), patch.object(hub, "commit_kit_file", refused):
            code, answer = self.send(data)
        self.assertEqual(code, 409, answer)
        on, daemon, mark, row = self.keyed_state(served)
        self.assertEqual((on, daemon, mark), (False, "false", False))
        self.assertIsNotNone(row)
        with patch.object(hub, "code_git", stuck):      # two more looks whose put-back git refuses
            for _ in range(2):
                self.assertFalse(hub.config_keyed_mark(hub.now(), served))
        with patch.object(hub, "code_git", stuck):      # its put-back still fails: git's error and the way out,
            code, answer = self.send(data)              # and no promise of a minute, in a refusal that the owner's
        self.assertEqual(code, 422, answer)             # app shows at once (RestoreRefusal.beforeAnyWrite)
        self.assertIn("could not lock config file", json.dumps(answer))
        self.assertIn("config.lock", json.dumps(answer))
        self.assertNotIn("Retry-After", self.answer_headers)
        self.assertFalse(hub.config_keyed_mark(hub.now(), served))     # the next look: it goes back
        self.assertEqual(self.keyed_state(served), (False, "", False, None))

    def test_a_restore_waits_for_a_look_of_step_c_outside_the_hubs_locks(self):
        """The validator's CH-S14, Door's MUST 9 of round 9 and his SHOULD of round 13: a restore that comes while a
        look of step (c) runs is refused from its head, at once and before its body is kept (503 with Retry-After); a
        look that starts while its body comes makes it wait outside KIT and LOCK, so every other writer and reader goes
        on meanwhile and no look runs during its staging, for at most CODE_RESTORE_LOOK seconds, then the same 503. The
        bugs: a restore that holds the hub's lock while it waits for a look that waits for that lock, a restore that
        goes on beside a look, and an upload whose answer waits minutes for a look."""
        data, served, fleet = self.copy_from_after_step_c()
        real, asked, started, folders = hub.CODE_KEYED_LOOK, threading.Event(), threading.Event(), []
        folder, head = hub.copy_folder, hub.config_restore_head

        def kept():                     # the folder that the body goes into
            folders.append(1)
            return folder()
        self.assertTrue(real.acquire(blocking=False))       # a look runs when the restore comes
        try:
            with patch.object(hub, "copy_folder", kept), patch.object(hub, "CODE_RESTORE_LOOK", 600):
                t0 = time.monotonic()
                code, answer = self.send(data)
                took = time.monotonic() - t0
        finally:
            real.release()
        self.assertEqual((code, folders), (503, []), answer)
        self.assertLess(took, 10)
        self.assertIn(hub.CODE_RESTORE_BUSY, json.dumps(answer))
        self.assertEqual(self.answer_headers.get("Retry-After"), str(hub.CODE_RESTORE_RETRY))

        class Watched:                  # the look's lock, with a word when the restore waits for it
            def acquire(self, blocking=True, timeout=-1):
                if blocking:
                    asked.set()
                return real.acquire(blocking, timeout)

            def __getattr__(self, name):
                return getattr(real, name)

        def look_starts():              # a look that starts after the head's checks, while the body comes
            early = head()
            if early is None and real.acquire(blocking=False):
                started.set()
            return early
        result = {}
        with patch.object(hub, "CODE_KEYED_LOOK", Watched()), patch.object(hub, "config_restore_head", look_starts):
            restore = threading.Thread(target=lambda: result.update(answer=self.send(data)))
            restore.start()
            try:
                self.assertTrue(asked.wait(30))
                self.assertTrue(started.is_set())
                lock = hub.LOCK.acquire(timeout=5)
                if lock:
                    hub.LOCK.release()
                kit = hub.KIT.acquire(timeout=5)
                if kit:
                    hub.KIT.release()
                self.assertTrue(restore.is_alive())             # it waits for the look
            finally:
                real.release()
            restore.join(60)
        self.assertEqual((lock, kit), (True, True))
        self.assertEqual(result["answer"][0], 200, result)
        on, daemon, mark, row = self.keyed_state(served)
        self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None))
        started.clear()
        try:                            # a look that runs longer than the restore waits for: CODE_RESTORE_LOOK itself,
            with patch.object(hub, "config_restore_head", look_starts):    # well inside the app's 600 seconds
                t0 = time.monotonic()
                code, answer = self.send(data, timeout=60)
                took = time.monotonic() - t0
        finally:
            if started.is_set():
                real.release()
        self.assertTrue(started.is_set())
        self.assertLess(took, 60)
        self.assertEqual(code, 503, answer)
        self.assertIn(hub.CODE_RESTORE_BUSY, json.dumps(answer))
        self.assertEqual(self.answer_headers.get("Retry-After"), str(hub.CODE_RESTORE_RETRY))

    def test_a_restore_goes_after_the_values_of_one_that_did_not_finish(self):
        """Door's MUST 2 of round 10: a new restore, of any copy, first puts back the values of a restore that did not
        finish, and while they still wait to go back it is refused before any write (503 with Retry-After), so it never
        writes over them; from its head, before its body is kept (Door's SHOULD of round 13). The bugs: a second
        restore that writes over the values that the first must put back, and one that reads a body of up to 2 GiB
        that it then refuses."""
        data, served, fleet = self.copy_from_after_step_c()
        folders, folder = [], hub.copy_folder
        row = json.dumps({"full": os.path.join(self.tmp.name, "nowhere.git"), "tip": "", "since": 1.0,
                          "db": hub.kv_get("db_id"), "mark": ["", ""], "daemon": "", "only": None})
        hub.kv_set(hub.CODE_RESTORING, row)
        for name, copy in (("keyed", data), ("not keyed", None)):
            with self.subTest(copy=name):
                if copy is None:
                    hub.kv_set(hub.CODE_KEYED_ONLY, None)
                    code, _headers, copy = self.download()
                    self.assertEqual(code, 200)
                    hub.kv_set(hub.CODE_RESTORING, row)
                with patch.object(hub, "copy_folder", lambda: folders.append(1) or folder()):
                    code, answer = self.send(copy)
                self.assertEqual((code, folders), (503, []), answer)
                self.assertIn(hub.CODE_RESTORE_PENDING, json.dumps(answer))
                self.assertEqual(self.answer_headers.get("Retry-After"), str(hub.CODE_RESTORE_RETRY))
                kept = json.loads(hub.kv_get(hub.CODE_RESTORING))      # with the tries of its put-back and git's error
                self.assertEqual({k: v for k, v in kept.items() if k not in ("tries", "error")}, json.loads(row))

    def test_a_close_that_git_cannot_write_is_refused_before_any_commit(self):
        """Door's MUST 3 of round 10: when git cannot write the close (here git daemon's setting), the restore is
        refused (503 with Retry-After) before its configuration is committed, and the values that it wrote go back; so
        too while systemd does not end every process of fleet-git (the reader's SHOULD of round 15: an idle git://
        session of protocol v2 from before step (c) lists and fetches the copy's configuration at its next command),
        also when the setting was off already, as a begin whose end of the sessions systemd did not confirm leaves it
        (Door's MUST of round 16).
        The bugs: a restore that commits the copy's configuration while git daemon, or a session of it, still serves
        it."""
        data, served, fleet = self.copy_from_after_step_c()
        real, commits = hub.code_git, []

        def refused(*args, **kw):
            return (255, "", "could not lock config file") if args[-2:] == ("daemon.uploadpack", "false") else \
                real(*args, **kw)
        with patch.object(hub, "code_git", refused), patch.object(hub, "commit_kit_file",
                                                                   lambda *a, **k: commits.append(a)):
            code, answer = self.send(data)
        self.assertEqual(code, 503, answer)
        self.assertIn(hub.CODE_RESTORE_CLOSE, json.dumps(answer))
        self.assertEqual(self.answer_headers.get("Retry-After"), str(hub.CODE_RESTORE_RETRY))
        self.assertEqual((commits, self.keyed_state(served)), ([], (False, "", False, None)))
        unit = os.path.join(self.tmp.name, ".config", "systemd", "user", "fleet-git.service")    # a Linux hub's
        os.makedirs(os.path.dirname(unit), exist_ok=True)                                         # fleet-git
        with open(unit, "w") as f:
            f.write("[Service]\n")
        session, ls_refs = git_v2_session(served)           # an idle git:// session of before step (c)
        self.addCleanup(session.kill)
        self.assertIn(f"refs/heads/{hub.CONFIG_BRANCH}", ls_refs())        # it reads the refs at each command
        kill, broken = os.path.join(self.tmp.name, "kill.sh"), os.path.join(self.tmp.name, "kill-broken")
        with open(kill, "w") as f:
            f.write(f"#!/bin/sh\n[ -e {broken} ] && {{ echo 'Failed to kill unit' >&2; exit 1; }}\n"
                    f"kill {session.pid}\n")
        os.chmod(kill, 0o755)
        open(broken, "w").close()
        with patch.object(hub, "CODE_GIT_KILL", [kill]), patch.object(hub, "CODE_GIT_SYSTEMD", True), \
                patch.object(hub, "config_git_cgroup_ended", lambda: False):    # and no fallback could
            with patch.object(hub, "commit_kit_file", lambda *a, **k: commits.append(a)):
                code, answer = self.send(data)          # systemd did not end the session: no commit, values back
            self.assertEqual(code, 503, answer)
            self.assertIn(hub.CODE_RESTORE_CLOSE, json.dumps(answer))
            self.assertEqual((commits, self.keyed_state(served)), ([], (False, "", False, None)))
            self.assertIn(f"refs/heads/{hub.CONFIG_BRANCH}", ls_refs())    # still open, as before step (c)
            hub.CODE_KEYED["at"] = None         # a begin whose end of fleet-git's sessions systemd did not confirm:
            with patch.object(hub, "config_keyed_waits", lambda *a, **k: []), \
                    patch.dict(hub.CODE_KEYED, {"started": time.monotonic() - hub.MACHINE_STALE - 1, "clock": None,
                                                "unsure": False, "told": set()}):
                hub.config_keyed_check(hub.now())
            was = self.keyed_state(served)      # the setting is false, step (c) is off, and the session stays
            self.assertEqual((was[0], was[1], was[3]), (False, "false", None))
            self.assertIn(f"refs/heads/{hub.CONFIG_BRANCH}", ls_refs())
            with patch.object(hub, "commit_kit_file", lambda *a, **k: commits.append(a)):     # a close of "off"
                code, answer = self.send(data)
            self.assertEqual(code, 503, answer)
            self.assertEqual((commits, self.keyed_state(served)), ([], was))
            self.assertIn(f"refs/heads/{hub.CONFIG_BRANCH}", ls_refs())
            os.remove(broken)
            code, answer = self.send(data)
        self.assertEqual(code, 200, answer)
        self.assertIsNotNone(session.wait(10))                      # it ended before the copy's commit
        on, daemon, mark, row = self.keyed_state(served)
        self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None))

    def test_a_look_that_waits_for_a_restores_values_still_ends_old_sessions(self):
        """Door's SHOULD (a) of round 16: while a restore's values wait to go back, a look does nothing else but set git
        daemon off on a hub in step (c), and there too it tries again an end of fleet-git's processes that systemd did
        not confirm (CODE_SESSIONS_DUE): the setting reads "off" from then on, so nothing else would try it. The bug: a
        session of before that stays for as long as a put-back waits."""
        data, served, fleet = self.copy_from_after_step_c()
        hub.kv_set(hub.CODE_KEYED_ONLY, hub.now() - 60)
        git("--git-dir", served, "config", "daemon.uploadpack", "false")
        hub.kv_set(hub.CODE_RESTORING, json.dumps({"full": os.path.join(self.tmp.name, "nowhere.git"), "tip": "",
                                                   "since": 1.0, "db": hub.kv_get("db_id"), "mark": ["", ""],
                                                   "daemon": "", "only": hub.kv_get(hub.CODE_KEYED_ONLY)}))
        #                                       a put-back that cannot go, of a hub that was in step (c) before
        hub.kv_set(hub.CODE_SESSIONS_DUE, hub.now() - 30)
        unit = os.path.join(self.tmp.name, ".config", "systemd", "user", "fleet-git.service")
        os.makedirs(os.path.dirname(unit), exist_ok=True)
        with open(unit, "w") as f:
            f.write("[Service]\n")
        ended = os.path.join(self.tmp.name, "ended")
        kill = os.path.join(self.tmp.name, "kill.sh")
        with open(kill, "w") as f:
            f.write(f"#!/bin/sh\necho ended >> {ended}\n")
        os.chmod(kill, 0o755)
        hub.CODE_KEYED["at"] = None
        with patch.object(hub, "CODE_GIT_KILL", [kill]), patch.object(hub, "CODE_GIT_SYSTEMD", True):
            hub.config_keyed_check(hub.now())
        self.assertIsNotNone(hub.kv_get(hub.CODE_RESTORING))         # the put-back still waits
        with open(ended) as f:
            self.assertEqual(f.read(), "ended\n")
        self.assertIsNone(hub.kv_get(hub.CODE_SESSIONS_DUE))

    def test_a_restore_decides_by_its_push_whether_its_copy_may_have_landed(self):
        """Door's MUST 1 of round 11: the restore notes its commit's id before the ref moves. A commit that was refused
        before any move (another writer moved the ref), or a move that git refused cleanly (since R15 an update-ref of
        the served repository that found the ref moved, three times), puts the values back; a move that landed and lost
        its answer is none, nor a refusal while git gives no answer about the ref (Door's MUST 1 of round 14), so they
        keep step (c) on; a move whose time ran out keeps step (c) on; a write that failed after the commit returned
        keeps step (c) on. The bugs: a copy's configuration that landed after the values went back, for good, and a
        move that landed read as no landing."""
        data, served, fleet = self.copy_from_after_step_c()

        def other_then_refused(*args, **kw):        # another writer moved the ref; then the copy's commit is refused
            work = os.path.join(self.tmp.name, "other-writer")
            git("clone", "-q", "-b", hub.CONFIG_BRANCH, served, work)
            git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "another", cwd=work)
            git("push", "-q", "origin", hub.CONFIG_BRANCH, cwd=work)
            raise hub.Conflict("the configuration moved while the copy was put back")
        before = git("rev-parse", hub.CONFIG_BRANCH, cwd=served)
        with patch.object(hub, "commit_kit_file", other_then_refused):
            code, answer = self.send(data)
        self.assertEqual(code, 409, answer)
        self.assertEqual(self.keyed_state(served), (False, "", False, None))
        # the other writer's commit goes, or the hub's next write meets it and puts its own files back over it first
        # (config-head), and each case below would test that
        git("--git-dir", served, "update-ref", f"refs/heads/{hub.CONFIG_BRANCH}", before)
        # Since R15 the write moves the served repository's ref itself (hub.kit_ref_move, git update-ref <new> <old>):
        # git's clean refusal is a ref that is not where the write found it, and update-ref moves nothing then
        tip, real_move = git("rev-parse", hub.CONFIG_BRANCH, cwd=served), hub.kit_ref_move

        def moved_first(bare, branch, commit, old):     # another writer moved the ref, each time
            other = git("--git-dir", bare, "commit-tree", f"{old}^{{tree}}", "-p", old, "-m", "another")
            git("--git-dir", bare, "update-ref", f"refs/heads/{branch}", other)
            try:
                return real_move(bare, branch, commit, old)
            finally:        # and its commit goes again, for the same reason (config-head)
                git("--git-dir", bare, "update-ref", f"refs/heads/{branch}", old)
        with patch.object(hub, "kit_ref_move", moved_first):
            code, answer = self.send(data)              # git's clean refusal: nothing landed
        self.assertEqual(code, 409, answer)
        self.assertEqual(self.keyed_state(served), (False, "", False, None))
        tip = git("rev-parse", hub.CONFIG_BRANCH, cwd=served)     # the ref where each write below finds it
        hub._revision_cache.update(at=0.0, value=None)
        real_git, real_run = hub.code_git, subprocess.run

        def no_answer(*args, **kw):             # the pressure that ended update-ref also ends git's check in time
            return (hub.CODE_GIT_TIMEOUT, "", "git took longer") if "cat-file" in args else real_git(*args, **kw)
        for name, landed, check in (("a move that landed and lost its answer", True, real_git),
                                    ("a refusal while git gives no answer about the ref", False, no_answer)):
            with self.subTest(status=name):
                def run(argv, *a, **k):
                    if "update-ref" in argv and served in argv:
                        if landed:
                            real_run(argv, *a, **k)
                        return subprocess.CompletedProcess(argv, 128, "", "fatal: the remote end hung up")
                    return real_run(argv, *a, **k)
                with patch.object(hub.subprocess, "run", run), patch.object(hub, "code_git", check):
                    code, answer = self.send(data)
                on, daemon, mark, row = self.keyed_state(served)
                self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None), answer)
                hub.kv_set(hub.CODE_KEYED_ONLY, None)       # a hub out of step (c) again, with the ref of before
                git("--git-dir", served, "config", "--unset", "daemon.uploadpack")
                hub.config_repo_mark_cleared(served, told=False)
                hub.kv_set(hub.KIT_PUSHED, None)
                git("--git-dir", served, "update-ref", f"refs/heads/{hub.CONFIG_BRANCH}", tip)
                hub._revision_cache.update(at=0.0, value=None)

        def slow(argv, *a, **k):                # an update-ref that does not end in its time
            if "update-ref" in argv and served in argv:
                raise subprocess.TimeoutExpired(argv, 60)
            return real_run(argv, *a, **k)
        with patch.object(hub.subprocess, "run", slow):
            code, answer = self.send(data)
        self.assertEqual(code, 502, answer)
        on, daemon, mark, row = self.keyed_state(served)
        self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None))
        self.assertEqual(git("rev-parse", hub.CONFIG_BRANCH, cwd=served), tip)
        hub.kv_set(hub.CODE_KEYED_ONLY, None)       # a hub out of step (c) again, for the last case
        git("--git-dir", served, "config", "--unset", "daemon.uploadpack")
        hub.config_repo_mark_cleared(served, told=False)
        real_fsync, real_commit, done, calls = os.fsync, hub.commit_kit_file, [], []

        def committed(*args, **kw):
            done.append(real_commit(*args, **kw))
            return done[-1]

        def late(fd):                   # each fsync after the commit returned: the staging's own files
            if not done:
                return real_fsync(fd)
            calls.append(fd)
            raise OSError(28, "No space left on device")
        with patch.object(hub, "commit_kit_file", committed), patch.object(hub.os, "fsync", late):
            try:
                self.send(data)         # the hub's answer to a fault that is no refusal
            except (ValueError, OSError):
                pass
        self.assertTrue(done and calls)
        on, daemon, mark, row = self.keyed_state(served)
        self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None))

    def test_a_push_counts_as_refused_only_when_git_says_that_the_ref_lacks_its_commit(self):
        """Door's MUST 1 of round 14: after a refusal line, the push counts as refused (its values go back) only when
        git says that the repository has no such object (cat-file -e exits 1) or that the ref's history does not hold
        it (merge-base --is-ancestor exits 1). No answer in time, no git and an exit 128 are no such word: a
        receive-pack that updated the ref and died before its report keeps step (c) on. The bug: a fault of git's
        check read as "not on the ref", which serves the copy's configuration with no key."""
        data, served, fleet = self.copy_from_after_step_c()
        branch, tip = hub.CONFIG_BRANCH, git("rev-parse", hub.CONFIG_BRANCH, cwd=served)
        work = os.path.join(self.tmp.name, "lacks")
        git("clone", "-q", "-b", branch, served, work)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "elsewhere", cwd=work)
        aside = git("rev-parse", "HEAD", cwd=work)
        git("push", "-q", "origin", f"HEAD:refs/heads/aside", cwd=work)            # in the repository, not on the ref
        self.assertFalse(hub.kit_ref_lacks(served, branch, tip))
        self.assertTrue(hub.kit_ref_lacks(served, branch, aside))
        self.assertTrue(hub.kit_ref_lacks(served, branch, "0" * 40))               # no such object
        git("push", "-q", "origin", f"HEAD:{branch}", cwd=work)                    # the ref moves on past `tip`
        self.assertFalse(hub.kit_ref_lacks(served, branch, tip))
        for answer in ((hub.CODE_GIT_TIMEOUT, "", "git took longer than 10 seconds"),
                       (hub.CODE_GIT_NONE, "", "this hub has no git"), (128, "", "fatal: bad object")):
            for step in ("cat-file", "merge-base"):
                with self.subTest(answer=answer[0], step=step):
                    real = hub.code_git
                    with patch.object(hub, "code_git", lambda *a, **k: answer if step in a else real(*a, **k)):
                        self.assertFalse(hub.kit_ref_lacks(served, branch, "0" * 40 if step == "cat-file" else aside))

    def test_a_copy_from_after_step_c_is_refused_when_the_hub_pushes_elsewhere(self):
        """Door's SHOULD 5 of round 10 and NITs of rounds 11 and 12: a copy from after step (c) is refused (409) when
        the hub's checkout pushes to another repository than the one that the git service serves, or has no origin;
        nothing is written. A file:// origin and a relative one are read as the push reads them. (No answer about the
        origin: test_a_restore_reads_each_value_first_and_keeps_a_put_back_that_failed.)"""
        data, served, fleet = self.copy_from_after_step_c()
        for origin in ("/srv/elsewhere.git", ""):       # another repository; a checkout with no origin
            with self.subTest(origin=origin):
                with patch.object(hub, "config_kit_origin", lambda: origin):
                    code, answer = self.send(data)
                self.assertEqual(code, 409, answer)
                self.assertIn(hub.CODE_RESTORE_OTHER, json.dumps(answer))
                self.assertEqual(self.keyed_state(served), (False, "", False, None))
        self.assertEqual(hub.kit_origin_path("file://" + served), served)      # the push reads the same path
        for remote in ("example-host:fleet.git", "git@example-host:fleet.git", "ssh://example-host/fleet.git"):
            self.assertEqual(hub.kit_origin_path(remote), remote)              # git reaches them over ssh: no path
        with patch.object(hub, "kit_dir", lambda: os.path.join(self.tmp.name, "new-kit")):
            self.assertEqual(hub.kit_origin_path("../new-kit.git"), os.path.join(self.tmp.name, "new-kit.git"))

    def test_a_push_that_may_have_landed_keeps_step_c_on_on_every_route(self):
        """Door's MUSTs 1 and 2 and SHOULD 4 of config-ref round 12: a move of the ref that ends with no clean refusal of
        git (since R15 an update-ref of the served repository that lands and loses its answer) keeps step (c) on; a
        restore by hand notes its move as the route does, so a checkout that fails after the move landed keeps step (c)
        on; a Ctrl-C at the move keeps step (c) on; and a commit whose id git does not give is never moved to, so the
        values go back. The bugs: a fault of a move read as no landing, a route that drops the note, and an empty id
        that fails open."""
        data, served, fleet = self.copy_from_after_step_c()
        copy = os.path.join(self.tmp.name, "copy.zip")
        with open(copy, "wb") as f:
            f.write(data)

        def back_out():                 # a hub out of step (c) again
            hub.kv_set(hub.CODE_KEYED_ONLY, None)
            subprocess.run(["git", "--git-dir", served, "config", "--unset-all", "daemon.uploadpack"],
                           capture_output=True)
            hub.config_repo_mark_cleared(served, told=False)
            hub.kv_set(hub.KIT_PUSHED, None)
        real_run = subprocess.run

        def lost(argv, *a, **k):            # the ref moved, and git's answer was lost: no clean refusal
            done = real_run(argv, *a, **k)
            if "update-ref" in argv and served in argv:
                return subprocess.CompletedProcess(argv, 137, "", "Killed")
            return done
        before = git("rev-parse", hub.CONFIG_BRANCH, cwd=served)
        with patch.object(hub.subprocess, "run", lost):
            code, answer = self.send(data)
        on, daemon, mark, row = self.keyed_state(served)
        self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None), answer)
        back_out()
        git("--git-dir", served, "update-ref", f"refs/heads/{hub.CONFIG_BRANCH}", before)     # the ref of before
        hub._revision_cache.update(at=0.0, value=None)
        db = hub.DB
        try:
            with patch.object(hub, "move_kit", lambda *a, **k: "the checkout did not move"), \
                    contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(hub.restore_by_hand(copy, self.path), 1)      # by hand: the push landed first
            self.assertIn("was not put back", said.getvalue())
            on, daemon, mark, row = self.keyed_state(served)
            self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None))
            back_out()
            kit = os.path.join(self.tmp.name, "new-kit")        # the checkout takes the commit that landed, and the
            work = os.path.join(self.tmp.name, "drift")         # configuration moves on, so the copy differs again
            git("clone", "-q", "-b", hub.CONFIG_BRANCH, served, work)
            with open(os.path.join(work, "profiles", "vps.md"), "a") as f:
                f.write("A line of after the restore.\n")
            git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-am", "drift", cwd=work)
            git("push", "-q", "origin", hub.CONFIG_BRANCH, cwd=work)
            git("fetch", "-q", "origin", cwd=kit)
            git("merge", "-q", "--ff-only", f"origin/{hub.CONFIG_BRANCH}", cwd=kit)
            hub._revision_cache.update(at=0.0, value=None)
            tip = git("rev-parse", hub.CONFIG_BRANCH, cwd=served)

            def interrupted(argv, *a, **k):     # a Ctrl-C at the move of the ref, before git runs
                if "update-ref" in argv and served in argv:
                    raise KeyboardInterrupt
                return real_run(argv, *a, **k)
            with patch.object(hub.subprocess, "run", interrupted), self.assertRaises(KeyboardInterrupt), \
                    contextlib.redirect_stdout(io.StringIO()):
                hub.restore_by_hand(copy, self.path)
            on, daemon, mark, row = self.keyed_state(served)
            self.assertEqual((on, daemon, mark[1], row), (True, "false", fleet, None))
            self.assertEqual(git("rev-parse", hub.CONFIG_BRANCH, cwd=served), tip,
                             git("log", "--format=%h %s", "-4", hub.CONFIG_BRANCH, cwd=served))
            back_out()

            def no_id(args, *rest, **kw):       # git's commit-tree that gives no id of the commit
                if "commit-tree" in args:
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                return real_run(args, *rest, **kw)
            with patch.object(hub.subprocess, "run", no_id), contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(hub.restore_by_hand(copy, self.path), 1)
            self.assertIn("git gave no id of the new commit", said.getvalue())
            self.assertEqual(self.keyed_state(served), (False, "", False, None))
            self.assertEqual(git("rev-parse", hub.CONFIG_BRANCH, cwd=served), tip)
        finally:
            if hub.DB is not db:
                hub.DB.close()
                hub.DB = db

    def test_a_restore_by_hand_never_runs_beside_the_service(self):
        """Door's MUST 1 of round 10: `-m hub --restore` takes the records' lock file with no wait, so it refuses while
        the hub's service holds it, before it writes anything: the service's look would put back its values while its
        commit is in flight. The bug: a restore by hand whose configuration the running service serves with no key."""
        data, served, fleet = self.copy_from_after_step_c()
        copy = os.path.join(self.tmp.name, "copy.zip")
        with open(copy, "wb") as f:
            f.write(data)
        held = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_EX)        # the service runs
        db = hub.DB
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hub.restore_by_hand(copy, self.path), 1)
        self.assertIs(hub.DB, db)
        self.assertIn("The hub service runs on", said.getvalue())
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        self.assertEqual(self.keyed_state(served), (False, "", False, None))
        fcntl.flock(held, fcntl.LOCK_UN)        # the service stopped: the restore holds the lock while it stages
        seen = []

        def staged(*args, **kw):
            other = os.open(self.path + ".lock", os.O_RDWR)
            try:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except BlockingIOError:
                seen.append("held")
            finally:
                os.close(other)
            return {"fleet_id": fleet, "records_bytes": 0, "files": []}
        try:
            with patch.object(hub, "stage_restore", staged), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(hub.restore_by_hand(copy, self.path), 0)
        finally:
            hub.DB.close()
            hub.DB = db
        self.assertEqual(seen, ["held"])

    def test_a_restore_by_hand_says_on_the_terminal_which_file_has_a_new_name(self):
        """The hub's log goes with the records at the next start, so a person who restores by hand reads on the terminal
        where the journal of an earlier copy is now, also when the restore is refused after that move. A restore with
        nothing to move says nothing of it."""
        _fleet, data = self.copy_of_a_fleet()
        copy, journal = os.path.join(self.tmp.name, "copy.zip"), self.path + hub.RESTORE_SUFFIX + "-journal"
        Path(copy).write_bytes(data)
        lines, db = [], hub.DB
        for ends in (0, 1, 0):                  # it goes through; it is refused after the move; nothing to move
            if len(lines) < 2:
                Path(journal).write_text(f"journal {len(lines)}")
            # the team is asked before a file of an artifact is kept (restore_ready), and again after that move
            fault = patch.object(hub, "restored_team", side_effect=[None, hub.Refusal(503, "The team cannot be read.")])
            try:
                with contextlib.redirect_stdout(io.StringIO()) as said, fault if ends else contextlib.nullcontext():
                    self.assertEqual(hub.restore_by_hand(copy, self.path), ends, said.getvalue())
                lines.append(said.getvalue().splitlines())
            finally:
                if hub.DB is not db:
                    hub.DB.close()
                    hub.DB = db
            self.assertFalse(os.path.exists(journal))
            for side in ("", ".json"):                  # a person takes the staged copy away
                with contextlib.suppress(FileNotFoundError):
                    os.remove(self.path + hub.RESTORE_SUFFIX + side)
        moved = [MOVED_NAME.format(journal, f"{self.path}.restore-refused{n}-journal") for n in ("", "-2")]
        self.assertEqual([[line for line in said if "new name" in line] for said in lines], [moved[:1], moved[1:], []])
        self.assertEqual([len(said) for said in lines], [3, 2, 2])      # nothing else is new
        self.assertEqual([Path(f"{self.path}.restore-refused{n}-journal").read_text() for n in ("", "-2")],
                         ["journal 0", "journal 1"])
        self.assertEqual([r["what"] for r in hub.q("SELECT what FROM log WHERE what LIKE '%new name%' ORDER BY id")],
                         moved)

    def test_a_new_machine_becomes_the_fleet_that_was_saved(self):
        # The fleet that was saved has Founderizer for Teams. Its licence is a bearer for our own services and comes
        # with the copy, so the restore brings Teams back with no claim (teams-design-1-shop-and-licence.md, 3.15).
        # The bug: a later change takes the token out of the copy "because it is a credential", and each restore of
        # a paying fleet then loses Teams with no word.
        seed = bytes(range(96, 128))
        licence = releases.sign_entitlement(seed, {"fleet": hub.fleet_id(), "plan": "teams", "until": 2000000000,
                                                   "machines": 0, "agents": 7})
        with patch.object(hub, "entitlement_keys", return_value=(releases.public_key(seed),)):
            hub.store_entitlement(licence)
        self.assertTrue(hub.teams_on())
        fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        code, answer = self.send(data)
        self.assertEqual(code, 200, answer)
        self.assertEqual((answer["ok"], answer["fleet_id"], answer["replayed"]), (True, fleet, False))
        self.assertEqual(answer["files"], ["knowledge/owner/brand.md", "profiles/vps.md", "team.json"])
        self.assertEqual(answer["removed"], ["profiles/manager.md"])     # an agent the saved fleet does not have

        # The configuration ref carries the saved fleet now, standing on this machine's own address.
        self.assertEqual(read(self.kit, "profiles", "vps.md"), PROFILE)
        self.assertFalse(os.path.exists(os.path.join(self.kit, "profiles", "manager.md")))
        # the owner's knowledge file never reaches the ref (R15): its bytes wait in the hub's store for the start
        # that takes the copy's records (owner_restored)
        self.assertFalse(os.path.exists(os.path.join(self.kit, "knowledge", "owner", "brand.md")))
        with open(self.path + hub.OWNER_RESTORED, encoding="utf-8") as f:
            staged = json.load(f)
        self.assertEqual(list(staged), ["knowledge/owner/brand.md"])
        self.assertEqual(hub.blob_bytes(staged["knowledge/owner/brand.md"]["sha256"]).decode(), BRAND)
        team = json.loads(read(self.kit, "team.json"))
        self.assertEqual(sorted(team["agents"]), ["manager", "vps"])
        self.assertEqual(team["addresses"]["hub"], "127.0.0.9")          # this machine, not the dead one
        self.assertEqual(team["addresses"]["owner"], "127.0.0.1")
        self.assertEqual(team["addresses"]["vps"], "127.0.0.3")          # and the other machines as they were
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit),
                         git("rev-parse", hub.CONFIG_BRANCH, cwd=os.path.join(self.tmp.name, "new-kit.git")))

        # The records wait beside the database, because they cannot be swapped under a running hub.
        self.assertTrue(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        self.assertEqual(self.records().execute("SELECT count(*) FROM tasks").fetchone()[0], 0)

        proc, base = self.start_real_hub()
        opened = self.records()
        self.assertEqual(opened.execute("SELECT title FROM tasks WHERE id=4").fetchone()[0],
                         "Write the October report")
        self.assertEqual(opened.execute("SELECT title FROM goals WHERE id=2").fetchone()[0], "Sell the first ten")
        self.assertEqual(opened.execute("SELECT text FROM responsibilities WHERE id=3").fetchone()[0],
                         "The shop stays up. Fix what breaks.")
        kv = dict(opened.execute("SELECT k,v FROM kv").fetchall())
        self.assertEqual(kv["fleet_id"], fleet)                     # the fleet's own id came with the copy
        self.assertNotEqual(kv["db_id"], "test-generation")         # and the generation is new
        self.assertTrue(kv.get("restored_at"))
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        self.assertFalse(os.path.exists(self.path + hub.REPLACED_SUFFIX))    # nothing of value was put aside
        said = [r[0] for r in opened.execute("SELECT what FROM log WHERE what LIKE '%took a copy%'")]
        self.assertTrue(any(fleet in one for one in said), said)
        proc.terminate()
        proc.wait(timeout=20)
        self.assertIn("Restored:", proc.stdout.read())
        hub.DB.close()
        hub.DB = sqlite3.connect(self.path, check_same_thread=False)     # the records of the hub that took the copy
        hub.DB.row_factory = sqlite3.Row
        self.assertEqual((hub.teams_on(), hub.teams_licence()), (True, licence))

    def test_a_new_machine_keeps_the_keys_of_its_own_server(self):
        """The copy's records name the key of the server service of the hub that is gone, the agent key that its
        manager had there, and the vault key of the broker that ran there. The new machine has its own key files and
        its own broker, and its installer and its manager's helper wrote their records before the restore. The start
        that takes the copy keeps those records of its own server, so the hub knows its server's service and its
        manager afterwards, and a worker that ran on the lost hub's server gets its vault from this machine's broker.
        The key of an agent on another server comes with the copy, as before."""
        gone = {"server": "a" * 64, "manager": "b" * 64, "vps": "c" * 64, "store": "age1" + "g" * 58}
        team = json.loads(json.dumps(OWNER))        # the fleet that was saved: one worker ran on its hub's server
        team["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "hub", "can": ["shell"],
                                   "vault": "broker", "vault_recipient": gone["store"]}
        team["vault_stores"] = {"hub": gone["store"]}
        with open(os.path.join(self.kit, "team.json"), "w", encoding="utf-8") as f:
            json.dump(team, f, indent=2)
        git("commit", "-q", "-am", "the owner gave scout the vault of the hub's server", cwd=self.kit)
        git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = team
        hub.q("INSERT INTO server_keys(server,sha256,created) VALUES('hub',?,1)", (gone["server"],))
        hub.q("INSERT INTO server_status(server,data,reported) VALUES('hub',?,1)", (json.dumps({"os": {"name": "x"}}),))
        hub.q("INSERT INTO first_stores(machine, key, at, closed) VALUES('hub',?,1,2)", (gone["store"],))
        hub.kv_set("default_vault:scout", 1)        # the hub gave scout its vault there, and that default ended
        for agent in ("manager", "vps"):
            hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,1,'enrolled')", (agent, gone[agent]))
        _fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        here = {"server": "d" * 64, "manager": "e" * 64, "store": "age1" + "h" * 58}
        hub.q("INSERT INTO server_keys(server,sha256,created) VALUES('hub',?,5)", (here["server"],))
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('manager',?,6,'enrolled')", (here["manager"],))
        hub.q("INSERT INTO server_status(server,data,reported) VALUES('hub',?,7)", ('{"os": {"name": "this machine"}}',))
        hub.q("INSERT INTO first_stores(machine, key, at) VALUES('hub',?,8)", (here["store"],))
        code, answer = self.send(data)
        self.assertEqual(code, 200, answer)
        with open(self.path + hub.OWN_SUFFIX, encoding="utf-8") as f:
            own = json.load(f)
        self.assertRegex(own.pop("id"), "^[0-9a-f]{32}$")
        self.assertEqual(own.pop("copy"), os.stat(self.path + hub.RESTORE_SUFFIX).st_mtime_ns)      # the one it is of
        self.assertEqual(own.pop("of"), hub.kv_get("db_id"))        # and the records that it was staged from
        self.assertEqual(own, {"machine": "hub", "here": ["manager"],
                               "server": {"sha256": here["server"], "created": 5.0},
                               "reading": {"data": '{"os": {"name": "this machine"}}', "reported": 7.0},
                               "agents": {"manager": {"sha256": here["manager"], "created": 6.0, "source": "enrolled"}},
                               "first_store": {"key": here["store"], "at": 8.0, "closed": None},
                               "vault_reset": ["scout"]})
        with open(self.path + hub.RESTORE_SUFFIX + ".json", encoding="utf-8") as f:
            self.assertNotIn("own", json.load(f))
        self.assertEqual(os.stat(self.path + hub.OWN_SUFFIX).st_mode & 0o777, 0o600)
        # the copy's team stands on this machine with no pin of the broker that is gone, and scout at no vault
        restored = json.loads(read(self.kit, "team.json"))
        self.assertNotIn("vault_stores", restored)
        self.assertEqual((restored["agents"]["scout"]["vault"], "vault_recipient" in restored["agents"]["scout"]),
                         ("none", False))
        self.assertEqual(restored["agents"]["vps"]["vault_recipient"], OWNER["agents"]["vps"]["vault_recipient"])
        proc, _base = self.start_real_hub()
        for suffix in (hub.OWN_SUFFIX, hub.OWN_TAKEN):                # put back, and gone
            self.assertFalse(os.path.exists(self.path + suffix), suffix)
        opened = self.records()
        self.assertEqual([tuple(r) for r in opened.execute("SELECT server, sha256, created FROM server_keys")],
                         [("hub", here["server"], 5.0)])
        self.assertEqual([tuple(r) for r in opened.execute("SELECT data, reported FROM server_status WHERE server='hub'")],
                         [('{"os": {"name": "this machine"}}', 7.0)])        # this machine's reading, not the copy's
        self.assertEqual({r["agent"]: r["sha256"] for r in opened.execute("SELECT agent, sha256 FROM agent_keys")},
                         {"manager": here["manager"], "vps": gone["vps"]})
        self.assertEqual([tuple(r) for r in opened.execute("SELECT key, at, closed FROM first_stores WHERE machine='hub'")],
                         [(here["store"], 8.0, None)])
        kv = dict(opened.execute("SELECT k,v FROM kv").fetchall())
        self.assertNotIn("default_vault:scout", kv)
        self.assertEqual(len(kv["restore_own"]), 32)
        said = [r[0] for r in opened.execute("SELECT what FROM log WHERE what LIKE 'after the copy,%'")]
        self.assertEqual(said, ["after the copy, the server service of hub is this machine's own again; manager on "
                                "hub has the agent key of this machine again; the first vault key of hub is this "
                                "machine's own again; scout on hub gets its vault again when this machine's vault "
                                "has reported"])
        proc.terminate()
        proc.wait(timeout=20)

    def test_the_start_puts_this_machine_s_record_of_the_hub_s_own_commits_back(self):
        """The other half of the record's way through a restore: the start that takes the copy puts the live list
        beside the copy's in it, so the next write takes in the hub's own commit that waited on the ref; and its
        restores and what they passed (Door's readers of round 7), so a restore made after the copy is no other
        writer's commit and an old forged gift line stays passed. An id that git here lacks after a fetch leaves the
        list: it never landed here, and a commit that another program built with its bytes later would be the hub's
        own (Door's readers of round 12). The floor: this machine's, or the copy's where git here has it and it is
        this machine's or below it. A fresh install's first start set its floor at a commit that holds what the copy's
        restores covered, and that higher floor made those commits the hub's own (Door's readers of round 12); a
        copy's floor of another history counts for nothing (my reader of round 11)."""
        def made(n):            # a commit that git here has, which no ref holds
            return git("commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", f"commit {n}", cwd=self.kit)
        mine, also, theirs = made(1), made(2), made(3)
        low, high = git("rev-parse", "HEAD", cwd=self.kit), made(4)           # low is below high
        hub.kv_set(hub.KIT_OWN, json.dumps([theirs, "a" * 40]))             # the copy's own records
        hub.kv_set(hub.KIT_RESTORES, json.dumps(["d" * 40]))
        hub.kv_set(hub.KIT_OWN_FLOOR, "6" * 40)                             # the copy's floor, of another history
        hub.kv_set(hub.KIT_RESTORE_PENDING, json.dumps({"commit": "5" * 40, "names": []}))     # and its pending one
        self.assertEqual(self.keeps({"kit_own": [mine, also], "kit_restores": ["e" * 40], "kit_passed": ["f" * 40],
                                     "kit_own_floor": high, "machine": None,
                                     "kit_restore_pending": {"commit": "9" * 40, "names": ["8" * 40]}}), [])
        self.assertEqual(hub.kv_get(hub.KIT_OWN_FLOOR), high)               # this machine's (round 11)
        self.assertEqual(hub.kit_own_listed(), [theirs, mine, also])        # git lacks "a" * 40 (round 12)
        # this machine's pending restore, still pending: the next settle decides (Door's readers of round 11)
        self.assertEqual(hub.kit_restore_pending(), {"commit": "9" * 40, "names": ["8" * 40]})
        self.assertEqual((hub.kit_restores(), hub.kit_passed()), ({"d" * 40, "e" * 40, "9" * 40}, {"f" * 40, "8" * 40}))
        for copy, here, kept in ((low, high, low), (high, low, low), (low, None, low), (None, high, high)):
            with self.subTest(copy=copy, here=here):
                hub.kv_set(hub.KIT_OWN_FLOOR, copy)                         # the copy's floor
                self.keeps({"kit_own_floor": here, "machine": None})
                self.assertEqual(hub.kv_get(hub.KIT_OWN_FLOOR), kept)
        # git with no clear answer moves the floor nowhere: both floors wait in the records, and a later start decides
        # (Door's readers of rounds 13 and 14: one fault wrote the higher floor for good). Nothing else waits with it
        # (my reader and Door's readers of rounds 15 and 16)
        real = hub.git_kit

        def faulty(*args, **kw):
            return (128, "", "fatal: a fault of git") if args[:2] == ("merge-base", "--is-ancestor") else \
                real(*args, **kw)
        faults = patch.object(hub, "git_kit", faulty), patch.object(hub, "kit_floor_known", return_value=None)
        for n, fault in enumerate(faults):
            later = str(n) * 40         # a restore of this machine's, which the floor's fault holds back no more
            hub.kv_set(hub.KIT_OWN_FLOOR, low)
            with fault:
                self.keeps({"kit_own_floor": high, "kit_restores": [later], "kit_passed": [later], "machine": None})
                self.assertIn("which the next start decides", hub.restored_own(self.path))
            self.assertEqual((hub.kv_get(hub.KIT_OWN_FLOOR), later in hub.kit_restores(), later in hub.kit_passed()),
                             (low, True, True))
            self.assertIsNone(hub.kit_floor_line())     # the copy's floor reads as unread while it waits (r17-18)
            hub.kit_floor_kept()                        # and a start sets no other one
            self.assertEqual(hub.kv_get(hub.KIT_OWN_FLOOR), low)
            self.assertIsNone(hub.restored_own(self.path))      # git answers: it is decided, and it reads again
            self.assertEqual((hub.kv_get(hub.KIT_OWN_FLOOR), hub.kv_get(hub.KIT_FLOOR_WAITS)), (low, None))
            self.assertIsNotNone(hub.kit_floor_line())
        # what waits says nothing about a floor that a hub wrote since, or in other records: it only goes, or the pool
        # seed, the team plans and skill_took_last would wait for good (my reader of round 19)
        for since in ({hub.KIT_OWN_FLOOR: low}, {"db_id": "of-another-machine"}):
            hub.kv_set(hub.KIT_OWN_FLOOR, high)
            with faults[0]:
                self.keeps({"kit_own_floor": low, "machine": None})
            for key, value in since.items():
                hub.kv_set(key, value)
            floor = hub.kv_get(hub.KIT_OWN_FLOOR)
            self.assertIsNone(hub.kit_floor_line())
            self.assertIsNone(hub.restored_own(self.path))
            self.assertEqual((hub.kv_get(hub.KIT_OWN_FLOOR), hub.kv_get(hub.KIT_FLOOR_WAITS)), (floor, None))
            self.assertIsNotNone(hub.kit_floor_line())

    @staticmethod
    def keeps(own):
        """What a start does with this machine's own records and a copy that it takes, here in the records that run."""
        with hub.transaction():
            return hub.keep_own_server_records(hub.DB, own)

    def test_the_file_that_a_stopped_start_of_an_older_hub_left_goes_into_the_records_once(self):
        """In an older hub, the copy's move into place and the step that puts this machine's own records back are two
        steps of one start. One that stops between them (a kill, a power cut) has the copy's records and no staged
        copy. The file with this machine's records has the name of a copy that was taken by then, so the next start
        reads it. The file of a copy that still waits, or that no start took, is never read: its records can be older
        than what this hub wrote since. A file is read once, also when it could not be removed. A damaged file stops no
        start: the hub says so and keeps it."""
        hub.q("INSERT INTO server_keys(server,sha256,created) VALUES('hub',?,1)", ("a" * 64,))      # the copy's row
        own = {"id": "1" * 32, "machine": "hub", "server": {"sha256": "d" * 64, "created": 5.0}, "reading": None,
               "agents": {}, "first_store": None, "vault_reset": []}
        with open(self.path + hub.OWN_SUFFIX, "w", encoding="utf-8") as f:      # of a copy that no start took
            json.dump(own, f)
        self.assertIsNone(hub.restored_own(self.path))
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"], "a" * 64)
        self.assertTrue(os.path.exists(self.path + hub.OWN_SUFFIX))
        os.replace(self.path + hub.OWN_SUFFIX, self.path + hub.OWN_TAKEN)       # as take_restore names it
        self.assertEqual(hub.restored_own(self.path),
                         "after the copy, the server service of hub is this machine's own again")
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"], "d" * 64)
        self.assertFalse(os.path.exists(self.path + hub.OWN_TAKEN))
        self.assertIsNone(hub.restored_own(self.path))              # each later start: no file, nothing to do
        # the same file once more, as after a removal that failed: the owner changed the key since, and it stays
        hub.q("UPDATE server_keys SET sha256=? WHERE server='hub'", ("f" * 64,))
        with open(self.path + hub.OWN_TAKEN, "w", encoding="utf-8") as f:
            json.dump(own, f)
        self.assertIsNone(hub.restored_own(self.path))
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"], "f" * 64)
        self.assertFalse(os.path.exists(self.path + hub.OWN_TAKEN))
        for broken in ("not json", json.dumps({"id": "2" * 32, "machine": "hub", "server": {"created": 5.0}})):
            with open(self.path + hub.OWN_TAKEN, "w", encoding="utf-8") as f:
                f.write(broken)
            said = hub.restored_own(self.path)
            self.assertIn("could be put back", said)
            self.assertIn("it stays until a person removes it", said)
            self.assertTrue(os.path.exists(self.path + hub.OWN_TAKEN))
        # and a real start, which took no copy, reads the file that the stopped start left
        with open(self.path + hub.OWN_TAKEN, "w", encoding="utf-8") as f:
            json.dump(dict(own, id="3" * 32), f)
        proc, _base = self.start_real_hub()
        opened = self.records()
        self.assertEqual(opened.execute("SELECT sha256 FROM server_keys WHERE server='hub'").fetchone()[0], "d" * 64)
        self.assertFalse(os.path.exists(self.path + hub.OWN_TAKEN))
        self.assertEqual([r[0] for r in opened.execute("SELECT what FROM log WHERE what LIKE 'after the copy,%'")],
                         ["after the copy, the server service of hub is this machine's own again"])
        proc.terminate()
        proc.wait(timeout=20)

    def test_a_copy_restored_from_the_owners_other_computer_takes_it_as_the_owners_computer(self):
        """The copy's team.json holds the owner's other computer as an owner device (a PC, a second Mac). When the
        owner's Mac is gone and that computer claims the new hub, its address is the owner's there, and team.json
        allows no device at a machine's address (validate_team): the restore stopped with 422, and the fleet could
        not come back from its copy. Now that device leaves owner_devices; each other device stays, and
        owner_devices goes when none is left, as when the owner removes the last one."""
        copy = json.loads(json.dumps(OWNER))
        copy["addresses"]["owner"] = "127.0.0.50"                  # the Mac that is gone
        copy["owner_devices"] = {"pc": {"label": "PC", "address": hub.TEAM["addresses"]["owner"]},
                                 "iphone": {"label": "iPhone", "address": "127.0.0.51"}}
        team = json.loads(hub.restored_team({"config": {"team.json": json.dumps(copy).encode()}}, []))
        self.assertEqual(team["addresses"]["owner"], hub.TEAM["addresses"]["owner"])
        self.assertEqual(team["owner_devices"], {"iphone": {"label": "iPhone", "address": "127.0.0.51"}})
        del copy["owner_devices"]["iphone"]
        team = json.loads(hub.restored_team({"config": {"team.json": json.dumps(copy).encode()}}, []))
        self.assertNotIn("owner_devices", team)

    def test_the_vault_store_of_the_hubs_own_server_is_this_machines_after_a_copy(self):
        """A copy pins the vault key of the broker that ran on its own hub's server. On another machine that broker
        is gone, and the pin would refuse this machine's broker for ever. So the copy's team reaches this hub with
        this hub's own pin for its own server, or with none: then the agents of that server are back at no vault,
        and the hub gives each its vault again when this machine's broker has reported. The pin of each other
        machine is the copy's, as before."""
        gone, here, other = "age1" + "g" * 58, "age1" + "h" * 58, "age1" + "q" * 58
        copy = json.loads(json.dumps(OWNER))
        copy["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "hub", "can": ["shell"],
                                   "vault": "broker", "vault_recipient": gone}
        copy["vault_stores"] = {"hub": gone, "vps": other}
        bundle = {"config": {"team.json": json.dumps(copy).encode()}}
        reset = []
        team = json.loads(hub.restored_team(bundle, reset))        # this hub has no pin for its own server
        self.assertEqual((team["vault_stores"], reset), ({"vps": other}, ["scout"]))
        # the step of the fleet's servers is the owner's choice and comes with the copy; the hub's block is this hub's
        stepped = dict(copy, shape={"step": "one"}, hub=dict(copy["hub"], shared=True))
        team = json.loads(hub.restored_team({"config": {"team.json": json.dumps(stepped).encode()}}, []))
        self.assertEqual((team["shape"], team["hub"]), ({"step": "one"}, hub.TEAM["hub"]))
        self.assertEqual((team["agents"]["scout"]["vault"], "vault_recipient" in team["agents"]["scout"]), ("none", False))
        self.assertEqual((team["agents"]["vps"]["vault"], team["agents"]["vps"]["vault_recipient"]), ("broker", other))
        hub.TEAM["vault_stores"] = {"hub": here}                    # this hub pinned its own server's broker
        reset = []
        team = json.loads(hub.restored_team(bundle, reset))
        self.assertEqual((team["vault_stores"], reset), ({"vps": other, "hub": here}, []))
        self.assertEqual((team["agents"]["scout"]["vault"], team["agents"]["scout"]["vault_recipient"]), ("broker", here))
        hub.TEAM["vault_stores"] = {"hub": gone}                    # the machine that the copy came from: no change
        reset = []
        self.assertEqual(json.loads(hub.restored_team(bundle, reset))["vault_stores"], {"hub": gone, "vps": other})
        self.assertEqual(reset, [])
        del hub.TEAM["vault_stores"]
        # A manager's vault is set at its installation, and nothing gives it one again: where the manager holds a
        # broker vault on the hub's own server and this hub has no pin, the copy's pin stays, as before.
        managed = json.loads(json.dumps(copy))
        managed["agents"]["manager"].update(vault="broker", vault_recipient=gone)
        reset = []
        team = json.loads(hub.restored_team({"config": {"team.json": json.dumps(managed).encode()}}, reset))
        self.assertEqual((team["vault_stores"], reset, team["agents"]["manager"]["vault_recipient"],
                          team["agents"]["scout"]["vault"]), ({"hub": gone, "vps": other}, [], gone, "broker"))
        # the start after such a copy: the mark of a default that ended and the first key of the machine that is
        # gone both go, so this machine's broker gets its first pin as on a new server
        hub.kv_set("default_vault:scout", 1)
        hub.q("INSERT INTO first_stores(machine, key, at, closed) VALUES('hub',?,1,2)", (gone,))
        said = self.keeps({"machine": "hub", "server": None, "reading": None, "agents": {}, "first_store": None,
                           "vault_reset": ["scout"]})
        self.assertEqual(said, ["the copy's first vault key of hub went: it was of another machine",
                                "scout on hub gets its vault again when this machine's vault has reported"])
        self.assertIsNone(hub.kv_get("default_vault:scout"))
        self.assertIsNone(hub.first_store("hub"))
        kept = {"key": here, "at": 3.0, "closed": None}
        self.keeps({"machine": "hub", "server": None, "reading": None, "agents": {}, "first_store": kept,
                    "vault_reset": []})
        self.assertEqual(dict(hub.q1("SELECT key, at, closed FROM first_stores WHERE machine='hub'")), kept)

    def test_yesterday_s_copy_goes_back_onto_the_machine_it_came_from(self):
        """The likeliest replacement of all: the records went bad (the six-hourly check says so) and the owner
        puts back the copy he took from this same hub. Its configuration has not moved, so there is nothing to
        commit — and a commit with nothing staged fails, which would have refused exactly this case."""
        _fleet, data = self.copy_of_a_fleet()
        before = git("rev-parse", "HEAD", cwd=self.kit)
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 200, answer)
        self.assertEqual(answer["changed"], [])
        self.assertEqual(answer["removed"], [])
        self.assertEqual(answer["files"], ["knowledge/owner/brand.md", "profiles/vps.md", "team.json"])
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), before)
        self.assertTrue(os.path.exists(self.path + hub.RESTORE_SUFFIX))

    def test_a_copy_taken_before_the_hub_knew_what_it_was_missing_still_goes_back(self):
        """The copy on his Mac was made by the hub he had last week, whose manifest has no `hub_only` in it.
        The day he needs it is the wrong day to find out that the format moved, so it did not: the key is new
        information about the hub that made the copy, and a restore neither reads it nor asks for it."""
        _fleet, data = self.copy_of_a_fleet()
        older = self.without_hub_only(data)
        self.assertNotIn("hub_only", json.loads(zipfile.ZipFile(io.BytesIO(older)).read("fleet.json")))
        self.new_machine()
        code, answer = self.send(older)
        self.assertEqual(code, 200, answer)
        self.assertEqual(answer["files"], ["knowledge/owner/brand.md", "profiles/vps.md", "team.json"])
        proc, _base = self.start_real_hub()
        self.assertEqual(self.records().execute("SELECT title FROM tasks WHERE id=4").fetchone()[0],
                         "Write the October report")
        proc.terminate()
        proc.wait(timeout=20)

    @staticmethod
    def without_hub_only(data):
        """The same copy as a hub of last week made it: the manifest with no `hub_only` key. The manifest is
        what describes the other members, so none of their SHA-256s changes."""
        old = zipfile.ZipFile(io.BytesIO(data))
        members = {name: old.read(name) for name in old.namelist()}
        manifest = json.loads(members["fleet.json"])
        manifest.pop("hub_only")
        members["fleet.json"] = json.dumps(manifest, indent=2, sort_keys=True).encode()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, body in members.items():
                zf.writestr(name, body)
        return out.getvalue()

    def test_records_that_went_bad_while_they_waited_are_not_taken(self):
        """The swap at the next start is the one move that cannot be undone, so it is checked again right before
        it: a half-written or damaged file leaves this hub's own records where they are, and says so. The copy stays,
        under a name that no start takes."""
        _fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        self.assertEqual(self.send(data)[0], 200)
        staged = self.path + hub.RESTORE_SUFFIX
        with open(staged, "r+b") as f:                  # the disk, between the restore and the restart
            f.seek(4096)
            f.write(b"\xff" * 2048)
        proc, _base = self.start_real_hub()
        said = proc.stdout
        self.assertEqual(self.records().execute("SELECT count(*) FROM tasks").fetchone()[0], 0)
        self.assertFalse(os.path.exists(staged), "the next start would try it again")
        aside = self.path + ".restore-refused"
        self.assertTrue(os.path.exists(aside), "the copy was thrown away")
        self.assertTrue(os.path.exists(aside + ".json"), "without what the restore asked")
        proc.terminate()
        proc.wait(timeout=20)
        out = said.read()
        self.assertIn("was not taken", out)
        self.assertIn(f"It is now at {os.path.basename(aside)}, and no later start takes it", out)
        self.assertIn("kept its own records", out)
        self.assertNotIn("Restored:", out)      # and the generation did not turn over on a restore that is not one
        [named] = hub.refused_said(self.path)
        self.assertIn(aside + " (", named)
        self.assertIn(f"WARNING: {named}\n", out)
        proc, _base = self.start_real_hub()     # and each later start names the copy too, until a person removes it
        proc.terminate()
        proc.wait(timeout=20)
        out = proc.stdout.read()
        self.assertIn(f"WARNING: {named}\n", out)
        self.assertNotIn("was not taken", out)
        self.assertEqual(self.records().execute("SELECT count(*) FROM log WHERE what=?", (named,)).fetchone()[0], 2)
        self.assertEqual(self.records().execute("SELECT v FROM kv WHERE k='db_id'").fetchone()[0],
                         "test-generation")

    def test_a_write_that_did_not_finish_leaves_nothing_for_the_next_start(self):
        _fleet, _data = self.copy_of_a_fleet()
        self.new_machine()
        with open(self.path + hub.RESTORE_SUFFIX + ".part", "wb") as f:
            f.write(b"half a database")
        self.start_real_hub()
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part"))
        self.assertEqual(self.records().execute("SELECT count(*) FROM tasks").fetchone()[0], 0)

    def test_a_hub_that_already_holds_work_is_not_overwritten_by_accident(self):
        _fleet, data = self.copy_of_a_fleet()                       # this hub has work: self.work() ran
        code, answer = self.send(data)
        self.assertEqual(code, 409)
        self.assertIn("A restore is for a new server", answer["error"])
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX))

    def test_a_deliberate_replacement_keeps_the_records_it_replaced(self):
        """Putting yesterday's copy over today's records is a real thing to want — it is what the six-hourly
        integrity warning is for — so it is possible, and what it replaces is kept because the owner asked."""
        _fleet, data = self.copy_of_a_fleet()
        hub.q("INSERT INTO tasks(id,title,owner,requester,state,created) "
              "VALUES(9,'later work','vps','manager','submitted',3)")
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual((code, answer["keep_replaced"]), (200, True), answer)
        proc, _base = self.start_real_hub()
        opened = self.records()
        self.assertIsNone(opened.execute("SELECT title FROM tasks WHERE id=9").fetchone())
        self.assertTrue(os.path.exists(self.path + hub.REPLACED_SUFFIX))
        put_aside = sqlite3.connect(self.path + hub.REPLACED_SUFFIX)
        self.addCleanup(put_aside.close)
        self.assertEqual(put_aside.execute("SELECT title FROM tasks WHERE id=9").fetchone()[0], "later work")
        proc.terminate()
        proc.wait(timeout=20)

    # ---- design B1 (backlog item 25): a same-server restore keeps the secrets that its copy lacks
    def kept_files(self):
        """(the kept file, the restore's staged list) of these records, each as its references or None when absent."""
        out = []
        for path in (self.path + hub.RESTORE_KEPT, self.path + hub.RESTORE_KEPT + ".staged"):
            out.append(sorted(e["login"] for e in json.loads(Path(path).read_text())["kept"])
                       if os.path.exists(path) else None)
        return tuple(out)

    def test_a_same_server_restore_keeps_the_secrets_its_copy_lacks_until_a_start_takes_them(self):
        """kept = (the live catalog and the kept list) less the copy's catalog, staged beside the records for the start
        that takes them; a second restore before that start merges its list; the start that takes the records makes it
        the kept file."""
        _fleet, data = self.copy_of_a_fleet()
        hub.TEAM["logins"] = {KEPT_X: {"title": "NEW_KEY", "kind": "api_key", "env": "NEW_KEY"}}   # after the copy
        Path(self.path + hub.RESTORE_KEPT).write_text(json.dumps({"v": 1, "kept": [
            {"login": KEPT_Z, "title": "OLDER", "kind": "login", "env": None, "at": 5}]}))
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 200, answer)
        self.assertEqual(self.kept_files(), ([KEPT_Z], [KEPT_X, KEPT_Z]))
        self.assertIsNone(hub.kept_references(self.path))      # no removal while the list waits
        hub.TEAM["logins"] = {KEPT_Y: {"title": "site · ops", "kind": "login"}}       # a second restore, same start
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 200, answer)
        self.assertEqual(self.kept_files(), ([KEPT_Z], [KEPT_X, KEPT_Y, KEPT_Z]))
        staged = json.loads(Path(self.path + hub.RESTORE_KEPT + ".staged").read_text())["kept"]
        self.assertEqual({e["login"]: (e["title"], e["kind"], e["env"]) for e in staged},
                         {KEPT_X: ("NEW_KEY", "api_key", "NEW_KEY"), KEPT_Y: ("site · ops", "login", None),
                          KEPT_Z: ("OLDER", "login", None)})
        self.assertEqual(next(e["at"] for e in staged if e["login"] == KEPT_Z), 5)        # the oldest time stays
        proc, _base = self.start_real_hub()
        proc.terminate()
        proc.wait(timeout=20)
        self.assertEqual(self.kept_files(), ([KEPT_X, KEPT_Y, KEPT_Z], None))
        self.assertEqual(hub.kept_references(self.path), frozenset({KEPT_X, KEPT_Y, KEPT_Z}))

    def test_a_start_that_does_not_take_the_records_joins_the_restores_kept_list_to_the_kept_file(self):
        """The copy's team.json is committed by then, so the staged list is what keeps the newer secret: it joins the
        kept file (each entry with its oldest time), and removals go on for every secret that neither holds."""
        _fleet, data = self.copy_of_a_fleet()
        hub.TEAM["logins"] = {KEPT_X: {"title": "NEW_KEY", "kind": "api_key", "env": "NEW_KEY"}}
        Path(self.path + hub.RESTORE_KEPT).write_text(json.dumps({"v": 1, "kept": [
            {"login": KEPT_Z.upper().replace("BWS://", "bws://"), "title": "OLDER", "kind": "login", "env": None,
             "at": 5}]}))
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 200, answer)
        self.assertEqual(self.kept_files(), ([KEPT_Z.upper().replace("BWS://", "bws://")], [KEPT_X, KEPT_Z]))
        with open(self.path + hub.RESTORE_SUFFIX, "r+b") as f:     # the disk spoils the records while they wait
            f.seek(4096)
            f.write(b"\xff" * 2048)
        proc, _base = self.start_real_hub()
        proc.terminate()
        proc.wait(timeout=20)
        self.assertEqual(self.kept_files(), ([KEPT_X, KEPT_Z], None))
        self.assertEqual(hub.kept_references(self.path), frozenset({KEPT_X, KEPT_Z}))
        kept = json.loads(Path(self.path + hub.RESTORE_KEPT).read_text())["kept"]
        self.assertEqual({e["login"]: e["at"] for e in kept}[KEPT_Z], 5)

    def test_a_restore_refused_after_its_commit_keeps_the_newer_secret_and_removals_go_on_after_the_start(self):
        """Sam's read (F1, N1): the restore commits the copy's team.json and a later step refuses it, so no records
        get their name. The next start takes none, and the newer secret, now in no catalog, must stay kept: never
        removed by central_removals. That start also ends the wait: the kept list is readable, and removals go on."""
        _fleet, data = self.copy_of_a_fleet()
        team = json.loads(git("show", "HEAD:team.json", cwd=self.kit))       # the newer secret, committed
        team["logins"] = dict(team.get("logins") or {}, **{KEPT_X: {"title": "NEW_KEY", "kind": "api_key",
                                                                     "env": "NEW_KEY"}})
        hub.commit_kit_file("team.json", (json.dumps(team, indent=2) + "\n").encode(), "the owner adds NEW_KEY")
        hub.apply_team(team)
        before = git("rev-parse", "HEAD", cwd=self.kit)
        os.mkdir(self.path + hub.OWNER_RESTORED + ".part")      # a step after the commit fails
        code, answer = self.send(data, query="&replace=yes")
        self.assertGreaterEqual(code, 400, answer)
        self.assertNotEqual(git("rev-parse", "HEAD", cwd=self.kit), before)       # the copy's configuration landed
        committed = json.loads(git("show", "HEAD:team.json", cwd=self.kit)).get("logins") or {}
        self.assertNotIn(KEPT_X, committed)
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        self.assertEqual(self.kept_files(), (None, [KEPT_X]))
        self.assertIsNone(hub.kept_references(self.path))           # until the next start, removals wait (N1)
        os.rmdir(self.path + hub.OWNER_RESTORED + ".part")
        proc, _base = self.start_real_hub()
        proc.terminate()
        proc.wait(timeout=20)
        self.assertEqual(self.kept_files()[1], None)
        self.assertIn(KEPT_X, self.kept_files()[0] or [])
        self.assertIn(KEPT_X, hub.kept_references(self.path))      # kept, and not None: removals go on
        hub.TEAM["logins"] = committed
        hub.CFG["db_path"] = self.path
        self.addCleanup(hub.CFG.pop, "db_path", None)
        with hub.CENTRAL_LOCK:
            inventory = hub.CENTRAL.get("inventory")
            hub.CENTRAL["inventory"] = frozenset({KEPT_X})
        self.addCleanup(hub.CENTRAL.__setitem__, "inventory", inventory)
        self.assertEqual([e["login"] for e in hub.kept_shown(self.path)], [KEPT_X])    # the owner sees it kept

    def test_a_kept_list_that_cannot_be_written_or_read_refuses_the_restore_before_the_records_are_named(self):
        _fleet, data = self.copy_of_a_fleet()
        hub.TEAM["logins"] = {KEPT_X: {"title": "NEW_KEY", "kind": "api_key", "env": "NEW_KEY"}}
        before = git("rev-parse", "HEAD", cwd=self.kit)
        os.mkdir(self.path + hub.RESTORE_KEPT + ".staged.part")         # the write cannot open its part file
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 503, answer)
        os.rmdir(self.path + hub.RESTORE_KEPT + ".staged.part")
        Path(self.path + hub.RESTORE_KEPT).write_text("{not json")       # a kept list that cannot be trusted
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 503, answer)
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        self.assertFalse(os.path.lexists(self.path + hub.RESTORE_KEPT + ".staged"))
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), before)

    def test_a_hub_whose_refused_copy_cannot_go_aside_waits_for_the_disk(self):
        """The start itself, in a folder that lets no file move, beside records that a killed hub left with a WAL. The
        process says one line, does not serve, and writes nothing into the records, their WAL or the copy; it does not
        end either, because the service would start it again every 5 seconds. When the folder lets the copy go, the same
        process moves it aside and serves the records of before. The bugs: it runs beside a copy that keeps its name,
        so a later start puts it in the place of that work; or it has removed the copy; or it ends."""
        if os.geteuid() == 0:
            self.skipTest("no folder stops root")
        folder = Path(self.tmp.name, "locked")
        folder.mkdir()
        fresh, aside = str(folder / "fresh.db"), folder / "fresh.db.restore-refused"
        subprocess.run([sys.executable, "-I", "-c", WAL_KILLED, fresh], check=True)
        self.assertGreater(os.path.getsize(fresh + "-wal"), 0, "no WAL: the test proves nothing")
        copy = b"no database, and the last copy that its owner has " * 200
        Path(fresh + hub.RESTORE_SUFFIX).write_bytes(copy)
        Path(fresh + hub.RESTORE_SUFFIX + ".json").write_text(json.dumps({"fleet_id": "fleet-a"}))
        Path(fresh + ".lock").touch()

        def held():                 # -shm is shared memory, which a reader writes too, and holds no record
            return {one.name: one.read_bytes() for one in folder.iterdir() if not one.name.endswith("-shm")}
        before, port = held(), free_port()
        opener, health = urllib.request.build_opener(urllib.request.ProxyHandler({})), f"http://127.0.0.1:{port}/health"
        folder.chmod(0o500)
        try:
            pipe, fds = parent_pipe(self.tmp.name)
            proc = subprocess.Popen([sys.executable, "-m", "hub", "--host", "127.0.0.1", "--port", str(port), "--db",
                                     fresh, "--team", os.path.join(self.kit, "team.json"), "--no-cloud-config",
                                     "--chat-apps", os.path.join(self.tmp.name, "chat-apps"), "--parent-pipe",
                                     str(pipe)],
                                    pass_fds=fds, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=KIT,
                                    env=dict(os.environ, HOME=self.tmp.name))
            self.real_hubs.append(proc)                 # tearDown stops it
            said = ""
            while "does not start" not in said:
                self.assertTrue(select.select([proc.stdout], [], [], 120)[0], said)
                line = proc.stdout.readline()
                self.assertTrue(line, "it ended: " + said)
                said = line
            self.assertRegex(said, r"\AThe hub does not start yet: a copy of fleet fleet-a waits beside its records, ")
            self.assertIn("does not let the hub move it aside (Permission denied). The copy is the file "
                          f"fresh.db.restore in the folder {folder}, with the files that have .json, ", said)
            time.sleep(1)
            self.assertIsNone(proc.poll(), "it ended")
            with self.assertRaises(OSError):            # no answer; some machines take a connection for any port
                opener.open(health, timeout=PATIENCE)
            self.assertEqual(held(), before)
        finally:
            folder.chmod(0o700)                         # the disk is repaired, and nobody starts anything
        deadline = time.monotonic() + 120
        while True:
            self.assertIsNone(proc.poll(), "it ended")
            try:
                opener.open(health, timeout=PATIENCE).read()
                break
            except OSError:
                self.assertLess(time.monotonic(), deadline, "the hub never answered in 120 seconds")
                time.sleep(0.2)
        self.assertEqual(aside.read_bytes(), copy)
        self.assertFalse(os.path.exists(fresh + hub.RESTORE_SUFFIX))
        with contextlib.closing(sqlite3.connect(fresh)) as c:
            self.assertEqual(c.execute("SELECT count(*) FROM t").fetchone()[0], 4000)

    def test_a_journal_that_an_earlier_copy_left_goes_before_a_copy_waits_or_refuses_the_restore(self):
        """A start did not take a copy, and the disk let the copy go aside but not its journal, so the journal waits
        under the name that the next copy gets. The bug: SQLite plays it back into that copy at the next start. The
        restore gives the journal another name; a disk that refuses that refuses the restore, and nothing changed."""
        _fleet, data = self.copy_of_a_fleet()
        before = git("rev-parse", "HEAD", cwd=self.kit)
        left, move = self.path + hub.RESTORE_SUFFIX + "-journal", os.replace
        Path(left).write_bytes(b"a journal of another copy")

        def stays(source, name):
            if source == left:
                raise OSError(errno.EIO, "Input/output error")
            return move(source, name)
        with patch.object(hub.os, "replace", stays):
            code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 503, answer)
        self.assertIn("Founderizer cannot clear what an earlier restore left on its disk (Input/output error), so it "
                      "restores no copy now. Repair the disk", answer["error"])
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        self.assertEqual(Path(left).read_bytes(), b"a journal of another copy")
        self.assertEqual([name for name in os.listdir(self.tmp.name) if hub.REFUSED_SUFFIX in name], [])
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), before)
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 200, answer)
        self.assertFalse(os.path.exists(left))
        self.assertEqual(Path(self.path + ".restore-refused-journal").read_bytes(), b"a journal of another copy")
        staged = self.path + hub.RESTORE_SUFFIX
        self.assertTrue(os.path.exists(staged))
        # And a start that was stopped in its own write leaves the copy and its journal, which are whole only together:
        # a restore touches neither and says so, also when the disk does not say whether the journal is there
        with contextlib.closing(sqlite3.connect(staged)) as c:
            c.execute("CREATE TABLE t(x TEXT)")
            c.executemany("INSERT INTO t VALUES(?)", [("y" * 200,)] * 4000)
            c.commit()
        subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
        self.assertTrue(os.path.getsize(left), "the stop left no journal: the test proves nothing")
        both, real = [Path(p).read_bytes() for p in (staged, left)], os.lstat

        def lstat(path, *args, **how):
            if path == left:
                raise OSError(errno.EIO, "Input/output error")
            return real(path, *args, **how)
        for fault, says in ((contextlib.nullcontext(), "that copy still waits. Start Founderizer again"),
                            (patch.object(hub.os, "lstat", lstat),
                             "left on its disk (Input/output error), so it restores no copy now. Repair the disk")):
            with self.subTest(says), fault:
                code, answer = self.send(data, query="&replace=yes")
                self.assertEqual(code, 503, answer)
                self.assertIn(says, answer["error"])
                self.assertEqual([Path(p).read_bytes() for p in (staged, left)], both)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), before)
        with contextlib.closing(sqlite3.connect(staged)) as c:      # as the next start does: the two give the copy back
            self.assertEqual(c.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(c.execute("SELECT x, count(*) FROM t GROUP BY x").fetchall(), [("y" * 200, 4000)])
        self.assertFalse(os.path.exists(left))
        code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 200, answer)
        with contextlib.closing(sqlite3.connect(staged)) as c:
            self.assertEqual(c.execute("SELECT count(*) FROM sqlite_master WHERE name='t'").fetchone(), (0,))

    def test_a_copy_that_waits_stays_whole_until_the_next_one_has_its_place(self):
        """A copy waits, and the restore of another one fails on the disk. The bugs: the copy that waited went before
        the other one was in its place, so neither was left; and it stayed with the files of the other one beside it.
        A disk that stops the restore after its one step does not refuse it: the next start takes that copy whole."""
        self.two_copies()
        first, data = (Path(self.copies[word]).read_bytes() for word in "ab")
        self.assertEqual(self.send(first, query="&replace=yes")[0], 200)
        staged, dump, replace = self.path + hub.RESTORE_SUFFIX, json.dump, os.replace
        hub.TEAM = json.loads(read(self.kit, "team.json"))      # as the hub's next round reads it
        self.first = json.loads(Path(self.path + hub.OWN_SUFFIX).read_text())["id"]
        beside = [staged, staged + ".json", self.path + hub.OWN_SUFFIX, self.path + hub.OWNER_RESTORED]
        before = [Path(at).read_bytes() for at in beside]
        self.assertTrue(json.loads(before[1])["keep_replaced"])

        def half(what, f, **how):
            if "keep_replaced" in what:
                f.write("{")
                raise OSError(errno.ENOSPC, "No space left on device")
            return dump(what, f, **how)

        def stays(source, name):
            if name == staged:
                raise OSError(errno.EIO, "Input/output error")
            return replace(source, name)
        with patch.object(hub.json, "dump", half):          # half a marker would have a start remove the old records
            self.assertEqual(self.send(data, query="&replace=yes")[0], 500)
        for at, was in zip(beside, before):
            self.assertTrue(Path(at).read_bytes() == was, at)
        with patch.object(hub.os, "replace", stays):
            code, answer = self.send(data, query="&replace=yes")
        self.assertEqual((code, answer.get("fleet_id")), (200, "b" * 16), answer)
        self.assertFalse(os.path.exists(staged))        # an older hub, which knows no other name, takes none
        real, went = hub.lone_files_aside, [FileNotFoundError(errno.ENOENT, "No such file or directory")]

        def moved(*args, **how):    # the start goes on with b, also when a file beside that copy goes in this moment
            if went:
                raise went.pop()
            return real(*args, **how)
        with patch.object(hub, "lone_files_aside", moved), patch.object(hub, "RESTORE_TRIES", (0, 600)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.all_of_one(), "b")

    # ---- copy A waits, and a restore of copy B stops: the next start has all of A or all of B
    def two_copies(self):
        """Copies of two fleets, a and b, in files as a restore reads them, and this server with the work of a third
        fleet, c. They differ in each part that a restore brings back: the records with the fleet's id, the
        configuration with its catalog of secrets, and the owner's knowledge files. The catalog of b holds the secret of
        c, and that of a does not. self.whole says what a start that took each copy leaves (next_start)."""
        self.work()
        with contextlib.redirect_stdout(io.StringIO()):
            hub.settle_owner_knowledge()        # as each start does: the store holds the owner's knowledge files
        catalogs = {"a": [KEPT_X], "b": [KEPT_Y, KEPT_Z], "c": [KEPT_Z]}
        self.copies, self.whole, before = {}, {}, None
        for word, refs in catalogs.items():
            mine = f"knowledge/owner/only-in-{word}.md"
            text = f"# Only in {word}\n".encode()
            hub.blob_put(text)
            hub.owner_store_write({mine: text, **({before: None} if before else {})}, "owner")
            hub.kv_set("fleet_id", word * 16)
            hub.q("UPDATE tasks SET title=? WHERE id=4", (f"the work of {word}",))
            team, before = json.loads(json.dumps(OWNER)), mine
            team["logins"] = {ref: {"title": f"The shop, {ref[6]}", "kind": "login"} for ref in refs}
            self.whole[word] = {"fleet": word * 16, "work": f"the work of {word}", "knowledge": self.knowledge(),
                                "own": word, "asked": word, "said": word * 16}
            self.assertIn(mine, self.whole[word]["knowledge"])
            if word == "c":
                self.whole[word].update(own=None, asked="a", said=None)     # no start takes it: it is what runs
                hub.TEAM = team
                with hub.kit_lock():
                    hub.commit_kit_file("team.json", json.dumps(team).encode(), "the catalog of c")
                break
            self.copies[word] = os.path.join(self.tmp.name, f"{word}.zip")
            code, _headers, data = self.download()
            self.assertEqual(code, 200, data)
            Path(self.copies[word]).write_bytes(self.with_team(data, team))

    @staticmethod
    def knowledge():
        """The owner's knowledge files that this hub holds now, each with its text."""
        return {r["path"]: hub.blob_bytes(r["sha256"]) for r in hub.q("SELECT path, sha256 FROM owner_knowledge")}

    def put_back(self, word, commit=None):
        """A restore of the copy `word` in the hub that runs. The owner asked to keep the old records for b alone."""
        with hub.kit_lock(), hub.CODE_KEYED_LOOK:
            answer = hub.stage_restore(self.copies[word], self.path, commit or hub.commit_kit_file, word == "b")
        hub.TEAM = json.loads(read(self.kit, "team.json"))
        return answer

    def machine(self, saved=None):
        """All files of this server, saved for later, or as `saved` says. This process ran migrate() on the saved
        records before they were saved, so their file only opens here; the next start runs it again."""
        hub.DB.close()
        if saved is None:
            saved = tempfile.TemporaryDirectory()
            self.addCleanup(saved.cleanup)
            shutil.copytree(self.tmp.name, saved.name, symlinks=True, dirs_exist_ok=True)
        else:
            for name in os.listdir(self.tmp.name):
                at = os.path.join(self.tmp.name, name)
                shutil.rmtree(at) if os.path.isdir(at) else os.remove(at)
            shutil.copytree(saved.name, self.tmp.name, symlinks=True, dirs_exist_ok=True)
        hub.DB = quick(sqlite3.connect(self.path, check_same_thread=False))
        hub.DB.row_factory = sqlite3.Row
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = json.loads(read(self.kit, "team.json"))
        return saved

    def stops(self, calls, step, fault, *also):
        """The writes of a restore beside the records (and in the folders `also`), and the commit of the configuration,
        each count into `calls`: a file that is opened for a write, a rename, a second name, a removal, and the moments
        before and after the commit. The one of the number `step` does not happen. Stopped is the end of the process: no
        later one happens either. An OSError is one refusal of the disk. Gives the commit for stage_restore."""
        def counts(what):
            calls.append(what)
            if len(calls) == step or len(calls) > step and fault is Stopped:
                raise fault

        def counted(name, real):
            def call(at, *args, **how):
                if str(at).startswith((self.path + ".", *also)) and (name != "open" or args and args[0] & os.O_CREAT):
                    counts(" ".join([name] + [os.path.basename(str(one)) for one in (at, *args[:name != "open"])]))
                return real(at, *args, **how)
            return call

        def commit(*args, **how):
            counts("commit")
            done = hub.commit_kit_file(*args, **how)
            counts("committed")
            return done
        both = contextlib.ExitStack()
        for name in ("open", "replace", "link", "remove"):
            both.enter_context(patch.object(hub.os, name, counted(name, getattr(os, name))))
        both.enter_context(contextlib.redirect_stdout(io.StringIO()))
        return both, commit

    def beside(self):
        """What lies under the names that a start of any release reads, each part as the word of its copy: the copy, its
        marker, this machine's own records and the list of the knowledge files. None when no copy waits."""
        staged = self.path + hub.RESTORE_SUFFIX
        if not os.path.exists(staged):
            return None
        with contextlib.closing(sqlite3.connect(staged)) as c:
            fleet = c.execute("SELECT v FROM kv WHERE k='fleet_id'").fetchone()[0]
        marker, own, listed = (json.loads(Path(at).read_text()) for at in
                               (staged + ".json", self.path + hub.OWN_SUFFIX, self.path + hub.OWNER_RESTORED))
        return [fleet[0], marker["fleet_id"][0], "ab"[marker["keep_replaced"]], self.own_of(own),
                *sorted(path[-4] for path in listed if "only-in" in path)]

    def own_of(self, own):
        return "a" if own["id"] == self.first else "b"

    def next_start(self, waits=time.sleep):
        """The steps of a start that a waiting copy has a part in (main): the records, the list of kept secrets, and the
        owner's knowledge files. Returns what the hub holds then, each part on its own. `waits` runs in the place of the
        wait of a start that the disk stops."""
        hub.DB.close()
        hub.TEAM = json.loads(read(self.kit, "team.json"))
        with start_sleeps(waits):
            taken, said = hub.take_restore(self.path)
        self.said = said
        hub.kept_restored(self.path, taken)
        self.connect()
        hub.settle_owner_knowledge(start=True, restored=taken)
        hub.restored_own(self.path)
        id = hub.kv_get("restore_own")
        fleet = re.search("a copy of fleet ([a-z0-9]+) in place of its own", said or "")
        return {"fleet": hub.kv_get("fleet_id"), "work": hub.q1("SELECT title FROM tasks WHERE id=4")["title"],
                "knowledge": self.knowledge(), "own": id and self.own_of({"id": id}), "said": fleet and fleet[1],
                "asked": "ab"[os.path.exists(self.path + hub.REPLACED_SUFFIX)]}

    def all_of_one(self, *words, aside=False):
        """The next start has all of a or all of b (of one of `words`), and no secret of the earlier catalogs (KEPT_Z of
        c, and KEPT_X once copy a waited) is lost: each is in the catalog that runs now or in the list of kept secrets.
        Nothing waits for a later start, but copy b lies `aside`, whole and with its marker, where the restore stopped
        right in front of its one step: that start names it, and here a person removes it. The word of the copy."""
        found = self.next_start()
        self.assertIn(found, [self.whole[word] for word in words or "ab"])
        word = found["fleet"][0]
        catalog, kept = set(hub.TEAM["logins"]), self.kept_files()
        self.assertLessEqual({KEPT_Z, *([KEPT_X] if self.first else [])}, catalog | set(kept[0] or ()))
        self.assertIsNone(kept[1])
        self.assertIn(catalog, [{KEPT_Y, KEPT_Z}] + {"a": [{KEPT_X}], "c": [{KEPT_Z}]}.get(word, []))
        if aside:
            copy, marker = (Path(self.path + hub.REFUSED_SUFFIX + one) for one in ("", ".json"))
            self.assertEqual(self.waiting(), [copy.name, marker.name])
            self.assertIn(f"is now at {copy.name}, and no later start takes it", self.said)
            with contextlib.closing(sqlite3.connect(copy)) as c:
                self.assertEqual(c.execute("SELECT v FROM kv WHERE k='fleet_id'").fetchone()[0],
                                 json.loads(marker.read_text())["fleet_id"])
            copy.unlink()
            marker.unlink()
        self.assertEqual(self.waiting(), [])
        return word

    def waiting(self):
        """The files beside the records that a restore left and no start took, but for a half list of kept secrets,
        which the next restore writes again."""
        base = os.path.basename(self.path)
        return sorted(name for name in os.listdir(self.tmp.name) if name.startswith(base + ".restore") and name not in
                      (base + hub.RESTORE_KEPT, base + hub.RESTORE_KEPT + ".staged.part"))

    def test_what_a_refusal_could_not_clear_reaches_no_later_copy(self):
        """A start puts a copy aside with its marker and its journal, and the disk refuses once to take one old name
        away. The hub serves, and the owner restores another copy. The bug: SQLite played the first copy's journal into
        that one, which passed the check of the next start as a mix of the two, and its marker was written over the one
        of the first. A journal that kept its old name gets a free one, and none of the first copy's files changes."""
        self.work()
        hub.q("CREATE TABLE t(x TEXT)")
        with contextlib.closing(sqlite3.connect(self.path)) as c:
            c.executemany("INSERT INTO t VALUES(?)", [("first" + "y" * 200,)] * 4000)
            c.commit()
        first = self.download()[2]
        hub.q("UPDATE t SET x='later' || substr(x, 6)")
        later, staged = self.download()[2], self.path + hub.RESTORE_SUFFIX
        real, remove = sqlite3.connect, os.remove

        def no_answer(path, *args, **how):
            if opens(path, staged):
                raise sqlite3.OperationalError("disk I/O error")
            return real(path, *args, **how)

        def aside():
            return {name: Path(self.tmp.name, name).read_bytes() for name in os.listdir(self.tmp.name)
                    if hub.REFUSED_SUFFIX in name}
        for side in ("-journal", ".json"):
            with self.subTest(side):
                code, old = self.send(first, query="&replace=yes")
                self.assertEqual(code, 200, old)
                subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
                left = [staged + side]

                def once(path, *args, **how):
                    if path in left:
                        left.remove(path)
                        raise OSError(errno.EIO, "Input/output error")
                    return remove(path, *args, **how)
                with patch.object(hub.sqlite3, "connect", no_answer), patch.object(hub.os, "remove", once):
                    self.assertFalse(hub.take_restore(self.path)[0])
                self.assertEqual((left, os.path.exists(staged), os.path.exists(staged + side)), ([], False, True))
                before = aside()
                code, new = self.send(later, query="&replace=yes")
                self.assertEqual(code, 200, new)
                self.assertNotEqual(new["made_at"], old["made_at"])
                self.assertEqual({json.loads(text)["made_at"] for name, text in aside().items()
                                  if name.endswith(".json")}, {old["made_at"]})      # each marker keeps its copy's date
                now = aside()
                self.assertTrue({name: now.get(name) for name in before} == before,
                                "the restore changed a refused copy or what is beside it")
                more = [name for name in now if name not in before]     # the journal's old name, now a free one
                self.assertEqual(len(more), side == "-journal", more)
                for name in more:
                    self.assertRegex(name, r"\.restore-refused-\d+-journal\Z")
                    self.assertIn(now[name], [body for at, body in before.items() if at.endswith("-journal")])
                with tempfile.TemporaryDirectory(dir=self.tmp.name) as start:       # the next start, on files of its own
                    for name in os.listdir(self.tmp.name):
                        if name.startswith(os.path.basename(self.path)):
                            shutil.copyfile(os.path.join(self.tmp.name, name), os.path.join(start, name))
                    path = os.path.join(start, os.path.basename(self.path))
                    self.assertTrue(hub.take_restore(path)[0])
                    with contextlib.closing(sqlite3.connect(path)) as c:
                        self.assertEqual(c.execute("SELECT substr(x, 1, 5), count(*) FROM t GROUP BY 1").fetchall(),
                                         [("later", 4000)])

    def test_a_marker_that_stays_behind_its_refused_copy_reaches_no_later_copy(self):
        """Somebody ran the restore of copy a by hand as root, on a disk that knows no second names: its marker, which
        this hub may not read, moves only after the copy, and the disk refuses that. The next restore is one of copy b,
        and its own marker takes the place of the one that stayed: the start has all of b. The refused copy is whole
        where it lies, and no start reads a marker there."""
        if os.geteuid() == 0:
            self.skipTest("no mode stops root")
        self.two_copies()
        self.put_back("a")
        self.first = json.loads(Path(self.path + hub.OWN_SUFFIX).read_text())["id"]
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + hub.REFUSED_SUFFIX
        waits, replace, left = Path(staged).read_bytes(), os.replace, [staged + ".json"]
        os.chmod(staged + ".json", 0)

        def stays(source, name):
            if source in left:
                left.remove(source)
                raise OSError(errno.EIO, "Input/output error")
            return replace(source, name)
        with RecordsFile.no_answer(self), RecordsFile.no_links(), patch.object(hub.os, "replace", stays):
            ran = self.next_start()
        self.assertEqual((ran["fleet"], left), ("c" * 16, []))
        self.assertEqual([os.path.exists(at) for at in (staged, staged + ".json", aside, aside + ".json")],
                         [False, True, True, False])
        self.put_back("b")
        self.assertEqual(self.next_start(), self.whole["b"])
        self.assertTrue(Path(aside).read_bytes() == waits)
        self.assertEqual(self.waiting(), [os.path.basename(aside)])

    def test_a_log_that_takes_no_line_stops_no_restore_and_hides_no_refusal(self):
        """The disk is full, and the hub's log takes no line. A journal and a marker without their copy get other names
        all the same, and the service's output has the line of each before the log gets the first. Where the disk
        refuses a move and its way back, the answer is that refusal, with the line of the file that has another name
        now. The bug: the first line that the log did not take ended the restore, without the second one and without the
        words of the refusal."""
        _fleet, data = self.copy_of_a_fleet()
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + hub.REFUSED_SUFFIX
        log, replace = hub.log, os.replace

        def full(agent, what):
            if what.startswith(MOVED_NAME[:40]):
                out.append(said.getvalue().count(MOVED_NAME[:40]))
                raise sqlite3.OperationalError("database or disk is full")
            return log(agent, what)

        def stays(source, name):
            if source == staged + "-journal" or name == staged + ".json" and source == aside + ".json":
                raise OSError(errno.ENOSPC, "No space left on device")
            return replace(source, name)
        for sides, disk, code in ((("-journal", ".json"), contextlib.nullcontext(), 200),
                                  ((".json",), patch.object(hub.os, "replace", stays), 503)):
            with self.subTest(code=code):
                for name in os.listdir(self.tmp.name):
                    if name.startswith(os.path.basename(staged)):
                        os.remove(os.path.join(self.tmp.name, name))
                for side in ("-journal", ".json"):
                    Path(staged + side).write_text(f"the {side} of a copy that is gone")
                out = []
                with patch.object(hub, "log", full), disk, contextlib.redirect_stdout(io.StringIO()) as said:
                    got, answer = self.send(data, query="&replace=yes")
                self.assertEqual(got, code, answer)
                if code == 503:
                    self.assertIn("Repair the disk of its server, then restore this copy again", answer["error"])
                self.assertEqual(out, [len(sides)] * len(sides))
                lines = said.getvalue().splitlines()
                for side in sides:
                    self.assertEqual(lines.count(MOVED_NAME.format(staged + side, aside + side)), 1, lines)
                    self.assertEqual(Path(aside + side).read_text(), f"the {side} of a copy that is gone")

    def test_a_restore_between_the_moves_of_a_person_gives_the_journal_a_free_name_and_says_it(self):
        """A person moves a waiting copy to another folder, and the owner restores another copy after the move of the
        copy and before the move of its journal. The journal and its marker get a free name, which takes the place of no
        file, and the hub's log and the service's output, which outlives the records that a restore replaces, give the
        old and the new one: with those two the moved copy is whole. The next start takes the other copy, with nothing
        of the first in it. The bug: the restore removed the journal, and the moved copy was damaged."""
        _fleet, data = self.copy_of_a_fleet()
        staged, lone = self.path + hub.RESTORE_SUFFIX, Path(self.path + ".restore-refused-journal")
        lone.write_bytes(b"the journal of an older copy")
        RecordsFile.records(staged, "first", 4000)
        Path(staged + ".json").write_text(json.dumps({"fleet_id": "fleet-first", "keep_replaced": False}))
        subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
        sides = {side: Path(staged + side).read_bytes() for side in ("-journal", ".json")}
        self.assertGreater(len(sides["-journal"]), 1000, "the stop left no journal: the test proves nothing")
        folder, said = tempfile.TemporaryDirectory(), io.StringIO()
        self.addCleanup(folder.cleanup)
        to = os.path.join(folder.name, "copy.db")
        os.replace(staged, to)                                  # the person's first move
        with contextlib.redirect_stdout(said):
            code, answer = self.send(data, query="&replace=yes")
        self.assertEqual(code, 200, answer)
        self.assertEqual(lone.read_bytes(), b"the journal of an older copy")
        logged = [r["what"] for r in hub.q("SELECT what FROM log ORDER BY id")]
        for side, body in sides.items():
            new = self.path + ".restore-refused-2" + side
            self.assertTrue(os.path.exists(new), side)
            line = MOVED_NAME.format(staged + side, new)
            self.assertEqual((logged.count(line), said.getvalue().splitlines().count(line)), (1, 1), line)
            self.assertNotIn(new, json.dumps(answer))           # the app gets no new text
            self.assertTrue(Path(new).read_bytes() == body, side)
            os.replace(new, to + side)                          # the person's other moves, from where the log says
        with contextlib.closing(sqlite3.connect(to)) as c:
            self.assertEqual(c.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(c.execute("SELECT substr(x, 1, 6), count(*) FROM t GROUP BY 1").fetchall(),
                             [("first-", 4000)])
        self.assertFalse(os.path.exists(staged + "-journal"))
        self.assertTrue(json.loads(Path(staged + ".json").read_text())["keep_replaced"])        # the new copy's own
        hub.DB.close()
        self.assertTrue(hub.take_restore(self.path)[0])
        self.connect()
        self.assertEqual(hub.q1("PRAGMA integrity_check")[0], "ok")
        self.assertEqual(hub.q1("SELECT count(*) n FROM sqlite_master WHERE name='t'")["n"], 0)
        self.assertEqual(hub.q1("SELECT title FROM tasks WHERE id=4")["title"], "Write the October report")

    def test_a_refused_restore_writes_nothing_and_the_step_that_it_names_ends_the_refusal(self):
        """What an earlier copy left can refuse a restore. Then the live records, the copy that waits, the copy that was
        sent and each other file are the bytes that they were, however often it is tried. And the step that the refusal
        names ends it: one more start, whether that start takes the copy or cannot read it, or a repaired disk. The bug
        would be a refusal without an end: a person who did what it says could never restore."""
        _fleet, data = self.copy_of_a_fleet()
        sent, folder = os.path.join(self.tmp.name, "sent.zip"), os.path.join(self.tmp.name, "server")
        Path(sent).write_bytes(data)
        path = os.path.join(folder, "pilot.db")
        staged = path + hub.RESTORE_SUFFIX
        journal, marker, connect = staged + "-journal", staged + ".json", sqlite3.connect
        start, repair = "Start Founderizer again, then restore", "Repair the disk of its server, then restore"

        def server(waits):
            """The live records, and a copy that waits with the journal of a stopped start, or that journal alone."""
            shutil.rmtree(folder, ignore_errors=True)
            os.mkdir(folder)
            RecordsFile.records(path, "live", 50)
            RecordsFile.records(staged, "first", 4000)
            Path(marker).write_text(json.dumps({"fleet_id": "fleet-first", "keep_replaced": False}))
            subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
            self.assertTrue(os.path.getsize(journal), "the stop left no journal: the test proves nothing")
            if not waits:
                os.remove(staged)

        def files():
            return {at: Path(at).read_bytes() for top, _dirs, names in os.walk(self.tmp.name)
                    for at in (os.path.join(top, name) for name in names)}

        def disk(call, file=journal):
            """The disk refuses os.<call> on `file`: the journal, or the marker that goes with it."""
            real = getattr(os, call)

            def refuses(at, *args, **how):
                if at == file:
                    raise OSError(errno.EIO, "Input/output error")
                return real(at, *args, **how)
            return patch.object(hub.os, call, refuses)

        def refused(says, fault=contextlib.nullcontext):
            before = files()
            for _ in range(3):
                with fault(), self.assertRaises(hub.Refusal) as refusal:
                    hub.stage_restore(sent, path, lambda *_a, **_k: self.fail("a refused restore wrote a file"), True)
                self.assertIn(says, str(refusal.exception))
            after = files()
            self.assertEqual(sorted(after), sorted(before))
            self.assertEqual([at for at in before if after[at] != before[at]], [])

        def no_answer(at, *args, **how):
            if opens(at, staged):
                raise sqlite3.OperationalError("disk I/O error")
            return connect(at, *args, **how)

        def goes_on():
            """The restore goes through, and the next start has its records whole."""
            with hub.CODE_KEYED_LOOK:
                hub.stage_restore(sent, path, hub.commit_kit_file, True)
            self.assertFalse(os.path.exists(journal))
            self.assertTrue(hub.take_restore(path)[0])
            with contextlib.closing(sqlite3.connect(path)) as c:
                self.assertEqual(c.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                self.assertEqual(c.execute("SELECT title FROM tasks WHERE id=4").fetchall(),
                                 [("Write the October report",)])
                self.assertEqual(c.execute("SELECT count(*) FROM sqlite_master WHERE name='t'").fetchone(), (0,))
        for taken in (True, False):
            with self.subTest("one more start", taken=taken):
                server(waits=True)
                refused(start)
                with contextlib.nullcontext() if taken else patch.object(hub.sqlite3, "connect", no_answer):
                    self.assertIs(hub.take_restore(path)[0], taken)
                goes_on()
        for call, file in (("lstat", journal), ("replace", journal), ("lstat", marker), ("replace", marker)):
            with self.subTest("a repaired disk", call=call, file=file):
                server(waits=False)
                both = [Path(at).read_bytes() for at in (journal, marker)]
                refused(repair, lambda call=call, file=file: disk(call, file))
                goes_on()
                self.assertEqual([Path(f"{path}.restore-refused{side}").read_bytes() for side in ("-journal", ".json")],
                                 both)
        with self.subTest("a repaired disk that then shows a copy that waits"):
            server(waits=True)
            refused(repair, lambda: disk("lstat"))
            refused(start)
            self.assertTrue(hub.take_restore(path)[0])
            goes_on()

    def test_a_copy_never_brings_a_kept_list_and_a_new_server_shows_none(self):
        """Design 5.2: no copy carries a kept list, a copy that adds one is refused, and a restore onto a new server,
        which has no catalog, keeps and lists nothing."""
        _fleet, data = self.copy_of_a_fleet()
        self.assertEqual([n for n in zipfile.ZipFile(io.BytesIO(data)).namelist() if "kept" in n], [])
        self.new_machine()
        for name in ("config/restore-kept.json", "fleet.sqlite3.restore-kept.json", "restore-kept.json"):
            with self.subTest(name):
                code, answer = self.send(self.carrying(data, name))
                self.assertEqual(code, 422, answer)
        code, answer = self.send(data)
        self.assertEqual(code, 200, answer)
        self.assertEqual(self.kept_files(), (None, None))
        code, listed = self.request("/ui/vault/kept?db=test-generation")
        self.assertEqual((code, listed.get("kept_logins")), (200, []), listed)

    @staticmethod
    def carrying(data, name):
        """The copy with one more file `name`, named in its manifest with its true size and SHA-256."""
        old = zipfile.ZipFile(io.BytesIO(data))
        members = {n: old.read(n) for n in old.namelist()}
        body = json.dumps({"v": 1, "kept": []}).encode()
        members[name] = body
        manifest = json.loads(members["fleet.json"])
        manifest["files"] = dict(manifest["files"], **{name: {"bytes": len(body),
                                                              "sha256": hashlib.sha256(body).hexdigest()}})
        members["fleet.json"] = json.dumps(manifest).encode()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for n, b in members.items():
                zf.writestr(n, b)
        return buffer.getvalue()

    def test_a_repeat_of_the_same_request_restores_once(self):
        _fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        request_id = str(uuid.uuid4())
        first = self.send(data, request_id=request_id)
        again = self.send(data, request_id=request_id)
        self.assertEqual((first[0], again[0]), (200, 200))
        self.assertFalse(first[1]["replayed"])
        self.assertTrue(again[1]["replayed"])
        self.assertEqual(first[1]["fleet_id"], again[1]["fleet_id"])
        self.assertEqual(self.send(data, request_id=request_id, client="another app")[0], 409)
        other = self.with_team(data, dict(OWNER, hub={"machine": "hub", "port": 9999}))
        self.assertEqual(self.send(other, request_id=request_id)[0], 409)    # the same UUID, another copy

    def test_a_copy_whose_team_does_not_fit_this_machine_is_refused_with_the_rule(self):
        """The merged file must be one the hub can run, because a hub with a broken team.json refuses every owner
        write of team.json and the owner could not repair it from the app."""
        self.work()
        data = self.download()[2]
        self.new_machine()
        nowhere = {"agents": {"ghost": {"role": "worker", "machine": "gone"}}, "addresses": {},
                   "hub": {"machine": "hub", "port": 8765}}
        code, answer = self.send(self.with_team(data, nowhere))
        self.assertEqual(code, 422, answer)
        self.assertIn("team.json the hub can run", answer["error"])
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        # the records were unpacked before the team was read, and they go with the refusal (stage_restore)
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part"))
        self.assertEqual(self.copy_files(), [])
        self.assertEqual(json.loads(read(self.kit, "team.json"))["addresses"]["hub"], "127.0.0.9")

    @staticmethod
    def with_team(data, team):
        """The same copy, carrying another team.json."""
        old = zipfile.ZipFile(io.BytesIO(data))
        members = {name: old.read(name) for name in old.namelist()}
        members["config/team.json"] = json.dumps(team).encode()
        manifest = json.loads(members["fleet.json"])
        manifest["files"]["config/team.json"] = {"bytes": len(members["config/team.json"]),
                                                 "sha256": hashlib.sha256(members["config/team.json"]).hexdigest()}
        members["fleet.json"] = json.dumps(manifest).encode()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, body in members.items():
                zf.writestr(name, body)
        return buffer.getvalue()

    def send_file(self, path, request_id=None):
        """POST /ui/restore with the copy at `path` as the body, sent from the file in pieces, as the Mac app sends it."""
        with open(path, "rb") as body:
            req = urllib.request.Request(self.base + "/ui/restore?db=test-generation", data=body, method="POST",
                                         headers={"Content-Type": "application/zip",
                                                  "Content-Length": str(os.path.getsize(path)),
                                                  "X-Fleet-Client": "founderizer-swift/1/test",
                                                  "X-Fleet-Request-Id": request_id or str(uuid.uuid4())})
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=60) as r:
                    return r.status, json.load(r)
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, json.load(e)

    def test_a_copy_goes_back_through_files_and_never_whole_in_memory(self):
        """A copy that the hub can make, the hub can take back: a copy that cannot go back is no copy. The restore read
        its whole body into memory and unpacked the records there, and refused a body of more than 256 MiB. Now the body
        goes to a file in pieces with its SHA-256, and the records are unpacked from it into the staged file in pieces:
        a copy of 24 MiB of records that do not pack goes back with a peak of Python's memory of a few MiB, and the
        fleet that starts on it is the fleet that was saved. A disk with no room for the body and 256 MiB besides refuses
        it, with the sizes, and writes nothing, and its words say "at least": the records come beside the body, and the
        head does not know their size (the hub-side second reader's note 2); so does a disk with room for the body and not for the files that the
        copy states, before it unpacks one; a disk with room for the copy and less than DISK_LOW takes it back, as it
        did when the hub needed no room for it. The bugs that it catches: a later change reads the body or the records
        whole again; a restore refused on a disk that has room for it, with words that say 2 GiB more than it needs; a
        copy that unpacks more than the disk holds."""
        self.work()
        self.records_of(24)
        fleet = hub.fleet_id()
        status, _headers, size, _digest, path = self.download_in_pieces()
        self.assertEqual(status, 200)
        self.new_machine()
        need = size + (256 << 20)          # the body, and the reserve that stays free
        with self.room(need - 1):
            code, answer = self.send_file(path)
        self.assertEqual((code, answer["code"]), (507, "restore_no_room"), answer)
        self.assertEqual(answer["error"], f"Your server has {hub.size_words(need - 1, 'down')} of free space. "
                                          f"You need at least {hub.size_words(need, 'up')} to restore this backup.")
        bound = int(1.13 * (1 << 30))                   # a restore that needs some 1.1 GB, and 1 MiB less free
        with self.room(bound - (1 << 20)), self.assertRaises(hub.Refusal) as near:
            hub.restore_room(os.path.dirname(self.path), bound - (256 << 20))
        self.assertEqual(near.exception.extra["names"], {"free": "1.1 GB", "need": "1.2 GB"})
        self.assertEqual((self.copy_files(), os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part")), ([], False))
        with zipfile.ZipFile(path) as old:              # the same copy, which states its records as 1 GiB
            members = {name: old.read(name) for name in old.namelist()}
        manifest = json.loads(members["fleet.json"])
        manifest["files"]["fleet.sqlite3"]["bytes"] = 1 << 30
        members["fleet.json"] = json.dumps(manifest).encode()
        stated = os.path.join(self.tmp.name, "stated.zip")
        with zipfile.ZipFile(stated, "w", zipfile.ZIP_STORED) as zf:
            for name, body in members.items():
                zf.writestr(name, body)
        del members
        files = sum(says["bytes"] for says in manifest["files"].values()) + (256 << 20)
        with self.room(os.path.getsize(stated) + (256 << 20)):      # room for the body, not for what it states
            code, answer = self.send_file(stated)
        self.assertEqual((code, answer.get("names")), (507, {"free": hub.size_words(os.path.getsize(stated) +
                                                                                    (256 << 20), "down"),
                                                             "need": hub.size_words(files, "up")}), answer)
        self.assertEqual((self.copy_files(), os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part")), ([], False))
        tracemalloc.start()
        try:
            with self.room(int(1.2 * (1 << 30))):       # room for the copy, and less than DISK_LOW: it goes back
                code, answer = self.send_file(path)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(int(1.2 * (1 << 30)), hub.DISK_LOW)
        self.assertEqual(code, 200, answer)
        self.assertEqual(answer["fleet_id"], fleet)
        self.assertGreater(answer["records_bytes"], 24 << 20)
        self.assertLess(peak, 8 << 20)
        self.assertEqual(self.copy_files(), [])
        self.assertEqual(os.path.getsize(self.path + hub.RESTORE_SUFFIX), answer["records_bytes"])
        proc, _base = self.start_real_hub()
        self.assertEqual(tuple(self.records().execute("SELECT count(*), sum(length(x)) FROM ballast").fetchone()),
                         (384, 24 << 20))
        proc.terminate()
        proc.wait(timeout=20)

    def zip64_records(self, path, end=True):
        """The records' entry of the copy at `path`, which carries Zip64: the extra field 1 in the central directory,
        and with `end`, the Zip64 end record and its locator before the end record (a directory after the bound); else
        none (records past the bound that pack to less than it, and nothing else past it)."""
        with open(path, "rb") as f:
            f.seek(-22 - 20 - 56, os.SEEK_END)
            tail = f.read()
        self.assertEqual((tail[:4], tail[56:60]) == (b"PK\x06\x06", b"PK\x06\x07"), end)
        info = zipfile.ZipFile(path).getinfo("fleet.sqlite3")
        self.assertEqual(struct.unpack_from("<H", info.extra)[0], 1)
        return info

    def test_records_past_the_zip64_bound_go_into_a_copy_and_come_back(self):
        """F14 piece 8: records of more than ZIP64_LIMIT go into the copy with the fields of Zip64 (the records' entry,
        and the offsets and the end record after it), and the hub takes that copy back. ZIP64_LIMIT is 16 KiB here, so
        records of 2 MiB, which pack to some 50 KiB, pass it, and the directory after them too; the test at the real
        size is the next one but one. The bugs that it catches: such records refused with copy_over_format, or packed
        without Zip64 (zipfile's RuntimeError); a copy of the hub's own that its restore refuses (no Zip64 end record
        read: a directory of 0xFFFFFFFF)."""
        self.work()
        fleet = hub.fleet_id()
        with patch.object(zipfile, "ZIP64_LIMIT", 16 * 1024):
            status, _headers, _size, _digest, path = self.download_in_pieces(zip64=True)
        self.assertEqual(status, 200)
        info = self.zip64_records(path)
        self.assertGreater(info.compress_size, 16 * 1024)
        self.new_machine()
        code, answer = self.send_file(path)
        self.assertEqual(code, 200, answer)
        self.assertEqual((answer["fleet_id"], answer["records_bytes"]), (fleet, info.file_size))
        self.assertEqual(self.copy_files(), [])

    def test_records_that_pack_past_the_bound_are_packed_again_with_zip64(self):
        """Records inside ZIP64_LIMIT that deflate makes larger than it (bytes that do not pack: deflate adds a few
        bytes for each block) need Zip64 too, and zipfile knows it only at the entry's end, with its RuntimeError: the
        hub packs the copy once more with Zip64 for the records, so this copy is made too. Here deflate stores each
        block (level 0) and ZIP64_LIMIT is the size of the records. The bug that it catches: a copy refused for records
        that do not pack, at the last bytes below 2 GiB."""
        self.work()
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        size = zipfile.ZipFile(io.BytesIO(data)).getinfo("fleet.sqlite3").file_size
        real = zipfile._get_compressor

        def stored_blocks(compress_type, compresslevel=None):
            if compress_type == zipfile.ZIP_DEFLATED:
                return zlib.compressobj(0, zlib.DEFLATED, -15)
            return real(compress_type, compresslevel)
        with patch.object(zipfile, "ZIP64_LIMIT", size), patch.object(zipfile, "_get_compressor", stored_blocks):
            status, _headers, _size, _digest, path = self.download_in_pieces(zip64=True)
        self.assertEqual(status, 200)
        info = self.zip64_records(path)
        self.assertEqual(info.file_size, size)
        self.assertGreater(info.compress_size, size)
        with open(path, "rb") as f:
            self.assertEqual(self.bundle(f.read())["records_bytes"], size)
        self.assertEqual(self.copy_files(), [])

    def test_a_restore_is_bounded_by_the_room_on_its_disk(self):
        """F14 piece 8: a restore unpacks the files that a copy states when the disk of the records has room for them
        and COPY_RESERVE (restore_room), whatever their size: 2 GiB (RESTORE_UNPACK) was the bound of the ZIP that the
        Mac app read, and no more a bound of the hub. The members that it reads into memory (the owner's files) keep
        their bound, RESTORE_MEMORY. Records stated as 2,049 MiB on a disk with room for them are read, and found to be
        not what the manifest says; on a disk without that room, and stated as no read can ask, they are refused with
        the sizes (507) before a byte is unpacked. The bug that it catches: a restore of records of more than 2 GiB
        refused for their size."""
        _fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        more = stated_as(data, "fleet.sqlite3", hub.RESTORE_UNPACK + 1)
        with self.room(1 << 40):
            code, answer = self.send(more)
        self.assertEqual((code, answer["error"]), (422, "fleet.sqlite3 in this copy is not the file its own manifest "
                                                        "describes"))
        for size in (hub.RESTORE_UNPACK + 1, 2 ** 63 - 1):
            with self.subTest(size), self.room(hub.RESTORE_UNPACK):
                code, answer = self.send(stated_as(data, "fleet.sqlite3", size))
                self.assertEqual((code, answer.get("code")), (507, "restore_no_room"), answer)
            self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part"))
        self.assertEqual(self.copy_files(), [])

    def test_records_of_more_than_2_gib_go_into_a_copy_and_come_back(self):
        """F14 piece 8 at the real size: records of 2 GiB and 64 MiB go into a copy with Zip64 and come back, and the
        fleet that the restore stages is the one that was saved. The records' file of the copy is the hub's records and
        a sparse tail of zeros that SQLite does not read (the header says the size of the database), so the copy costs
        the disk nothing but the zip of a few MiB; the restore unpacks the 2 GiB and 64 MiB for real, and the test's
        folder goes at its end. A small task file goes with them, after the records in the zip. The bugs that it
        catches: a copy refused over 2 GiB (copy_over_format, or the 413 of RESTORE_UNPACK), the records packed without
        Zip64, a restore that refuses them."""
        self.work()
        fleet = hub.fleet_id()
        name, text = TASK_FILE
        hub.q("INSERT INTO task_output_files(task, path, sha256, size, updated_at) VALUES(4,?,?,?,?)",
              (name, hub.blob_put(text), len(text), hub.now()))
        real, size = hub.records_file, LARGE_RECORDS

        def grown(source, folder):
            path = real(source, folder)
            os.truncate(path, size)
            return path
        with self.room(1 << 40), patch.object(hub, "records_file", grown):
            status, _headers, taken, _digest, path = self.download_in_pieces(zip64=True)
        self.assertEqual(status, 200)
        self.assertLess(taken, 64 << 20)
        info = self.zip64_records(path, end=False)     # the zip of a few MiB: its directory is far inside the bound
        self.assertEqual(info.file_size, size)
        with zipfile.ZipFile(path) as zf:
            self.assertEqual(zf.read(name), text)
        if sys.argv[1:] == [ZIP64_FIXTURE_WRITE]:
            shutil.copyfile(path, ZIP64_FIXTURE)
        self.new_machine()
        with self.room(1 << 40):
            code, answer = self.send_file(path)
        self.assertEqual(code, 200, answer)
        self.assertEqual((answer["fleet_id"], answer["records_bytes"]), (fleet, size))
        staged = self.path + hub.RESTORE_SUFFIX
        self.assertEqual(os.path.getsize(staged), size)
        with contextlib.closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as check:
            self.assertEqual(check.execute("SELECT v FROM kv WHERE k='fleet_id'").fetchone()[0], fleet)
        os.remove(staged)
        os.remove(path)
        self.assertEqual(self.copy_files(), [])

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "app")),
                         "the apps' folder app/ is not in this tree (the published repository has none)")
    def test_a_restore_takes_the_large_copy_that_the_mac_checks_read(self):
        """The copy of the Mac's tests over 2 GiB (ZIP64_FIXTURE, Zip64CopyTests.swift) is one that a hub makes and that
        a restore takes: records with Zip64, and one task file inside the hub's limit for a file. The pages of several
        GiB in those tests are only a layout: no hub makes one. The bug that it catches: a restore that refuses a large
        copy that the Mac kept and confirmed."""
        self.assertEqual(self.zip64_records(ZIP64_FIXTURE, end=False).file_size, LARGE_RECORDS)
        name, text = TASK_FILE
        sha = hashlib.sha256(text).hexdigest()
        self.assertFalse(hub.blob_there(sha))
        with self.room(1 << 40):
            bundle = hub.read_bundle(ZIP64_FIXTURE, os.path.join(self.tmp.name, "large.records"))
        self.assertEqual(bundle["records_bytes"], LARGE_RECORDS)
        self.assertEqual([n for n in bundle["manifest"]["files"] if n.startswith("outputs/")], [name])
        self.assertTrue(hub.blob_there(sha), "the restore put the task file in its store")
        self.assertLess(len(text), hub.PAGE_FILE_MAX)

    def test_no_copy_is_served_whose_files_a_restore_cannot_hold_in_memory(self):
        """A restore holds the owner's files (config/) and the vault's member in memory, at most RESTORE_MEMORY. A copy
        over it is refused (413) when it is made, for a client with X-Fleet-Zip64 as for any other, and a copy at the
        bound itself is served and read back. The records do not count. The bug that it catches: the hub served such a
        copy to a client of Zip64, and its own restore refused it (422) when the old machine was gone."""
        _fleet, data = self.copy_of_a_fleet()
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            files = json.loads(zf.read("fleet.json"))["files"]
        held = sum(f["bytes"] for name, f in files.items() if name.startswith("config/") or name == hub.CENTRAL_MEMBER)
        self.assertGreater(held, 0)
        self.assertGreater(files["fleet.sqlite3"]["bytes"], held)
        for zip64 in (True, False):
            with self.subTest(zip64=zip64):
                with patch.object(hub, "RESTORE_MEMORY", held - 1):
                    with self.assertRaises(urllib.error.HTTPError) as refused:
                        self.download_in_pieces(zip64=zip64)
                    self.assertEqual(refused.exception.code, 413)
                    self.assertIn("a restore holds in memory", json.loads(refused.exception.read())["error"])
                with patch.object(hub, "RESTORE_MEMORY", held):
                    status, _headers, _taken, _digest, path = self.download_in_pieces(zip64=zip64)
                    self.assertEqual(status, 200)
                    with open(path, "rb") as f:
                        self.bundle(f.read())
        self.assertEqual(self.copy_files(), [])

    def test_a_restore_unpacks_its_records_with_the_hub_s_lock_free(self):
        """The unpack of a copy's records (up to 2 GiB), its fsync and SQLite's check of them ran under kit_lock, KIT and
        LOCK: each route, the tick and each agent's call waited for them, for minutes on a slow disk. They hold
        RESTORE_LOCK only now, and the swap is the same: the answer, the staged records, the fleet that the copy holds.
        A reader of LOCK gets in while the records are unpacked. And work that comes during the unpack is still seen:
        a hub that holds a fleet's work by the end of it refuses the restore (409, without replace=yes) and stages
        nothing. The bugs that it catches: an unpack that holds the hub's LOCK again (the hub-side second reader's
        note 1, 22 November 2026), and a restore that puts another fleet over work that came while it unpacked."""
        fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        got, real, going = [], hub.records_unpacked, []

        def unpacked(*args, **kwargs):                  # another thread asks for LOCK while the records are unpacked
            going.append(hub.copies_going())            # a copy on its way: an update waits for it

            def read():
                if hub.LOCK.acquire(timeout=3):
                    hub.LOCK.release()
                    got.append(True)
                else:
                    got.append(False)
            reader = threading.Thread(target=read)
            reader.start()
            reader.join()
            return real(*args, **kwargs)
        with patch.object(hub, "records_unpacked", unpacked):
            code, answer = self.send(data)
        self.assertEqual((code, answer.get("fleet_id")), (200, fleet), answer)
        self.assertEqual(got, [True], "LOCK was held while the records were unpacked")
        self.assertEqual(going, [["a copy comes back from the owner's computer"]])
        self.assertTrue(os.path.exists(self.path + hub.RESTORE_SUFFIX))
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part"))
        self.assertEqual(self.copy_files(), [])
        staged = os.stat(self.path + hub.RESTORE_SUFFIX).st_ino

        def meanwhile(*args, **kwargs):                 # a task comes while the second copy is unpacked
            hub.q("INSERT INTO tasks(id,title,owner,requester,state,created,done_when) "
                  "VALUES(9,'A task of this hub','manager','manager','open',1,'done')")
            return real(*args, **kwargs)
        with patch.object(hub, "records_unpacked", meanwhile):
            code, answer = self.send(data)
        self.assertEqual(code, 409, answer)
        self.assertIn("already holds a fleet's work", answer["error"])
        self.assertEqual(os.stat(self.path + hub.RESTORE_SUFFIX).st_ino, staged)    # the first copy's, untouched
        self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part"))
        self.assertEqual((self.copy_files(), hub.q1("SELECT count(*) n FROM ui_controls")["n"]), ([], 1))

    def test_a_write_of_the_fleet_s_files_during_the_unpack_waits_and_lands_after_the_restore(self):
        """The unpack holds KIT, the turn of the writes of the fleet's files, and not LOCK. So an agent's knowledge that
        comes meanwhile (write_knowledge, which commits in its turn) waits for the restore and lands after it: the
        restore is not refused, and the copy undoes nothing that came during its unpack. A writer that holds LOCK alone,
        which never waits for KIT, is refused meanwhile, as while an owner's write runs its git, with words that say
        why and that it takes minutes (KIT_BUSY_RESTORE, R4-2). The bugs that it catches: a restore refused for an
        agent's note (the hub-side second reader's R3-1, 22 November 2026), a copy that undoes a write that came during
        its unpack (round 2, R2-4), and "try again in a few seconds" during an unpack of minutes."""
        _fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        real, seen, writers, note = hub.records_unpacked, {}, [], "An agent's note, written during the unpack.\n"

        def knowledge():            # an agent's write_knowledge, from a thread that holds no lock
            hub.commit_kit_file("knowledge/during.md", note.encode(), "manager wrote a note", author="manager",
                                allow=hub.KNOWLEDGE_WRITE)

        def under_lock():           # a write of the hub's own that holds LOCK alone
            try:
                with hub.LOCK:
                    hub.commit_kit_file("knowledge/owner/brand.md", b"# Brand\n\nChanged.\n", "the hub's own write")
                seen["under LOCK"] = "written"
            except hub.KitFault as e:
                seen["under LOCK"] = str(e)

        def meanwhile(*args, **kwargs):
            writers.append(threading.Thread(target=knowledge))
            writers[0].start()
            writers[0].join(1)
            seen["the note waits"] = writers[0].is_alive()
            other = threading.Thread(target=under_lock)
            other.start()
            other.join(10)
            return real(*args, **kwargs)
        with patch.object(hub, "records_unpacked", meanwhile):
            code, answer = self.send(data)
        writers[0].join(30)
        self.assertEqual(code, 200, answer)
        self.assertEqual(seen, {"the note waits": True, "under LOCK": hub.KIT_BUSY_RESTORE})     # its own words
        self.assertEqual(read(self.kit, "knowledge", "during.md"), note)      # after the restore, and kept
        self.assertNotIn("knowledge/during.md", answer["files"] + answer["removed"])

    def test_no_write_of_the_hub_s_own_comes_between_the_unpack_and_the_staging(self):
        """The flight of a restore (kit_flying) refuses a writer that holds LOCK alone until the staging holds LOCK:
        between the end of the unpack and that moment, a tick's pass would commit a file of the fleet's, and the copy
        would then go over it with no word. Here such a writer comes at the staging's turn, before it holds LOCK, and
        is refused with the restore's own words. The bug that it catches: a flight that ends before the staging holds
        LOCK (the second validator's H-3, 22 November 2026)."""
        _fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        real, turns, seen = hub.kit_lock, [], []

        def under_lock():           # a tick's pass that commits, as a team plan or a machine's name does
            try:
                with hub.LOCK:
                    hub.commit_kit_file("knowledge/owner/brand.md", b"# Brand\n\nChanged in between.\n",
                                        "the hub's own write")
                seen.append("written")
            except hub.KitFault as e:
                seen.append(str(e))

        @contextlib.contextmanager
        def watched():
            turns.append(threading.get_ident())
            if hub.RESTORE_LOCK.locked() and turns.count(threading.get_ident()) == 2:   # the staging's turn
                writer = threading.Thread(target=under_lock)
                writer.start()
                writer.join(10)
            with real():
                yield
        with patch.object(hub, "kit_lock", watched):
            code, answer = self.send(data)
        self.assertEqual(code, 200, answer)
        self.assertEqual(seen, [hub.KIT_BUSY_RESTORE])
        with open(self.path + hub.OWNER_RESTORED, encoding="utf-8") as f:     # the store's file of the copy (R15)
            staged = json.load(f)
        self.assertEqual(hub.blob_bytes(staged["knowledge/owner/brand.md"]["sha256"]).decode(), BRAND)
        self.assertNotIn("Changed in between.", hub.owner_knowledge_bytes("knowledge/owner/brand.md").decode())

    def test_a_restore_that_moves_holds_the_updates_for_as_long_as_it_moves(self):
        """A copy on its way holds the start of an update for RESTART_COPY_MOST seconds after a piece of it last moved,
        not after its start: a restore of 2 GB on a home uplink of 2 Mbit/s takes some 2.3 hours, and a bound from its
        start let each release cut it after the first hour. A real HTTP client sends the copy in pieces, and the
        copies' clock moves one second at each piece (copy_clock), so the test reads no real time: past the bound from
        its start, each whole MiB that the hub has read moves the mark, and the copy still holds updates. The bug that
        it catches: a restore that moves and that a release cuts (the hub-side second reader's R3-4, 22 November
        2026)."""
        self.work()
        self.records_of(6)
        status, _headers, size, _digest, path = self.download_in_pieces()
        self.assertEqual(status, 200)
        self.new_machine()
        with open(path, "rb") as f:
            data = f.read()
        piece, clock, held = 256 << 10, [0.0], []
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=30)
        try:
            with patch.object(hub, "copy_clock", lambda: clock[0]), patch.object(hub, "RESTART_COPY_MOST", 10.0):
                client.putrequest("POST", "/ui/restore?db=test-generation", skip_accept_encoding=True)
                for name, value in (("Content-Type", "application/zip"), ("Content-Length", str(len(data))),
                                    ("X-Fleet-Client", "founderizer-swift/1/test"),
                                    ("X-Fleet-Request-Id", str(uuid.uuid4()))):
                    client.putheader(name, value)
                client.endheaders()
                for at in range(0, len(data), piece):
                    clock[0] += 1
                    client.send(data[at:at + piece])
                    if (at + piece) % (1 << 20) == 0 and clock[0] > 10:     # a whole MiB, past the bound
                        self.moved_at(clock[0])
                        held.append(hub.copies_going())
                reply = client.getresponse()
                said = json.loads(reply.read())
        finally:
            client.close()
        self.assertEqual(reply.status, 200, said)
        self.assertGreater(size, 6 << 20)
        self.assertEqual(held, [["a copy comes back from the owner's computer"]] * len(held))
        self.assertGreaterEqual(len(held), 3)

    def moved_at(self, t, within=5):
        """Waits, `within` seconds at most, until the mark of the copy on its way reads `t` on the copies' clock (the
        hub read the piece that moved it at that time); False when it did not."""
        deadline = time.monotonic() + within
        while time.monotonic() < deadline:
            with hub.COPIES_LOCK:
                if any(when == t for _what, when in hub.COPIES.values()):
                    return True
            time.sleep(0.01)
        return False

    def test_a_restore_is_refused_from_its_head_and_no_byte_of_a_stranger_s_body_is_read(self):
        """The hub read up to 256 MiB of any caller's body into memory before it asked who sent it. Now the owner's
        computer, the generation, the headers and the room are checked from the head: a caller that is not the owner's
        computer gets its refusal at once, with no byte of its body read or written, and the connection ends, so a
        stranger on the private network cannot fill the hub's memory or its disk. The owner's own computer gets its
        refusal too (here a generation that moved), but only once its whole body is read and dropped: a server that
        answers and ends the connection while an upload still sends gives the upload a lost connection in URLSession
        in place of the answer, and the Mac app then reads an old generation's 409 as a restore that landed. A real HTTP
        client sends the body in pieces over some six seconds, as an upload of a home line does. The bugs that it
        catches: the stranger's body read; the owner's answer before the body's end, or a connection that ends under
        it."""
        self.new_machine()
        port = self.server.server_port
        head = (f"POST /ui/restore?db=test-generation HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/zip\r\nContent-Length: {100 << 20}\r\n"
                f"X-Fleet-Client: founderizer-swift/1/test\r\nX-Fleet-Request-Id: {uuid.uuid4()}\r\n"
                f"X-Test-Source: 127.0.0.5\r\n\r\n").encode()        # an address that is not the owner's
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            s.sendall(head)
            got = b""
            for piece in iter(lambda: s.recv(1 << 16), b""):    # to the end of the connection, or the socket's time
                got += piece
        self.assertTrue(got.startswith(b"HTTP/1.1 403 "), got[:300])
        piece, pieces, clock = b"PK\x03\x04" + bytes((256 << 10) - 4), 20, [0.0]
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        moved = patch.object(hub, "copy_clock", lambda: clock[0])     # one second of it at each piece
        moved.start()
        try:
            client.putrequest("POST", "/ui/restore?db=an-old-generation", skip_accept_encoding=True)
            for name, value in (("Content-Type", "application/zip"), ("Content-Length", str(len(piece) * pieces)),
                                ("X-Fleet-Client", "founderizer-swift/1/test"),
                                ("X-Fleet-Request-Id", str(uuid.uuid4()))):
                client.putheader(name, value)
            client.endheaders()
            clock[0] += 1
            client.send(piece)
            for sent in range(1, pieces):
                early = select.select([client.sock], [], [], 0.3)[0]   # the hub still reads: no answer yet
                self.assertEqual(early, [], f"the hub answered the owner's computer after {sent} of {pieces} pieces")
                if sent == 1:       # a body that is read and dropped holds an update too (the second reader's R2-5)
                    self.assertEqual(hub.copies_going(), ["a copy comes back from the owner's computer"])
                if sent == 16:          # 16 s of the copies' clock from its start, with a bound of 10 s (R3-4)
                    self.moved_at(clock[0])
                    with patch.object(hub, "RESTART_COPY_MOST", 10.0):
                        self.assertEqual(hub.copies_going(), ["a copy comes back from the owner's computer"])
                clock[0] += 1
                client.send(piece)
            reply = client.getresponse()
            said = json.loads(reply.read())
        finally:
            client.close()
            moved.stop()
        self.assertEqual((reply.status, said.get("code")), (409, "hub_changed_sending"), said)
        self.assertEqual(self.copy_files(), [])
        for suffix in (hub.RESTORE_SUFFIX, hub.RESTORE_SUFFIX + ".part"):
            self.assertFalse(os.path.exists(self.path + suffix), suffix)
        self.assertEqual(hub.q1("SELECT count(*) n FROM ui_controls")["n"], 0)

    def test_a_copy_that_is_not_what_it_says_is_refused_and_nothing_is_staged(self):
        _fleet, data = self.copy_of_a_fleet()
        self.new_machine()
        for name, broken, *words in self.damaged(data):
            with self.subTest(name):
                code, answer = self.send(broken)
                self.assertEqual(code, 422, answer)
                if words:           # the words that the owner reads, where they are more than "not a copy"
                    self.assertEqual(answer["error"], words[0])
                if name in ("50,000 entries", "a central directory of 5 MiB", "an end record whose counts write its "
                            "signature", "a Zip64 record before an end record of 46 bytes"):  # before zipfile reads one
                    path = os.path.join(self.tmp.name, "broken.zip")
                    with open(path, "wb") as f:
                        f.write(broken)
                    tracemalloc.start()
                    try:
                        with self.assertRaises(hub.Refusal):
                            hub.read_bundle(path, path + ".records")
                        peak = tracemalloc.get_traced_memory()[1]
                    finally:
                        tracemalloc.stop()
                    self.assertLess(peak, 1 << 20, name)
                    self.assertFalse(os.path.exists(path + ".records"), name)
                # nothing of the copy stays: no staged records, no part of them, no folder of the upload, and no
                # flight that would refuse the hub's own writes after it (the validator's N4). The route answers
                # before its cleanup ends, and lets go of RESTORE_LOCK last (the hub reader's round 6 note).
                with hub.RESTORE_LOCK:
                    pass
                self.assertEqual(hub.FLIGHT, {"thread": None, "restore": False}, name)
                self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX), name)
                self.assertFalse(os.path.exists(self.path + hub.RESTORE_SUFFIX + ".part"), name)
                self.assertEqual(self.copy_files(), [], name)
                self.assertEqual(json.loads(read(self.kit, "team.json"))["addresses"]["hub"], "127.0.0.9")
                self.assertEqual(hub.q1("SELECT count(*) n FROM ui_controls")["n"], 0)

    @staticmethod
    def damaged(data):
        """Every way a copy can be wrong that a restore must catch before it writes anything."""
        def rebuilt(change, method=zipfile.ZIP_DEFLATED):
            old = zipfile.ZipFile(io.BytesIO(data))
            members = {name: old.read(name) for name in old.namelist()}
            change(members)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", method) as zf:
                for name, body in members.items():
                    zf.writestr(name, body)
            return buffer.getvalue()

        def zstandard(data):
            """The copy with the method of each entry set to Zstandard (93) in each header, which zipfile reads."""
            out = bytearray(data)
            for mark, field in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
                at = out.find(mark)
                while at >= 0:
                    out[at + field:at + field + 2] = (93).to_bytes(2, "little")
                    at = out.find(mark, at + 4)
            return bytes(out)

        def changed(members, **fields):
            members["fleet.json"] = json.dumps(dict(json.loads(members["fleet.json"]), **fields)).encode()

        def records_not_as_described(members):
            body = bytearray(members["fleet.sqlite3"])
            body[4096] ^= 0xFF                      # one byte of one page, which the manifest's SHA-256 catches
            members["fleet.sqlite3"] = bytes(body)

        def a_path_a_restore_may_not_write(members):
            members["config/../../etc/passwd"] = b"root"
            changed(members, files=dict(json.loads(members["fleet.json"])["files"],
                                        **{"config/../../etc/passwd": {"bytes": 4, "sha256": "0" * 64}}))

        def no_records(members):
            members.pop("fleet.sqlite3")

        def carries(name):
            """The copy with one more file, named in its manifest with its true size and SHA-256."""
            def change(members):
                members[name] = b"theirs\n"
                changed(members, files=dict(json.loads(members["fleet.json"])["files"],
                                            **{name: {"bytes": 7, "sha256": hashlib.sha256(b"theirs\n").hexdigest()}}))
            return change

        def entry_says(name, offset, value):
            """The copy with the bytes at `offset` of the entry `name` in the central directory, which zipfile reads,
            set to `value`: 8 the flags, 16 the CRC-32."""
            out = bytearray(data)
            at = out.find(b"PK\x01\x02")
            while out[at + 46:at + 46 + len(name)] != name.encode():
                at = out.find(b"PK\x01\x02", at + 4)
            out[at + offset:at + offset + len(value)] = value
            return bytes(out)

        def a_local_name_that_is_not_utf8():
            out = bytearray(data)
            at = zipfile.ZipFile(io.BytesIO(data)).getinfo("fleet.sqlite3").header_offset
            out[at + 6:at + 8] = (int.from_bytes(out[at + 6:at + 8], "little") | 0x800).to_bytes(2, "little")
            out[at + 30] = 0xFF                             # the first byte of the records' local name, said to be UTF-8
            return bytes(out)

        def a_broken_manifest_stream():
            out = bytearray(data)
            at = zipfile.ZipFile(io.BytesIO(data)).getinfo("fleet.json").header_offset
            out[at + 30 + sum(struct.unpack_from("<HH", out, at + 26))] = 0xFF    # a block of the reserved type 3
            return bytes(out)

        def one_byte_longer_than_stated(name):
            """The copy with the member `name` one byte longer than its manifest states, and the digest of that member
            in the manifest: a read of the stated size and one byte took it whole (the validator of R14)."""
            def change(members):
                body = members[name] + b"\n"
                files = json.loads(members["fleet.json"])["files"]
                members[name] = body
                changed(members, files=dict(files, **{name: dict(files[name],
                                                                 sha256=hashlib.sha256(body).hexdigest())}))
            return change

        def records_that_are_not_a_database(members):
            body = b"not a database" + b"\x00" * 200
            members["fleet.sqlite3"] = body
            changed(members, files=dict(json.loads(members["fleet.json"])["files"],
                                        **{"fleet.sqlite3": {"bytes": len(body),
                                                             "sha256": hashlib.sha256(body).hexdigest()}}))
        config = next(name for name in zipfile.ZipFile(io.BytesIO(data)).namelist() if name.startswith("config/"))
        return [("not a zip", b"PK\x03\x04 and then nothing"),
                ("another format", rebuilt(lambda m: changed(m, format=99))),
                ("records that do not match the manifest", rebuilt(records_not_as_described)),
                ("a path outside the owner's own files", rebuilt(a_path_a_restore_may_not_write)),
                # a restore writes only the paths that the hub itself writes (CONFIG_FILES), by their exact names: here a
                # file and a folder in other letter case, a folder whose K is the KELVIN SIGN, which a Mac's disk holds
                # as the fleet's own, and a task's output, which only a delivery commits (the design "Only the hub's own
                # commits steer a machine", P2)
                *((f"the file {name}", rebuilt(carries(name)),
                   f"this copy carries {name}, which is not a file a restore may write")
                  for name in ("config/Team.json", "config/Profiles/vps.md", "config/\u212anowledge/owner/brand.md",
                               "config/outputs/T-1/result.md")),
                # a path that the hub writes, beside the copy's own profiles/vps.md, which a Mac holds as the same file
                ("two files that a Mac holds as one", rebuilt(carries("config/profiles/VPS.md")),
                 "this copy carries config/profiles/VPS.md and config/profiles/vps.md, which the disk of a Mac holds as "
                 "one file"),
                ("no records at all", rebuilt(no_records)),
                ("records that are not a database", rebuilt(records_that_are_not_a_database)),
                ("records one byte longer than stated", rebuilt(one_byte_longer_than_stated("fleet.sqlite3")),
                 "fleet.sqlite3 in this copy is not the file its own manifest describes"),
                ("a file one byte longer than stated", rebuilt(one_byte_longer_than_stated(config)),
                 f"{config} in this copy is not the file its own manifest describes"),
                # zipfile unpacks an entry of bzip2 or LZMA whole at its first read, whatever its size: refused before
                # a read (the area Hub core's item 10a; R14)
                ("an entry of bzip2", rebuilt(lambda m: None, zipfile.ZIP_BZIP2)),
                ("an entry of LZMA", rebuilt(lambda m: None, zipfile.ZIP_LZMA)),
                ("an entry of Zstandard", zstandard(rebuilt(lambda m: None, zipfile.ZIP_STORED))),
                # the copy's own manifest gave the bound of each read: 65 KB of copy held 128 MiB (a read of 2^63 bytes
                # raised OverflowError), and a manifest of 64 MiB of spaces held 141 MiB
                # (a stated size that no read can ask, and records of more than 2 GiB: the room on the disk bounds
                # them, Restore.test_a_restore_is_bounded_by_the_room_on_its_disk)
                ("the owner's files stated as more than a restore holds in memory",
                 rebuilt(lambda m: changed(m, files=dict(json.loads(m["fleet.json"])["files"], **{
                     config: dict(json.loads(m["fleet.json"])["files"][config], bytes=hub.RESTORE_MEMORY + 1)}))),
                 "this copy states 2,049 MiB of files that a restore holds in memory, and a restore holds at most "
                 "2,048 MiB"),
                ("a manifest after 1 MiB of spaces",
                 rebuilt(lambda m: m.update({"fleet.json": b" " * hub.BACKUP_MANIFEST_MAX + m["fleet.json"]}))),
                # zipfile's errors, which were no 422: a wrong CRC-32, a broken stream, an encrypted entry (bit 0),
                # compressed patched data (bit 5) and strong encryption (bit 6)
                ("records with a wrong CRC-32", entry_says("fleet.sqlite3", 16, bytes(4))),
                ("a manifest whose stream is broken", a_broken_manifest_stream()),
                ("an encrypted manifest", entry_says("fleet.json", 8, b"\x01\x00")),
                ("records of compressed patched data", entry_says("fleet.sqlite3", 8, b"\x20\x00")),
                ("records of strong encryption", entry_says("fleet.sqlite3", 8, b"\x40\x00")),
                # and errors that are not zipfile's own: UnicodeDecodeError of a local name, RecursionError of json
                ("records whose local name is not UTF-8", a_local_name_that_is_not_utf8()),
                ("a manifest of 200,000 [", rebuilt(lambda m: m.update({"fleet.json": b"[" * 200_000}))),
                # NotImplementedError of zipfile's constructor, and AttributeError of a manifest that is no object
                ("an entry that needs version 6.4", entry_says("fleet.sqlite3", 6, (64).to_bytes(2, "little"))),
                ("a manifest that is [1]", rebuilt(lambda m: m.update({"fleet.json": b"[1]"}))),
                ("a manifest that is NaN", rebuilt(lambda m: m.update({"fleet.json": b"NaN"}))),
                # zipfile's constructor holds some 500 bytes for each entry (400,000 entries in 32 MiB held 198 MiB)
                ("50,000 entries", many_entries(50_000)),
                ("a central directory of 5 MiB", many_entries(15_000, comment=300)),
                # the end record that zipfile reads: a search for its signature found a later one inside a record
                # whose counts write it, and read no Zip64 record; zipfile read 31.3 MiB of directory (63 MiB held)
                ("an end record whose counts write its signature",
                 many_entries(160, comment=32 * 1024, counts=(0x4B50, 0x0605))),
                ("a Zip64 record before an end record of 46 bytes", many_entries(160, comment=32 * 1024, zip64=True)),
                ("an end record whose comment is not there", data[:-2] + (5).to_bytes(2, "little"))]


# ---------------------------------------------------------------- without the app

class ByHand(Fixture):
    def test_the_hub_machine_can_take_a_copy_from_a_shell(self):
        """`python3 -m hub --restore <copy>` in the code folder: the same staging, for a person whose app cannot reach
        this hub. It runs the hub as that person types it on the hub machine, in a process of its own."""
        self.work()
        data = self.download()[2]
        path = os.path.join(self.tmp.name, "copy.zip")
        with open(path, "wb") as f:
            f.write(data)
        fresh = os.path.join(self.tmp.name, "fresh.db")
        done = subprocess.run([sys.executable, "-m", "hub", "--restore", path, "--db", fresh,
                               "--team", os.path.join(self.kit, "team.json")],
                              capture_output=True, text=True, timeout=120, cwd=KIT)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("is staged", done.stdout)
        self.assertIn("systemctl --user start fleet-hub", done.stdout)
        self.assertTrue(os.path.exists(fresh + hub.RESTORE_SUFFIX))

    def test_a_file_that_is_not_a_copy_is_refused_with_one_line(self):
        path = os.path.join(self.tmp.name, "holiday.jpg")
        with open(path, "wb") as f:
            f.write(b"\xff\xd8\xff\xe0 not a fleet")
        done = subprocess.run([sys.executable, "-m", "hub", "--restore", path,
                               "--db", os.path.join(self.tmp.name, "fresh.db"),
                               "--team", os.path.join(self.kit, "team.json")],
                              capture_output=True, text=True, timeout=120, cwd=KIT)
        self.assertEqual(done.returncode, 1)
        self.assertIn("not a copy of a fleet", done.stdout)


# The line for each file of an earlier copy that a restore gives another name (restore_name_cleared).
MOVED_NAME = "A file that an earlier copy left beside the records has a new name: {} is now {}."


def opens(given, path):
    """Whether sqlite3.connect(given) opens the file at `path`: by its name, or as a file that must be there already."""
    return given in (path, f"file://{urllib.parse.quote(path)}?mode=rw")


# A process that dies in the middle of a write that has reached the file: what a stop in the middle of a commit leaves.
CRASH = """
import os, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("PRAGMA cache_size=10")
c.execute("UPDATE t SET x=? || x", ("changed-",))
os._exit(0)
"""

# A hub with its records in WAL mode that is killed after its last commit: those commits are in the WAL beside them.
WAL_KILLED = """
import os, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("PRAGMA journal_mode=WAL")
c.execute("CREATE TABLE t(x TEXT)")
c.executemany("INSERT INTO t VALUES(?)", [("old-" + "y" * 200,) for _ in range(4000)])
c.commit()
os._exit(0)
"""

# A process that holds a hub's lock on the records for a second, as a hub that still runs does.
HOLD = """
import fcntl, os, sys, time
fd = os.open(sys.argv[1] + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
print("held", flush=True)
time.sleep(1.5)
"""


class Stopped(BaseException):
    """The end of a start in the middle of a step: a kill, or the system's stop."""


class RecordsFile(unittest.TestCase):
    """The file of the records belongs to one hub process, and its rollback journal or its WAL belongs to it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "pilot.db")
        team = patch.dict(hub.CFG, team_path=os.path.join(self.tmp.name, "team.json"))
        team.start()                    # no checkout is there: a start asks git of this folder, and never of the code's
        self.addCleanup(team.stop)

    @staticmethod
    def records(path, word, n):
        """The records of a fleet: without a fleet id a start takes no copy."""
        c = sqlite3.connect(path)
        c.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)")
        c.execute("INSERT INTO kv VALUES('fleet_id', ?)", (f"fleet-{word}",))
        c.execute("CREATE TABLE t(x TEXT)")
        c.executemany("INSERT INTO t VALUES(?)", [(f"{word}-" + "y" * 200,) for _ in range(n)])
        c.commit()
        c.close()

    def stage(self, word, fleet=None):
        """A copy that a restore onto an empty fleet left beside the records, with its marker."""
        staged = self.path + hub.RESTORE_SUFFIX
        self.records(staged, word, 50)
        Path(staged + ".json").write_text(json.dumps({"fleet_id": fleet or f"fleet-{word}", "keep_replaced": False}))

    def no_answer(self):
        """The disk does not answer SQLite's check of the staged copy."""
        real = sqlite3.connect

        def connect(path, *args, **how):
            if opens(path, self.path + hub.RESTORE_SUFFIX):
                raise sqlite3.OperationalError("disk I/O error")
            return real(path, *args, **how)
        return patch.object(hub.sqlite3, "connect", connect)

    def refuses(self, name, times=10 ** 9):
        """The disk refuses the call os.<name> on the staged copy, the first `times` times."""
        real, left = getattr(os, name), [times]

        def call(path, *args, **how):
            if path == self.path + hub.RESTORE_SUFFIX and left[0]:
                left[0] -= 1
                raise OSError(errno.EIO, "Input/output error")
            return real(path, *args, **how)
        return patch.object(hub.os, name, call)

    def systemd(self, clock, most=1800.0):
        """time.sleep moves the clock clock[0] alone, and a start that sleeps past `most` seconds ends there, as systemd
        ends one that is not ready in TimeoutStartSec."""
        end = clock[0] + most

        def sleep(seconds):
            clock[0] = min(clock[0] + seconds, end)
            if clock[0] == end:
                raise Stopped
        return start_sleeps(sleep)

    def files(self):
        return {name: Path(self.tmp.name, name).read_bytes() for name in os.listdir(self.tmp.name)}

    def work(self):
        with contextlib.closing(sqlite3.connect(self.path)) as c:
            c.execute("INSERT INTO t VALUES(?)", ("later-yyy",))
            c.commit()

    def stopped_in_a_commit(self):
        """The old records, with the hot journal that a stop in the middle of a commit leaves beside them, and a copy
        staged to take their place."""
        self.records(self.path, "old", 4000)
        subprocess.run([sys.executable, "-I", "-c", CRASH, self.path], check=True)
        self.assertTrue(os.path.exists(self.path + "-journal"), "the stop left no journal: the test proves nothing")
        self.records(self.path + hub.RESTORE_SUFFIX, "restored", 50)

    def read(self, path):
        c = sqlite3.connect(path)
        self.addCleanup(c.close)
        return (c.execute("PRAGMA integrity_check").fetchone()[0],
                c.execute("SELECT substr(x, 1, 9), count(*) FROM t GROUP BY 1").fetchall())

    def test_the_record_of_the_hub_s_own_commits_goes_with_this_machine_s_records(self):
        """The copy's records take the place of the live ones, and with them the hub's record of its own commits
        (hub.KIT_OWN) is the copy's: a write whose fast-forward failed after the restore's own commit, or a release push
        whose follow failed, would be another writer's to the next write. take_restore writes the old records' list into
        the copy before it moves (hub.kit_own_kept)."""
        own = "c" * 40
        c = sqlite3.connect(self.path)
        c.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)")
        for key, value in ((hub.KIT_OWN, own), (hub.KIT_RESTORES, "d" * 40), (hub.KIT_PASSED, "e" * 40)):
            c.execute("INSERT INTO kv VALUES(?,?)", (key, json.dumps([value])))
        c.execute("INSERT INTO kv VALUES(?,?)", (hub.KIT_OWN_FLOOR, "7" * 40))   # this machine's floor (round 11)
        # and a pending restore, which stays pending, so the start's settle decides whether it landed (Door's readers
        # of round 10 and 11)
        c.execute("INSERT INTO kv VALUES(?,?)", (hub.KIT_RESTORE_PENDING, json.dumps({"commit": "9" * 40,
                                                                                     "names": ["8" * 40]})))
        c.commit()
        c.close()
        self.records(self.path + hub.RESTORE_SUFFIX, "restored", 5)
        with open(self.path + hub.OWN_SUFFIX, "w", encoding="utf-8") as f:
            json.dump({"id": "1" * 32, "machine": None}, f)
        taken, said = hub.take_restore(self.path)
        self.assertTrue(taken, said)
        with contextlib.closing(sqlite3.connect(self.path)) as c:
            kept = dict(c.execute("SELECT k, v FROM kv").fetchall())
        self.assertEqual([json.loads(kept[key]) for key in (hub.KIT_OWN, hub.KIT_RESTORES, hub.KIT_PASSED,
                                                            hub.KIT_RESTORE_PENDING)],
                         [[own], ["d" * 40], ["e" * 40], {"commit": "9" * 40, "names": ["8" * 40]}])
        self.assertEqual(kept[hub.KIT_OWN_FLOOR], "7" * 40)
        self.assertEqual(kept["restore_own"], "1" * 32)

    def test_the_copy_s_record_of_its_catalog_goes_before_the_copy_moves(self):
        """The record names what the catalog had in the copy's own time (hub.catalog_record), and the copy has its own
        generation until the start gives it a new one. So the file that takes the records' place has no such record,
        with nothing beside it that a stop could part from it; and a copy that keeps it is not taken."""
        staged = self.path + hub.RESTORE_SUFFIX
        for wal, holds in ((False, False), (True, False), (False, True)):
            with self.subTest(wal=wal, holds=holds):
                self.records(self.path, "old", 5)
                self.records(staged, "restored", 50)
                c = sqlite3.connect(staged)
                if wal:
                    c.execute("PRAGMA journal_mode=WAL")
                c.execute("INSERT INTO kv VALUES('catalog_had', '{}')")
                if holds:
                    c.execute("CREATE TRIGGER no BEFORE DELETE ON kv BEGIN SELECT RAISE(ABORT, 'it stays'); END")
                c.commit()
                c.close()
                taken, said = hub.take_restore(self.path)
                self.assertEqual(taken, not holds, said)
                self.assertEqual(self.read(self.path), ("ok", [("old-yyyyy", 5) if holds else ("restored-", 50)]))
                self.assertFalse(os.path.exists(staged))        # one that is not taken goes aside: no start tries it again
                self.assertEqual(os.path.exists(self.path + ".restore-refused"), holds)
                if holds:
                    self.assertIn("was not taken, because the hub could not make it ready: it stays.", said)
                    continue
                self.assertEqual([side for side in hub.SQLITE_SIDE if os.path.exists(staged + side)], [])
                with contextlib.closing(sqlite3.connect(self.path)) as c:
                    self.assertEqual({k for k, in c.execute("SELECT k FROM kv")},      # and a new generation
                                     {"fleet_id", "db_id", "bridge_key_rotate", "restored_at"})
                os.remove(self.path)

    def test_a_copy_that_one_start_did_not_take_replaces_no_work_of_later(self):
        """A restore onto an empty fleet left a copy, and the disk does not answer the check of the start: the hub
        keeps its own records, and people work. The next start, whose check would pass, takes nothing. The bug: the copy
        keeps its name, so the second start puts it in the place of the work, which nothing keeps, because the fleet
        was empty when the owner asked."""
        self.records(self.path, "old", 1)
        self.stage("first")
        with self.no_answer():
            taken, said = hub.take_restore(self.path)
        self.assertFalse(taken)
        self.assertIn("fleet-first was waiting beside these records and was not taken", said)
        self.work()
        self.assertEqual(hub.take_restore(self.path), (False, None))
        self.assertEqual(self.read(self.path), ("ok", [("later-yyy", 1), ("old-yyyyy", 1)]))
        self.assertEqual(self.read(self.path + ".restore-refused"), ("ok", [("first-yyy", 50)]))

    def test_no_start_removes_a_refused_copy(self):
        """Two restores left a copy each that the start did not take. Both stay, each with its own marker and journal
        under a name of its own, and the start that takes a third one leaves them as they are, also when it is stopped
        in front of any of its steps: only a person knows when nobody needs them. The bugs: the second replaced the
        first; and the start that took a third removed both. A stop in front of one of the last two steps, which come
        after the move, leaves the marker of the third, which has its place: it belongs to no refused copy, so it gets
        no name of one, and the marker of the next restore takes its place."""
        names = [self.path + ".restore-refused", self.path + ".restore-refused-2"]
        staged, stops, step, stopped, markers = self.path + hub.RESTORE_SUFFIX, 0, 0, True, []
        while stopped:
            step, stopped, calls = step + 1, False, []
            for name in os.listdir(self.tmp.name):
                os.remove(os.path.join(self.tmp.name, name))
            self.records(self.path, "old", 1)
            for word, name in zip(("first", "other"), names):
                self.stage(word)
                Path(self.path + hub.RESTORE_SUFFIX + "-journal").write_bytes(word.encode())
                with self.no_answer():
                    taken, said = hub.take_restore(self.path)
                self.assertFalse(taken)
                self.assertIn(f"It is now at {os.path.basename(name)}, and no later start takes it", said)
            refused = {name: body for name, body in self.files().items() if "refused" in name}
            self.assertEqual(sorted(refused), sorted(os.path.basename(name) + beside for name in names
                                                     for beside in ("", ".json", "-journal")))
            self.assertEqual([json.loads(refused[os.path.basename(name) + ".json"])["fleet_id"] for name in names],
                             ["fleet-first", "fleet-other"])
            self.assertEqual([refused[os.path.basename(name) + "-journal"] for name in names], [b"first", b"other"])
            self.stage("final")
            with self.steps(calls, step, Stopped):
                try:
                    self.assertTrue(hub.take_restore(self.path)[0])
                except Stopped:
                    stopped, stops = True, stops + 1
            with self.subTest(step=step, before=calls[-1]):
                hub.take_restore(self.path)             # the next start, on a disk that answers
                self.assertEqual(self.read(self.path), ("ok", [("final-yyy", 50)]))
                left = {name: body for name, body in self.files().items() if "restore" in name}
                self.assertEqual(self.cleared(), [])        # the next restore, before it writes its own marker
                self.assertEqual({name: body for name, body in self.files().items() if "restore" in name}, left)
                if marker := left.pop(os.path.basename(staged) + ".json", None):
                    self.assertEqual(json.loads(marker)["fleet_id"], "fleet-final")
                    markers.append(calls[-1])
                self.assertEqual(left, refused)
        self.assertGreater(stops, 3)
        self.assertEqual(markers, [("remove", "pilot.db" + hub.OWN_SUFFIX), ("remove", "pilot.db" + hub.OWN_TAKEN),
                                   ("remove", os.path.basename(staged) + ".json")])

    def test_a_refused_copy_gets_a_free_name_and_only_the_hub_s_user_reads_it(self):
        """What lies under a name of a refused copy stays as it is, also one file that lost its copy: the next refused
        copy gets the first name with nothing at all under it. Each of its files is for the hub's own user alone, also
        the marker, and the second file of a journal on a disk that gives no second names."""
        self.records(self.path, "old", 1)
        aside = self.path + ".restore-refused"
        lone = [aside + "-journal", aside + "-2.json", aside + "-3"]
        for path in lone:
            Path(path).write_text(path)
        for links, name in ((True, aside + "-4"), (False, aside + "-5")):
            self.stage("first")
            Path(self.path + hub.RESTORE_SUFFIX + "-journal").write_bytes(b"journal")
            for beside in (".json", "-journal"):
                os.chmod(self.path + hub.RESTORE_SUFFIX + beside, 0o644)
            with self.no_answer(), contextlib.nullcontext() if links else self.no_links():
                self.assertFalse(hub.take_restore(self.path)[0])
            self.assertEqual({beside: os.stat(name + beside).st_mode & 0o777 for beside in ("", ".json", "-journal")},
                             {"": 0o600, ".json": 0o600, "-journal": 0o600})
            self.assertEqual(self.read(name), ("ok", [("first-yyy", 50)]))
        self.assertEqual([Path(path).read_text() for path in lone], lone)

    def test_each_start_names_every_refused_copy_with_its_size_and_date(self):
        """A refused copy stays until a person removes it, so the hub says at every start what lies there: a line for
        each copy with its name, its size and its date, and which files belong to it. One line for all would lose its
        end in the hub's log. Files of a copy that is not there have a line too: a person who took that copy away
        needs its journal. A folder that does not answer stops no start."""
        self.records(self.path, "old", 1)
        self.assertEqual(hub.refused_said(self.path), [])
        aside = self.path + ".restore-refused"
        for name, size, when in ((aside + "-10", 5 << 20, 86400 * 3), (aside, 2048, 0), (aside + "-2", 7, 86400)):
            with open(name, "wb") as f:
                f.truncate(size)
            os.utime(name, (when, when))
        others = [aside + ".json", aside + "-2-journal", aside + "-2x", self.path + ".restore-kept"]
        for other in others:
            Path(other).touch()
        said = hub.refused_said(self.path)
        self.assertEqual(said, [f"a copy of a fleet that no start took is at {copy}. It stays until a person removes "
                                "it, with the files that have .json, -journal, -wal, -shm after its name."
                                for copy in (aside + " (2 KB, 1970-01-01 00:00 UTC)",
                                             aside + "-2 (7 B, 1970-01-02 00:00 UTC)",
                                             aside + "-10 (5.0 MB, 1970-01-04 00:00 UTC)")])
        self.assertLess(max(map(len, said)), hub.LOG_MOST)
        Path(aside + "-2.json").touch()
        for name in (aside, aside + "-2", aside + "-10"):
            os.remove(name)
        self.assertEqual(hub.refused_said(self.path), [
            f"a copy of a fleet that is gone left files that it can need to be whole: {there} after that name. They "
            f"stay until a person removes them."
            for there in (aside + " with .json", aside + "-2 with -journal, .json")])
        for other in (*others, aside + "-2.json"):
            os.remove(other)
        self.assertEqual(hub.refused_said(self.path), [])
        with patch.object(hub.os, "scandir", side_effect=OSError(errno.EIO, "Input/output error")):
            self.assertEqual(hub.refused_said(self.path), ["the hub could not see which refused copies of a fleet lie "
                                                           f"in {self.tmp.name}: [Errno 5] Input/output error."])

    def test_a_full_disk_holds_no_start_back_while_it_can_still_give_a_name(self):
        """A disk with no room takes no more bytes, and a refused copy needs none: it goes aside with its marker and its
        journal, and the hub starts with its own records. Where such a disk gives no second names either, the start
        waits, writes nothing and leaves no half file under the name of a refused copy; as soon as there is room, the
        same start goes on."""
        def full(source, to, *size):
            to.write(source.read(1))
            to.flush()
            raise OSError(errno.ENOSPC, "No space left on device")
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + ".restore-refused"
        real = shutil.copyfileobj
        for links in (True, False):
            with self.subTest(links=links):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.records(self.path, "old", 1)
                self.stage("first")
                Path(staged + "-journal").write_bytes(b"journal")
                before, slept, out = self.files(), [], io.StringIO()

                def sleep(seconds):
                    self.assertEqual(self.files(), before)
                    slept.append(seconds)
                    if len(slept) == 3:
                        hub.shutil.copyfileobj = real
                with patch.object(hub.shutil, "copyfileobj", full), start_sleeps(sleep), \
                        contextlib.redirect_stdout(out), self.no_answer(), \
                        contextlib.nullcontext() if links else self.no_links():
                    taken, said = hub.take_restore(self.path)
                self.assertEqual((taken, slept), (False, [] if links else [5, 10, 20]))
                self.assertEqual(out.getvalue().count("\n"), 0 if links else 1)
                self.assertEqual("(No space left on device). The copy is the file " in out.getvalue(), not links)
                self.assertIn("It is now at pilot.db.restore-refused, and no later start takes it; this hub kept its "
                              "own records.", said)
                now = self.files()
                self.assertEqual(now, {os.path.basename(self.path): before[os.path.basename(self.path)],
                                       **{os.path.basename(aside) + beside: before[os.path.basename(staged) + beside]
                                          for beside in ("", ".json", "-journal")}})

    def test_a_copy_that_holds_no_fleet_s_records_is_not_taken(self):
        """The disk damaged the copy after the restore had checked it, in a way that passes SQLite's own check: an empty
        file is an empty database to SQLite, and so is a file that lost its rows. The start asks what the restore asked,
        a fleet id, so such a copy goes aside like each other one, and the hub's own records and the copy of an earlier
        restore stay as they are. The bug: the empty file takes the place of the records, which nothing keeps, and a
        hub without agents, tasks or messages starts."""
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + ".restore-refused"
        lost = {"empty": None, "no table": "DROP TABLE kv", "no row": "DELETE FROM kv",
                "no id": "UPDATE kv SET v=''", "null": "UPDATE kv SET v=NULL"}
        for what, change in lost.items():
            for keep in (False, True, None):
                with self.subTest(what=what, keep=keep):
                    for name in os.listdir(self.tmp.name):
                        os.remove(os.path.join(self.tmp.name, name))
                    self.records(self.path, "old", 3)
                    self.stage("first")
                    with self.no_answer():
                        self.assertFalse(hub.take_restore(self.path)[0])
                    before = self.files()
                    self.stage("other")
                    marker = Path(staged + ".json")
                    marker.write_text(json.dumps({"fleet_id": "fleet-other", "keep_replaced": keep}))
                    if keep is None:
                        marker.unlink()
                    if change:
                        with contextlib.closing(sqlite3.connect(staged)) as c:
                            c.execute(change)
                            c.commit()
                    else:
                        os.truncate(staged, 0)
                    damaged = Path(staged).read_bytes()
                    taken, said = hub.take_restore(self.path)
                    now = self.files()
                    self.assertFalse(taken, said)
                    self.assertEqual({name: now.get(name) for name in before}, before)
                    self.assertEqual(now[os.path.basename(aside) + "-2"], damaged)
                    self.assertFalse(os.path.exists(staged))
                    self.assertIn("was not taken, because it does not hold the records of a fleet: ", said)
                    self.assertIn("this hub kept its own records.", said)

    def test_a_journal_of_a_copy_that_was_not_taken_is_not_played_back_into_the_next_copy(self):
        """The start writes in the copy before it takes it, so a disk fault there can leave a journal beside the copy.
        It goes aside with its copy. One that is there without its copy stays as it is at each start, because a person
        may be moving the two, and the next restore gives it a free name before its copy comes. The bug: it keeps its
        name, and SQLite plays it back into the copy of the next restore, which has the same name."""
        self.records(self.path, "old", 1)
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + ".restore-refused"
        self.records(staged, "first", 4000)
        subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
        journal = Path(staged + "-journal").read_bytes()
        self.assertTrue(journal)
        with self.no_answer():
            self.assertFalse(hub.take_restore(self.path)[0])
        self.assertFalse(os.path.exists(staged + "-journal"))
        self.assertEqual(Path(aside + "-journal").read_bytes(), journal)
        self.stage("other", fleet="fleet\nother")               # another copy that is not taken, with no journal
        with self.no_answer():
            taken, said = hub.take_restore(self.path)
        self.assertFalse(taken)
        self.assertIn("a copy of fleet fleet other was waiting beside these records", said)
        self.assertNotIn("\n", said)
        self.assertEqual(self.read(aside + "-2"), ("ok", [("other-yyy", 50)]))
        self.assertEqual(Path(aside + "-journal").read_bytes(), journal)
        Path(staged + "-journal").write_bytes(journal)          # what a disk fault left there
        before = self.files()
        for _ in range(2):
            self.assertEqual(hub.take_restore(self.path), (False, None))
            self.assertTrue(self.files() == before, "a start changed a file, and no copy waits")
        self.assertEqual(len(self.cleared()), 1)                # the next restore, before it writes anything
        self.assertTrue(self.files() == {name.replace("restore-journal", "restore-refused-3-journal"): body
                                         for name, body in before.items()})
        self.stage("final")
        self.assertTrue(hub.take_restore(self.path)[0])
        self.assertEqual(self.read(self.path), ("ok", [("final-yyy", 50)]))
        self.assertEqual([name for name in os.listdir(self.tmp.name)
                          if "restore" in name and "refused" not in name], [])

    def test_a_copy_and_its_journal_that_no_start_can_take_do_not_stop_later_restores(self):
        """A start was stopped in its own write, so a copy waits with its journal, and a restore says "Start Founderizer
        again". That step works: one start ends it, also when the copy or its journal is damaged or the disk does not
        answer SQLite, and after ten such starts the next restore still goes on. The bug: a copy that no start takes
        keeps its place, so a person whose records are broken can never restore."""
        staged = self.path + hub.RESTORE_SUFFIX
        journal = Path(staged + "-journal")

        def waits():
            for name in os.listdir(self.tmp.name):
                os.remove(os.path.join(self.tmp.name, name))
            self.records(self.path, "old", 1)
            self.records(staged, "first", 4000)
            Path(staged + ".json").write_text(json.dumps({"fleet_id": "fleet-first", "keep_replaced": False}))
            subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
            self.assertTrue(journal.stat().st_size, "the stop left no journal: the test proves nothing")

        def refused():
            with self.assertRaisesRegex(hub.Refusal, r"Start Founderizer again, then restore this copy\.\Z"):
                hub.restore_name_cleared(staged)

        def goes_on():
            hub.restore_name_cleared(staged)
            self.assertEqual([name for name in os.listdir(self.tmp.name)
                              if name.startswith(os.path.basename(staged)) and "refused" not in name], [])
        for fault in ("the copy", "the journal", "the disk"):
            with self.subTest(fault):
                waits()
                if fault != "the disk":
                    damaged = Path(staged) if fault == "the copy" else journal
                    damaged.write_bytes(b"x" * damaged.stat().st_size)
                refused()
                for _ in range(10):
                    with self.no_answer() if fault == "the disk" else contextlib.nullcontext():
                        hub.take_restore(self.path)
                    goes_on()
                self.stage("final")
                self.assertTrue(hub.take_restore(self.path)[0])
                self.assertEqual(self.read(self.path), ("ok", [("final-yyy", 50)]))
        waits()                 # and a disk that lets the copy go nowhere: each start waits and says what to do, and the
        both = Path(staged).read_bytes(), journal.read_bytes()      # first one after the repair ends it
        for _ in range(10):
            out = io.StringIO()
            with self.no_answer(), self.refuses("replace"), self.systemd([0.0]), contextlib.redirect_stdout(out), \
                    self.assertRaises(Stopped):
                hub.take_restore(self.path)
            self.assertRegex(out.getvalue(), "repair the disk or make room on it.* The hub tries again by itself")
            refused()
            self.assertEqual((Path(staged).read_bytes(), journal.read_bytes()), both)
        self.assertTrue(hub.take_restore(self.path)[0])
        self.assertEqual(self.read(self.path), ("ok", [("first-yyy", 4000)]))
        goes_on()

    def test_a_copy_that_is_not_taken_when_the_records_are_gone_says_where_they_are(self):
        """A start stopped after the old records went aside and before the copy came, and the next one does not take
        the copy: this hub did not keep its own records, so the line does not say that it did."""
        for keep, says in ((True, "; this hub starts with no records, and the ones that it had are at "
                                  "pilot.db.replaced."), (False, "; this hub starts with no records.")):
            self.stage("first")
            marker = Path(self.path + hub.RESTORE_SUFFIX + ".json")
            marker.write_text(json.dumps(dict(json.loads(marker.read_text()), keep_replaced=keep)))
            Path(self.path + hub.REPLACED_SUFFIX).write_bytes(b"the records")
            with self.no_answer():
                taken, said = hub.take_restore(self.path)
            self.assertFalse(taken)
            # and the step that brings the copy back: the app can delete the file that was sent as one of its old copies
            self.assertTrue(said.endswith(says + " To take that copy, restore again from your own file, and keep a "
                                                 "second copy of that file in another folder until the restore has gone "
                                                 "through."), said)

    def test_a_refused_copy_that_cannot_go_aside_stays_and_the_hub_does_not_start(self):
        """The check of the start fails once, and the disk does not let the copy go aside: the copy can be the last one
        that its owner has, so nothing removes it, and the start waits until systemd ends it. No byte of the records, of
        the journal that a stop left beside them, or of the copy changes. One line, also when a fleet id has more, says
        which file in which folder, that nothing is lost and what to do, and it comes again at each try of the longest
        wait. A start on a disk that works then takes the copy, or moves it aside whole when its check fails again. The
        bugs: the hub runs beside a copy that still has its name, so a later start puts it in the place of that work; or
        it runs and has removed the copy."""
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + ".restore-refused"
        for passes in (True, False):
            with self.subTest(passes=passes):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.records(self.path, "old", 4000)
                subprocess.run([sys.executable, "-I", "-c", CRASH, self.path], check=True)
                self.assertTrue(os.path.getsize(self.path + "-journal"), "no journal: the test proves nothing")
                self.stage("first", fleet="fleet\nfirst")
                before, clock = self.files(), [0.0]
                for _ in range(3):                                      # the service starts the hub again
                    out = io.StringIO()
                    with self.no_answer(), self.refuses("replace"), self.systemd(clock), \
                            contextlib.redirect_stdout(out), self.assertRaises(Stopped):
                        hub.take_restore(self.path)
                    self.assertEqual(self.files(), before)
                    said = out.getvalue()
                    line = said.splitlines()[0]
                    self.assertEqual(said, (line + "\n") * 3)          # at 0:00, 10:35 and 20:35
                    self.assertTrue(line.startswith("The hub does not start yet: a copy of fleet fleet first waits "
                                                    "beside its records, "), line)
                    self.assertTrue(line.endswith(
                        "and the disk does not let the hub move it aside (Input/output error). The copy is the file "
                        f"pilot.db.restore in the folder {self.tmp.name}, with the files that have .json, -journal, "
                        "-wal, -shm after its name. Nothing is lost: that copy and the hub's own records stay as they "
                        "are. If the hub ran now, a later start could put that copy in the place of newer work. What "
                        "you can do: repair the disk or make room on it, or let the hub write in that folder again, or "
                        "move the copy with all its files to another folder. The hub tries again by itself, at most 10 "
                        "minutes apart, and then starts. Remove the copy only when nobody needs it."), line)
                with contextlib.nullcontext() if passes else self.no_answer():
                    self.assertEqual(hub.take_restore(self.path)[0], passes)
                if passes:
                    self.assertEqual(self.read(self.path), ("ok", [("first-yyy", 50)]))
                else:
                    self.assertEqual(Path(aside).read_bytes(), before[os.path.basename(staged)])
                    self.assertEqual(self.read(self.path), ("ok", [("old-yyyyy", 4000)]))

    def test_a_disk_that_lets_no_copy_go_aside_does_not_read_it_at_each_try(self):
        """The service starts the hub again 5 seconds after each end, without end, and each start reads the whole copy
        for its check: gigabytes. So a start that waits for the disk does not end by itself: it reads the copy once and
        tries the move alone, 5 seconds later at first and at last every 10 minutes. Ten starts in a row, each ended by
        systemd, read the copy ten times in five hours, with three lines each. The bug: ten times in a minute."""
        self.records(self.path, "old", 1)
        self.stage("first")
        clock, reads, tries, out = [0.0], [], [], io.StringIO()
        real, replace = sqlite3.connect, os.replace

        def connect(path, *args, **how):
            if opens(path, self.path + hub.RESTORE_SUFFIX):
                reads.append(clock[0])
                raise sqlite3.OperationalError("disk I/O error")
            return real(path, *args, **how)

        def move(path, *args, **how):
            if path == self.path + hub.RESTORE_SUFFIX:
                tries.append(clock[0])
                raise OSError(errno.EIO, "Input/output error")
            return replace(path, *args, **how)
        with patch.object(hub.sqlite3, "connect", connect), patch.object(hub.os, "replace", move), \
                contextlib.redirect_stdout(out):
            for _ in range(10):
                with self.systemd(clock), self.assertRaises(Stopped):
                    hub.take_restore(self.path)
                clock[0] += 5                                               # RestartSec
        self.assertEqual(reads, [n * 1805.0 for n in range(10)])
        self.assertEqual([round(b - a) for a, b in zip(tries, tries[1:9])], [5, 10, 20, 40, 80, 160, 320, 600])
        self.assertEqual(out.getvalue().count("\n"), 30)
        # the 30 minutes, in a start by the service and in one that a restart in place is
        self.assertIn("TimeoutStartSec=30min\n", hub.lifecycle.HUB_WATCH)
        self.assertEqual(hub.WATCHDOG_EXEC_USEC, 1800 * 1000 * 1000)

    def test_a_start_that_waited_for_the_disk_goes_on(self):
        """The disk refuses twice and then works: the same start goes on, moves the refused copy aside and says so, or
        takes a copy whose name the disk did not say. Where somebody took the copy away meanwhile, no copy waits,
        and what that person did not take yet stays."""
        staged = self.path + hub.RESTORE_SUFFIX
        for call, gone, ends in (("replace", False, False), ("stat", False, True), ("replace", True, None)):
            with self.subTest(call=call, gone=gone):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.records(self.path, "old", 1)
                self.stage("first")
                if call == "replace":
                    Path(staged + "-journal").touch()
                out, slept = io.StringIO(), []

                def sleep(seconds):
                    slept.append(seconds)
                    if gone:
                        os.remove(staged)
                with self.refuses(call, 1 if gone else 2), start_sleeps(sleep), \
                        contextlib.redirect_stdout(out), \
                        contextlib.nullcontext() if call == "stat" else self.no_answer():
                    taken, said = hub.take_restore(self.path)
                self.assertEqual(out.getvalue().count("\n"), 1)
                if call == "stat":
                    self.assertIn("The hub does not start yet: the disk does not say whether a copy of a fleet waits "
                                  "beside its records (Input/output error). The copy is the file pilot.db.restore in "
                                  f"the folder {self.tmp.name}, with ", out.getvalue())
                self.assertEqual((slept, taken), ([5] if gone else [5, 10], bool(ends)))
                self.assertEqual(said is None, gone)
                self.assertEqual(self.read(self.path), ("ok", [("first-yyy", 50) if ends else ("old-yyyyy", 1)]))
                self.assertEqual([side for side in ("", ".json", *hub.SQLITE_SIDE) if os.path.exists(staged + side)],
                                 [".json", "-journal"] if gone else [])
                self.assertEqual(os.path.exists(self.path + ".restore-refused"), ends is False)

    def test_a_wait_ends_when_a_person_takes_the_copy_away(self):
        """The folder lets the hub change nothing, before and after. A person with more rights moves the copy away, with
        all its files or without them: the same start goes on with its own records at its next try. The bug: a journal
        that stayed behind, and that the hub cannot move either, keeps it waiting for a copy that is gone."""
        if os.geteuid() == 0:
            self.skipTest("no folder stops root")
        staged = self.path + hub.RESTORE_SUFFIX
        for left in ((), (".json",), ("-journal",), (".json", "-journal", "-wal")):
            with self.subTest(left=left):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.records(self.path, "old", 1)
                self.stage("first")
                for side in ("-journal", "-wal"):
                    Path(staged + side).write_bytes(b"side")
                before, slept, out = self.files(), [], io.StringIO()

                def sleep(seconds):
                    self.assertEqual((slept, self.files()), ([], before), "it waits on, or it changed a file")
                    slept.append(seconds)
                    os.chmod(self.tmp.name, 0o700)
                    for side in ("", ".json", "-journal", "-wal"):
                        if side not in left:
                            os.remove(staged + side)
                    os.chmod(self.tmp.name, 0o500)
                os.chmod(self.tmp.name, 0o500)
                try:
                    with start_sleeps(sleep), contextlib.redirect_stdout(out), self.no_answer():
                        self.assertEqual(hub.take_restore(self.path), (False, None))
                finally:
                    os.chmod(self.tmp.name, 0o700)
                self.assertEqual((slept, out.getvalue().count("\n")), ([5], 1))
                self.assertEqual(self.files(), {name: held for name, held in before.items() if name == "pilot.db" or
                                                name in [f"pilot.db.restore{side}" for side in left]})

    def cleared(self):
        """The step of the next restore, before it writes anything: the lines that it says."""
        with contextlib.redirect_stdout(io.StringIO()) as said:
            hub.restore_name_cleared(self.path + hub.RESTORE_SUFFIX)
        return said.getvalue().splitlines()

    def half_a_move(self):
        """A copy that waits with its marker and with the journal of a start that was stopped in its own write into it,
        and the name in another folder to which a person moves the copy, as the hub's line says: with all its files,
        each in a move of its own."""
        self.records(self.path, "old", 1)
        staged = self.path + hub.RESTORE_SUFFIX
        self.records(staged, "first", 4000)
        Path(staged + ".json").write_text(json.dumps({"fleet_id": "fleet-first", "keep_replaced": False}))
        subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
        self.assertGreater(os.path.getsize(staged + "-journal"), 1000, "no journal: the test proves nothing")
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        alone = os.path.join(folder.name, "alone.db")
        shutil.copyfile(staged, alone)
        with contextlib.suppress(sqlite3.DatabaseError):
            self.assertNotEqual(self.read(alone), ("ok", [("first-yyy", 4000)]), "it is whole without its journal")
        return staged, os.path.join(folder.name, "copy.db")

    def rest_of_the_move(self, staged, to):
        """The person moves the other files too, and the copy is whole at its new place."""
        for side in ("-journal", ".json"):
            os.replace(staged + side, to + side)
        self.assertEqual(json.loads(Path(to + ".json").read_text())["fleet_id"], "fleet-first")
        self.assertEqual(self.read(to), ("ok", [("first-yyy", 4000)]))

    def test_a_start_between_the_moves_of_a_person_leaves_the_journal_of_the_moved_copy(self):
        """A person moves a waiting copy to another folder, and the hub starts after the move of the copy and before the
        move of its journal. The bug: that start found no copy and removed the journal, and the moved copy was
        damaged."""
        staged, to = self.half_a_move()
        os.replace(staged, to)
        before = self.files()
        self.assertEqual(hub.take_restore(self.path), (False, None))
        self.assertTrue(self.files() == before, "the start changed a file of a copy that is gone")
        self.rest_of_the_move(staged, to)

    def test_a_waiting_start_that_tries_between_the_moves_of_a_person_leaves_the_journal(self):
        """The disk does not let a refused copy go aside, so the start waits, and its line says to move the copy with
        all its files. A person does, and the start tries again after the move of the copy and before the move of its
        journal. It goes on with its own records, and each file that the person did not move yet is as it was. The same
        on a disk that knows no second names. The bug: it removed the journal, and the moved copy was damaged."""
        for links in (True, False):
            with self.subTest(links=links):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                staged, to = self.half_a_move()
                before, slept, move = self.files(), [], os.replace

                def person(seconds):
                    slept.append(seconds)
                    move(staged, to)
                with self.no_answer(), self.refuses("replace", 1), start_sleeps(person), \
                        contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.nullcontext() if links else self.no_links():
                    self.assertEqual(hub.take_restore(self.path), (False, None))
                self.assertEqual(slept, [5])
                del before[os.path.basename(staged)]
                after = {name: body for name, body in self.files().items() if hub.REFUSED_SUFFIX not in name}
                self.assertTrue(after == before, "the start changed a file of a copy that is gone")
                self.rest_of_the_move(staged, to)

    def test_what_is_left_of_an_earlier_copy_gets_a_free_name_together_or_stays(self):
        """Before a restore writes anything: what SQLite kept beside a copy that is gone, and the marker of that copy,
        go to one name, the first with nothing at all under it, and there is a line for each. A marker alone stays,
        because the next one takes its place, and beside a copy that waits nothing moves."""
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + ".restore-refused"
        taken = [aside + "-journal", aside + "-2.json", aside + "-3"]
        for sides, goes in ((("-journal",), True), ((".json", "-journal"), True), ((".json", "-wal", "-shm"), True),
                            ((".json", *hub.SQLITE_SIDE), True), ((".json",), False), ((), False), (("",), False),
                            (("", ".json"), False)):
            with self.subTest(sides=sides):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                for path in (self.path, *taken, *(staged + side for side in sides)):
                    Path(path).write_text(path)
                before, base = self.files(), os.path.basename(staged)
                said = self.cleared()
                moved = {base + side: f"{base}-refused-4{side}" for side in sides if goes}
                self.assertEqual(self.files(), {moved.get(name, name): body for name, body in before.items()})
                folder = self.tmp.name + os.sep
                self.assertEqual(sorted(said), sorted(MOVED_NAME.format(folder + old, folder + new)
                                                      for old, new in moved.items()))

    def test_a_move_that_fails_leaves_all_names_as_they_were_and_says_none(self):
        """The marker and the journal go to a free name together or not at all: the disk refuses the second move, so the
        restore is refused, and the first file has its old name again. Where the disk refuses that too, the file has the
        new name, and a line gives it. A stop between the two moves leaves the journal to the next restore."""
        staged, move = self.path + hub.RESTORE_SUFFIX, os.replace
        marker, new = staged + ".json", self.path + ".restore-refused.json"
        for back in (True, False):
            with self.subTest(back=back):
                for path in (marker, staged + "-journal"):
                    Path(path).write_text(path)
                before = self.files()

                def disk(source, name):
                    if source == staged + "-journal" or name == marker and not back:
                        raise OSError(errno.EIO, "Input/output error")
                    return move(source, name)
                with patch.object(hub.os, "replace", disk), contextlib.redirect_stdout(io.StringIO()) as said, \
                        self.assertRaisesRegex(hub.Refusal, "cannot clear what an earlier restore left on its disk"):
                    hub.restore_name_cleared(staged)
                if back:
                    self.assertEqual((self.files(), said.getvalue()), (before, ""))
                else:
                    self.assertEqual(self.files(), {name.replace("restore.json", "restore-refused.json"): body
                                                    for name, body in before.items()})
                    self.assertEqual(said.getvalue(), MOVED_NAME.format(marker, new) + "\n")
        for name in os.listdir(self.tmp.name):
            os.remove(os.path.join(self.tmp.name, name))
        for path in (marker, staged + "-journal"):
            Path(path).write_text(path)
        with self.steps([], 2, Stopped()), self.assertRaises(Stopped):
            self.cleared()
        self.assertEqual(self.cleared(), [MOVED_NAME.format(staged + "-journal", staged + "-refused-2-journal")])
        self.assertEqual(self.files(), {os.path.basename(staged) + "-refused.json": marker.encode(),
                                        os.path.basename(staged) + "-refused-2-journal": f"{staged}-journal".encode()})

    def test_a_file_beside_a_refused_copy_whose_move_fails_keeps_its_name(self):
        """The copy goes aside, and the disk refuses the move of a file beside it, and would let the hub remove that
        file. The marker is one that the hub may not read (root's), so it has no second name; the journal has one. Each
        keeps its old name, and before the next restore writes anything the journal gets a free one, so the next copy
        comes alone. The bug: the hub removed the old name after the failed move, for the marker the only one."""
        staged, move, beside = self.path + hub.RESTORE_SUFFIX, os.replace, hub.name_beside
        for side in (".json", "-journal"):
            with self.subTest(side):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.half_a_move()
                before, faults = Path(staged + side).read_bytes(), []

                def named(path, name):
                    if path == staged + ".json" and side == ".json":
                        raise PermissionError(errno.EACCES, "Permission denied")
                    return beside(path, name)

                def disk(source, name):
                    if source == staged + side and not faults:
                        faults.append(source)
                        raise OSError(errno.EIO, "Input/output error")
                    return move(source, name)
                with self.no_answer(), patch.object(hub, "name_beside", named), patch.object(hub.os, "replace", disk):
                    self.assertFalse(hub.take_restore(self.path)[0])
                self.assertEqual(len(faults), 1)
                self.assertTrue(os.path.exists(staged + side), "the hub removed the name of a file that did not move")
                self.assertTrue(Path(staged + side).read_bytes() == before)
                self.assertEqual(self.read(self.path + ".restore-refused"), ("ok", [("first-yyy", 4000)]))
                new = self.path + ".restore-refused-2-journal"
                self.assertEqual(self.cleared(),
                                 [MOVED_NAME.format(staged + side, new)] if side == "-journal" else [])
                self.assertFalse(os.path.exists(staged + "-journal"))
                if side == "-journal":
                    self.assertTrue(Path(new).read_bytes() == before)
                self.stage("final")
                self.assertTrue(hub.take_restore(self.path)[0])
                self.assertEqual(self.read(self.path), ("ok", [("final-yyy", 50)]))

    def steps(self, calls, step, fault):
        """Each call that changes a name counts into `calls`, and the one of the number `step` raises `fault` in place of
        its work."""
        def counted(real):
            def call(*args, **how):
                calls.append((real.__name__, *(os.path.basename(str(name)) for name in args)))
                if len(calls) == step:
                    raise fault
                return real(*args, **how)
            return call
        both = contextlib.ExitStack()
        for module, name in ((hub.os, "replace"), (hub.os, "remove"), (hub.os, "link"), (hub.shutil, "copyfileobj")):
            both.enter_context(patch.object(module, name, counted(getattr(module, name))))
        return both

    @staticmethod
    def no_links():
        """A disk that knows no second names, or a system that gives none to a file of another user."""
        def link(*args, **how):
            raise PermissionError(errno.EPERM, "Operation not permitted")
        return patch.object(hub.os, "link", link)

    def test_a_refused_copy_that_root_left_goes_aside_and_the_hub_starts(self):
        """Somebody ran the restore by hand as root: this hub may read neither the copy nor its marker, and the system
        gives it no second name for them. That is no fault of the disk, so the start does not wait: the copy and the
        marker move aside as they are, and the hub runs with its own records. The bug: a hub that never starts."""
        if os.geteuid() == 0:
            self.skipTest("no mode stops root")
        self.records(self.path, "old", 1)
        self.stage("first")
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + ".restore-refused"
        whole = [Path(staged + beside).read_bytes() for beside in ("", ".json")]
        for beside in ("", ".json"):
            os.chmod(staged + beside, 0)
        with self.no_links(), start_sleeps(unittest.mock.Mock(side_effect=AssertionError("it waits"))):
            taken, said = hub.take_restore(self.path)
        self.assertFalse(taken)
        self.assertIn("It is now at pilot.db.restore-refused, and no later start takes it; this hub kept its own "
                      "records.", said)
        for beside in ("", ".json"):
            os.chmod(aside + beside, 0o600)
        self.assertEqual([Path(aside + beside).read_bytes() for beside in ("", ".json")], whole)
        self.assertEqual([name for name in os.listdir(self.tmp.name) if "restore" in name and "refused" not in name], [])
        self.assertEqual(self.read(self.path), ("ok", [("old-yyyyy", 1)]))

    def test_a_stop_or_a_fault_at_any_step_of_a_refusal_leaves_the_copy_whole(self):
        """A copy with a journal of its own is whole only with it, and the disk does not answer the check of the start,
        so both go aside. In front of each step of that in turn the hub is stopped, or the disk refuses the step once,
        where an older refused copy lies too: the next start takes the copy whole or has it aside whole, and leaves the
        older one as it was. A name that a stop left to a file which is aside too, or its copy on a disk that knows no
        second names, stays at a start, and the next restore gives it a free name, so its copy comes alone. No byte of
        the journal goes. The bug: a stop after the copy's move left the journal behind, and the next start removed
        it."""
        staged, aside = self.path + hub.RESTORE_SUFFIX, self.path + ".restore-refused"
        whole, places, faults, behind = ("ok", [("first-yyy", 4000)]), set(), 0, set()
        eio = OSError(errno.EIO, "Input/output error")
        for fault, again, links in ((Stopped, True, True), (Stopped, False, True), (eio, False, True),
                                    (Stopped, True, False), (Stopped, False, False), (eio, False, False)):
            step, calls = 0, [None]
            while len(calls) >= step:
                step, calls = step + 1, []
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.records(self.path, "old", 1)
                self.records(aside, "older", 1)
                older = Path(aside).read_bytes()
                self.records(staged, "first", 4000)
                Path(staged + ".json").write_text(json.dumps({"fleet_id": "fleet-first", "keep_replaced": False}))
                subprocess.run([sys.executable, "-I", "-c", CRASH, staged], check=True)
                self.assertTrue(os.path.getsize(staged + "-journal"), "no journal: the test proves nothing")
                sides = {side: Path(staged + side).read_bytes() for side in (".json", "-journal")}
                with self.no_answer(), start_sleeps(lambda seconds: None), \
                        contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.nullcontext() if links else self.no_links(), self.steps(calls, step, fault):
                    try:
                        self.assertFalse(hub.take_restore(self.path)[0])
                    except Stopped:
                        self.assertIs(fault, Stopped)
                faults += len(calls) >= step
                with self.subTest(step=step, fault=fault, answers=again, links=links, calls=calls):
                    with contextlib.nullcontext() if again else self.no_answer():
                        taken = hub.take_restore(self.path)[0]
                    places.add(taken)
                    self.assertEqual(self.read(self.path), whole if taken else ("ok", [("old-yyyyy", 1)]))
                    if not taken:
                        self.assertEqual(Path(aside).read_bytes(), older)
                        there = [name for name in os.listdir(self.tmp.name) if re.fullmatch(r".*-refused-\d+", name)]
                        self.assertEqual(len(there), 1)
                        there = os.path.join(self.tmp.name, there[0])
                        for side, body in sides.items():
                            self.assertTrue(Path(there + side).read_bytes() == body, side)
                        left = [side for side in ("", ".json", *hub.SQLITE_SIDE) if os.path.lexists(staged + side)]
                        behind.update(left)
                        for side in left:
                            self.assertTrue(Path(staged + side).read_bytes() == sides[side], side)
                        held = [sorted(body for name, body in self.files().items() if name.endswith("-journal"))]
                        self.cleared()                          # the next restore, before it writes anything
                        held.append(sorted(body for name, body in self.files().items() if name.endswith("-journal")))
                        self.assertTrue(held[0] == held[1], "the bytes of a journal went")
                        self.assertTrue(set(held[0]) <= {sides["-journal"], b""})       # b"": a stop before the copy
                        self.assertEqual(self.read(there), whole)
                    self.assertEqual([name for name in os.listdir(self.tmp.name) if name != "pilot.db.restore.json" and
                                      name.startswith(os.path.basename(staged)) and "refused" not in name], [])
                    self.stage("final")
                    self.assertTrue(hub.take_restore(self.path)[0])
                    self.assertEqual(self.read(self.path), ("ok", [("final-yyy", 50)]))
        self.assertEqual((places, faults > 40, behind), ({True, False}, True, {".json", "-journal"}))

    def test_a_marker_that_does_not_say_what_the_owner_asked_keeps_the_old_records(self):
        """A copy waits, and its marker is missing, the disk does not give it, or it is not a marker. Nobody knows then
        if the owner asked to keep the records that the copy replaces, so they stay beside it, and the line says where.
        The bug: each of these counted as "do not keep them", and the hub removed the last copy of its owner's work."""
        marker, real = self.path + hub.RESTORE_SUFFIX + ".json", open

        def fails(at, *args, **how):
            if at == marker:
                raise OSError(errno.EIO, "Input/output error")
            return real(at, *args, **how)
        for says in (None, "the disk does not give it", b"", b"{", b"[]", b"{}", b"null", b"\xff\xfe", b"[" * 100000,
                     b'{"keep_replaced": null}', b'{"keep_replaced": "yes"}', b'{"keep_replaced": 1}'):
            with self.subTest(says=says if says is None else says[:40]):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.records(self.path, "old", 3)
                self.stage("new")
                if says is None:
                    os.remove(marker)
                elif isinstance(says, bytes):
                    Path(marker).write_bytes(says)
                with patch("builtins.open", fails) if isinstance(says, str) else contextlib.nullcontext():
                    taken, said = hub.take_restore(self.path)
                self.assertTrue(taken, said)
                self.assertEqual(self.read(self.path), ("ok", [("new-yyyyy", 50)]))
                self.assertTrue(os.path.exists(self.path + hub.REPLACED_SUFFIX), "the old records are gone")
                self.assertEqual(self.read(self.path + hub.REPLACED_SUFFIX), ("ok", [("old-yyyyy", 3)]))
                self.assertIn("; the records it replaced are in pilot.db.replaced", said)

    def test_no_later_replacement_writes_over_records_that_were_kept_in_doubt(self):
        """The records that a start kept because it could not read the marker can be the owner's only copy of that work,
        and nobody was told to save them. So each later replacement leaves them where they are and has a name of its
        own, which the next one that the owner asked for takes, as before. A copy whose marker says that nobody asked to
        keep the old records removes only those."""
        for order in (((None, ""), (True, "-2"), (True, "-2"), (None, "-3"), (False, None), (True, "-2"), (None, "-4")),
                      ((True, ""), (None, "-2"), (True, ""), (None, "-3"), (True, ""))):
            for name in os.listdir(self.tmp.name):
                os.remove(os.path.join(self.tmp.name, name))
            self.records(self.path, "work-0", 1)
            there = {}
            for n, (keep, name) in enumerate(order, 1):
                with self.subTest(order=order, n=n, keep=keep):
                    self.stage(f"work-{n}")
                    marker = Path(self.path + hub.RESTORE_SUFFIX + ".json")
                    marker.write_text("{" if keep is None else json.dumps({"fleet_id": "f", "keep_replaced": keep}))
                    taken, said = hub.take_restore(self.path)
                    self.assertTrue(taken, said)
                    if name is not None:
                        aged = f"pilot.db.replaced{name}"
                        there[aged] = f"work-{n - 1}"
                        self.assertTrue(said.endswith(f"; the records it replaced are in {aged}"), said)
                    held = self.sets()
                    self.assertEqual(held.pop("pilot.db"), (f"work-{n}", 50))
                    self.assertEqual({at: what and what[0] for at, what in held.items()}, there)

    def sets(self):
        """What each file of records here holds, with the files beside it: (its word, its rows), or None for one that is
        not whole. Read in a folder of its own, because a read takes a journal back."""
        held = {}
        with tempfile.TemporaryDirectory() as folder:
            shutil.copytree(self.tmp.name, folder, dirs_exist_ok=True)
            for name in sorted(os.listdir(folder)):
                if not name.endswith((".json", ".lock", *hub.SQLITE_SIDE)):
                    held[name] = None
                    with contextlib.suppress(sqlite3.Error), \
                            contextlib.closing(sqlite3.connect(os.path.join(folder, name))) as c:
                        if c.execute("PRAGMA integrity_check").fetchall() == [("ok",)]:
                            held[name] = c.execute("SELECT substr(x, 1, instr(x, '-y') - 1), count(*) FROM t GROUP BY "
                                                   "1").fetchone()
        return held

    def test_one_failed_look_at_the_records_loses_none_of_them(self):
        """The disk fails one look of a start at the hub's own records, each look in turn. That start or the next one
        has the copy in their place, and they are kept. The bug: a look that failed said that there are no records, so
        the copy took their place and nobody kept them."""
        for keep in (True, None):
            nth, looks = 0, 0
            while looks >= nth:
                nth, looks = nth + 1, 0
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                self.records(self.path, "old", 3)
                self.stage("new")
                Path(self.path + hub.RESTORE_SUFFIX + ".json").write_text(
                    json.dumps({"fleet_id": "fleet-new", "keep_replaced": keep}))

                def fails(real):
                    def look(at, *args, **how):
                        nonlocal looks
                        looks += at == self.path
                        if at == self.path and looks == nth:
                            raise OSError(errno.EIO, "Input/output error")
                        return real(at, *args, **how)
                    return look
                with self.subTest(keep=keep, nth=nth):
                    taken = False
                    with patch.object(hub.os, "stat", fails(os.stat)), patch.object(hub.os, "lstat", fails(os.lstat)), \
                            contextlib.suppress(OSError):
                        taken = hub.take_restore(self.path)[0]
                    if not taken:
                        self.assertEqual(self.sets()["pilot.db"], ("old", 3))
                        self.assertTrue(hub.take_restore(self.path)[0])
                    held = self.sets()
                    self.assertEqual((held.pop("pilot.db"), *held.values()), (("new", 50), ("old", 3)))
            self.assertGreater(nth, 1, "no look failed: the test proves nothing")

    def test_a_copy_that_a_person_takes_away_before_its_check_is_no_empty_file(self):
        """A person moves a waiting copy with its journal to another folder, and the copy goes after the look of a start
        and before that start opens it. The start finds no copy, makes no file under its name and leaves the journal,
        with which the moved copy is whole. The bug: SQLite made an empty database there and removed the journal beside
        it, and the moved copy was damaged."""
        staged, to = self.half_a_move()
        before, connect = self.files(), sqlite3.connect
        del before[os.path.basename(staged)]

        def person(path, *args, **how):
            if opens(path, staged) and os.path.exists(staged):
                os.replace(staged, to)
            return connect(path, *args, **how)
        with patch.object(hub.sqlite3, "connect", person):
            self.assertEqual(hub.take_restore(self.path), (False, None))
        self.assertTrue(os.path.exists(to), "nobody moved the copy: the test proves nothing")
        self.assertTrue(self.files() == before, sorted(self.files()))
        self.rest_of_the_move(staged, to)

    def replacement(self, keep, shut):
        """The hub's own records, with a journal and closed to SQLite (`shut`: records_shut) or not, and a copy that
        waits with this machine's own records and a marker that says `keep`, or one that says nothing."""
        for name in os.listdir(self.tmp.name):
            os.remove(os.path.join(self.tmp.name, name))
        self.records(self.path, "old", 4000 if shut else 3)
        if shut:
            subprocess.run([sys.executable, "-I", "-c", CRASH, self.path], check=True)
            self.assertTrue(os.path.getsize(self.path + "-journal"), "no journal: the test proves nothing")
        self.stage("new")
        Path(self.path + hub.RESTORE_SUFFIX + ".json").write_text(
            "{" if keep is None else json.dumps({"fleet_id": "fleet-new", "keep_replaced": keep}))
        Path(self.path + hub.OWN_SUFFIX).write_text('{"id": "mine"}')
        return "old", 4000 if shut else 3

    def records_shut(self, shut=True):
        """SQLite says that the hub's own records are damaged, so no look at them ends, and a journal beside them
        stays. (A start waits for a disk that does not give them now: test_private_restore_own_sources.)"""
        real = sqlite3.connect

        def connect(path, *args, **how):
            if shut and opens(path, self.path):
                raise sqlite3.DatabaseError("database disk image is malformed")
            return real(path, *args, **how)
        return patch.object(hub.sqlite3, "connect", connect)

    def test_a_copy_that_goes_away_after_its_check_leaves_the_old_records_as_they_were(self):
        """The check of a waiting copy passed, and right before the start moves it into place a person takes it to
        another folder, or the disk refuses the move. The old records have their own name then, whole, with nothing
        beside them that was not there, whatever the owner asked about them. So has this machine's own list, for the
        next start. The bug: a start that was not to keep the old records removed them first, and the hub had none."""
        folder, replace, staged = tempfile.TemporaryDirectory(), os.replace, self.path + hub.RESTORE_SUFFIX
        self.addCleanup(folder.cleanup)
        to = os.path.join(folder.name, "copy.db")
        for keep, shut, links, person in itertools.product((False, True, None), *[(False, True)] * 3):
            with self.subTest(keep=keep, shut=shut, links=links, person=person):
                old = self.replacement(keep, shut)

                def goes(source, name):
                    if (source, name) == (staged, self.path):
                        if not person:
                            raise OSError(errno.EIO, "Input/output error")
                        replace(staged, to)
                    return replace(source, name)
                before, ended = self.files(), None
                del before[os.path.basename(staged)]        # the start took its own rows off it
                with patch.object(hub.os, "replace", goes), self.records_shut(shut), \
                        contextlib.nullcontext() if links else self.no_links():
                    try:
                        self.assertEqual(hub.take_restore(self.path), (False, None))
                    except OSError as e:
                        ended = e
                after = self.files()
                self.assertEqual(after.pop(os.path.basename(staged), None) is None, person)
                self.assertEqual(sorted(after), sorted(before))
                self.assertTrue(after == before, "a file has other bytes")
                self.assertEqual(ended and ended.errno, None if person else errno.EIO)
                self.assertEqual(self.sets()["pilot.db"], old)
                if person:
                    self.assertEqual(self.read(to), ("ok", [("new-yyyyy", 50)]))
                else:
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertTrue(hub.take_restore(self.path)[0])
                    self.assertEqual(self.read(self.path), ("ok", [("new-yyyyy", 50)]))

    def test_records_that_a_restore_unpacks_are_never_read_as_its_small_file(self):
        """Both have one name in turn, and records can have several GiB: a look at them ends at their first bytes."""
        self.records(self.path + hub.RESTORE_SUFFIX + ".part", "unpacked", 1)
        with patch.object(hub.json, "loads", side_effect=AssertionError("the hub reads all of the records")):
            self.assertIsNone(hub.restore_published(self.path))

    def test_the_old_records_stay_when_another_file_took_their_name(self):
        """The old records had to move, with their journal or on a disk that knows no second names. A person puts a file
        under their name before the copy comes, and the disk refuses the copy's move. The old records stay whole under
        the name that they have, and the person's file too. So does this machine's own list where nobody can read it.
        The bug: that name was removed as their second one."""
        replace, staged, own = os.replace, self.path + hub.RESTORE_SUFFIX, Path(self.path + hub.OWN_SUFFIX)
        for keep, shut in ((True, False), (True, True), (False, True), (None, True)):
            with self.subTest(keep=keep, shut=shut):
                old = self.replacement(keep, shut)
                own.write_bytes(b"{")

                def refuses(source, name):
                    if (source, name) == (staged, self.path):
                        self.assertFalse(os.path.exists(self.path))
                        Path(self.path).write_bytes(b"a file of a person")
                        raise OSError(errno.EIO, "Input/output error")
                    return replace(source, name)
                with patch.object(hub.os, "replace", refuses), self.records_shut(shut), self.no_links(), \
                        self.assertRaises(OSError):
                    hub.take_restore(self.path)
                self.assertEqual(Path(self.path).read_bytes(), b"a file of a person")
                self.assertEqual(self.sets().get("pilot.db.replaced"), old)
                self.assertEqual(os.path.exists(self.path + ".replaced.json"), keep is None)    # they are in doubt
                self.assertEqual(own.read_bytes(), b"{")

    def test_a_stop_or_a_fault_at_any_step_of_a_replacement_loses_no_records(self):
        """The start puts the waiting copy in the place of the old records, and in front of each step of that in turn it
        is stopped, or the disk refuses the step once. The copy is whole somewhere at each such moment, and so are the
        old records, but for the ones that the owner did not ask to keep once the copy has their place. The next start
        has the copy. Records that an earlier start kept in doubt stay as they are."""
        aged, steps = self.path + hub.REPLACED_SUFFIX, 0
        for keep, shut, links, fault in itertools.product((False, True, None), (False, True), (False, True),
                                                          (Stopped, OSError(errno.EIO, "Input/output error"))):
            step, calls = 0, [None]
            while len(calls) >= step:
                step, calls = step + 1, []
                old = self.replacement(keep, shut)
                self.records(aged, "older", 2)
                Path(aged + ".json").touch()
                with self.subTest(keep=keep, shut=shut, links=links, fault=fault, step=step, calls=calls):
                    with self.records_shut(shut), contextlib.nullcontext() if links else self.no_links(), \
                            self.steps(calls, step, fault), start_sleeps(lambda seconds: None), \
                            contextlib.redirect_stdout(io.StringIO()):
                        with contextlib.suppress(Stopped, OSError):
                            hub.take_restore(self.path)
                    steps += len(calls) >= step
                    held = self.sets()
                    self.assertIn(("new", 50), held.values())
                    if keep is not False or held.get("pilot.db") != ("new", 50):
                        self.assertIn(old, held.values())
                    with contextlib.redirect_stdout(io.StringIO()):
                        hub.take_restore(self.path)
                    held = self.sets()
                    self.assertEqual((held.pop("pilot.db"), held.pop("pilot.db.replaced")), (("new", 50), ("older", 2)))
                    if keep is not False:
                        self.assertIn(old, held.values())
                    self.assertLessEqual({at for at in held if "replaced" not in at}, set())
        self.assertGreater(steps, 60)

    def test_what_a_person_leaves_of_a_copy_that_goes_aside_is_named_at_each_start(self):
        """A start moves a copy with a journal aside, and a person takes the copy to another folder at that moment,
        alone or with its files. No byte of the journal goes, and what the start gave another name before that has its
        line at each start. The bug: a journal with no copy, which no line named."""
        for whole, links in itertools.product((False, True), repeat=2):
            with self.subTest(whole=whole, links=links):
                for name in os.listdir(self.tmp.name):
                    os.remove(os.path.join(self.tmp.name, name))
                staged, to = self.half_a_move()
                journal, replace = Path(staged + "-journal").read_bytes(), os.replace

                def person(source, name):
                    if source == staged:
                        for side in ("", "-journal", ".json")[:3 if whole else 1]:
                            replace(staged + side, to + side)
                    return replace(source, name)
                with self.no_answer(), patch.object(hub.os, "replace", person), \
                        contextlib.nullcontext() if links else self.no_links():
                    self.assertEqual(hub.take_restore(self.path), (False, None))
                aside = {name for name in self.files() if hub.REFUSED_SUFFIX in name}
                said = hub.refused_said(self.path)
                if whole or not links:
                    self.assertEqual(aside, {"pilot.db.restore-refused-journal", "pilot.db.restore-refused.json"})
                    self.assertTrue(Path(self.path + ".restore-refused-journal").read_bytes() == journal)
                    self.assertEqual(said, ["a copy of a fleet that is gone left files that it can need to be whole: "
                                            f"{self.path}.restore-refused with -journal, .json after that name. They "
                                            "stay until a person removes them."])
                else:
                    self.assertEqual((aside, said), (set(), []))    # both are still under their own names
                if whole:
                    self.assertEqual(self.read(to), ("ok", [("first-yyy", 4000)]))
                else:
                    self.rest_of_the_move(staged, to)

    def test_a_journal_of_the_old_records_is_not_played_back_into_the_copy(self):
        """Left beside the copy, SQLite played the old journal into it at the first read: "database disk image is
        malformed", on the one move that cannot be undone."""
        self.stopped_in_a_commit()
        taken, said = hub.take_restore(self.path)
        self.assertTrue(taken, said)
        self.assertFalse(os.path.exists(self.path + "-journal"))
        self.assertEqual(self.read(self.path), ("ok", [("restored-", 50)]))

    def test_the_records_put_aside_take_their_own_journal_back(self):
        """A deliberate replacement keeps what it replaced, and that copy is whole: its journal went back into it
        before it moved, so it holds what it held before the write that never finished."""
        self.stopped_in_a_commit()
        with open(self.path + hub.RESTORE_SUFFIX + ".json", "w", encoding="utf-8") as f:
            json.dump({"fleet_id": "fleet-a", "keep_replaced": True}, f)
        with open(self.path + hub.REPLACED_SUFFIX + "-journal", "wb") as f:
            f.write(b"a journal of a file an earlier replacement put aside")
        taken, said = hub.take_restore(self.path)
        self.assertTrue(taken, said)
        self.assertEqual(self.read(self.path), ("ok", [("restored-", 50)]))
        self.assertFalse(os.path.exists(self.path + hub.REPLACED_SUFFIX + "-journal"))
        self.assertEqual(self.read(self.path + hub.REPLACED_SUFFIX), ("ok", [("old-yyyyy", 4000)]))

    def test_records_in_wal_mode_are_put_aside_with_their_newest_commits(self):
        """The hub keeps its records in WAL mode (hub.wal_on), and a hub that was killed leaves its newest commits in
        the WAL beside them. A deliberate replacement keeps what it replaced whole, with those commits, and nothing of
        that WAL stays beside the copy that takes the records' place."""
        subprocess.run([sys.executable, "-I", "-c", WAL_KILLED, self.path], check=True)
        self.assertGreater(os.path.getsize(self.path + "-wal"), 400000, "the kill left no WAL: the test proves nothing")
        self.records(self.path + hub.RESTORE_SUFFIX, "restored", 50)
        with open(self.path + hub.RESTORE_SUFFIX + ".json", "w", encoding="utf-8") as f:
            json.dump({"fleet_id": "fleet-a", "keep_replaced": True}, f)
        taken, said = hub.take_restore(self.path)
        self.assertTrue(taken, said)
        self.assertEqual([side for side in hub.SQLITE_SIDE if os.path.exists(self.path + side)], [])
        self.assertEqual(self.read(self.path), ("ok", [("restored-", 50)]))
        self.assertEqual(self.read(self.path + hub.REPLACED_SUFFIX), ("ok", [("old-yyyyy", 4000)]))

    def test_a_second_hub_on_the_same_records_waits_for_the_first(self):
        """Before, it settled the first hub's calls and took a staged restore under it before its own port bind
        failed. Now it starts only when the first has stopped."""
        holder = subprocess.Popen([sys.executable, "-I", "-c", HOLD, self.path], stdout=subprocess.PIPE, text=True)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.stdout.close)
        self.assertEqual(holder.stdout.readline().strip(), "held")
        said, began = io.StringIO(), time.monotonic()
        with patch("sys.stdout", said):
            fd = hub.hub_lock(self.path)
        self.addCleanup(hub.HUB_LOCK.remove, fd)
        self.addCleanup(os.close, fd)
        self.assertGreater(time.monotonic() - began, 0.5, "it took the lock while the first hub held it")
        self.assertEqual(holder.wait(timeout=10), 0)
        self.assertIn("Another hub process holds", said.getvalue())


if __name__ == "__main__":
    if sys.argv[1:] == [ZIP64_FIXTURE_WRITE]:
        unittest.main(argv=[sys.argv[0], "Restore.test_records_of_more_than_2_gib_go_into_a_copy_and_come_back"])
    unittest.main()
