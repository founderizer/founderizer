"""What the hub leaves out of a copy, or refuses, because the copy's own clients would keep nothing of it.

Both clients that save a copy on the owner's Mac refuse a whole copy that holds a member with a name of the fleet's
access key (owner_mcp.copy_fault, and the Mac app's HubCopyForm and CopyShape). The hub took such a file from a task and
packed it, so one harmless file stopped every copy of the fleet until it was too old to be in one. And the Mac app keeps
no copy that unpacks to more than 64 GiB: the hub packed and sent one all the same.

In-process hub, made-up files; no fleet, no network but 127.0.0.1
and no AI call."""
import hashlib
import json
import math
import os
import re
import tempfile
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

import hub
import owner_mcp
import test_blob_store
from leftovers import ROOT

MIB = 1024 ** 2
GIB = 1024 ** 3
setUpModule = test_blob_store.setUpModule       # no test of this file reads or writes the real ~/.fleet


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: Copies and OwnerAPI carry their own."""
    return unittest.TestSuite(cls(name) for cls in (KeyNames, Zip64Total, Room) for name in cls.__dict__
                              if name.startswith("test_"))


class KeyNames(test_blob_store.Copies):
    """A task's file with a name of the fleet's access key stays out of the copy and is counted there."""

    # both names of the key as the clients read them, in forms that a task's delivery takes (hub.OUTPUTS_NAME)
    TAKEN = ("owner-access.key", "owner-access.pub", "Owner-Access.KEY", "OWNER-ACCESS.pub", "owner-access.key.",
             "owner-access.pub...", "keys/owner-access.key", "a/b/c/Owner-Access.Pub.")

    def packed(self, read=None, folder=None):
        """One copy as the hub packs it, of what backup_read gave when there is a `read`: (its path, the tasks' files
        that its own fleet.json lists, the counts of `outputs` there)."""
        folder = folder or tempfile.mkdtemp(dir=self.tmp.name)
        path, _ = hub.backup_packed(read, folder) if read else hub.backup_bundle(folder)
        with zipfile.ZipFile(path) as zf:
            manifest = json.loads(zf.read("fleet.json"))
        return path, [name for name in manifest["files"] if name.startswith("outputs/")], manifest["outputs"]

    def restored(self, path):
        """The copy at `path` taken by a restore, and the start on its records, which are this test's own."""
        hub.BLOB_KEY.update(key=None, dir=None)
        hub.read_bundle(path, os.path.join(tempfile.mkdtemp(dir=self.tmp.name), "records"))
        hub.outputs_not_copied(True)

    def new_store(self):
        """The hub on another machine for the length of a `with`: its store holds nothing before a restore."""
        return patch.dict(hub.CFG, {"blob_dir": os.path.join(tempfile.mkdtemp(dir=self.tmp.name), "blobs")})

    def test_a_delivered_file_with_a_name_of_the_key_is_left_out_and_the_clients_take_the_copy(self):
        """The bug: the hub packed the file, and the client's own check (here owner_mcp's, on the hub's real copy)
        then refused the whole copy, COPY_WITH_KEY, at each try. The copy holds the task's other file and counts this
        one in `outputs.left`, and the hub still holds it: only the copy is without it."""
        for name in self.TAKEN:
            with self.subTest(name):
                hub.q("DELETE FROM task_output_files")
                tid = self.delivered({name: b"made-up text\n", "report.md": b"# Report\n"})
                full = f"outputs/T-{tid}/{name}"
                self.assertTrue(hub.outputs_allow(f"T-{tid}").match(full), "a delivery takes this name")
                path, kept, counts = self.packed()
                self.assertIsNone(owner_mcp.copy_fault(path))
                self.assertEqual((kept, counts), ([f"outputs/T-{tid}/report.md"], {"files": 1, "bytes": 9, "left": 1}))
                self.assertEqual(hub.blob_bytes(hub.outputs_rows(tid)[full][0]), b"made-up text\n")

    def test_a_folder_that_holds_only_such_a_file_gives_a_copy_that_the_clients_take(self):
        """The same with nothing beside it: a copy with no delivered file at all, which says that it left one out."""
        self.delivered({"owner-access.pub": b"made-up text\n"})
        path, kept, counts = self.packed()
        self.assertIsNone(owner_mcp.copy_fault(path))
        self.assertEqual((kept, counts), ([], {"files": 0, "bytes": 0, "left": 1}))

    def test_the_copy_leaves_out_exactly_the_names_that_the_clients_read_as_the_key(self):
        """The hub's rule is the clients' own (owner_mcp.key_member), name for name: a narrower one leaves a name that
        stops every copy, and a wider one leaves out a file that the clients take. The rows are put in the store by
        hand, so names that no delivery takes today (with a space or a "\\") are among them, and the near ones: another
        ending, a word before the name, a folder of the name, and a letter that is no ASCII and whose small form is one
        (the Kelvin sign)."""
        names = (*self.TAKEN, "owner-access.key ", "owner-access.pub . .", "x\\owner-access.key",
                 "a/x\\Owner-Access.Pub.",
                 "owner-access.key.txt", "my-owner-access.key", "owner-access.keys", "owner-access", "owner_access.key",
                 "owner-access.pub/notes.md", "owner-access.\u212aey")
        self.many_files(len(names), names.__getitem__)
        paths = {row["path"] for row in hub.read_rows("SELECT path FROM task_output_files")}
        key = {path for path in paths if owner_mcp.key_member(path.encode())}
        self.assertEqual((len(paths), len(key)), (len(names), len(self.TAKEN) + 4))
        _, kept, counts = self.packed()
        self.assertEqual(set(kept), paths - key)
        self.assertEqual(counts["left"], len(key))

    def test_a_damaged_row_with_a_nul_in_its_name_is_left_out(self):
        """zipfile cuts a member's name at a NUL, so the clients read "owner-access.pub", NUL, ".txt" as the key, and
        any other such name is a member that fleet.json does not have. No delivery takes a NUL: the rows are put in
        the store by hand. The hub packed them, and one such row stopped every copy."""
        names = ("owner-access.pub\0.txt", "notes\0.md", "report.md")
        self.many_files(len(names), names.__getitem__)
        path, kept, counts = self.packed()
        self.assertIsNone(owner_mcp.copy_fault(path))
        self.assertEqual((kept, counts["files"], counts["left"]), (["outputs/T-1000/report.md"], 1, 2))
        with zipfile.ZipFile(path) as zf:
            self.assertEqual([name for name in zf.namelist() if name.startswith("outputs/")], kept)

    def test_each_file_that_a_copy_leaves_out_is_counted_once_whatever_the_reason(self):
        """Three reasons in one copy: a name of the key, the room for the tasks' files, and bytes that went after the
        rows were read and before the packing. The file with the key's name comes first here and is larger than the
        whole room, and it takes none of it: a stop there, as at a file that does not fit, left out every file after
        it."""
        self.delivered({"old.md": b"# Old\n"})
        tid = self.delivered({"Owner-Access.key": os.urandom(4096), "a.md": b"# A\n", "b.md": b"# B\n"})
        self.assertEqual(self.newest_first()[0], f"outputs/T-{tid}/Owner-Access.key")
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        with patch.object(hub, "BACKUP_OUTPUTS_BYTES", 8), hub.LOCK:
            read = hub.backup_read(folder)
        os.remove(hub.blob_path(hub.outputs_rows(tid)[f"outputs/T-{tid}/b.md"][0]))
        path, kept, counts = self.packed(read, folder)
        self.assertEqual((kept, counts), ([f"outputs/T-{tid}/a.md"], {"files": 1, "bytes": 4, "left": 3}))
        self.assertIsNone(owner_mcp.copy_fault(path))

    def test_an_older_copy_that_holds_such_a_file_still_comes_back_and_the_next_copy_is_without_it(self):
        """A copy that a hub packed before this rule can hold the file. Its restore takes it whole, as before: the rule
        is the copy's and not the restore's, or that copy could not come back at all. The next copy of the restored hub
        leaves the file out, so the clients take it. After a restore of that one the file is lost, and a later copy
        counts it once, not once for each reason."""
        body = b"made-up text\n"
        tid = self.delivered({"owner-access.key": body, "report.md": b"# Report\n"})
        name = f"outputs/T-{tid}/owner-access.key"
        path, _, _ = self.packed()
        with zipfile.ZipFile(path) as zf:
            members = {one: zf.read(one) for one in zf.namelist()}
        manifest = json.loads(members["fleet.json"])
        manifest["files"][name] = {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        members.update({"fleet.json": json.dumps(manifest).encode(), name: body})
        with zipfile.ZipFile(path + ".older", "w", zipfile.ZIP_DEFLATED) as zf:
            for one, data in members.items():
                zf.writestr(one, data)
        with self.new_store():
            self.restored(path + ".older")
            self.assertEqual(hub.outputs_lost(tid), set())
            self.assertEqual(hub.blob_bytes(hub.outputs_rows(tid)[name][0]), body)
            path, _, counts = self.packed()
            self.assertIsNone(owner_mcp.copy_fault(path))
            self.assertEqual(counts, {"files": 1, "bytes": 9, "left": 1})
        with self.new_store():
            self.restored(path)
            self.assertEqual(hub.outputs_lost(tid), {name})
            self.assertEqual(self.packed()[2], {"files": 1, "bytes": 9, "left": 1})


class Zip64Total(test_blob_store.Copies):
    """A copy for a client that reads Zip64 holds no more than that client unpacks: the Mac app's 64 GiB, counted over
    all the members of the copy. Every large size here is stated, and none is written."""

    SAID = "the copy holds 65,537 MiB of files, and a restore unpacks at most 65,536 MiB"

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "app")),
                         "the apps' folder app/ is not in this tree (the published repository has none)")
    def test_the_hub_refuses_a_copy_one_byte_past_the_total_of_the_mac_app(self):
        """The app adds up the sizes of all the members of the zip, fleet.json and RESTORE.md too, and takes a total of
        its unpackMost and no more (both of its checks). The hub refused no such copy to a client of Zip64: the app
        took more than 64 GiB from it, and then said only that this is no copy in the form of a hub. A copy at the total
        itself is served."""
        found = set()
        for name in ("FleetCore/HubCopyForm.swift", "FleetOwnerAPI/OwnerWrites.swift"):
            source = Path(ROOT, "app", "Sources", name).read_text(encoding="utf-8")
            found |= {math.prod(map(int, said.split("*"))) for said in
                      re.findall(r"static let unpackMost = ([\d *]+)\n", source)}
        self.assertEqual(found, {64 * GIB})
        path, manifest = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name), zip64=True)
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
        whole = sum(info.file_size for info in infos)
        records = manifest["files"]["fleet.sqlite3"]["bytes"]

        def stated(total):
            """This copy's manifest, with records of the size that makes all its members `total` bytes together."""
            size = total - (whole - records) - (len(str(total)) - len(str(records)))    # fleet.json names the size
            self.assertEqual(len(str(size)), len(str(total)))
            return dict(manifest, files=dict(manifest["files"], **{
                "fleet.sqlite3": dict(manifest["files"]["fleet.sqlite3"], bytes=size)}))
        self.assertIsNone(hub.copy_over_restore(path, stated(64 * GIB), zip64=True))
        self.assertEqual(hub.copy_over_restore(path, stated(64 * GIB + 1), zip64=True), self.SAID)
        # a client without Zip64 keeps its own total, of the files that the manifest names and of no other member
        rest = whole - records - sum(info.file_size for info in infos if info.filename in ("fleet.json", "RESTORE.md"))

        def older(total):
            """This copy's manifest, with records of the size that makes the files that it names `total` bytes."""
            return dict(manifest, files=dict(manifest["files"], **{
                "fleet.sqlite3": dict(manifest["files"]["fleet.sqlite3"], bytes=total - rest)}))
        self.assertIsNone(hub.copy_over_restore(path, older(2 * GIB)))
        self.assertEqual(hub.copy_over_restore(path, older(2 * GIB + 1)),
                         "the copy holds 2,049 MiB of files, and a restore unpacks at most 2,048 MiB")

    def test_the_owner_reads_the_limit_and_no_byte_of_such_a_copy_is_sent(self):
        """The same on the route of the Mac app, with the records' file said to be 64 GiB, so that only the rest of the
        copy passes the total: 413 with the words of the hub's other limits, and no receipt, so nothing can be
        confirmed."""
        real = hub.file_digest

        def said(path, *into):
            size, digest = real(path, *into)
            return 64 * GIB if os.path.basename(path) == hub.COPY_RECORDS else size, digest
        asked = urllib.request.Request(self.base + "/ui/backup?db=test-generation", headers={
            "X-Fleet-Client": "founderizer-swift/1/test", "X-Fleet-Zip64": "1"})
        with patch.object(hub, "file_digest", said):
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(asked, timeout=60) as answer:
                    code, words = answer.status, f"a copy of {len(answer.read())} bytes"
            except urllib.error.HTTPError as answer:
                with answer:
                    code, words = answer.code, json.load(answer)
        self.assertEqual((code, words), (413, {"error": self.SAID}))
        self.assertEqual(hub.served_copies(), [])

    def test_the_tasks_files_do_not_take_a_copy_past_that_total(self):
        """Beside records that need Zip64 the copy keeps the newest tasks' files that fit in the 64 GiB, as it does in
        the 2 GiB of a client without Zip64, and counts the rest: a copy that passes the total with them is no copy at
        all. The hub took up to 1 GiB of them whatever the size of the records."""
        self.delivered({"old.md": b"# Old\n"})
        tid = self.delivered({"new.md": b"# New\n"})
        real, records = hub.q1, 64 * GIB - 16 * MIB - 6        # room for one file, beside the hub's own margin

        def counted(sql, *rest):
            return {"PRAGMA page_count": (records,), "PRAGMA page_size": (1,)}.get(sql) or real(sql, *rest)
        with patch.object(hub, "q1", counted):
            kept, left = hub.backup_outputs({}, {}, None)
        self.assertEqual(([path for path, _, _ in kept], left), ([f"outputs/T-{tid}/new.md"], 1))


class Stated(bytes):
    """A file's bytes that say another length than they have, so that a test holds no large file."""

    def __new__(cls, size):
        made = super().__new__(cls, b"made-up")
        made.size = size
        return made

    def __len__(self):
        return self.size


class Room(test_blob_store.Copies):
    """The tasks' files get the room that all the other files of the copy leave of the client's total, so the hub never
    refuses the copy that it chose itself. Every large size here is stated, and none is written."""

    FILES = 1_100               # of 1 MiB each: more than BACKUP_OUTPUTS_BYTES holds

    def chosen(self, records, config=0, vault=0, zip64=False):
        """The copy that the hub chooses with these sizes: (the hub's own refusal of it or None, the tasks' files in it,
        the count of the others). The zip is a real small copy: the limits of a size are read from the manifest."""
        path, small = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name), zip64=zip64)
        facts = {key: value for key, value in small.items() if key not in ("files", "outputs")}
        files, member = {"knowledge/owner/large.md": Stated(config)}, Stated(vault) if vault else None
        real = hub.q1

        def counted(sql, *rest):
            return {"PRAGMA page_count": (records,), "PRAGMA page_size": (1,)}.get(sql) or real(sql, *rest)
        self.many_files(self.FILES, lambda i: f"f{i:04d}.bin")
        try:
            hub.q("UPDATE task_output_files SET size=?", (MIB,))
            with patch.object(hub, "q1", counted):
                kept, left = hub.backup_outputs(facts, files, member)
            self.assertEqual([name for name, _, _ in kept], self.newest_first()[:len(kept)])
        finally:
            hub.q("DELETE FROM task_output_files")
        facts["outputs"] = {"files": len(kept), "bytes": len(kept) * MIB, "left": left}
        manifest = hub.copy_manifest(facts, (records, "0" * 64), files, member, kept)
        return hub.copy_over_restore(path, manifest, zip64), len(kept), left

    def test_the_copy_that_the_hub_chooses_passes_its_own_limit(self):
        """The bug: the room left a fixed 256 MiB for the configuration and the central vault's store together. With 300
        MiB in either, the hub filled the rest with tasks' files and then refused the copy (413), at each try. It now
        leaves out the files that do not fit, and counts them: 2 GiB (64 GiB) less the records, the 300 MiB and the 16
        MiB of the hub's own margin is room for 708 of them."""
        for records, zip64 in ((GIB, False), (63 * GIB, True)):
            for where in ("config", "vault"):
                with self.subTest(records=records // GIB, where=where):
                    self.assertEqual(self.chosen(records, zip64=zip64, **{where: 300 * MIB}), (None, 708, 392))

    def test_both_count_together_and_a_copy_with_no_room_for_a_file_is_still_made(self):
        """The two are counted together, up to the last MiB of the room; and where they leave none, the copy holds no
        task's file and is served, as long as it is inside the client's total without them."""
        for config, vault, kept in ((300, 300, 408), (500, 507, 1), (500, 508, 0), (500, 524, 0)):
            with self.subTest(config=config, vault=vault):
                self.assertEqual(self.chosen(GIB, config * MIB, vault * MIB), (None, kept, self.FILES - kept))

    def test_a_fleet_far_from_the_limit_keeps_as_many_files_as_before(self):
        """BACKUP_OUTPUTS_BYTES alone bounds the tasks' files of a small fleet, for both clients."""
        for zip64 in (False, True):
            with self.subTest(zip64=zip64):
                self.assertEqual(self.chosen(100 * MIB, 5 * MIB, MIB, zip64), (None, 1024, 76))


if __name__ == "__main__":
    unittest.main()
