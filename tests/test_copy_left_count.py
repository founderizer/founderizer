"""How many of the tasks' files a copy left out: one number in the copy, its receipt, the hub's log and health's data.

A copy holds the newest tasks' files within its limits, so the copy of a large fleet leaves many of them out. Only
`outputs.left` of the fleet.json inside the zip said so: the receipt, the log and health's data showed it as a copy like
a whole one.

In-process hub, made-up files; no fleet, no network but 127.0.0.1
and no AI call."""
import concurrent.futures
import hashlib
import io
import json
import os
import re
import tempfile
import threading
import unittest
import zipfile
from unittest.mock import patch

import hub
import test_blob_store
import test_health

LEFT_OUT = "outputs_left_out"                   # the number's name in a receipt, a maker's record and health's data
setUpModule = test_blob_store.setUpModule       # no test of this file reads or writes the real ~/.fleet


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the classes that LeftCount builds on carry their own."""
    return unittest.TestSuite(LeftCount(name) for name in LeftCount.__dict__ if name.startswith("test_"))


class LeftCount(test_blob_store.Copies, test_health.Health):
    """The hub with a store of delivered files (Copies, whose configuration is a git repository, so its setUp is the
    last), asked as the Mac app asks it (Health)."""

    def taken(self, most=None):
        """One copy as the app downloads it: (its SHA-256, its size, the number that its own fleet.json gives). most:
        the hub's limit of files, for a copy that leaves some out."""
        with patch.object(hub, "BACKUP_OUTPUTS_FILES", most or hub.BACKUP_OUTPUTS_FILES):
            code, _headers, data = self.download()
        self.assertEqual(code, 200)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return hashlib.sha256(data).hexdigest(), len(data), json.loads(zf.read("fleet.json"))["outputs"]["left"]

    def kept(self, digest, size, keyed=True, maker="mac"):
        """The confirm of this copy: the `backup` of its answer."""
        code, result = self.confirm(digest, size, keyed=keyed, maker=maker)
        self.assertEqual(code, 200, result)
        return result["backup"]

    def everywhere(self, digest, size):
        """The number as each place of the hub gives it for this copy, which the app saves and confirms: None where a
        place gives none."""
        lines = [re.search(rf"\b{size} bytes left out (\d+) of", row["what"]) for row in hub.q("SELECT what FROM log")]
        receipt = [one for one in hub.served_copies() if one["sha256"] == digest][0]
        answer, health = self.kept(digest, size), self.health()
        self.assertEqual((health["backup"]["sha256"], health["copies"]["mac"]["sha256"]), (digest, digest))
        return {"receipt": receipt.get(LEFT_OUT), "log": next((int(found[1]) for found in lines if found), None),
                "confirm": answer.get(LEFT_OUT), "backup": health["backup"].get(LEFT_OUT),
                "copies": health["copies"]["mac"].get(LEFT_OUT)}

    def test_the_receipt_the_log_and_the_health_data_give_the_number_of_the_copys_own_fleet_json(self):
        """The bug: only the fleet.json inside the zip knew that files are missing. Four of five are left out here: two
        for the limit of files, one with a name of the fleet's access key, and one whose bytes are gone, which only the
        packing finds: so the number is the one of the copy as it went out, and not the one from before the packing."""
        self.delivered({"old.md": b"# Old\n", "older.md": b"# Older\n"})
        tid = self.delivered({"gone.md": b"# Gone\n", "new.md": b"# New\n", "owner-access.pub": b"made-up text\n"})
        os.remove(hub.blob_path(hub.outputs_rows(tid)[f"outputs/T-{tid}/gone.md"][0]))
        digest, size, left = self.taken(most=2)
        self.assertEqual(left, 4)
        self.assertEqual(self.everywhere(digest, size),
                         {"receipt": 4, "log": 4, "confirm": 4, "backup": 4, "copies": 4})

    def test_a_whole_copy_gives_0_in_each_place(self):
        """0 is said, and is not the same as a place that says nothing: a fleet with no delivered file at all, and one
        whose files are all in the copy."""
        for files in ({}, {"a.md": b"# A\n", "b.md": b"# B\n"}):
            with self.subTest(files=len(files)):
                if files:
                    self.delivered(files)
                digest, size, left = self.taken()
                self.assertEqual(left, 0)
                self.assertEqual(self.everywhere(digest, size),
                                 {"receipt": 0, "log": 0, "confirm": 0, "backup": 0, "copies": 0})

    def test_a_copy_from_before_the_hub_kept_the_number_gives_none_and_never_0(self):
        """A copy that an older hub served, or that the app confirmed there, has no number, and nobody can tell it now:
        the field is not there, and never 0, which says that the copy is whole. The next copy says its own."""
        before = {"sha256": "ab" * 32, "bytes": 4096, "at": hub.now() - 60}
        hub.kv_set("backup_served", json.dumps([before]))                       # served there, confirmed here
        self.assertNotIn(LEFT_OUT, self.kept(before["sha256"], before["bytes"]))
        served = self.health()
        for key in ("backup_at", "backup_bytes", "backup_sha256", "backup_makers", "backup_left_out"):
            hub.kv_set(key, None)
        for key in ("at", "bytes", "sha256"):                                   # confirmed there too
            hub.kv_set("backup_" + key, before[key])
        hub.kv_set("backup_makers", json.dumps({"mac": dict(before, keyed=True)}))
        for health in (served, self.health()):
            self.assertEqual((health["backup"]["sha256"], health["copies"]["mac"]["sha256"]), ("ab" * 32,) * 2)
            self.assertNotIn(LEFT_OUT, health["backup"])
            self.assertNotIn(LEFT_OUT, health["copies"]["mac"])
        digest, size, _ = self.taken()
        self.assertEqual(self.everywhere(digest, size),
                         {"receipt": 0, "log": 0, "confirm": 0, "backup": 0, "copies": 0})

    def test_health_speaks_of_the_newest_confirmed_copy_and_not_of_the_newest_packed_one(self):
        """`backup` and each maker's line name one copy, and the number is that copy's own: not the one of a later copy
        that nobody saved, not the one of another maker's, and not the one of an older copy that is confirmed late. The
        warnings are the same with files left out and without: the number is data, and no line of the owner's."""
        def said():
            health = self.health()
            return (health["backup"][LEFT_OUT], {maker: one[LEFT_OUT] for maker, one in health["copies"].items()},
                    [one["kind"] for one in health["warnings"]])
        self.delivered({"a.md": b"# A\n", "b.md": b"# B\n", "c.md": b"# C\n"})
        part = self.taken(most=1)
        self.assertEqual((part[2], self.kept(*part[:2]).get(LEFT_OUT)), (2, 2))
        whole = self.taken()
        self.assertEqual(whole[2], 0)
        warnings = [one["kind"] for one in self.health()["warnings"]]
        self.assertEqual(said(), (2, {"mac": 2}, warnings))                     # the whole one is not saved
        self.kept(*whole[:2], keyed=False, maker="command")
        self.assertEqual(said(), (2, {"mac": 2, "command": 0}, warnings))       # saved, and without the key
        self.kept(*whole[:2])
        self.assertEqual(said(), (0, {"mac": 0, "command": 0}, warnings))
        self.assertEqual(self.kept(*part[:2])[LEFT_OUT], 2)                     # the answer names the confirmed copy
        self.assertEqual(said(), (0, {"mac": 0, "command": 0}, warnings))
        bare = self.taken(most=2)
        self.kept(*bare[:2], keyed=False)
        self.assertEqual(said(), (0, {"mac": 1, "command": 0}, warnings))       # the Mac's newest, but not `backup`

    def test_two_copies_packed_at_the_same_time_keep_their_own_numbers(self):
        """Two copies in two threads, and both are packed before the first receipt is written: each receipt has the
        number of its own copy. The bug that it catches: one place in the hub's memory for the number, where the copy
        packed last writes over the other's."""
        self.delivered({"a.md": b"# A\n", "b.md": b"# B\n", "c.md": b"# C\n"})
        reads, both = [], threading.Barrier(2, timeout=60)
        for most in (1, 3):
            folder = tempfile.mkdtemp(dir=self.tmp.name)
            with patch.object(hub, "BACKUP_OUTPUTS_FILES", most), hub.LOCK:
                reads.append((hub.backup_read(folder), folder))

        def serve(read, folder):
            path, manifest = hub.backup_packed(read, folder)
            size, digest = hub.file_digest(path)
            both.wait()
            with hub.LOCK:
                hub.copy_served(digest, size, hub.now(), manifest["outputs"]["left"])
            return {digest: manifest["outputs"]["left"]}
        with concurrent.futures.ThreadPoolExecutor(2) as threads:
            first, second = threads.map(serve, *zip(*reads))
        self.assertEqual(sorted({**first, **second}.values()), [0, 2])
        self.assertEqual({one["sha256"]: one.get(LEFT_OUT) for one in hub.served_copies()}, {**first, **second})

    def test_a_receipt_takes_no_number_from_another_copy_of_the_same_size(self):
        """The number comes with the copy that the receipt is for. The hub kept it by the size of the zip, so a receipt
        written next in the same thread, for another copy of that size, took the number of the copy before it. No route
        does that today. A receipt with no number says that it is not known."""
        self.delivered({"a.md": b"# A\n", "b.md": b"# B\n"})
        with patch.object(hub, "BACKUP_OUTPUTS_FILES", 1):
            path, _ = hub.backup_bundle(tempfile.mkdtemp(dir=self.tmp.name))
        with hub.LOCK:
            hub.copy_served("ab" * 32, os.path.getsize(path), hub.now())
        self.assertNotIn(LEFT_OUT, hub.served_copies()[-1])

    def test_a_copy_that_an_older_hub_confirmed_later_takes_no_number_of_the_one_before(self):
        """A release can be taken back: the older hub then confirms a later copy, writes the three rows of `backup` and
        knows no number. After the next update health speaks of that copy, and its number is not known: the row that
        stayed from the copy before is not its own."""
        self.delivered({"a.md": b"# A\n", "b.md": b"# B\n"})
        part = self.taken(most=1)
        self.kept(*part[:2])
        self.assertEqual(self.health()["backup"].get(LEFT_OUT), 1)
        later = {"at": hub.now(), "bytes": 4096, "sha256": "ab" * 32}
        for key, value in later.items():
            hub.kv_set("backup_" + key, value)
        hub.kv_set("backup_makers", json.dumps({"mac": dict(later, keyed=True)}))
        health = self.health()
        self.assertEqual(health["backup"]["sha256"], "ab" * 32)
        self.assertNotIn(LEFT_OUT, health["backup"])
        self.assertNotIn(LEFT_OUT, health["copies"]["mac"])

    def test_a_kept_number_that_is_no_count_reads_as_not_known(self):
        """A restored or hand-edited database can hold anything in a receipt, in a maker's record and in the row of
        `backup`. A value that is no whole number from 0 to Int64's top is no number: it never becomes a 0 or a 1, and
        health stays JSON that both apps read."""
        copy = {"sha256": "ab" * 32, "bytes": 4096}
        for number, known in ((7, 7), (0, 0), (None, None), ("7", None), (7.0, None), (True, None), (False, None),
                              (-1, None), (2 ** 63, None), (float("nan"), None), (float("inf"), None), ([7], None)):
            with self.subTest(number=number):
                record = dict(copy, at=hub.now(), **{LEFT_OUT: number})
                hub.kv_set("backup_served", json.dumps([record]))
                answer = hub.copy_confirmed(hub.served_copies()[0], True, "mac")
                health = self.strict_json(hub.health_view())
                hub.kv_set("backup_makers", json.dumps({"mac": dict(record, keyed=True)}))
                edited = self.strict_json(hub.health_view())
                self.assertEqual([one.get(LEFT_OUT) for one in (answer, health["backup"], health["copies"]["mac"],
                                                                edited["copies"]["mac"])], [known] * 4)
        for text, known in ((":7", 7), (":0", 0), ("", None), (":", None), (":seven", None), (":-1", None),
                            (":7.0", None), (f":{2 ** 63}", None)):
            with self.subTest(row=text):
                hub.kv_set("backup_left_out", copy["sha256"] + text)
                self.assertEqual(self.strict_json(hub.health_view())["backup"].get(LEFT_OUT), known)


if __name__ == "__main__":
    unittest.main()
