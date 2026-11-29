"""A Teams part's sealed files in Core (decision D10), for the join wire's store of small files (build design (a) of the
join design of 25 November 2026, section 8, the key file's rules 4 and 6): one sealed file for each record, about 1,300
at the bounds. A write leaves its folder's sync to its caller when the caller says so, and a move of the key syncs each
part's folder one time, after its last file, with one line of the log for it. A temporary folder and the hub's own
functions; the seal is a stand-in (no key is read or made), the log is kept in a list, and no hub serves."""
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from leftovers import scratch_home
import hub

OLD, NEW = "0123456789abcdef", "fedcba9876543210"      # the key ids of the key of before and of the key of now


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


class SealedFolders(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.syncs, self.lines = [], []

        def envelope(name, plain, what):
            return ({"sealed": hub.GOOGLE_SEALED, "v": 1, "key": "vault", "key_id": NEW, "data": plain.decode()},
                    ("vault", NEW, b""))
        for kept in (patch.object(hub, "sealed_envelope", envelope),
                     patch.object(hub, "google_folder_sync", self.synced),
                     patch.object(hub, "log", lambda who, what: self.lines.append((who, what))),
                     patch.dict(hub.CFG, {"db_path": os.path.join(self.root, "fleet.db")})):
            kept.start()
            self.addCleanup(kept.stop)

    def synced(self, folder):
        """A stand-in of google_folder_sync that keeps the folder and the key of each file in it at that moment."""
        self.syncs.append((folder, {name: self.key_of(os.path.join(folder, name)) for name in os.listdir(folder)
                                    if not name.startswith(".")}))

    @staticmethod
    def key_of(path):
        with open(path, "rb") as f:
            return json.loads(f.read()).get("key_id")

    def part(self, feature, *names, key=OLD):
        """The folder of the Teams part `feature` (teams-data/<feature> beside the records) with a sealed file of each
        name, sealed with the key `key`. Its path."""
        folder = os.path.join(self.root, hub.TEAMS_DATA, feature)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        for name in names:
            path = os.path.join(folder, name)
            with open(path, "w") as f:
                json.dump({"sealed": hub.GOOGLE_SEALED, "v": 1, "key": "vault", "key_id": key, "data": "{}"}, f)
            os.chmod(path, 0o600)
        return folder

    def test_a_write_syncs_its_file_and_leaves_its_folders_sync_to_a_caller_that_takes_it(self):
        """The store's op writes several files and syncs their folder one time after the last (rule 6), so
        sealed_write's folder_sync=False syncs the file before its rename and not the folder; by default it syncs
        both, as before, and a folder that cannot be synced is no fault of the write. The bugs: an option that still
        syncs the folder at each file (about 9.5 ms each on a Mac); one that skips the file's own sync too, so that a
        power cut leaves a file that is empty or half."""
        path = os.path.join(self.root, "links.key")
        hub.sealed_write(path, "links.key", {"v": 3})
        self.assertEqual([folder for folder, _keys in self.syncs], [self.root])
        with patch.object(hub, "google_sync", wraps=hub.google_sync) as file_sync:
            hub.sealed_write(os.path.join(self.root, "code-0123456789abcdef.key"), "code-0123456789abcdef.key",
                             {"v": 3, "code": "0123456789abcdef"}, folder_sync=False)
        self.assertEqual((len(self.syncs), file_sync.call_count), (1, 1))
        self.assertEqual(sorted(os.listdir(self.root)), ["code-0123456789abcdef.key", "links.key"])
        with open(os.path.join(self.root, "code-0123456789abcdef.key"), "rb") as f:
            self.assertEqual(json.loads(json.loads(f.read())["data"]), {"v": 3, "code": "0123456789abcdef"})
        with patch.object(hub, "google_folder_sync", side_effect=OSError(5, "Input/output error")):
            hub.sealed_write(path, "links.key", {"v": 4})
        with open(path, "rb") as f:
            self.assertEqual(json.loads(json.loads(f.read())["data"]), {"v": 4})

    def test_a_move_of_the_key_syncs_each_parts_folder_once_after_its_files_with_one_line(self):
        """A move of the key seals each part's file again with the key of now (sealed_parts_moved): each file is synced
        as it is written, and its part's folder one time after the last of them, before the old key may go; and one
        line of the log for each folder, with the count of its files, in place of a line and two syncs for each file
        (about 1,300 lines and 14 seconds under the lock at the bounds). A file on the key of now, a copy that went
        aside and the temporary file of a write that a stop cut off (google_sweep takes it) are no file to move. A
        folder that cannot be synced, or a file that cannot be written, gives the reason, so that the caller keeps the
        old key, and its folder gets no line; a later pass that finds that folder's files on the key of now still syncs
        it before it says done. The bugs: a folder synced before its last file, or not at all (also in the pass after
        a fault), so that a power cut after the old key went loses a rename and its file no longer opens; a count of
        another folder or of the files that did not move; a line that names the wrong key; a fault that says done."""
        links = self.part("person_links", "links.key", "code-0123456789abcdef.key", "link-" + "a" * 32 + ".key")
        self.part("person_links", "ended-" + "b" * 32 + ".key", key=NEW)
        self.part("person_links", "links.key.lost-1-0a0b0c0d")
        with open(os.path.join(links, hub.SEALED_PREFIX + "x1y2.tmp"), "w") as f:
            f.write('{"sealed"')        # a write that a stop cut off: no whole file
        company = self.part("company", "company.key")
        read = patch.object(hub, "sealed_read", lambda path, name: ({"v": 3, "name": name}, None, "sealed"))
        read.start()
        self.addCleanup(read.stop)
        self.assertIsNone(hub.sealed_parts_moved(("vault", NEW)))
        self.assertEqual(sorted(folder for folder, _keys in self.syncs), sorted([links, company]))
        for folder, keys in self.syncs:      # each folder's one sync, after each of its files is on the key of now
            self.assertEqual({key for name, key in keys.items() if not hub.SET_ASIDE_NAME.search(name)}, {NEW}, folder)
        self.assertEqual(sorted(self.lines), [
            ("hub", "sealed 1 file(s) of the Teams part company with the central vault's key"),
            ("hub", "sealed 3 file(s) of the Teams part person_links with the central vault's key")])
        self.assertEqual(self.key_of(os.path.join(links, "links.key.lost-1-0a0b0c0d")), OLD)
        hub.google_sweep(links, hub.SEALED_PREFIX)
        self.assertFalse([name for name in os.listdir(links) if name.endswith(".tmp")])
        # the key of before again: a folder that cannot be synced. Its files are on the key of now, so the next pass
        # moves nothing, and it still syncs that folder before it says done: else the old key would go while those
        # renames are not on the disk. While the sync fails, each pass gives the reason
        self.part("person_links", "links.key", "code-0123456789abcdef.key", "link-" + "a" * 32 + ".key")
        self.part("company", "company.key")
        self.syncs.clear()
        self.lines.clear()
        real = self.synced

        def refused(folder):
            if folder == links:
                raise OSError(5, "Input/output error")
            real(folder)
        with patch.object(hub, "google_folder_sync", refused):
            moved = hub.sealed_parts_moved(("vault", NEW))
            self.assertIn("could not sync the folder of the Teams part person_links", moved)
            self.assertEqual(self.lines, [("hub", "sealed 1 file(s) of the Teams part company with the central "
                                                  "vault's key")])
            self.assertIn("could not sync the folder of the Teams part person_links",
                          hub.sealed_parts_moved(("vault", NEW)))
        self.syncs.clear()
        self.assertIsNone(hub.sealed_parts_moved(("vault", NEW)))
        self.assertEqual(sorted(folder for folder, _keys in self.syncs), sorted([company, links]))
        self.assertEqual(len(self.lines), 1)                    # nothing moved, so no line more
        # a file that cannot be written: the renames before it in its folder wait for a pass that syncs the folder,
        # also when nothing is left to move there
        self.part("person_links", "links.key", "code-0123456789abcdef.key", "link-" + "a" * 32 + ".key")
        self.syncs.clear()
        self.lines.clear()
        real_put = hub.sealed_file_put

        def full(path, raw, prefix):
            if path.endswith("links.key"):
                raise OSError(28, "No space left on device")
            return real_put(path, raw, prefix)
        with patch.object(hub, "sealed_file_put", full):
            moved = hub.sealed_parts_moved(("vault", NEW))
        self.assertIn("could not seal links.key of a Teams part", moved)
        self.assertEqual((self.key_of(os.path.join(links, "code-0123456789abcdef.key")), self.syncs, self.lines),
                         (NEW, [], []))
        os.remove(os.path.join(links, "links.key"))     # so that nothing moves in that folder at the next pass
        self.assertIsNone(hub.sealed_parts_moved(("vault", NEW)))
        self.assertEqual(([folder for folder, _keys in self.syncs if folder == links], self.lines), ([links], []))
        # the move back to the hub's own key file says so
        self.assertIsNone(hub.sealed_parts_moved(("file", OLD)))
        self.assertEqual(sorted(self.lines), [
            ("hub", "sealed 1 file(s) of the Teams part company with the hub's key"),
            ("hub", "sealed 3 file(s) of the Teams part person_links with the hub's key")])


if __name__ == "__main__":
    unittest.main()
