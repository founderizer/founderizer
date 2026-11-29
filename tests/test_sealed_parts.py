"""A Teams part's sealed files in Core (decision D10), for the join wire's store of small files (build design (a) of the
join design of 25 November 2026, section 8, the key file's rules 4 and 6): one sealed file for each record, about 1,300
at the bounds. A write leaves its folder's sync to its caller when the caller says so, and a move of the key syncs each
part's folder one time, after its last file, with one line of the log for it. A temporary folder and the hub's own
functions; the seal is a stand-in (no key is read or made), the log is kept in a list, and no hub serves."""
import contextlib
import errno
import json
import os
import shutil
import socket
import stat
import tempfile
import threading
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
    def seen_regular(*names):
        """A stand-in of os.lstat that saw a regular file at each of `names`, as an lstat before a swap of the name for
        a FIFO did: a read that checks the name by a stat and then opens it by name would then wait."""
        real = os.lstat

        def lstat(path, *args, **kwargs):
            got = real(path, *args, **kwargs)
            seen = path in names or kwargs.get("dir_fd") is not None and any(n.endswith(os.sep + path) for n in names)
            return os.stat_result((got.st_mode & 0o7777 | stat.S_IFREG,) + tuple(got)[1:]) if seen else got
        return patch.object(os, "lstat", side_effect=lstat)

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

    def test_a_read_that_failed_is_told_apart_from_a_file_that_does_not_parse(self):
        """A Teams part sets aside a file whose bytes it read whole and that does not parse (a fault of its store), and
        nothing for a read that failed (a passing fault of the disk, too many open files), which comes again at the
        next pass (the join wire, build design (a), section 8, the store's rules 4 and 7). So sealed_read gives the same
        word for both, which puts no new line on anybody's screen, and the form "failed" for the read that failed. A
        move of the key stops at the one and at the other. The bugs: a passing fault that reads as a damaged file, so
        that a pass over about 1,300 files sets good files aside; a damaged file that reads as a passing fault, so that
        the store never opens and nothing goes aside; a move that seals a file that it could not read."""
        word = hub.refusal_words.words("google_file_unreadable")
        path = os.path.join(self.root, "links.key")
        with open(path, "w") as f:
            f.write('{"sealed": ')                      # bytes read whole, which do not parse
        os.chmod(path, 0o600)
        self.assertEqual(hub.sealed_read(path, "links.key"), (None, word, None))
        with patch.object(os, "open", side_effect=OSError(24, "Too many open files")):
            self.assertEqual(hub.sealed_read(path, "links.key"), (None, word, "failed"))
        links = self.part("person_links", "links.key")
        moving, opened = os.path.join(links, "links.key"), []

        real_open = os.open

        def flaky(file, *args, **kwargs):           # the list reads the file's header, and then the read fails
            if file == moving or kwargs.get("dir_fd") is not None and file == os.path.basename(moving):
                opened.append(file)
                if len(opened) == 2:
                    raise OSError(5, "Input/output error")
            return real_open(file, *args, **kwargs)
        with patch.object(os, "open", side_effect=flaky):
            moved = hub.sealed_parts_moved(("vault", NEW))
        self.assertEqual((len(opened), self.key_of(moving), self.syncs, self.lines), (2, OLD, [], []))
        self.assertEqual(moved, f"could not open links.key of a Teams part: {word}")

    def test_a_fifo_or_a_link_at_the_name_is_refused_at_once_and_nothing_waits(self):
        """sealed_read and google_read run under the hub's lock. They open the name with no follow of a link and with
        no wait, and check what they opened by its descriptor: a FIFO at the name gives google_file_mode at once, and
        so does a symbolic link, also one to a good file of the hub's user. The bugs: a stat of the name and then an
        open of it by name, so that a party that can write the folder and puts a FIFO there between the two holds the
        thread, under the lock the whole hub, until a writer comes; a link that is followed to a file elsewhere."""
        mode = hub.refusal_words.words("google_file_mode")
        fifo, google = os.path.join(self.root, "links.key"), os.path.join(self.root, "google.json")
        for path in (fifo, google):
            os.mkfifo(path, 0o600)
        answers = {}

        def read():
            answers["sealed"] = hub.sealed_read(fifo, "links.key")
            with patch.dict(hub.CFG, {"google_file": google}):
                answers["google"] = hub.google_read()
            answers["holder"] = hub.google_holder(google)       # the header's read of a copy of the backup
        reader = threading.Thread(target=read, daemon=True)
        with self.seen_regular(fifo, google):
            reader.start()
            reader.join(5)
        if reader.is_alive():       # a writer for the blocked open, so that no thread of this test waits for ever
            for path in (fifo, google):
                with contextlib.suppress(OSError):
                    os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
            reader.join(5)
            self.fail("a read of a FIFO waited for a writer")
        self.assertEqual(answers, {"sealed": (None, mode, None), "google": ({}, mode, None), "holder": None})
        target = os.path.join(self.root, "elsewhere.key")
        with open(target, "w") as f:
            json.dump({"links": {}}, f)
        os.chmod(target, 0o600)
        link = os.path.join(self.root, "link-" + "c" * 32 + ".key")
        os.symlink(target, link)
        self.assertEqual(hub.sealed_read(link, "link-" + "c" * 32 + ".key"), (None, mode, None))
        self.assertEqual(hub.sealed_read(target, "elsewhere.key"),                 # opened: a plain file, a fault
                         (None, hub.refusal_words.words("google_file_unreadable"), "plain"))

    def test_the_list_of_a_parts_files_waits_for_no_name_that_became_a_fifo(self):
        """The list of the parts' sealed files (sealed_part_files) reads each file's header, under the hub's lock at a
        move of the key. A name that its lstat saw as a regular file and that a party changed to a FIFO before the
        read is passed over at once. The bug: an open by name after the lstat, which waits for a writer of the FIFO and
        holds the whole hub."""
        links = self.part("person_links", "links.key")
        fifo = os.path.join(links, "code-0123456789abcdef.key")
        os.mkfifo(fifo, 0o600)
        answer = []
        with self.seen_regular(fifo):
            reader = threading.Thread(target=lambda: answer.append(hub.sealed_part_files()), daemon=True)
            reader.start()
            reader.join(5)
        if reader.is_alive():
            with contextlib.suppress(OSError):
                os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            reader.join(5)
            self.fail("the list waited for a writer of a FIFO")
        self.assertEqual(([name for _path, name, _header in answer[0][0]], answer[0][1]), (["links.key"], None))

    def test_a_parts_folder_that_is_a_link_or_no_folder_stops_the_move_of_the_key(self):
        """The move of the key seals the files that the list of the parts' files finds, and the old key then goes.
        A part's folder that is a symbolic link (its data moved, and a link left), or a file at a part's name, gives a
        reason, so that the move keeps the old key; teams-data/ itself too. A name that is not there, and one that
        starts with ".", are no part. The bug: such a folder passed over in silence, so that the key goes while the
        files that it seals still need it, and each of them is lost."""
        word = "the folder of the Teams part person_links is a link or no folder"
        real = self.part("person_links", "links.key")
        elsewhere = os.path.join(self.root, "person-links-moved")
        os.rename(real, elsewhere)
        os.symlink(elsewhere, real)
        self.assertEqual(hub.sealed_part_files()[1], word)
        self.assertEqual(hub.sealed_parts_moved(("vault", NEW)), word)
        self.assertEqual((self.key_of(os.path.join(elsewhere, "links.key")), self.syncs, self.lines), (OLD, [], []))
        os.remove(real)
        with open(real, "w") as f:
            f.write("")                                 # a file at the part's name
        self.assertEqual(hub.sealed_part_files(headers=False)[1], word)
        os.remove(real)
        teams = os.path.join(self.root, hub.TEAMS_DATA)
        with open(os.path.join(teams, ".DS_Store"), "w") as f:
            f.write("")                                 # a name that starts with "." is no part
        self.assertEqual(hub.sealed_part_files(), ([], None))
        shutil.rmtree(teams)
        self.assertEqual(hub.sealed_part_files(), ([], None))       # no folder: no file
        os.symlink(elsewhere, teams)
        self.assertEqual(hub.sealed_part_files(), ([], "the folder of the Teams parts' files is a link or no folder"))

    def test_a_socket_at_the_name_is_the_modes_fault_and_no_write_goes_through_a_link(self):
        """A name that the open refuses and that its lstat shows as no regular file of the hub's user (a socket gives
        ENXIO or EOPNOTSUPP) is google_file_mode, not a read that failed, so that the part takes it as the fault that
        it is. A sealed write refuses to go through a teams-data/ or a part's folder that is a symbolic link
        (teams_data_dir gives the path back for such a name). The bugs: a socket at the name that reads as a passing
        fault, for ever; a write that puts a part's secrets into the folder that a link names."""
        mode = hub.refusal_words.words("google_file_mode")
        at = os.path.join(self.root, "links.key")
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(at)
        self.assertEqual(hub.sealed_read(at, "links.key"), (None, mode, None))
        elsewhere = os.path.join(self.root, "elsewhere", "person_links")
        os.makedirs(elsewhere)
        teams = os.path.join(self.root, hub.TEAMS_DATA)
        os.symlink(os.path.dirname(elsewhere), teams)
        with self.assertRaises(OSError):
            hub.sealed_write(os.path.join(teams, "person_links", "links.key"), "links.key", {"v": 3})
        os.remove(teams)
        os.makedirs(teams)
        os.symlink(elsewhere, os.path.join(teams, "person_links"))
        with self.assertRaises(OSError):
            hub.sealed_write(os.path.join(teams, "person_links", "links.key"), "links.key", {"v": 3})
        self.assertEqual((os.listdir(elsewhere), self.syncs), ([], []))

    def test_a_read_that_failed_is_sorted_by_its_error_and_no_errno_travels(self):
        """Version 24 counts a read that keeps failing, so sealed_read sorts each OSError of the open or of the read: an
        error of the file's own data (EIO, and EUCLEAN and EBADMSG where the system has them) is "damaged"; a refusal
        of access (EACCES, EPERM, as a file of another owner after a restore as root) is google_file_mode; each other
        error is "failed". The bugs: a damaged file that reads as a passing fault for ever; a refused file that the
        part sets aside as damaged; an errno that travels to the part."""
        unreadable, mode = (hub.refusal_words.words(one) for one in ("google_file_unreadable", "google_file_mode"))
        path = os.path.join(self.root, "links.key")
        with open(path, "w") as f:
            json.dump({"links": {}}, f)
        os.chmod(path, 0o600)
        kinds = [(errno.EIO, (None, unreadable, "damaged")), (errno.EACCES, (None, mode, None)),
                 (errno.EPERM, (None, mode, None)), (errno.EMFILE, (None, unreadable, "failed")),
                 (errno.ENOMEM, (None, unreadable, "failed"))]
        kinds += [(getattr(errno, one), (None, unreadable, "damaged")) for one in ("EUCLEAN", "EBADMSG")
                  if hasattr(errno, one)]
        for number, answer in kinds:
            for step in ("open", "fstat"):          # at the open, and at a step on its descriptor
                with patch.object(os, step, side_effect=OSError(number, os.strerror(number))):
                    self.assertEqual(hub.sealed_read(path, "links.key"), answer, (errno.errorcode[number], step))
        self.assertEqual(hub.sealed_read(path, "links.key"), (None, unreadable, "plain"))    # read whole: a plain file


if __name__ == "__main__":
    unittest.main()
