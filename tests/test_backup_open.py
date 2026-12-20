"""The opener of a sealed full backup (hub/backup_open.py): the key as the owner gives it, and the sealed file opened
into a plain one. The shared vectors are skipped in a published clone, which has no app folder. No route, no fleet and
no AI call."""
import argparse
import contextlib
import errno
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

import hub
import leftovers

if "backup_open" not in hub.PARTS:      # until hub/__init__.py lists the part: run it as run_parts does
    _path = os.path.join(os.path.dirname(os.path.abspath(hub.__file__)), "backup_open.py")
    with open(_path, encoding="utf-8") as _file:
        exec(compile(_file.read(), _path, "exec"), vars(hub))

MIB, PIECE = 1024 * 1024, 64 * 1024
FLEET = "0123456789abcdef"
CODE = "0123-4567-89AB-CDEF-GHJK-MNPQ-RS"
PRIVATE, RECIPIENT = hub.recovery_key(CODE)
# the points of small order, also in their forms above the prime and with the highest bit set
SMALL = [bytes.fromhex(text) for text in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000080")]


def vectors(name):
    path = os.path.join(leftovers.ROOT, "app", "vectors", name)
    if not os.path.isfile(path):
        raise unittest.SkipTest("the published repository has no app folder")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def sealed(plain, fleet=FLEET):
    out = io.BytesIO()
    sealer = hub.BackupSealer(out, RECIPIENT, fleet)
    sealer.write(plain)
    sealer.finish()
    return out.getvalue()


def identity_text(private, unused=0):
    """The AGE-SECRET-KEY-1 text of a private key, written here from BIP 173 and not with the hub's reader. No file holds
    a whole one: the check of the public copy refuses it."""
    number, prefix = int.from_bytes(private, "big") << 4 | unused, "age-secret-key-"
    values, check = [number >> 5 * i & 31 for i in range(51, -1, -1)], 1
    for value in [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + values + [0] * 6:
        top, check = check >> 25, (check & 0x1ffffff) << 5 ^ value
        for i, word in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            check ^= word if top >> i & 1 else 0
    values += [(check ^ 1) >> 5 * i & 31 for i in range(5, -1, -1)]
    return (prefix + "1" + "".join(hub.BECH32_SYMBOLS[v] for v in values)).upper()


def pure():
    return patch.object(hub, "x25519_package", lambda: None)


class Trickle(io.BytesIO):
    """A source whose reads give less than they are asked for."""

    def read(self, size=-1):
        return super().read(min(size, 70_001))


class Keys(unittest.TestCase):

    def test_the_package_and_the_pure_ladder_give_the_same_bytes(self):
        """The values of RFC 7748, random ones, points above the prime and points of small order. Bug: a backup opens
        on a server with the package and not on one without it, or a small-order point raises another error there."""
        if hub.x25519_package() is None:
            self.skipTest("this machine has no cryptography package")
        pairs = [("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                  "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                  "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
                 ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                  "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                  "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
                 ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                  "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                  "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")]
        for scalar, point, result in pairs:
            self.assertEqual(hub.x25519_exchange(bytes.fromhex(scalar), bytes.fromhex(point)).hex(), result)
            with pure():
                self.assertEqual(hub.x25519_exchange(bytes.fromhex(scalar), bytes.fromhex(point)).hex(), result)
        points = [os.urandom(32) for _ in range(20)] + [hub.X25519_BASE, b"\xff" * 32, b"\xf0" + b"\xff" * 30 + b"\x7f"]
        for point in points + SMALL:
            scalar = os.urandom(32)
            with self.subTest(point=point.hex()):
                self.assertEqual(hub.x25519_exchange(scalar, point), hub.x25519(scalar, point))
        for point in SMALL:
            self.assertEqual(hub.x25519_exchange(PRIVATE, point), bytes(32))

    def test_a_server_without_the_package_takes_the_pure_ladder(self):
        """Bug: an import that fails stops the restore, or is tried again for each call."""
        tried = []

        def no_package(name, *rest, real=__import__):
            if name.startswith("cryptography"):
                tried.append(name)
                raise ImportError(name)
            return real(name, *rest)

        with patch.object(hub, "_FAST_X25519", []), patch("builtins.__import__", no_package):
            self.assertEqual(hub.recovery_key(CODE), (PRIVATE, RECIPIENT))
            self.assertIsNone(hub.x25519_package())
        self.assertEqual(len(tried), 1)

    def test_a_code_and_its_identity_give_the_key_of_the_shared_vectors(self):
        """Bug: the code that the Mac or the PC shows opens no backup here, or its AGE-SECRET-KEY-1 form does not."""
        found = vectors("recovery-code.json")
        self.assertGreaterEqual(len(found["cases"]), 5)
        for one in found["cases"]:
            identity = identity_text(bytes.fromhex(one["private_hex"]))
            self.assertEqual(hashlib.sha256(identity.encode()).hexdigest(), one["identity_sha256"])
            for text in (one["typed"], one["normalized"], identity, f" {identity}\n"):
                with self.subTest(text=text):
                    private, recipient = hub.recovery_key(text)
                    self.assertEqual((private.hex(), recipient), (one["private_hex"], one["recipient"]))
                    self.assertEqual(hub.age_public(recipient).hex(), one["public_hex"])
        for text in found["refused"]:
            with self.subTest(text=text), self.assertRaises(hub.BackupSealFault) as fault:
                hub.recovery_key(text)
            self.assertEqual(fault.exception.reason, "form")

    def test_the_vectors_are_the_macs_own_codes(self):
        """vault-seal.json is written by the Mac app's code. Bug: the shared file holds the PC to the hub's mistake."""
        mine = vectors("recovery-code.json")["cases"]
        for mac, one in zip(vectors("vault-seal.json")["recovery"]["codes"], mine):
            self.assertEqual((one["typed"], one["normalized"], one["recipient"], one["identity_sha256"]),
                             (mac["grouped"], mac["normalized"], mac["recipient"], mac["identity_sha256"]))

    def test_a_changed_identity_is_refused_and_not_repeated(self):
        """Bug: one wrong letter gives another key, so a typing mistake reads as "another Recovery Code", or the refusal
        prints the key."""
        identity = identity_text(PRIVATE)
        self.assertEqual(hub.recovery_key(identity), (PRIVATE, RECIPIENT))
        padded = identity_text(PRIVATE, unused=1)       # a true checksum over unused bits that no writer sets
        self.assertNotEqual(padded, identity)
        for text in (identity[:30] + "Q" + identity[31:], identity[:-1], identity + "Q", identity.lower(),
                     identity[:20] + identity[20:].lower(), identity.replace("-1", "-2", 1),
                     identity[:30] + "B" + identity[31:], padded, "AGE-SECRET-KEY-", "AGE-SECRET-KEY-PQ-1QQQQ"):
            with self.subTest(text=text), self.assertRaises(hub.BackupSealFault) as fault:
                hub.recovery_key(text)
            self.assertEqual(fault.exception.reason, "form")
            self.assertNotIn(text[16:] or "\0", str(fault.exception))


class KeyInput(unittest.TestCase):

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "recovery.key")

    def file(self, data, mode=0o600):
        with open(self.path, "wb") as f:
            f.write(data)
        os.chmod(self.path, mode)
        return self.path

    def refused(self, call, *hidden, says=""):
        with self.assertRaises(hub.BackupSealFault) as fault:
            call()
        self.assertEqual(fault.exception.reason, "form")
        self.assertIn(says, str(fault.exception))
        for text in hidden:
            self.assertNotIn(text, str(fault.exception))
        self.assertIsNone(fault.exception.__cause__)
        self.assertTrue(fault.exception.__suppress_context__ or fault.exception.__context__ is None)

    def test_a_key_file_gives_the_key_with_its_comments(self):
        for data in (CODE.encode(), CODE.lower().encode() + b"\r\n", b"\xef\xbb\xbf" + CODE.encode() + b"\n",
                     b"# created: today\n\n  " + CODE.encode() + b"  \n# end\n"):
            with self.subTest(data=data):
                self.assertEqual(hub.read_recovery_key(self.file(data)), (PRIVATE, RECIPIENT))

    def test_a_key_file_that_others_can_read_is_refused(self):
        """Also one that only its group reads, and one of another mode than the 600 that the message asks for."""
        for mode in (0o644, 0o640, 0o604, 0o660, 0o601, 0o700, 0o400, 0o4600):
            path = self.file(CODE.encode(), mode)
            if stat.S_IMODE(os.stat(path).st_mode) != mode:
                continue
            with self.subTest(mode=oct(mode)):
                self.refused(lambda: hub.read_recovery_key(path), CODE)
            os.remove(path)
        path = self.file(CODE.encode())
        with patch.object(os, "geteuid", lambda: os.getuid() + 1):
            self.refused(lambda: hub.read_recovery_key(path), CODE)

    def test_no_file_a_folder_and_a_pipe_are_refused_without_their_path(self):
        """Bug: a code typed in place of the path is printed, or a pipe holds the command for ever."""
        self.refused(lambda: hub.read_recovery_key(CODE), CODE)
        self.refused(lambda: hub.read_recovery_key(CODE + "\0"), CODE)
        self.refused(lambda: hub.read_recovery_key(os.path.dirname(self.path)), self.path, says="is not a file")
        os.mkfifo(self.path, 0o600)
        self.refused(lambda: hub.read_recovery_key(self.path), self.path, says="is not a file")

    def test_input_that_is_not_one_key_is_refused(self):
        for data in (b"", b"\n# only a comment\n", CODE.encode() + b"\n" + CODE.encode(), b"\xff" + CODE.encode(),
                     CODE.encode() + b"\n" * hub.RECOVERY_INPUT, b"#" * hub.RECOVERY_INPUT + b"\n" + CODE.encode()):
            with self.subTest(data=data[:40]):
                self.refused(lambda: hub.read_recovery_key(self.file(data)), CODE)
                self.refused(lambda: hub.read_recovery_key(stdin=io.TextIOWrapper(io.BytesIO(data))), CODE)

    def test_stdin_gives_the_key_and_a_terminal_does_not_show_it(self):
        stdin = io.TextIOWrapper(Trickle(CODE.encode() + b"\n"))
        self.assertEqual(hub.read_recovery_key(stdin=stdin), (PRIVATE, RECIPIENT))
        terminal = io.TextIOWrapper(io.BytesIO(b"not read"))
        with patch.object(terminal, "isatty", lambda: True, create=True), \
                patch.object(hub.getpass, "getpass", lambda prompt: CODE):
            self.assertEqual(hub.read_recovery_key(stdin=terminal), (PRIVATE, RECIPIENT))
        with patch.object(terminal, "isatty", lambda: True, create=True), \
                patch.object(hub.getpass, "getpass", lambda prompt: CODE + "\udcff"):
            self.refused(lambda: hub.read_recovery_key(stdin=terminal), CODE)

    def test_the_command_line_takes_no_key(self):
        """KeySafeParser forces allow_abbrev=False and allow-lists argparse errors so no typo, type= converter,
        store_true value, @file error, or subparser error echoes a Recovery Code on stderr."""
        with self.assertRaises(TypeError):
            hub.key_file_option(argparse.ArgumentParser())
        for bad in (False, 0, None):
            with self.subTest(exit_on_error=bad), self.assertRaises(TypeError):
                hub.KeySafeParser(exit_on_error=bad)
            with self.subTest(positional_exit_on_error=bad), self.assertRaises(TypeError):
                hub.KeySafeParser(None, None, None, None, [], argparse.HelpFormatter, "-", None, None, "error",
                                  True, True, bad)
        mutated = hub.KeySafeParser()
        mutated.exit_on_error = False
        with self.assertRaises(TypeError):
            hub.key_file_option(mutated)

        def bad_type(value):
            raise argparse.ArgumentTypeError(f"bad {value}")

        parser = hub.KeySafeParser(allow_abbrev=True, fromfile_prefix_chars="@")
        hub.key_file_option(parser)
        self.assertFalse(parser.allow_abbrev)
        self.assertEqual(parser.parse_args(["--key-file", "a"]).key_file, "a")
        self.assertIsNone(parser.parse_args([]).key_file)
        self.assertNotIn("--key ", parser.format_help())
        parser.add_argument("--count", type=int)
        parser.add_argument("--custom", type=bad_type)
        parser.add_argument("--flag", action="store_true")
        parser.add_argument("--mode", choices=("a", "b"))

        def assert_refused(target, line, *, must_say=""):
            said = io.StringIO()
            with self.subTest(line=line), contextlib.redirect_stderr(said), self.assertRaises(SystemExit):
                target.parse_args(line)
            out = said.getvalue()
            self.assertNotIn(CODE, out)
            self.assertNotIn(CODE[:9], out)
            if must_say:
                self.assertIn(must_say, out)

        assert_refused(parser, ["--key", CODE], must_say=hub.NO_KEY_MESSAGE)
        assert_refused(parser, ["--key=" + CODE], must_say=hub.NO_KEY_MESSAGE)
        assert_refused(parser, ["--key"], must_say=hub.NO_KEY_MESSAGE)
        assert_refused(parser, ["--key-file"], must_say="argument --key-file: expected one argument")
        assert_refused(parser, ["--custom", CODE], must_say="argument --custom: value not accepted (not shown)")
        assert_refused(parser, ["--flag=" + CODE], must_say="argument --flag: value not accepted (not shown)")
        for line in (["--ke", CODE], ["--ke=" + CODE], ["--key-f", CODE], ["--key-f=" + CODE], ["--key-f", "a"],
                     ["--unknown=" + CODE], [CODE], ["--count=" + CODE], ["--count", CODE], ["--mode=" + CODE],
                     ["@" + CODE]):
            assert_refused(parser, line)

        # Subparsers inherit KeySafeParser in both directions (option on parent, or option on subparser).
        parent_opt = hub.KeySafeParser()
        hub.key_file_option(parent_opt)
        sub_a = parent_opt.add_subparsers(dest="cmd", required=True)
        child_a = sub_a.add_parser("open")
        self.assertIsInstance(child_a, hub.KeySafeParser)
        self.assertFalse(child_a.allow_abbrev)
        self.assertEqual(parent_opt.parse_args(["--key-file", "a", "open"]).key_file, "a")
        for line in (["--ke=" + CODE, "open"], ["open", "--ke=" + CODE], ["--key", CODE, "open"]):
            assert_refused(parent_opt, line)

        child_opt = hub.KeySafeParser()
        sub_b = child_opt.add_subparsers(dest="cmd", required=True)
        child_b = sub_b.add_parser("open")
        self.assertIsInstance(child_b, hub.KeySafeParser)
        hub.key_file_option(child_b)
        self.assertEqual(child_opt.parse_args(["open", "--key-file", "a"]).key_file, "a")
        assert_refused(child_opt, ["open", "--key", CODE], must_say=hub.NO_KEY_MESSAGE)
        for line in (["--ke=" + CODE, "open"], ["open", "--ke=" + CODE], ["open", "--key-f", CODE]):
            assert_refused(child_opt, line)


class Opening(unittest.TestCase):

    def setUp(self):
        """Pieces of 64 KiB: without the package the cipher takes most of a second for each piece of 1 MiB."""
        small = patch.object(hub, "BACKUP_SEAL_PIECE", PIECE)
        small.start()
        self.addCleanup(small.stop)

    def test_a_backup_opens_with_what_the_person_must_see(self):
        for size in (0, 1, PIECE, PIECE + 1, 2 * PIECE + 5):
            plain = os.urandom(size)
            data, out = sealed(plain), io.BytesIO()
            with self.subTest(size=size):
                found = hub.open_backup(Trickle(data), out, PRIVATE, FLEET)
                self.assertEqual(out.getvalue(), plain)
                self.assertEqual(found, {"fleet_id": FLEET, "backup_id": data[9:25].hex(), "plain_bytes": size,
                                         "sealed_bytes": len(data), "sealed_sha256": hashlib.sha256(data).hexdigest()})

    def test_a_backup_of_the_true_piece_size_opens(self):
        plain, out = os.urandom(MIB + 1), io.BytesIO()
        with patch.object(hub, "BACKUP_SEAL_PIECE", MIB):
            hub.open_backup(io.BytesIO(sealed(plain)), out, PRIVATE, FLEET)
        self.assertEqual(out.getvalue(), plain)

    def test_it_opens_the_same_without_the_package(self):
        data, out = sealed(b"plain"), io.BytesIO()
        with pure():
            hub.open_backup(io.BytesIO(data), out, PRIVATE, FLEET)
        self.assertEqual(out.getvalue(), b"plain")

    def test_another_fleet_is_refused_and_a_new_server_is_told_the_fleet(self):
        """Bug: a backup of one fleet goes over the records of another. A changed fleet_id is a damaged file, so the
        reason "fleet" is said only of a header that its writer sealed."""
        data, out = sealed(b"plain", fleet="f" * 16), io.BytesIO()
        with self.assertRaises(hub.BackupSealFault) as fault:
            hub.open_backup(io.BytesIO(data), out, PRIVATE, FLEET)
        self.assertEqual((fault.exception.reason, out.getvalue()), ("fleet", b""))
        self.assertEqual(hub.open_backup(io.BytesIO(data), out, PRIVATE, None)["fleet_id"], "f" * 16)
        changed = data[:25] + FLEET.encode() + data[41:]
        with self.assertRaises(hub.BackupSealFault) as fault:
            hub.open_backup(io.BytesIO(changed), io.BytesIO(), PRIVATE, FLEET)
        self.assertEqual(fault.exception.reason, "damaged")

    def test_a_small_order_point_is_refused_with_and_without_the_package(self):
        """Anybody can seal a content key to the zero secret. Bug: such a file opens with the owner's code."""
        data = sealed(b"plain")
        public = hub.age_public(RECIPIENT)
        for point in SMALL:
            bound = data[:73] + point
            wrap = hub.hkdf_sha256(bytes(32), point + public, hub.BACKUP_SEAL_KEY_INFO)
            forged = bound + hub.atrest.seal(wrap, b"k" * 32, bound) + data[165:]
            for way in (contextlib.nullcontext, pure):
                with self.subTest(point=point.hex(), way=way.__name__), way(), \
                        self.assertRaises(hub.BackupSealFault) as fault:
                    hub.open_backup(io.BytesIO(forged), io.BytesIO(), PRIVATE, FLEET)
                self.assertIn("key exchange", str(fault.exception))

    def test_nothing_of_a_backup_that_does_not_end_well_is_left(self):
        """The first pieces of a cut file are true plain bytes. Bug: the restore takes them for the backup."""
        step = PIECE + hub.BACKUP_SEAL_EXTRA
        data = sealed(b"p" * (2 * PIECE + 5))
        for name, bad in (("cut between pieces", data[:165 + step]), ("cut in a piece", data[:165 + step + 99]),
                          ("the last piece changed", data[:-1] + bytes([data[-1] ^ 1])), ("a byte more", data + b"x")):
            with self.subTest(bad=name), tempfile.TemporaryFile() as out:
                wrote = []
                real = out.write

                class Spy:
                    def __getattr__(self, name):
                        return getattr(out, name)

                    def write(self, piece):
                        wrote.append(len(piece))
                        return real(piece)

                with self.assertRaises(hub.BackupSealFault) as fault:
                    hub.open_backup(io.BytesIO(bad), Spy(), PRIVATE, FLEET)
                self.assertEqual(fault.exception.reason, "damaged")
                if name != "cut between pieces":        # its one piece is read as the last, so none opens
                    self.assertTrue(wrote)
                self.assertEqual(os.fstat(out.fileno()).st_size, 0)

    def test_a_stop_or_a_failed_read_leaves_nothing(self):
        data = sealed(b"p" * (2 * PIECE + 5))
        for fault in (KeyboardInterrupt, OSError):
            class Breaks(io.BytesIO):
                def read(self, size=-1):
                    if self.tell() >= len(data):        # the first piece is written by then
                        raise fault()
                    return super().read(size)

            out = io.BytesIO()
            with self.subTest(fault=fault.__name__), patch.object(hub, "empty_again", wraps=hub.empty_again) as clean, \
                    self.assertRaises(fault):
                clean.side_effect = lambda file: self.assertEqual(len(file.getvalue()), PIECE) or unittest.mock.DEFAULT
                hub.open_backup(Breaks(data), out, PRIVATE, FLEET)
            self.assertEqual(out.getvalue(), b"")

    def test_a_full_disk_is_a_fault_and_leaves_no_plain_byte(self):
        """A disk that fills at any byte, also one that says so only at the flush. Bug: an answer for a file that is
        not whole, or private lines that stay on the full disk and in the file's buffer."""
        class Disk(io.FileIO):
            room = 0

            def write(self, data):
                free = self.room - os.fstat(self.fileno()).st_size
                if free <= 0:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return super().write(bytes(data)[:free])

        plain = b"p" * (PIECE + 3000)
        data = sealed(plain)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "plain")
            for buffered in (True, False):
                for room in (1, 10_000, PIECE, PIECE + 1, len(plain) - 1):
                    with self.subTest(room=room, buffered=buffered):
                        raw = Disk(path, "w+")
                        raw.room = room
                        out = io.BufferedRandom(raw) if buffered else raw
                        with self.assertRaises(OSError):
                            hub.open_backup(io.BytesIO(data), out, PRIVATE, FLEET)
                        out.close()
                        self.assertEqual(os.path.getsize(path), 0)

    def test_a_file_with_bytes_in_it_is_not_touched(self):
        """Bug: a wrong path is emptied by the clean-up, or plain bytes follow older ones."""
        out = io.BytesIO(b"records")
        with self.assertRaises(ValueError):
            hub.open_backup(io.BytesIO(sealed(b"plain")), out, PRIVATE, FLEET)
        self.assertEqual(out.getvalue(), b"records")


class Vectors(unittest.TestCase):

    def test_each_refused_file_of_the_shared_vectors_leaves_nothing(self):
        """Those that are built from the small file and opened with a code; test_backup_seal holds the others."""
        found = vectors("backup-seal.json")
        small = next(case for case in found["cases"] if case["name"] == "small")
        whole, tried = bytes.fromhex(small["file_hex"]), 0
        out = io.BytesIO()
        hub.open_backup(io.BytesIO(whole), out, hub.recovery_key(found["recovery"]["code"])[0], found["fleet_id"])
        self.assertEqual(hashlib.sha256(out.getvalue()).hexdigest(), small["plain_sha256"])
        for one in found["refused"]:
            if one["case"] != "small" or "code" not in one["open_with"].split()[-1:]:
                continue
            tried += 1
            data = b"".join(bytes.fromhex(p) if isinstance(p, str) else whole[p[0]:p[1]] for p in one["parts"])
            code = found["recovery"]["other_code" if one["open_with"] == "other code" else "code"]
            for way in (contextlib.nullcontext, pure):
                out = io.BytesIO()
                with self.subTest(refused=one["name"], way=way.__name__), way(), \
                        self.assertRaises(hub.BackupSealFault) as fault:
                    hub.open_backup(io.BytesIO(data), out, hub.recovery_key(code)[0], found["fleet_id"])
                self.assertEqual((fault.exception.reason, out.getvalue()), (one["reason"], b""))
        self.assertGreaterEqual(tried, 15)


if __name__ == "__main__":
    unittest.main()
