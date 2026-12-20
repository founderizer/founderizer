"""The format of a sealed full backup (hub/backup_seal.py): a file that only the owner's Recovery Code opens. The
shared vectors (app/vectors/backup-seal.json) hold each reader to the same bytes; a published clone has no app folder, so
the tests that read them are skipped there. No route, no fleet and no AI call."""
import hashlib
import io
import json
import os
import struct
import unittest
from unittest.mock import patch

import atrest
import hub
import leftovers

MIB = 1024 * 1024
FLEET = "0123456789abcdef"
CODE = "0123-4567-89AB-CDEF-GHJK-MNPQ-RS"
PRIVATE = hub.recovery_private(CODE)
RECIPIENT = hub.age_recipient(hub.x25519_public(PRIVATE))


def vectors(name):
    path = os.path.join(leftovers.ROOT, "app", "vectors", name)
    if not os.path.isfile(path):
        raise unittest.SkipTest("the published repository has no app folder")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def sealed(plain, step=None, **more):
    """(the sealed file, its BackupSealer), the plain bytes written `step` at a time."""
    out = io.BytesIO()
    sealer = hub.BackupSealer(out, RECIPIENT, FLEET, **more)
    for start in range(0, len(plain), step or len(plain) or 1):
        sealer.write(plain[start:start + (step or len(plain))])
    sealer.finish()
    return out.getvalue(), sealer


def opened(data, private=PRIVATE, key=None, source=io.BytesIO):
    source = source(data)
    head = hub.backup_seal_head(source)
    return b"".join(hub.backup_seal_pieces(source, head, key or hub.backup_seal_key(head, private)))


class Trickle(io.BytesIO):
    """A source whose reads give less than they are asked for, as a socket's do."""

    def read(self, size=-1):
        return super().read(min(size, 70_001))


class Primitives(unittest.TestCase):

    def test_x25519_gives_the_values_of_rfc_7748(self):
        """Bug: a wrong step of the ladder, or a scalar that is not clamped, seals a backup that no app opens."""
        for scalar, point, result in (
                ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                 "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                 "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
                ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                 "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",     # its highest bit is set
                 "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")):
            self.assertEqual(hub.x25519(bytes.fromhex(scalar), bytes.fromhex(point)).hex(), result)
        alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        self.assertEqual(hub.x25519_public(alice).hex(),
                         "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(hub.x25519(alice, hub.x25519_public(bob)).hex(), shared)
        self.assertEqual(hub.x25519(bob, hub.x25519_public(alice)).hex(), shared)

    def test_hkdf_gives_the_values_of_rfc_5869(self):
        """Test cases 1 and 3 of its appendix A. Bug: another key than the apps' for the same secret."""
        self.assertEqual(
            hub.hkdf_sha256(b"\x0b" * 22, bytes(range(13)), bytes(range(0xf0, 0xfa)), 42).hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        self.assertEqual(
            hub.hkdf_sha256(b"\x0b" * 22, b"", b"", 42).hex(),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

    def test_a_recovery_code_gives_the_key_that_the_mac_app_gives(self):
        """vault-seal.json is written by the Mac app's own code. Bug: the hub reads a code in another way than the app
        that showed it, so the owner's true code opens no backup."""
        found = vectors("vault-seal.json")["recovery"]
        for code in found["codes"]:
            for text in (code["grouped"], code["normalized"], code["grouped"].lower()):
                public = hub.x25519_public(hub.recovery_private(text))
                self.assertEqual(hub.age_recipient(public), code["recipient"])
                self.assertEqual(hub.age_public(code["recipient"]), public)
        for typed in found["typed"]:
            with self.subTest(text=typed["text"]):
                if typed["normalized"] is None:
                    with self.assertRaises(hub.BackupSealFault) as fault:
                        hub.recovery_private(typed["text"])
                    self.assertEqual(fault.exception.reason, "form")
                    self.assertNotIn(typed["text"], str(fault.exception))
                else:
                    self.assertEqual(hub.recovery_private(typed["text"]), hub.recovery_private(typed["normalized"]))

    def test_a_recipient_with_a_wrong_letter_seals_nothing(self):
        """Bug: a mistyped or cut recipient is taken, and the backup is sealed to a key that nobody has."""
        wrong = RECIPIENT[:20] + ("q" if RECIPIENT[20] != "q" else "p") + RECIPIENT[21:]
        # the checksum holds and the last 4 bits, which no key uses, are not zero
        values = [hub.BECH32_SYMBOLS.index(c) for c in RECIPIENT[4:56]]
        values[51] |= 1
        check = hub.bech32_sum(values + [0] * 6) ^ 1
        padded = "age1" + "".join(hub.BECH32_SYMBOLS[v] for v in values + [check >> 5 * i & 31 for i in range(5, -1, -1)])
        for text in (wrong, padded, RECIPIENT.upper(), RECIPIENT[:-1], RECIPIENT + "\n", " " + RECIPIENT, "", None, 7):
            with self.subTest(text=text):
                out = io.BytesIO()
                with self.assertRaises(hub.BackupSealFault):
                    hub.BackupSealer(out, text, FLEET)
                self.assertEqual(out.getvalue(), b"")


class Format(unittest.TestCase):

    def test_a_backup_opens_as_its_own_bytes_at_each_size(self):
        """Also with writes of any size and reads that give less than asked. Bug: a full last piece is written as one
        with more to come, a piece is lost between two writes, or a short read is taken for the end."""
        for size in (0, 1, 1000, MIB - 1, MIB, MIB + 1):
            plain = os.urandom(size)
            with self.subTest(size=size):
                data, sealer = sealed(plain, step=300_007)
                self.assertEqual(opened(data, source=Trickle), plain)
                self.assertEqual((sealer.size, sealer.sha256), (len(data), hashlib.sha256(data).hexdigest()))
                self.assertEqual(hub.backup_seal_size(size), len(data))

    def test_each_backup_has_its_own_key_and_nothing_in_the_file_is_plain(self):
        """Bug: a value that repeats from one backup to the next, or a plain content key in the header."""
        plain = b"a private line " * 10
        one, _ = sealed(plain)
        two, _ = sealed(plain)
        heads = [hub.backup_seal_head(io.BytesIO(data)) for data in (one, two)]
        for name in ("backup_id", "ephemeral", "sealed_key"):
            self.assertNotEqual(heads[0][name], heads[1][name])
        keys = [hub.backup_seal_key(head, PRIVATE) for head in heads]
        self.assertNotEqual(*keys)
        self.assertNotIn(keys[0], one)
        self.assertNotIn(b"private line", one)

    def test_a_finished_sealer_holds_no_key_and_takes_nothing_more(self):
        """Bug: the hub keeps the key of a backup that it made, or writes after the last piece."""
        _, sealer = sealed(b"plain")
        self.assertIsNone(sealer.key)
        size = sealer.size
        for call in (lambda: sealer.write(b"more"), sealer.finish):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(sealer.size, size)

    def test_a_piece_of_a_wrong_length_is_refused_also_with_its_true_key(self):
        """Such a file can only come from a writer with the key, and one content has one form. Bug: an empty last
        piece after a full one is taken, or a short piece with more behind it."""
        data, _ = sealed(b"")
        head = hub.backup_seal_head(io.BytesIO(data))
        key, top = hub.backup_seal_key(head, PRIVATE), data[:hub.BACKUP_SEAL_HEAD]

        def piece(plain, index, last):
            return atrest.seal(key, plain, hub.backup_seal_aad(FLEET, head["backup_id"], index, last))

        self.assertEqual(opened(top + piece(b"x" * MIB, 0, False) + piece(b"y", 1, True)), b"x" * MIB + b"y")
        for pieces in (piece(b"x" * MIB, 0, False) + piece(b"", 1, True), piece(b"x", 0, False) + piece(b"y", 1, True),
                       piece(b"x" * (MIB + 1), 0, True)):
            with self.assertRaises(hub.BackupSealFault) as fault:
                opened(top + pieces)
            self.assertEqual(fault.exception.reason, "damaged")

    def test_a_fleet_id_or_a_content_key_of_another_form_is_refused(self):
        for fleet in ("", "0123456789ABCDEF", FLEET + "\n", FLEET + "0", None):
            with self.subTest(fleet=fleet), self.assertRaises(hub.BackupSealFault):
                hub.BackupSealer(io.BytesIO(), RECIPIENT, fleet)
        data, _ = sealed(b"plain")
        for key in (b"short", "a" * 32):
            with self.subTest(key=key), self.assertRaises(hub.BackupSealFault) as fault:
                opened(data, key=key)
            self.assertEqual(fault.exception.reason, "form")

    def test_the_pure_python_cipher_and_the_package_make_the_same_file(self):
        """Bug: a hub without the `cryptography` package makes backups that a hub with it does not open."""
        if atrest._fast() is None:
            self.skipTest("this machine has no cryptography package, so each test runs the pure one")

        def fixed():
            count = iter(range(1, 100))
            return lambda size: bytes([next(count)]) * size

        plain = bytes(range(256)) * 40
        fast, _ = sealed(plain, random=fixed())
        with patch.object(atrest, "_fast", lambda: None):
            pure, _ = sealed(plain, random=fixed())
            self.assertEqual(opened(fast), plain)
        self.assertEqual(pure, fast)


class Vectors(unittest.TestCase):

    def setUp(self):
        self.all = vectors("backup-seal.json")
        self.cases = {case["name"]: case for case in self.all["cases"]}

    def build(self, case):
        """The whole file of a case, written from the vectors' own words with the cipher alone, and not with the hub's
        sealer: what the Mac's and the PC's tests do."""
        form, fleet = self.all["format"], self.all["fleet_id"].encode()
        backup, key = bytes.fromhex(case["backup_id_hex"]), bytes.fromhex(case["content_key_hex"])
        public, ephemeral = bytes.fromhex(self.all["recovery"]["public_hex"]), bytes.fromhex(case["ephemeral_public_hex"])
        head = b"FZBACKUP\x01" + backup + fleet + hashlib.sha256(public).digest() + ephemeral
        secret = hub.x25519(bytes.fromhex(case["ephemeral_private_hex"]), public)
        wrap = hub.hkdf_sha256(secret, ephemeral + public, form["key_wrap"]["info"].encode())
        data = head + atrest.seal(wrap, key, head, bytes.fromhex(case["key_nonce_hex"]))
        self.assertEqual(data.hex(), case["header_hex"])
        plain = bytes(i % 251 for i in range(case["plain_bytes"]))
        self.assertEqual(hashlib.sha256(plain).hexdigest(), case["plain_sha256"])
        for index, nonce in enumerate(case["nonces_hex"]):
            last = index == len(case["nonces_hex"]) - 1
            aad = bytes.fromhex(form["piece"]["label_hex"]) + fleet + backup + struct.pack(">QB", index, last)
            piece = plain[index * MIB:] if last else plain[index * MIB:(index + 1) * MIB]
            data += atrest.seal(key, piece, aad, bytes.fromhex(nonce))
        return data, plain

    def test_each_file_is_built_from_the_vectors_words_and_opens_with_the_code(self):
        """Bug: the hub's format moves away from what the apps were held to."""
        private = hub.recovery_private(self.all["recovery"]["code"])
        self.assertEqual(sorted(self.cases), ["empty", "one full piece", "small", "three pieces"])
        for name, case in self.cases.items():
            with self.subTest(case=name):
                data, plain = self.build(case)
                self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (case["file_bytes"], case["file_sha256"]))
                self.assertEqual(case.get("file_hex", data.hex()), data.hex())
                self.assertEqual(opened(data, private), plain)

    def test_each_changed_file_and_each_wrong_key_is_refused_with_its_reason(self):
        """A wrong Recovery Code, a changed byte, and pieces that are moved, left out, added or cut. Bug: any of them
        restores, the app says "another code" for a damaged file, or it takes a content key from a header that was
        changed or that anybody could write (the zero secret): the app reads no piece, so its own step must refuse."""
        recovery = self.all["recovery"]
        built = {}
        self.assertGreaterEqual(len(self.all["refused"]), 25)
        for one in self.all["refused"]:
            with self.subTest(refused=one["name"]):
                case = self.cases[one["case"]]
                if one["case"] not in built:
                    built[one["case"]] = self.build(case)[0]
                whole = built[one["case"]]
                data = b"".join(bytes.fromhex(p) if isinstance(p, str) else whole[p[0]:p[1]] for p in one["parts"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), one["file_sha256"])
                code = recovery["other_code" if one["open_with"] == "other code" else "code"]
                key = {"content key": case["content_key_hex"],
                       "other content key": self.all["other_content_key_hex"]}.get(one["open_with"])
                source, step = io.BytesIO(data), "header"
                with self.assertRaises(hub.BackupSealFault) as fault:
                    head = hub.backup_seal_head(source)
                    step = "key"
                    key = bytes.fromhex(key) if key else hub.backup_seal_key(head, hub.recovery_private(code))
                    step = "pieces"
                    list(hub.backup_seal_pieces(source, head, key))
                self.assertEqual((step, fault.exception.reason), (one["refused_at"], one["reason"]))


if __name__ == "__main__":
    unittest.main()
