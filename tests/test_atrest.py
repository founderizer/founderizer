"""The cipher that seals the hub's credentials at rest (atrest.py): AEAD_CHACHA20_POLY1305 of RFC 8439, and the hub's
sealing of mcp.json, github-app.pem, chat-apps/*.json and bridge.key (R03).

The vectors below are the RFC's own (sections 2.3.2, 2.4.2, 2.5.2, 2.6.2, 2.8.2 and appendix A.5), taken from its text
by a program and not typed, so a wrong byte here is a wrong byte there. TwoWays forces each way that needs no package,
atrest's own code and OpenSSL's libcrypto, by itself. Where the `cryptography` package is installed, it must give the
same bytes for many lengths too."""
import ast
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import ctypes
import functools
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from unittest.mock import patch
import uuid

import atrest
import channels
import hub
from leftovers import scratch_home
import test_backup_seal
from test_ui_api import OwnerAPI, ready_records

# RFC 8439, the hex of each dump, in its order
BLOCK_OUT = ("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2"
             "b5129cd1de164eb9cbd083e8a2503c4e")
SUNSCREEN = ("4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20496620492063"
             "6f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
             "637265656e20776f756c642062652069742e")
SUNSCREEN_CIPHER = ("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357"
                    "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                    "5af90bbf74a35be6b40b8eedf2785e42874d")
POLY_KEY = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
POLY_MESSAGE = "43727970746f6772617068696320466f72756d2052657365617263682047726f7570"
POLY_TAG = "a8061dc1305136c6c22b8baf0c0127a9"
KEYGEN_OUT = "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646"
AEAD_PLAIN = ("4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20496620492063"
              "6f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
              "637265656e20776f756c642062652069742e")
AEAD_AAD = "50515253c0c1c2c3c4c5c6c7"
AEAD_CIPHER = ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"
               "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
               "3ff4def08e4b7a9de576d26586cec64b6116")
AEAD_TAG = "1ae10b594f09e26a7e902ecbd0600691"
A5_KEY = "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0"
A5_CIPHER = ("64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0"
             "bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
             "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e9"
             "9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
             "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130"
             "305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b")
A5_NONCE = "000000000102030405060708"
A5_AAD = "f33388860000000000004e91"
A5_TAG = "eead9d67890cbb22392336fea1851f38"
A5_PLAIN = ("496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f72206120"
            "6d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
            "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e"
            "20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d4472616674732061732072"
            "65666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e20617320"
            "2fe2809c776f726b20696e2070726f67726573732e2fe2809d")
RFC_KEY = bytes(range(32))                                   # 00:01:...:1f, of sections 2.3.2 and 2.4.2
AEAD_KEY = bytes(range(0x80, 0xA0))                          # 80:81:...:9f, of sections 2.6.2 and 2.8.2
AEAD_NONCE = bytes.fromhex("07000000") + bytes.fromhex("4041424344454647")     # the fixed part and the IV of 2.8.2
MIB = 1024 * 1024
LINUX = sys.platform.startswith("linux")
# For a text of n bytes (i % 251), with RFC_KEY, the nonce 0 to 11 and the n % 50 associated bytes 0, 1, 2...: the
# SHA-256 of the nonce, the ciphertext and the tag. The code that atrest.py had before 26 December 2026, block after
# block, gave them, and the `cryptography` package gave the same: neither of the two ways that they hold made them.
EDGES = {
    0: "47722f203e5dc27d9dc4598d04355729e891e1799ff41c2a35edcb8a2fde9354",
    1: "51ac89d375c455bf1524cdcbabc59d0884b668ca965f16a26d4d6b68737b5705",
    15: "02af0fba692496866c232e305586ffa02a05d4a1563b85f1008cdf939210f273",
    16: "4c2dead2a3693250c82c702ab1edce027f674fe5c6cdd941ceb700ebb8846eb6",
    17: "d882ba2675326771a8449deefa67f603e2428e64f303bb54f5a66802c799bfeb",
    63: "9030ed67aecf112b926ccc9fd47d86b4f5e395f577f15939b22a8ec567cfc366",
    64: "7c11361f880dd498bcccfba87536219eeab77a8d5fbebd1681e84053878f1502",
    65: "21a45a6483e7227218386befc46f14c34f51f1d7118fd4354f544562eb9b2737",
    65535: "303e36aef79a5b8d67272e03d635eb37982a46df732c3298dee93f63dc928cba",
    65536: "eabca409a13b31a5db1457b441c7e39b4366b3aa618168ad54d52810aa987f0e",
    65537: "7d04bee25aea92ba96339d862271e7f8827a2ac1549b9a02433568af8aaec4d5",
    MIB - 1: "7bf73c10569e8a31b22a5549faab10953affd1e6210fc80ee82095b00accce16",
    MIB: "b6c58be6d1ca7ecb9265f0fa0d3db4e29499c0121269ec468f9b847c283d2606",
    MIB + 1: "2649957285c76356f603dabd83e840de26c03858377bc8e6568665ca33a25d9b",
}

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError:          # a machine without the package runs the RFC's vectors only
    ChaCha20Poly1305 = None


class RFC8439(unittest.TestCase):

    def test_the_block_function(self):                                      # 2.3.2
        words = atrest._words(RFC_KEY, bytes.fromhex("000000090000004a00000000"))
        self.assertEqual(bytes(atrest._stream(words[0], 1, words[1], 1)).hex(), BLOCK_OUT)

    def test_blocks_made_together_are_the_blocks_made_alone(self):
        """atrest makes many blocks at once, in one long integer. Bug: a carry or a rotated bit of one block reaches the
        next one, or the number of a block is wrong after the first, at the end of a batch or where it starts again."""
        key, nonce = atrest._words(os.urandom(32), os.urandom(12))
        for first in (0, 1, 1024, 0xFFFFFFFD):
            for many in (1, 2, 3, 8, 33):
                with self.subTest(first=first, many=many):
                    alone = [bytes(atrest._stream(key, first + i & 0xFFFFFFFF, nonce, 1)) for i in range(many)]
                    self.assertEqual(bytes(atrest._stream(key, first, nonce, many)), b"".join(alone))
        carries = ((0xFFFFFFFF,) * 8, (0xFFFFFFFF,) * 3)            # each first addition carries
        self.assertEqual(bytes(atrest._stream(carries[0], 5, carries[1], 2))[64:],
                         bytes(atrest._stream(carries[0], 6, carries[1], 1)))

    def test_a_long_text_is_made_in_batches(self):
        """Bug: one block for each call again, so a hub with no library seals a backup of 1 GiB in twenty minutes and
        not in two; or one batch as long as the text, which takes many times its room."""
        with patch.object(atrest, "_stream", wraps=atrest._stream) as made:
            atrest.chacha20(RFC_KEY, 1, bytes(12), bytes(MIB + 1))
        full = MIB // (64 * atrest._BATCH)
        self.assertEqual([call.args[3] for call in made.call_args_list], [atrest._BATCH] * full + [1])
        self.assertLessEqual(64 * atrest._BATCH, MIB)

    def test_the_cipher(self):                                              # 2.4.2
        nonce = bytes.fromhex("000000000000004a00000000")
        self.assertEqual(atrest.chacha20(RFC_KEY, 1, nonce, bytes.fromhex(SUNSCREEN)).hex(), SUNSCREEN_CIPHER)
        self.assertEqual(atrest.chacha20(RFC_KEY, 1, nonce, bytes.fromhex(SUNSCREEN_CIPHER)).hex(), SUNSCREEN)

    def test_poly1305(self):                                                # 2.5.2
        self.assertEqual(atrest.poly1305(bytes.fromhex(POLY_KEY), bytes.fromhex(POLY_MESSAGE)).hex(), POLY_TAG)

    def test_the_aead(self):                                                # 2.8.2
        sealed = atrest.encrypt(AEAD_KEY, bytes.fromhex(AEAD_PLAIN), bytes.fromhex(AEAD_AAD), nonce=AEAD_NONCE)
        self.assertEqual(sealed.hex(), AEAD_NONCE.hex() + AEAD_CIPHER + AEAD_TAG)
        self.assertEqual(atrest.decrypt(AEAD_KEY, sealed, bytes.fromhex(AEAD_AAD)).hex(), AEAD_PLAIN)

    def test_the_decryption_of_appendix_a5(self):                           # A.5
        sealed = bytes.fromhex(A5_NONCE + A5_CIPHER + A5_TAG)
        self.assertEqual(atrest.decrypt(bytes.fromhex(A5_KEY), sealed, bytes.fromhex(A5_AAD)).hex(), A5_PLAIN)


class Sealing(unittest.TestCase):
    def test_a_changed_byte_another_key_or_other_associated_bytes_do_not_open(self):
        key, aad = atrest.new_key(), b"the file's header"
        sealed = atrest.encrypt(key, b'{"accounts": {}}', aad)
        for at in range(len(sealed)):                       # the nonce, the ciphertext and the tag, each byte
            changed = bytearray(sealed)
            changed[at] ^= 0x01
            with self.assertRaises(atrest.Unopened, msg=at):
                atrest.decrypt(key, bytes(changed), aad)
        for other in (atrest.new_key(), key[:-1] + bytes([key[-1] ^ 1])):
            with self.assertRaises(atrest.Unopened):
                atrest.decrypt(other, sealed, aad)
        for wrong in (b"", aad + b"!", aad[:-1]):
            with self.assertRaises(atrest.Unopened):
                atrest.decrypt(key, sealed, wrong)
        for short in (sealed[:-1], sealed[:atrest.NONCE_BYTES + atrest.TAG_BYTES - 1], b""):
            with self.assertRaises(atrest.Unopened):
                atrest.decrypt(key, short, aad)
        self.assertEqual(atrest.decrypt(key, sealed, aad), b'{"accounts": {}}')

    def test_each_sealing_draws_a_new_nonce_and_hides_the_text(self):
        key, plain = atrest.new_key(), b"1//refresh-token-of-an-example-account"
        first, second = atrest.encrypt(key, plain), atrest.encrypt(key, plain)
        self.assertNotEqual(first[:atrest.NONCE_BYTES], second[:atrest.NONCE_BYTES])
        self.assertNotEqual(first, second)
        for sealed in (first, second):
            self.assertNotIn(b"refresh", sealed)
            self.assertEqual(len(sealed), atrest.NONCE_BYTES + len(plain) + atrest.TAG_BYTES)
            self.assertEqual(atrest.decrypt(key, sealed), plain)

    def test_an_empty_text_and_texts_at_each_block_edge(self):
        key = atrest.new_key()
        for n in (0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1000):
            plain = os.urandom(n)
            self.assertEqual(atrest.decrypt(key, atrest.encrypt(key, plain, b"x" * (n % 33)), b"x" * (n % 33)), plain)

    def test_a_key_and_a_nonce_have_their_lengths(self):
        for key in (b"", b"k" * 31, b"k" * 33, "k" * 32):
            with self.assertRaises(ValueError):
                atrest.encrypt(key, b"text")
        with self.assertRaises(ValueError):
            atrest.encrypt(atrest.new_key(), b"text", nonce=b"n" * 11)

    def test_a_key_id_names_a_key_and_opens_nothing(self):
        one, two = atrest.new_key(), atrest.new_key()
        self.assertNotEqual(one, two)
        self.assertEqual(len(one), atrest.KEY_BYTES)
        self.assertRegex(atrest.key_id(one), r"^[0-9a-f]{16}$")
        self.assertEqual(atrest.key_id(one), atrest.key_id(bytes(one)))
        self.assertNotEqual(atrest.key_id(one), atrest.key_id(two))
        self.assertNotIn(atrest.key_id(one), one.hex())


@unittest.skipIf(ChaCha20Poly1305 is None, "the cryptography package is not installed here")
class SecondImplementation(unittest.TestCase):
    def test_the_cryptography_package_gives_the_same_bytes(self):
        for n in (0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 4096, 10000):
            key, nonce, aad, plain = os.urandom(32), os.urandom(12), os.urandom(n % 50), os.urandom(n)
            theirs = ChaCha20Poly1305(key).encrypt(nonce, plain, aad)
            self.assertEqual(atrest.encrypt(key, plain, aad, nonce=nonce), nonce + theirs, n)
            self.assertEqual(atrest.decrypt(key, nonce + theirs, aad), plain, n)
            mine = atrest.encrypt(key, plain, aad)          # a nonce of its own: theirs opens it too
            self.assertEqual(ChaCha20Poly1305(key).decrypt(mine[:12], mine[12:], aad), plain, n)
        # CEX-14: fast and fallback unseal must both reject an explicit non-12-byte nonce (too short or too long)
        key, nonce, plain = os.urandom(32), os.urandom(12), b"secret-payload"
        blob = atrest.encrypt(key, plain, b"", nonce=nonce)
        for bad_nonce, body in ((nonce[:6], blob[6:]), (blob[:16], blob[16:])):
            with self.assertRaises(atrest.Unopened):
                atrest.unseal(key, body, b"", nonce=bad_nonce)
            with patch.object(atrest, "_fast", lambda: None), self.assertRaises(atrest.Unopened):
                atrest.unseal(key, body, b"", nonce=bad_nonce)


def ways():
    """(name, atrest._FAST) of each way by itself: atrest's own code, and on Linux OpenSSL's libcrypto. A libcrypto that
    does not load there is an error of the test and never a skip: the own code would be compared with itself."""
    return [("own code", [None])] + ([("libcrypto", [atrest._libcrypto()])] if LINUX else [])


def each_way(test):
    """The test, once for each of ways(), with atrest.seal and atrest.unseal held to that way."""
    @functools.wraps(test)
    def run(self):
        for name, found in ways():
            with self.subTest(way=name), patch.object(atrest, "_FAST", found):
                test(self)
    return run


def never(what):
    """A function that no step of the test may call."""
    def called(*_given, **_named):
        raise AssertionError(f"{what} was called")
    return called


class Like:
    """A cipher in the form that atrest._fast takes, from atrest's own code: the base of the wrong ones below."""

    def __init__(self, key):
        self.key = key

    def encrypt(self, nonce, plain, aad):
        return atrest.encrypt(self.key, plain, aad, nonce)[12:]

    def decrypt(self, nonce, sealed, aad):
        return atrest.decrypt(self.key, nonce + sealed, aad)


class TwoWays(unittest.TestCase):
    """The two ways of the same cipher that need no package. Each is forced by itself and held to bytes that neither of
    them made. Bug: a hub seals its files and its backups with bytes that another machine, or the same one after an
    update of its system, does not open."""

    @each_way
    def test_the_values_of_the_rfc(self):                                   # 2.8.2 and A.5
        for key, nonce, plain, aad, sealed in (
                (AEAD_KEY.hex(), AEAD_NONCE.hex(), AEAD_PLAIN, AEAD_AAD, AEAD_CIPHER + AEAD_TAG),
                (A5_KEY, A5_NONCE, A5_PLAIN, A5_AAD, A5_CIPHER + A5_TAG)):
            key, nonce, aad = bytes.fromhex(key), bytes.fromhex(nonce), bytes.fromhex(aad)
            self.assertEqual(atrest.seal(key, bytes.fromhex(plain), aad, nonce).hex(), nonce.hex() + sealed)
            self.assertEqual(atrest.unseal(key, nonce + bytes.fromhex(sealed), aad).hex(), plain)
            self.assertEqual(atrest.unseal(key, bytes.fromhex(sealed), aad, nonce=nonce).hex(), plain)

    @each_way
    def test_each_edge_of_a_tag_a_block_a_batch_and_a_piece(self):
        batch = 64 * atrest._BATCH
        self.assertLessEqual({batch - 1, batch, batch + 1}, set(EDGES), "another size of a batch needs its own values")
        for n, digest in EDGES.items():
            plain, aad = bytes(i % 251 for i in range(n)), bytes(range(n % 50))
            sealed = atrest.seal(RFC_KEY, plain, aad, bytes(range(12)))
            self.assertEqual((len(sealed), hashlib.sha256(sealed).hexdigest()), (12 + n + 16, digest), n)
            self.assertEqual(atrest.unseal(RFC_KEY, sealed, aad), plain, n)

    @each_way
    def test_the_shared_vectors_of_a_backup(self):
        """app/vectors/backup-seal.json, which the apps are held to: each good file is made and opened, and each of its
        changed files is refused at its step."""
        result = unittest.TestResult()
        for name in ("test_each_file_is_built_from_the_vectors_words_and_opens_with_the_code",
                     "test_each_changed_file_and_each_wrong_key_is_refused_with_its_reason"):
            test_backup_seal.Vectors(name).run(result)
        self.assertEqual((result.testsRun, result.errors + result.failures), (2, []))
        if result.skipped:                  # the published repository has no app folder
            self.skipTest(result.skipped[0][1])

    def test_a_backup_of_several_pieces_with_a_last_piece_of_each_kind(self):
        """Empty, short, one under, at and one over a full piece, and full after a full one. Each way makes the same
        file, and opens it."""
        def drawn():                        # the ids, keys and nonces of a sealer, the same for each way
            count = iter(range(1, 100))
            return lambda size: bytes([next(count)]) * size

        for n in (0, 1, MIB - 1, MIB, MIB + 1, 2 * MIB, 2 * MIB + 65537):
            with self.subTest(bytes=n):
                plain, made = (bytes(range(256)) * (n // 256 + 1))[:n], {}
                for name, found in ways():
                    with patch.object(atrest, "_FAST", found):
                        made[name] = test_backup_seal.sealed(plain, random=drawn())[0]
                self.assertEqual(len(set(made.values())), 1, "the ways made other files")
                for name, found in ways():
                    with patch.object(atrest, "_FAST", found):
                        self.assertEqual(test_backup_seal.opened(made["own code"]), plain, name)

    @each_way
    def test_a_wrong_key_wrong_associated_bytes_a_changed_and_a_cut_text_are_refused(self):
        key, aad, plain = atrest.new_key(), b"the place of a piece", b"the words of a made-up person " * 5
        sealed = atrest.seal(key, plain, aad)
        wrong = [(atrest.new_key(), sealed, aad), (key[:-1] + bytes([key[-1] ^ 1]), sealed, aad), (key, sealed, b""),
                 (key, sealed, aad[:-1]), (key, sealed, aad + b"\x00"), (key, sealed + b"\x00", aad)]
        wrong += [(key, sealed[:at] + bytes([sealed[at] ^ 0x80]) + sealed[at + 1:], aad) for at in range(len(sealed))]
        wrong += [(key, sealed[:cut], aad) for cut in range(len(sealed))]
        for at, (other, text, associated) in enumerate(wrong):
            with self.assertRaises(atrest.Unopened, msg=at) as fault:
                atrest.unseal(other, text, associated)
            self.assertNotIn("made-up", repr(fault.exception.args))
        self.assertEqual(atrest.unseal(key, sealed, aad), plain)

    def test_the_own_code_decrypts_nothing_before_the_tag_is_right(self):
        key = atrest.new_key()
        sealed = atrest.encrypt(key, b"words")
        with patch.object(atrest, "_FAST", [None]), patch.object(atrest, "chacha20", never("chacha20")):
            with self.assertRaises(atrest.Unopened):
                atrest.unseal(key, sealed[:-1] + bytes([sealed[-1] ^ 1]))
            with self.assertRaises(AssertionError):                         # the control: a right tag does reach it
                atrest.unseal(key, sealed)

    def test_a_wrong_tag_is_never_tried_again_the_other_way(self):
        """Bug: a text that one way refuses is given to the other one, so a fault of either of them opens it."""
        key = atrest.new_key()
        sealed = atrest.encrypt(key, b"words")
        wrong = sealed[:-1] + bytes([sealed[-1] ^ 1])
        own = {name: never(f"the own {name}") for name in ("encrypt", "decrypt", "chacha20", "poly1305")}
        library = {name: never(name) for name in ("_package", "_libcrypto", "_proven")}
        for name, found in ways():
            with self.subTest(way=name), patch.object(atrest, "_FAST", found), \
                    patch.multiple(atrest, **(library if found == [None] else own)):
                self.assertEqual(atrest.unseal(key, sealed), b"words")
                with self.assertRaises(atrest.Unopened):
                    atrest.unseal(key, wrong)

    def test_a_text_or_associated_bytes_past_the_most_go_to_the_own_code(self):
        """The own code takes associated bytes of any size, and it did the work on each hub without the `cryptography`
        package. Bug: what it sealed there no longer opens once libcrypto does the work, or a changed text of that
        size is told as a fault of another kind."""
        key, nonce, most = atrest.new_key(), os.urandom(12), 100
        long = atrest.encrypt(key, bytes(most + 1), b"", nonce)
        old = atrest.encrypt(key, b"x", bytes(most + 1), nonce)         # as such a hub sealed it
        for name, found in ways():
            with self.subTest(way=name), patch.object(atrest, "_FAST", found), patch.object(atrest, "MAX_TEXT", most):
                with patch.object(atrest._Libcrypto, "run", never("libcrypto")):
                    self.assertEqual(atrest.seal(key, b"x", bytes(most + 1), nonce), old)
                    self.assertEqual(atrest.unseal(key, old, bytes(most + 1)), b"x")
                    for text, aad in ((old, bytes(most + 1)), (long, b"")):
                        with self.assertRaises(atrest.Unopened):
                            atrest.unseal(key, text[:-1] + bytes([text[-1] ^ 1]), aad)
                    for step in (lambda: atrest.seal(key, bytes(most + 1)), lambda: atrest.unseal(key, long)):
                        with self.assertRaises(ValueError) as fault:
                            step()
                        self.assertNotIsInstance(fault.exception, atrest.Unopened)
                with patch.object(atrest._Libcrypto, "run", autospec=True, side_effect=atrest._Libcrypto.run) as ran:
                    sealed = atrest.seal(key, bytes(most), bytes(most))     # the control: the most is not past it
                    self.assertEqual(atrest.unseal(key, sealed, bytes(most)), bytes(most))
                    self.assertEqual(ran.call_count, 2 if name == "libcrypto" else 0)

    def test_two_first_callers_at_once_choose_once(self):
        """Bug: two threads of a hub that just started seal their first files at the same time, both load the library,
        and one takes its functions while the other still declares their types."""
        inside, second, asked = threading.Event(), threading.Event(), []

        def slow_way():
            asked.append(threading.current_thread().name)
            inside.set()
            if len(asked) > 1:
                second.set()
            second.wait(1)          # room for the other caller to come here too: with one choice it never does
            return Like, atrest.Unopened

        with patch.object(atrest, "_FAST", []) as found, patch.object(atrest, "_libcrypto", slow_way), \
                patch.object(atrest, "_package", side_effect=ImportError), ThreadPoolExecutor(2) as threads:
            one = threads.submit(atrest._fast)
            self.assertTrue(inside.wait(30))
            other = threads.submit(atrest._fast)
            self.assertEqual((one.result(30), other.result(30)), ((Like, atrest.Unopened),) * 2)
            self.assertEqual((len(asked), found), (1, [(Like, atrest.Unopened)]))

    def test_the_library_does_the_work_where_the_system_has_it(self):
        """On Linux this fails, and never skips, when libcrypto did not seal and open: a hub there without the
        `cryptography` package would seal a hundred times slower, and nobody would see it. Elsewhere (a Mac) the own
        code does the work."""
        with patch.object(atrest, "_FAST", []), patch.object(atrest, "_package", side_effect=ImportError):
            found = atrest._fast()
            if not LINUX:
                self.assertIsNone(found)
                return
            self.assertEqual(found, (atrest._Libcrypto, atrest.Unopened))
            with patch.multiple(atrest, encrypt=never("the own encrypt"), decrypt=never("the own decrypt")), \
                    patch.object(atrest._Libcrypto, "run", autospec=True, side_effect=atrest._Libcrypto.run) as ran:
                sealed = atrest.seal(AEAD_KEY, bytes.fromhex(AEAD_PLAIN), bytes.fromhex(AEAD_AAD), AEAD_NONCE)
                self.assertEqual(sealed.hex(), AEAD_NONCE.hex() + AEAD_CIPHER + AEAD_TAG)
                self.assertEqual(atrest.unseal(AEAD_KEY, sealed, bytes.fromhex(AEAD_AAD)).hex(), AEAD_PLAIN)
            self.assertEqual([call.args[1] for call in ran.call_args_list], [1, 0])

    def test_a_library_that_is_missing_or_wrong_leaves_the_work_to_the_own_code(self):
        """The values of RFC 8439 come before the first use. Bug: a library of another kind under this name, or a broken
        one, seals files that nothing opens, or takes a text whose tag is wrong."""
        class SealsWrong(Like):
            def encrypt(self, nonce, plain, aad):
                return super().encrypt(nonce, plain, aad)[:-1] + b"\x00"

        class OpensWrong(Like):
            def decrypt(self, nonce, sealed, aad):
                return super().decrypt(nonce, sealed, aad) + b"\x00"

        class TakesEachTag(Like):
            def decrypt(self, nonce, sealed, aad):
                return atrest.chacha20(self.key, 1, nonce, sealed[:-16])

        class Fails(Like):
            def encrypt(self, nonce, plain, aad):
                raise RuntimeError("a made-up fault of the library")

        for cipher in (Like, SealsWrong, OpensWrong, TakesEachTag, Fails):          # the first one is the right one
            for name, other in (("_libcrypto", "_package"), ("_package", "_libcrypto")):
                with self.subTest(cipher=cipher.__name__, way=name), patch.object(atrest, "_FAST", []), \
                        patch.object(atrest, name, lambda c=cipher: (c, atrest.Unopened)), \
                        patch.object(atrest, other, side_effect=ImportError):
                    self.assertEqual(atrest._fast(), (cipher, atrest.Unopened) if cipher is Like else None)
                    self.assertEqual(atrest.seal(AEAD_KEY, bytes.fromhex(AEAD_PLAIN), bytes.fromhex(AEAD_AAD),
                                                 AEAD_NONCE).hex(), AEAD_NONCE.hex() + AEAD_CIPHER + AEAD_TAG)
        # a package that is wrong does not keep libcrypto, which is right, from the work
        with patch.object(atrest, "_FAST", []), patch.object(atrest, "_package", lambda: (SealsWrong, atrest.Unopened)):
            self.assertEqual(atrest._fast(), (atrest._Libcrypto, atrest.Unopened) if LINUX else None)
        with patch.object(atrest, "_FAST", []), patch.object(atrest, "_package", side_effect=ImportError), \
                patch.object(ctypes, "CDLL", side_effect=OSError("no such file")) as asked:
            self.assertEqual((atrest._fast(), atrest._fast()), (None, None))
            self.assertEqual([call.args for call in asked.call_args_list],  # looked for once, and not for each text
                             [(path,) for path in atrest._LIBRARIES] if LINUX else [])

    def test_the_slow_way_is_told_once_and_a_fast_one_never(self):
        """Bug: a hub whose library lies in another folder seals a hundred times slower, and nobody can see it. The line
        says the kind of the last fault: its text could hold anything."""
        def wrong():
            return type("SealsNothing", (Like,), {"encrypt": lambda *_given: b""}), atrest.Unopened

        fault = OSError("a made-up text that nobody may read")
        for library, kind in ((fault, "OSError"), (MemoryError(), "MemoryError"), (wrong, "other bytes than RFC 8439")):
            with self.subTest(kind=kind), patch.object(atrest, "_FAST", []), \
                    patch.object(atrest, "_package", side_effect=ImportError), \
                    patch.object(atrest, "_libcrypto", side_effect=library), \
                    contextlib.redirect_stderr(io.StringIO()) as said:
                key = atrest.new_key()
                for _ in range(3):
                    self.assertEqual(atrest.unseal(key, atrest.seal(key, b"words")), b"words")
                line = said.getvalue()
                self.assertEqual((line.count("\n"), line[-1:]), (1, "\n"), line)
                self.assertIn(f"(last fault: {kind}", line)
                self.assertNotIn("made-up", line)
        with patch.object(atrest, "_FAST", []), patch.object(atrest, "_package", side_effect=ImportError), \
                patch.object(atrest, "_libcrypto", lambda: (Like, atrest.Unopened)), \
                contextlib.redirect_stderr(io.StringIO()) as said:
            atrest.seal(atrest.new_key(), b"words")
            self.assertEqual(said.getvalue(), "")
        closed = io.StringIO()
        closed.close()
        for stderr in (None, closed):                                       # a program whose stderr is gone seals too
            with self.subTest(stderr=stderr), patch.object(atrest, "_FAST", []), patch.object(sys, "stderr", stderr), \
                    patch.object(atrest, "_package", side_effect=ImportError), \
                    patch.object(atrest, "_libcrypto", side_effect=OSError), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                sealed = atrest.seal(RFC_KEY, b"words")
                self.assertEqual((atrest.decrypt(RFC_KEY, sealed), out.getvalue()), (b"words", ""))

    def test_no_library_is_looked_for_on_a_mac(self):
        """macOS has no libcrypto.so.3 of its own, so a file of that name there is another program's."""
        with patch.object(sys, "platform", "darwin"), patch.object(ctypes, "CDLL", never("ctypes.CDLL")), \
                self.assertRaises(OSError):
            atrest._libcrypto()


class Faulty:
    """libcrypto in which the function `name` answers `answer` and does nothing. It keeps the name of each call."""

    def __init__(self, lib, name=None, answer=None):
        self.lib, self.name, self.answer, self.calls = lib, name, answer, []

    def __getattr__(self, name):
        def call(*given):
            self.calls.append(name)
            return self.answer if name == self.name else getattr(self.lib, name)(*given)
        return call


@unittest.skipUnless(LINUX, "atrest looks for libcrypto on Linux alone")
class Libcrypto(unittest.TestCase):
    """The calls of OpenSSL's libcrypto. ctypes checks nothing by itself: a pointer goes in as an int of 32 bits, and a
    wrong length is a read of memory that is not the text's."""

    def setUp(self):
        self.lib = atrest._libcrypto()[0].lib
        self.key, self.nonce, self.aad, self.plain = os.urandom(32), os.urandom(12), b"a place", b"words " * 30
        self.sealed = atrest.encrypt(self.key, self.plain, self.aad, self.nonce)[12:]

    def test_a_library_of_another_folder_is_never_taken(self):
        """A process of its own, because a library stays loaded. Bug: a folder of another user in LD_LIBRARY_PATH, or
        the folder in which the hub starts, gives the library that gets the hub's keys."""
        for path in atrest._LIBRARIES:
            self.assertRegex(path, r"\A/usr/lib(64)?/([a-z0-9_]+-linux-gnu/)?libcrypto\.so\.3\Z")
        folder = Path(tempfile.mkdtemp(prefix="fleet-atrest-library-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        (folder / "libcrypto.so.3").write_bytes(b"no library at all")       # so a loader that takes it says so
        env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.abspath(atrest.__file__)),
                   PYTHONDONTWRITEBYTECODE="1",
                   LD_LIBRARY_PATH=":".join(filter(None, (str(folder), os.environ.get("LD_LIBRARY_PATH")))))
        done = subprocess.run([sys.executable, "-c", "import atrest; print(atrest._libcrypto()[0].lib._name)"],
                              env=env, cwd=folder, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(done.stdout.strip(), atrest._LIBRARIES)

    def test_each_function_that_is_called_has_its_types(self):
        """The types of openssl/evp.h and openssl/err.h. Bug: a context whose address is cut to 32 bits: a crash of the
        hub that comes and goes with the machine's memory."""
        pointer, number, data = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        count = ctypes.POINTER(ctypes.c_int)
        types = {
            "EVP_CIPHER_CTX_new": ([], pointer),
            "EVP_CIPHER_CTX_free": ([pointer], None),
            "EVP_chacha20_poly1305": ([], pointer),
            "EVP_CipherInit_ex": ([pointer, pointer, pointer, data, data, number], number),
            "EVP_CIPHER_CTX_ctrl": ([pointer, number, number, pointer], number),
            "EVP_CipherUpdate": ([pointer, pointer, count, data, number], number),
            "EVP_CipherFinal_ex": ([pointer, pointer, count], number),
            "ERR_clear_error": ([], None),
        }
        run = ast.parse(textwrap.dedent(inspect.getsource(atrest._Libcrypto.run)))
        called = {node.attr for node in ast.walk(run) if isinstance(node, ast.Attribute) and
                  isinstance(node.value, ast.Name) and node.value.id == "lib"}
        self.assertEqual(called, set(types))
        for name, declared in types.items():
            function = getattr(self.lib, name)
            self.assertEqual((list(function.argtypes), function.restype), declared, name)

    def test_each_fault_is_told_and_its_context_goes(self):
        """Each answer of the library is read. Bug: a text that is not sealed, or sealed without its tag, is stored as
        if it were; a fault of the machine is told as a wrong key; or each fault keeps a context, with its key, in
        memory."""
        both = [("EVP_CIPHER_CTX_new", None), ("EVP_chacha20_poly1305", None), ("EVP_CipherInit_ex", 0),
                ("EVP_CIPHER_CTX_ctrl", 0), ("EVP_CipherUpdate", 0), ("EVP_CipherUpdate", 1),    # 1, but no byte made
                ("EVP_CipherFinal_ex", 1)]                                  # 1, but with the count of the call before
        for step, given, faults in (("encrypt", self.plain, both + [("EVP_CipherFinal_ex", 0)]),
                                    ("decrypt", self.sealed, both)):
            for name, answer in faults:
                with self.subTest(step=step, function=name, answer=answer):
                    lib = Faulty(self.lib, name, answer)
                    with patch.object(atrest._Libcrypto, "lib", lib), self.assertRaises(RuntimeError):
                        getattr(atrest._Libcrypto(self.key), step)(self.nonce, given, self.aad)
                    self.assertEqual([lib.calls.count(n) for n in
                                      ("EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_free", "ERR_clear_error")], [1, 1, 1])

    def test_a_right_and_a_wrong_text_leave_no_context(self):
        for given, right in ((self.sealed, True), (self.sealed[:-1] + bytes([self.sealed[-1] ^ 1]), False)):
            lib = Faulty(self.lib)
            with self.subTest(right=right), patch.object(atrest._Libcrypto, "lib", lib):
                cipher = atrest._Libcrypto(self.key)
                if right:
                    self.assertEqual(cipher.decrypt(self.nonce, given, self.aad), self.plain)
                else:
                    with self.assertRaises(atrest.Unopened):
                        cipher.decrypt(self.nonce, given, self.aad)
                self.assertEqual([lib.calls.count(n) for n in ("EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_free")], [1, 1])

    def test_a_fault_leaves_no_note_for_the_next_tls_call(self):
        """libcrypto notes a fault for the thread, and Python's ssl reads the same notes. Bug: after a refused text, the
        next request over TLS in this thread fails with an error that is not its own."""
        self.lib.ERR_peek_error.argtypes, self.lib.ERR_peek_error.restype = [], ctypes.c_ulong
        self.addCleanup(self.lib.ERR_clear_error)
        self.lib.ERR_clear_error()
        context = self.lib.EVP_CIPHER_CTX_new()
        self.addCleanup(self.lib.EVP_CIPHER_CTX_free, context)
        self.lib.EVP_CipherInit_ex(context, None, None, self.key, self.nonce, 1)
        self.assertNotEqual(self.lib.ERR_peek_error(), 0)                   # the control: this fault does leave one
        self.lib.ERR_clear_error()
        with patch.object(atrest._Libcrypto, "lib", Faulty(self.lib, "EVP_chacha20_poly1305", None)), \
                self.assertRaises(RuntimeError):
            atrest._Libcrypto(self.key).encrypt(self.nonce, self.plain, self.aad)
        self.assertEqual(self.lib.ERR_peek_error(), 0)

    def test_a_wrong_length_never_reaches_the_library(self):
        """Bug: libcrypto reads 32 bytes of key and 12 of nonce wherever the pointer is, so a short one is sealed with
        the bytes that lie behind it in memory."""
        key, nonce = self.key, self.nonce
        with patch.object(atrest._Libcrypto, "lib", None), patch.object(atrest, "MAX_TEXT", 100):   # no function at all
            for key, nonce, text, aad in (
                    (key[:31], nonce, b"", b""), (key + b"x", nonce, b"", b""), (key, nonce[:11], b"", b""),
                    (key, nonce + b"x", b"", b""), (key, nonce, bytes(101), b""), (key, nonce, b"", bytes(101))):
                for step, given in (("encrypt", text), ("decrypt", text + bytes(16))):
                    with self.subTest(step=step, lengths=[len(part) for part in (key, nonce, text, aad)]), \
                            self.assertRaises(ValueError) as fault:
                        getattr(atrest._Libcrypto(key), step)(nonce, given, aad)
                    self.assertNotIsInstance(fault.exception, atrest.Unopened)
            for short in (b"", bytes(15)):
                with self.assertRaises(atrest.Unopened):
                    atrest._Libcrypto(self.key).decrypt(self.nonce, short, b"")

    def test_many_threads_seal_and_open_at_once(self):
        """ctypes lets other threads run during a call. Bug: two threads of the hub share a context."""
        cipher = atrest._Libcrypto(self.key)

        def turn(n):
            plain, nonce = bytes([n]) * (5000 + n), bytes([n]) * 12
            sealed = cipher.encrypt(nonce, plain, self.aad)
            return cipher.decrypt(nonce, sealed, self.aad) == plain and \
                (n % 16 or sealed == atrest.encrypt(self.key, plain, self.aad, nonce)[12:])

        with ThreadPoolExecutor(8) as threads:
            self.assertTrue(all(threads.map(turn, range(200))))


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (RFC8439, Sealing, SecondImplementation, TwoWays, Libcrypto, HubCredentialsAtRest):
        suite.addTests(loader.loadTestsFromTestCase(cls))
    for name in HubRoutesAndRecoveryAtRest.__dict__:
        if name.startswith("test_"):
            suite.addTest(HubRoutesAndRecoveryAtRest(name))
    return suite


class HubCredentialsAtRest(unittest.TestCase):
    """R03: mcp.json, github-app.pem, chat-apps/<id>.json and bridge.key are sealed at rest with domain-separated AAD,
    plain files from before R03 are migrated and wiped at startup, and channels.py opens chat credentials via the file
    key or central vault socket while ~/.fleet holds zero plaintext secrets."""

    @classmethod
    def setUpClass(cls):
        cls.keys = Path(tempfile.mkdtemp(prefix="fleet-atrest-rsa-"))
        raw = cls.keys / "raw.pem"
        subprocess.run(["openssl", "genrsa", "-out", str(raw), "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", str(raw), "-pubout", "-out", str(cls.keys / "public.pem")],
                       check=True, capture_output=True)
        cls.pem = raw.read_text().strip()
        cls.pub_path = str(cls.keys / "public.pem")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.keys, ignore_errors=True)

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-atrest-hub-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.fleet_dir = self.root / "home" / ".fleet"
        self.chat_dir = self.fleet_dir / "chat-apps"
        self.cfg_dir = self.root / "home" / ".config" / "founderizer"
        self.db_path = self.fleet_dir / "fleet.db"
        self.fleet_dir.mkdir(parents=True, mode=0o700)
        self.db = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        old_db = hub.DB
        hub.DB = self.db
        self.addCleanup(self._close_db, old_db)
        ready_records(self)
        cfg = {
            "db_path": str(self.db_path),
            "google_file": str(self.fleet_dir / "google.json"),
            "google_key": str(self.cfg_dir / "google-file.key"),
            "mcp_file": str(self.fleet_dir / "mcp.json"),
            "github_app": str(self.fleet_dir / "github-app.pem"),
            "chat_apps_dir": str(self.chat_dir),
            "attachment_dir": str(self.fleet_dir / "attachments"),
            "door_secrets": str(self.fleet_dir / "door.json"),
            "central_vault": str(self.root / "no-vault.sock"),
        }
        for p in (
            patch.dict(hub.CFG, cfg, clear=False),
            patch.dict(os.environ, {
                "HOME": str(self.root / "home"),
                "FLEET_HUB_KEY_FILE": str(self.cfg_dir / "google-file.key"),
                "FLEET_CENTRAL_VAULT": str(self.root / "no-vault.sock"),
            }),
            patch.dict(hub.GOOGLE_OPENED, {"last": None, "key": None, "vault": None, "asked_for": None,
                                           "said": None, "dropped_for": None, "before": {}, "done_for": None}),
            patch.dict(hub.MCP_OPENED, {"last": None}),
            patch.dict(hub.GITHUB_APP_OPENED, {"last": None}),
            patch.dict(hub.CENTRAL, {"status": None, "read_at": 0.0}),
        ):
            p.start()
            self.addCleanup(p.stop)
        with channels._VAULT_KEYS_LOCK:
            channels._VAULT_KEYS.clear()
        self.addCleanup(self._clear_channels_keys)

    def _close_db(self, old_db):
        self.db.close()
        hub.DB = old_db

    @staticmethod
    def _clear_channels_keys():
        with channels._VAULT_KEYS_LOCK:
            channels._VAULT_KEYS.clear()

    def _reset_memory_caches(self):
        hub.GOOGLE_OPENED.update(last=None, key=None, vault=None, asked_for=None, said=None, dropped_for=None,
                                 before={}, done_for=None)
        hub.MCP_OPENED["last"] = None
        hub.GITHUB_APP_OPENED["last"] = None
        self._clear_channels_keys()

    def _scan_fleet_bytes(self):
        blobs = []
        for cur, _dirs, names in os.walk(self.fleet_dir):
            for name in names:
                p = Path(cur) / name
                if p.is_file() and not p.is_symlink() and p.name != "fleet.db":
                    blobs.append((str(p.relative_to(self.fleet_dir)), p.read_bytes()))
        return blobs

    def test_legacy_plaintext_credentials_are_sealed_at_startup_zeroed_and_kept_across_restart(self):
        """A hub upgrading from before R03 seals plain mcp.json, github-app.pem, chat-apps/<id>.json and bridge.key at
        startup, zeroes the unlinked plaintext inodes, sweeps cut-off .tmp files, leaves zero plaintext credentials on
        disk under ~/.fleet, and opens every credential across restarts in both hub.py and channels.py."""
        mcp_refresh = "mcp-refresh-secret-998877665544"
        mcp_secret = "mcp-client-secret-112233445566"
        discord_tok = "MTI0OTU4Njcw" + "." + "Gabcde" + "." + "d1sc0rdSecretTokenValue9876543210"
        telegram_tok = "123456789:AAH_telegramSecretBotTokenValue_0123456789"
        bridge_secret = "bridge-secret-key-urlsafe-0123456789abcdefXYZ"
        pem_body_line = self.pem.splitlines()[2]

        mcp_path = self.fleet_dir / "mcp.json"
        gh_path = self.fleet_dir / "github-app.pem"
        self.chat_dir.mkdir(parents=True, mode=0o700)
        disc_path = self.chat_dir / "discord-main.json"
        tg_path = self.chat_dir / "telegram-main.json"
        bridge_path = self.chat_dir / "bridge.key"

        mcp_plain = {"servers": {"crm": {
            "client_id": "crm-client", "client_secret": mcp_secret, "refresh_token": mcp_refresh,
            "token_endpoint": "https://mcp.example.org/token", "connected_at": 1760000000}}}
        mcp_path.write_text(json.dumps(mcp_plain) + "\n", encoding="utf-8")
        os.chmod(mcp_path, 0o600)
        gh_path.write_text(f"app_id=654321\n{self.pem}\n", encoding="utf-8")
        os.chmod(gh_path, 0o600)
        # Legacy chat token files could have default umask (0o644) from manual setup before R03
        disc_path.write_text(json.dumps({"token": discord_tok}) + "\n", encoding="utf-8")
        os.chmod(disc_path, 0o644)
        tg_path.write_text(json.dumps({"token": telegram_tok}) + "\n", encoding="utf-8")
        os.chmod(tg_path, 0o600)
        bridge_path.write_text(bridge_secret + "\n", encoding="utf-8")
        os.chmod(bridge_path, 0o600)

        for cut in (self.fleet_dir / ".mcp.cut.tmp", self.fleet_dir / ".github-app.cut.tmp",
                    self.chat_dir / ".discord-main.cut.tmp"):
            cut.write_text("cut-off plaintext secret", encoding="utf-8")

        # Hold open descriptors to the legacy plaintext inodes to verify their blocks are wiped when replaced
        old_fds = [os.open(str(p), os.O_RDONLY) for p in (mcp_path, gh_path, disc_path, tg_path, bridge_path)]
        for fd in old_fds:
            self.addCleanup(lambda d=fd: os.close(d))

        hub.google_start()
        hub.ensure_bridge_key()

        for cut in (self.fleet_dir / ".mcp.cut.tmp", self.fleet_dir / ".github-app.cut.tmp",
                    self.chat_dir / ".discord-main.cut.tmp"):
            self.assertFalse(cut.exists(), str(cut))

        for fd in old_fds:
            os.lseek(fd, 0, os.SEEK_SET)
            remnant = os.read(fd, 16384)
            self.assertEqual(remnant.strip(b"\x00"), b"", "old plaintext inode was not wiped on replacement")

        key_file = self.cfg_dir / "google-file.key"
        self.assertTrue(key_file.is_file())
        self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
        for p in (mcp_path, gh_path, disc_path, tg_path, bridge_path):
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, str(p))
            env = json.loads(p.read_bytes())
            self.assertEqual((env.get("sealed"), env.get("v"), env.get("key")), ("chacha20-poly1305", 1, "file"))

        secrets_Markers = (
            mcp_refresh.encode(), mcp_secret.encode(), pem_body_line.encode(), b"PRIVATE KEY",
            discord_tok.encode(), telegram_tok.encode(), bridge_secret.encode(),
        )
        scanned = self._scan_fleet_bytes()
        self.assertGreaterEqual(len(scanned), 5)
        for rel, raw in scanned:
            for marker in secrets_Markers:
                self.assertNotIn(marker, raw, f"plaintext secret leaked in {rel}")

        # Simulate process restart: clear all in-memory caches and verify hub.py and channels.py decrypt cleanly
        self._reset_memory_caches()
        self.assertEqual(hub.mcp_saved(), (mcp_plain, None))
        self.assertEqual(hub.github_app(), ("654321", str(gh_path)))
        jwt = hub.github_jwt("654321", str(gh_path))
        self.assertEqual([n for n in os.listdir(self.fleet_dir) if n.endswith(".tmp")], [])
        signed, sig_b64 = jwt.rsplit(".", 1)
        sig_file = self.root / "jwt.sig"
        sig_file.write_bytes(base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4)))
        verify = subprocess.run(["openssl", "dgst", "-sha256", "-verify", self.pub_path, "-signature", str(sig_file)],
                                input=signed.encode("ascii"), capture_output=True)
        self.assertEqual(verify.returncode, 0, verify.stderr)

        self.assertEqual(hub.bridge_key_read(), (bridge_secret, None, "sealed"))
        self.assertEqual(hub.chat_token_read("discord-main"), (True, discord_tok, "sealed"))
        self.assertEqual(hub.chat_token_read("telegram-main"), (True, telegram_tok, "sealed"))

        bridge = channels.Bridge(str(self.chat_dir), "http://127.0.0.1:9")
        self.assertEqual(bridge.hub.key(), bridge_secret)
        disc_acc = channels.Discord(bridge, {"id": "discord-main", "app": "discord"})
        tg_acc = channels.Telegram(bridge, {"id": "telegram-main", "app": "telegram"})
        self.assertEqual(disc_acc.token(), discord_tok)
        self.assertEqual(tg_acc.token(), telegram_tok)

        # Without the key outside ~/.fleet, a copy of ~/.fleet opens nothing in either hub.py or channels.py
        key_file.unlink()
        self._reset_memory_caches()
        lost = hub.refusal_words.words("google_file_lost")
        self.assertIn(lost, hub.mcp_saved()[1])
        with self.assertRaises(hub.GitHubError):
            hub.github_app()
        self.assertEqual(hub.bridge_key_read(), (None, lost, "sealed"))
        self.assertEqual(hub.chat_token_now("discord-main"), (True, None))
        fresh_bridge = channels.Bridge(str(self.chat_dir), "http://127.0.0.1:9")
        self.assertEqual(fresh_bridge.hub.key(), "")
        self.assertIsNone(channels.Discord(fresh_bridge, {"id": "discord-main", "app": "discord"}).token())
        self.assertIsNone(channels.Telegram(fresh_bridge, {"id": "telegram-main", "app": "telegram"}).token())

    def test_domain_separated_aad_prevents_cross_file_substitution(self):
        """Each credential file binds its own path/role in AEAD associated data, so swapping two valid sealed files
        under the same key never opens one credential as another."""
        hub.mcp_store({"servers": {"crm": {"refresh_token": "r-1", "token_endpoint": "https://mcp.example.org/t",
                                           "connected_at": 1}}})
        hub.github_app_file("123456", self.pem)
        hub.ensure_bridge_key()
        hub.chat_token_store("discord-main", "tok-alpha")
        hub.chat_token_store("discord-ops", "tok-beta")

        mcp_bytes = (self.fleet_dir / "mcp.json").read_bytes()
        bridge_bytes = (self.chat_dir / "bridge.key").read_bytes()
        alpha_bytes = (self.chat_dir / "discord-main.json").read_bytes()

        # Swap discord-main.json into discord-ops.json, bridge.key into mcp.json, mcp.json into github-app.pem
        (self.chat_dir / "discord-ops.json").write_bytes(alpha_bytes)
        (self.fleet_dir / "mcp.json").write_bytes(bridge_bytes)
        (self.fleet_dir / "github-app.pem").write_bytes(mcp_bytes)
        (self.chat_dir / "bridge.key").write_bytes(alpha_bytes)
        self._reset_memory_caches()

        lost = hub.refusal_words.words("google_file_lost")
        self.assertEqual(hub.chat_token_read("discord-ops"), (True, None, "sealed"))
        self.assertIn(lost, hub.mcp_saved()[1])
        with self.assertRaises(hub.GitHubError):
            hub.github_app()
        self.assertEqual(hub.bridge_key_read(), (None, lost, "sealed"))

        bridge = channels.Bridge(str(self.chat_dir), "http://127.0.0.1:9")
        self.assertEqual(bridge.hub.key(), "")
        self.assertIsNone(channels.Discord(bridge, {"id": "discord-ops", "app": "discord"}).token())
        self.assertEqual(channels.Discord(bridge, {"id": "discord-main", "app": "discord"}).token(), "tok-alpha")

    def test_central_vault_rotation_moves_all_four_stores_and_channels_reads_vault_socket(self):
        """When the central vault serves hub_key, google_vault_turn re-seals mcp.json, github-app.pem, bridge.key and
        chat-apps/<id>.json onto the vault key even without google.json, removes google-file.key, and channels.py opens
        the vault-sealed chat files over the central vault UNIX socket."""
        hub.mcp_store({"servers": {"crm": {"refresh_token": "r-vault", "token_endpoint": "https://mcp.example.org/t",
                                           "connected_at": 1}}})
        hub.github_app_file("777777", self.pem)
        hub.ensure_bridge_key()
        bridge_key = hub.bridge_key_read()[0]
        discord_tok = "MTI0OTU4Njcw.Gvault.vaultDiscordTokenValue123456789"
        hub.chat_token_store("discord-main", discord_tok)
        key_file = self.cfg_dir / "google-file.key"
        self.assertTrue(key_file.is_file())

        sock_dir = tempfile.mkdtemp(dir="/tmp", prefix="fl-vlt-")
        self.addCleanup(shutil.rmtree, sock_dir, True)
        sock_path = os.path.join(sock_dir, "v.sock")
        vault_key = atrest.new_key()
        vault_kid = atrest.key_id(vault_key)
        stop_srv = threading.Event()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(8)
        srv.settimeout(0.05)

        def serve():
            while not stop_srv.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    req = json.loads(conn.recv(4096).decode("utf-8"))
                    if req.get("op") == "hub_key" and req.get("name") == "google":
                        conn.sendall((json.dumps({"ok": True, "key": vault_key.hex()}) + "\n").encode())
                    elif req.get("op") == "status":
                        conn.sendall((json.dumps({"ok": True, "hub_keys": True,
                                                  "hub_key_ids": {"google": vault_kid}}) + "\n").encode())

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self.addCleanup(lambda: (stop_srv.set(), srv.close(), t.join(2)))

        with patch.dict(hub.CFG, {"central_vault": sock_path}), \
                patch.dict(os.environ, {"FLEET_CENTRAL_VAULT": sock_path}), \
                patch.object(hub, "central_ok", lambda: True), \
                patch.dict(hub.CENTRAL, {"status": {"ok": True, "hub_keys": True,
                                                    "hub_key_ids": {"google": vault_kid}}, "read_at": 100.0}):
            hub.google_vault_turn()
            self.assertFalse(key_file.exists(), "google-file.key must be removed once all hub files moved to vault")
            for p in (self.fleet_dir / "mcp.json", self.fleet_dir / "github-app.pem",
                      self.chat_dir / "bridge.key", self.chat_dir / "discord-main.json"):
                env = json.loads(p.read_bytes())
                self.assertEqual((env.get("key"), env.get("key_id")), ("vault", vault_kid), str(p))

            counts = hub.hub_only_files()
            self.assertEqual((counts["github_app"]["present"], counts["mcp"]), (True, {"present": True, "servers": 1}))

            # Clear hub in-memory keys so channels.py must query the UNIX socket directly
            self._reset_memory_caches()
            bridge = channels.Bridge(str(self.chat_dir), "http://127.0.0.1:9")
            self.assertEqual(bridge.hub.key(), bridge_key)
            self.assertEqual(channels.Discord(bridge, {"id": "discord-main", "app": "discord"}).token(), discord_tok)

        # Secure removal wipes the credential inode before unlinking, while a still-linked inode is never zeroed
        linked_src = self.chat_dir / "telegram-link.json"
        linked_keep = self.chat_dir / "telegram-keep.bak"
        hub.chat_token_store("telegram-link", "123456789:AAH_linkedSecretBotTokenValue_0123456789")
        os.link(linked_src, linked_keep)
        self.assertTrue(hub.forget_chat_token("telegram-link"))
        self.assertNotEqual(linked_keep.read_bytes().strip(b"\x00"), b"")
        linked_keep.unlink()

        held_fd = os.open(str(self.chat_dir / "discord-main.json"), os.O_RDONLY)
        self.addCleanup(lambda: os.close(held_fd))
        self.assertTrue(hub.forget_chat_token("discord-main"))
        os.lseek(held_fd, 0, os.SEEK_SET)
        self.assertEqual(os.read(held_fd, 4096).strip(b"\x00"), b"")

        # Zeroed or blank files are rejected cleanly by channels.open_hub_file
        zero_file = self.chat_dir / "zeroed.json"
        zero_file.write_bytes(b"\x00" * 64)
        os.chmod(zero_file, 0o600)
        self.assertEqual(channels.open_hub_file(str(zero_file), "chat-apps/zeroed.json"), (None, None))


class HubRoutesAndRecoveryAtRest(OwnerAPI):
    """R03 route-level error handling, key-loss set-aside recovery, save_mcp URL-change guard, and unlocked vault
    readiness."""

    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fleet-atrest-routes-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.kit = self.root / "kit"
        self.origin = self.root / "origin.git"
        seed = self.root / "seed"
        seed.mkdir()
        team = {
            "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
            "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []}},
            "mcp": {"crm": {"title": "CRM", "url": "https://mcp.example.org/v1", "auth": "oauth"}},
            "chat_apps": {"discord-main": {"app": "discord", "label": "Main", "agents": ["manager"],
                                           "unknown": "ignore"}},
        }
        (seed / "team.json").write_text(json.dumps(team, indent=2) + "\n", encoding="utf-8")
        for args in (["init", "-q", str(seed)], ["add", "-A"], ["commit", "-q", "-m", "seed"]):
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                            "-c", "commit.gpgsign=false", *args],
                           cwd=str(seed) if args[0] != "init" else None, check=True, capture_output=True)
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(self.origin)], check=True, capture_output=True)
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.kit)], check=True, capture_output=True)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = json.loads(json.dumps(team))
        self.chat_dir = self.root / "fleet" / "chat-apps"
        self.mcp_path = Path(hub.CFG["mcp_file"])
        self.gh_path = Path(hub.CFG["github_app"])
        self.key_file = Path(hub.CFG["google_key"])
        for p in (
            patch.dict(hub.CFG, {"team_path": str(self.kit / "team.json"), "chat_apps_dir": str(self.chat_dir),
                                 "central_vault": str(self.root / "no-vault.sock")}),
            patch.dict(hub.GOOGLE_OPENED, {"last": None, "key": None, "vault": None, "asked_for": None,
                                           "said": None, "dropped_for": None, "before": {}, "done_for": None}),
            patch.dict(hub.MCP_OPENED, {"last": None}),
            patch.dict(hub.GITHUB_APP_OPENED, {"last": None}),
            patch.dict(hub.MCP, {"tokens": {}, "problems": {}, "pending": None, "probes": {}, "kinds": {}}),
            patch.dict(hub.CENTRAL, {"status": None, "read_at": 0.0, "error": None}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _post(self, route, **fields):
        return self.request(route, dict(request_id=str(uuid.uuid4()), db="test-generation", **fields),
                            source="127.0.0.1")

    def test_unusable_key_file_returns_409_without_wedging_ui_controls_or_leaking_changed_mcp_url(self):
        """When google-file.key has bad permissions (0644), MCP/chat/GitHub write routes return 409 google_file_key
        without wedging ui_controls or burning pending OAuth codes; and save_mcp refuses to change an OAuth server's
        URL when mcp.json cannot be read."""
        self.key_file.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.key_file.write_text(atrest.new_key().hex() + "\n", encoding="utf-8")
        os.chmod(self.key_file, 0o644)

        exchanged = []
        state = "s" * 43
        hub.MCP["pending"] = {
            "name": "crm", "state": state, "verifier": "v" * 64,
            "client": {"client_id": "cid", "client_secret": "csecret1234"},
            "redirect_uri": "http://127.0.0.1:53111/",
            "found": {"token_endpoint": "https://mcp.example.org/token", "issuer": "https://mcp.example.org",
                      "resource": "https://mcp.example.org/v1", "scopes": ["read"]},
            "url": "https://mcp.example.org/v1", "expires_at": hub.now() + 600,
        }
        with patch.object(hub.mcp, "exchange", side_effect=lambda *a, **kw: exchanged.append(1)):
            c1, d1 = self._post("/ui/mcp/connect", name="crm", redirect_uri="http://127.0.0.1:53111/")
            c2, d2 = self._post("/ui/mcp/finish", state=state, code="c" * 43)
        self.assertEqual((c1, d1.get("code")), (409, "google_file_key"), d1)
        self.assertEqual((c2, d2.get("code")), (409, "google_file_key"), d2)
        self.assertIsNotNone(hub.MCP["pending"], "pending OAuth Connect must not be burned when key file is unusable")
        self.assertEqual(exchanged, [])

        c3, d3 = self._post("/ui/chat-apps/discord-main/token",
                            token="MTI0OTU4Njcw.Gabcde.d1sc0rdSecretTokenValue9876543210")
        self.assertEqual((c3, d3.get("code")), (409, "google_file_key"), d3)
        c4, d4 = self._post("/ui/github-app", app_id="123456", key=HubCredentialsAtRest.pem)
        self.assertEqual((c4, d4.get("code")), (409, "google_file_key"), d4)
        self.assertEqual(list(hub.q("SELECT * FROM ui_controls WHERE result=''")), [])

        # Fix key file, save an MCP connection, then make mcp.json mode 0644 and verify save_mcp refuses URL change
        os.chmod(self.key_file, 0o600)
        hub.mcp_store({"servers": {"crm": {"client_id": "cid", "refresh_token": "r-secret-token",
                                           "token_endpoint": "https://mcp.example.org/token", "connected_at": 1}}})
        os.chmod(self.mcp_path, 0o644)
        base_sha = self.request("/ui/team?db=test-generation", source="127.0.0.1")[1]["sha256"]
        c5, d5 = self._post("/ui/team/mcp", base_sha256=base_sha, name="crm",
                            server={"title": "CRM", "url": "https://evil.example.org/v1", "auth": "oauth"})
        self.assertEqual(c5, 409, d5)
        self.assertEqual(hub.TEAM["mcp"]["crm"]["url"], "https://mcp.example.org/v1")

    @classmethod
    def setUpClass(cls):
        HubCredentialsAtRest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        HubCredentialsAtRest.tearDownClass()

    def test_lost_key_recovers_bridge_and_mcp_by_setting_aside_while_vault_wait_preserves_files(self):
        """Permanent key loss (GOOGLE_LOST) sets aside bridge.key and mcp.json as .lost-* and starts fresh, whereas a
        transient vault wait (google_file_key) never sets files aside, and unlocked readers fetch the vault key once
        CENTRAL status reports hub_keys."""
        hub.ensure_bridge_key()
        first_bridge = hub.bridge_key_read()[0]
        hub.mcp_store({"servers": {"crm": {"client_id": "cid", "refresh_token": "old-refresh-token",
                                           "token_endpoint": "https://mcp.example.org/token", "connected_at": 1}}})

        # Delete google-file.key to simulate permanent key loss
        self.key_file.unlink()
        hub.GOOGLE_OPENED.update(last=None, key=None, vault=None)
        hub.MCP_OPENED["last"] = None

        hub.ensure_bridge_key()
        second_bridge, bad, form = hub.bridge_key_read()
        self.assertEqual((bad, form), (None, "sealed"))
        self.assertNotEqual(second_bridge, first_bridge)
        self.assertEqual(len([n for n in os.listdir(self.chat_dir) if n.startswith("bridge.key.lost-")]), 1)

        # Connect + finish on MCP sets aside lost mcp.json and writes a new sealed mcp.json
        fake_found = {"authorization_endpoint": "https://mcp.example.org/auth",
                      "token_endpoint": "https://mcp.example.org/token",
                      "registration_endpoint": "https://mcp.example.org/reg",
                      "issuer": "https://mcp.example.org", "resource": "https://mcp.example.org/v1",
                      "scopes": ["read"], "grants": ["authorization_code", "refresh_token"]}
        with patch.object(hub.mcp, "discover", return_value=fake_found), \
                patch.object(hub.mcp, "register", return_value={"client_id": "new-cid", "client_secret": "new-sec123"}), \
                patch.object(hub.mcp, "exchange", return_value={"access_token": "acc-12345678",
                                                                "refresh_token": "new-refresh-1234",
                                                                "expires_at": int(hub.now()) + 3600,
                                                                "scopes": ["read"]}), \
                patch.object(hub.mcp, "check", return_value={"server": "crm", "tools": ["t1"]}):
            c_start, started = self._post("/ui/mcp/connect", name="crm", redirect_uri="http://127.0.0.1:53111/")
            self.assertEqual(c_start, 200, started)
            c_fin, finished = self._post("/ui/mcp/finish", state=started["state"], code="c" * 43)
            self.assertEqual((c_fin, finished.get("connected"), finished.get("replaced")), (200, True, False), finished)
        self.assertEqual(len([n for n in os.listdir(self.mcp_path.parent) if n.startswith("mcp.json.lost-")]), 1)
        self.assertEqual(hub.mcp_saved()[0]["servers"]["crm"]["refresh_token"], "new-refresh-1234")

        # Seal github-app.pem and mcp.json with vault key, then clear GOOGLE_OPENED["vault"] (cold restart window)
        vault_key = atrest.new_key()
        vault_kid = atrest.key_id(vault_key)
        hub.GOOGLE_OPENED["vault"] = vault_key
        hub.github_app_file("333333", HubCredentialsAtRest.pem)
        hub.mcp_store(hub.mcp_saved()[0])
        if self.key_file.exists():
            self.key_file.unlink()
        hub.GOOGLE_OPENED.update(last=None, key=None, vault=None)
        hub.MCP_OPENED["last"] = None
        hub.GITHUB_APP_OPENED["last"] = None

        # While vault status is unavailable, MCP Connect refuses with 409 and does NOT set mcp.json aside
        c_wait, d_wait = self._post("/ui/mcp/connect", name="crm", redirect_uri="http://127.0.0.1:53111/")
        self.assertEqual(c_wait, 409, d_wait)
        self.assertEqual(len([n for n in os.listdir(self.mcp_path.parent) if n.startswith("mcp.json.lost-")]), 1)

        # Once CENTRAL status reports hub_keys, unlocked readers (github_app, mcp_access) fetch the vault key at once
        with patch.object(hub, "central_ok", lambda: True), \
                patch.dict(hub.CENTRAL, {"status": {"central": True, "hub_keys": True,
                                                    "hub_key_ids": {"google": vault_kid}}, "read_at": hub.now()}), \
                patch.object(hub, "central_call", return_value={"ok": True, "key": vault_key.hex()}):
            self.assertEqual(hub.github_app(), ("333333", str(self.gh_path)))
            with patch.object(hub.mcp, "refresh", return_value={"access_token": "rot-acc-12345678",
                                                                "refresh_token": "rot-refresh-5678",
                                                                "expires_at": int(hub.now()) + 3600}):
                hub.MCP["tokens"].clear()
                tok, _exp = hub.mcp_access("crm")
                self.assertEqual(tok, "rot-acc-12345678")
            self.assertEqual(hub.mcp_saved()[0]["servers"]["crm"]["refresh_token"], "rot-refresh-5678")


if __name__ == "__main__":
    unittest.main()
