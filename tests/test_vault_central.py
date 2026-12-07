"""The central vault (Release 2): one store on the hub's server that holds every secret of the fleet, answers only the
hub's user, never calls the hub, and seals a copy only to a machine key that the owner signed -- so a hub that is
broken into cannot add a machine of its own and pull every secret in one call. And the other half on a machine's own
broker: a withdrawal, which gives back a delivered secret that no agent of that machine holds any more.

The age program and every age key are the stand-ins of test_vault.py: no real key, no real value, no hub and no
network. The owner's P-256 keys and signatures are real. They were made with openssl 3.5.0 (`openssl ecparam
-name prime256v1 -genkey`, `openssl dgst -sha256 -sign`), and openssl itself checked each one (`openssl dgst -sha256
-verify`) before it was put here, so this test needs no openssl. They were made again in the same way on 11
November 2026, when the fleet id of these statements became an example one, and no private half was kept.
"""
import argparse
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import atrest
import leftovers
import vault
from test_vault import FAKE_AGE, LOGIN, private_temp

# ---- the owner's keys: base64 of 65 bytes, 04 || X || Y (CryptoKit's x963Representation)
OWNER_A = "BEDhRbV+2lgCRXOSwH4LtMxxFYsIJwg/LXmahfO7XBJeF+8XNgnOQ0HB/kS35cQu9WhvCYpWaTLZjFV3CyrOlJI="
OWNER_B = "BNu1XuaIffgPV05K+Pg0iYuEe+/A7Ks+jn2787j0JvsQJdrdmsnIeQhIQ3vf2dFROogFQ8QrjrULWbi+iHDT4T0="
STRANGER = "BGQB8A/m07gv3g4LqFJ4vyHjY1y6QhL8tmSvA9KBj3Mdss1+ilWryoBSh3kCZAORqlQ+HGfjXN2qhBRX5nL6iFI="    # no owner's

FLEET, OTHER_FLEET = "0f1e2d3c4b5a6978", "0123456789abcdef"
CENTRAL_KEY, STORE_KEY, VPS_STORE = ("age1" + c * 58 for c in "cku")     # the vault's key, its store's, a machine's
R1, R2, RR, RR2 = ("age1" + c * 58 for c in "mnrs")      # two keys of the machine vps, and two recovery keys
T0, T1, T2, T3 = 1761200000, 1761300000, 1761300600, 1761301200


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def pin(recipient, at, fleet=FLEET):
    return canon({"v": 1, "kind": "pin", "fleet": fleet, "machine": "vps", "recipient": recipient, "at": at})


# ---- the statements that were signed, byte for byte, and their signatures (base64 of DER: derRepresentation)
PIN_1, PIN_2, PIN_STALE, PIN_OTHER_FLEET = pin(R1, T1), pin(R2, T2), pin(R2, T0), pin(R1, T1, OTHER_FLEET)
UNPIN_3 = canon({"v": 1, "kind": "unpin", "fleet": FLEET, "machine": "vps", "at": T3})
RECOVERY_1 = canon({"v": 1, "kind": "recovery", "fleet": FLEET, "recipient": RR, "at": T1})
RECOVERY_STALE = canon({"v": 1, "kind": "recovery", "fleet": FLEET, "recipient": RR2, "at": T0})
PIN_NOT_CANONICAL = json.dumps({"v": 1, "kind": "pin", "fleet": FLEET, "machine": "vps", "recipient": R1, "at": T1})
SIG_PIN_1 = "MEUCIGebAVugRuu5dcMRqMFZDRvkSQorOOSfsum7uPX9uvB3AiEA3GQFIVdnQ5p7Z0aoBgO7orfCgfD1R19IBXvyIjN5SJc="     # A
SIG_PIN_1_STRANGER = "MEUCIDgkp9/eXknV0HCveEt7kKa3HuEUDR55Z/9MxmrzxgSkAiEAoJO6D9l3Aft+h5IyR+4UxueFwP7TRg6sRU/yn850uew="
SIG_PIN_2 = "MEQCIGw8tPdsYT8+sdaeb6UqQGRkLQnEk5gIB9jS25gbYkajAiALMBUm0bDUASdu8rnWgwp3EmJSB213VRjmkFRX2NJNUw=="     # B
SIG_UNPIN_3 = "MEUCIQCd95FEajbiNSevF50TwgtA0g8UecLc2WAqFYysuacS2gIgDj2clgI1ekFnA7FzKtcowzG8J+84zRQLuBPb87NhG60="   # A
SIG_PIN_STALE = "MEUCIQCp8lYJhnyfa+VT3W4hy64iz48eriLdOfvUWBC1xvCpLwIgaPisWIhAORUNROl91/7KShkvF9k+JDRVha4gYQQDgt8="  # A
SIG_RECOVERY_1 = "MEUCIBHRPaewwFdUYo4sLi9gZxN8zcD8R4L75F1UJNfbnkovAiEArzw9e7Zb++ar0V3w3hBlKkpAQvmGpjNYx9AXUtM4gZ0="
SIG_RECOVERY_STALE = "MEYCIQCGlEt7v/70AKpLopt1e6s6HOBx8QE9lGlLdz4m7jcKMwIhANNcqieDK/h/76DTzCCn090TJvJD5zUusaLLsuaQJgf+"
SIG_PIN_OTHER_FLEET = "MEYCIQDS2k3wibvpOtDdpZAcrma7oyagq530+heul627WYcgcwIhAJz60KXjpxuiP5NL/myWCBqmnTWdL7R+sH3Yd5ZlnpX7"
SIG_NOT_CANONICAL = "MEUCIGaY+YI+n9p0EM5KBEFtCtzYMd01jcUNMVAFiYBVbUXbAiEA5FBYh33D8+eXJXN5gGj2hkpaTkdr5A9eKIub6feSmaU="

# RFC 6979 A.2.5 (P-256 with SHA-256): a key and two signatures that nothing of ours made, for the curve constants.
RFC_KEY = (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
           0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
RFC_SIGNED = ((b"sample", 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
               0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
              (b"test", 0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
               0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083))

# ---- the values: fake, and only in this test
SID, KEY_SID, OTHER_SID = ("6f1c2a4e-8b3d-4e5f-9a7b-1c2d3e4f5a6b", "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d",
                           "8b3c4d5e-6f7a-4b2c-9d3e-4f5a6b7c8d9e")
REF, KEY_REF, OTHER_REF = ("bws://" + s for s in (SID, KEY_SID, OTHER_SID))
API_KEY = "sk-fake-only-central-20261024"
# a key that the vault makes itself, and the requests for it (make)
MADE_SID, NEXT_SID = "a1b2c3d4-0e1f-4a2b-8c3d-4e5f6a7b8c9d", "b2c3d4e5-1f2a-4b3c-9d4e-5f6a7b8c9d0e"
MADE_REF, NEXT_REF = "bws://" + MADE_SID, "bws://" + NEXT_SID
ASKS = [f"c0ffee0{n}-5d6e-4f70-8a9b-0c1d2e3f4a5b" for n in range(6)]
ROUTE = "https://metrics.example.org"
SALTS = {"password": "0f" * 16, "totp": "a5" * 16}
AKEY = "vps-central-agent-key-".ljust(43, "k")          # the agent key that a machine broker's caller fields carry
HUB_UID = os.getuid() + 1                               # the hub's user; this process is the vault's own user
EMPTY = json.dumps({"v": vault.STORE, "items": {}}, sort_keys=True)
FAKE_KEYGEN = """#!{python}
# Fake age-keygen: "-o FILE" makes a new key file with its public key line, and never writes over one.
import secrets, sys
public = "age1" + "".join(secrets.choice("023456789acdefghjklmnpqrstuvwxyz") for _ in range(58))
with open(sys.argv[2], "x") as f:
    f.write("# created: 2026-10-24T00:00:00Z\\n# public key: " + public + "\\nAGE-SECRET-KEY-1FAKECENTRAL\\n")
"""


def der(r, s):
    """The DER form of a signature, in base64, as CryptoKit writes it: each number in its shortest form, with a zero
    byte in front only when its high bit is set."""
    def integer(n):
        body = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big")
        return b"\x02" + bytes([len(body)]) + body
    numbers = integer(r) + integer(s)
    return base64.b64encode(b"\x30" + bytes([len(numbers)]) + numbers).decode()


# A third owner key whose private half this test holds, for the statements of the signed grants (DevOps plan V1):
# signed here with the curve of vault.py itself (owner_sign), so a new kind of statement needs no openssl. The
# verifier is proved above against openssl's own signatures and the vectors of RFC 6979.
OWNER_C_SECRET = 0x5A17C0FFEE5EED0F7E57B1A5ED0D1E7C0A2B3C4D5E6F708192A3B4C5D6E7F801


def owner_point(secret):
    """The base64 of 04 || X || Y of a private scalar's public point, as the app hands an owner key over."""
    x, y = vault.point_times(secret, vault.P256_G)
    return base64.b64encode(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")).decode()


OWNER_C = owner_point(OWNER_C_SECRET)


def owner_sign(statement, secret=OWNER_C_SECRET):
    """ECDSA P-256 over SHA-256 of the statement's UTF-8, in DER and base64, as CryptoKit signs it."""
    e = int.from_bytes(hashlib.sha256(statement.encode("utf-8")).digest(), "big")
    while True:
        k = secrets.randbelow(vault.P256_N - 1) + 1
        r = vault.point_times(k, vault.P256_G)[0] % vault.P256_N
        s = pow(k, -1, vault.P256_N) * (e + r * secret) % vault.P256_N
        if r and s:
            return der(r, s)


def grant(ref, agent, machine, at, kind="grant", fleet=FLEET):
    """A grant statement (machine None for an ungrant), canonical."""
    return canon(dict({"v": 1, "kind": kind, "fleet": fleet, "login": ref, "agent": agent, "at": at},
                      **({"machine": machine} if machine else {})))


def pooled(ref, at, kind="pool"):
    return canon({"v": 1, "kind": kind, "fleet": FLEET, "login": ref, "at": at})


def model_grant(ref, site, at, agent="vps", machine="vps"):
    """A model_grant statement, canonical: a grant of a model account's key that names its provider's site."""
    return canon({"v": 1, "kind": "model_grant", "fleet": FLEET, "login": ref, "agent": agent, "machine": machine,
                  "site": site, "at": at})


def halves(signature):
    return vault.der_signature(base64.b64decode(signature))


# ---- made-up devices of the owner's (F17): each key is the public half of a scalar from its name, which signs here
def scalar(name):
    found = hashlib.sha256(b"a key of the list of devices: " + name.encode()).digest()
    return int.from_bytes(found, "big") % (vault.P256_N - 1) + 1


def device(name, kind="mac", **changes):
    """The fields of one device in a statement and in the list: its keys come from its name."""
    made = {"device": name, "os": kind, "label": name.capitalize()}
    for key in ("sign", "list") + (("save",) if kind == "iphone" else ()):
        made[key] = changes.get(key) or owner_point(scalar(f"{name} {key}"))
    return made


def hashed(key):
    """The name of a public key in an end and in a record, written out here: the SHA-256 of its 65 bytes."""
    return hashlib.sha256(base64.b64decode(key)).hexdigest()


def hashes(one):
    return [hashed(one[key]) for key in ("sign", "list", "save") if key in one]


def never_held(count):
    """Names of keys that no list ever held."""
    return [hashlib.sha256(f"never held {n}".encode()).hexdigest() for n in range(count)]


def about(kind, at=T1, fleet=FLEET, **fields):
    """The canonical text of a statement about the list of devices."""
    return canon(dict({"v": 1, "kind": kind, "fleet": fleet, "at": at}, **fields))


def registered(value, salts=SALTS):
    """The fingerprints that the owner's app registers for a value: SHA-256 of salt + secret, for each secret of 8
    characters or more. Written out here rather than taken from vault.py, so the two are compared."""
    found = [("password", value["password"])] + ([("totp", value["totp"])] if "totp" in value else [])
    return [{"kind": kind, "hash": hashlib.sha256((salts[kind] + secret).encode()).hexdigest(), "len": len(secret)}
            for kind, secret in found if len(secret) >= 8]


def call(path, request):
    """One request on a broker's socket, as the hub's central_call makes it: one line out, one line in."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(10)
        conn.connect(path)
        conn.sendall((json.dumps(request) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


def leaky_age(real):
    """An age that gives what it should lock back in plain."""
    def run(argv, data, env=None):
        if argv[1:3] == ["-a", "-r"]:
            armored = vault.ARMOR + "\n" + data + "\n-----END AGE ENCRYPTED FILE-----\n"
            return subprocess.CompletedProcess(argv, 0, armored, "")
        return real(argv, data, env)
    return run


class Signatures(unittest.TestCase):
    """The owner's signature, verified in plain Python: P-256, DER read strictly, and any one of the owner's keys."""

    owners = {"owner_keys": [OWNER_A, OWNER_B]}

    def test_the_curve_is_p256_and_a_signature_that_nothing_of_ours_made_verifies(self):
        self.assertTrue(vault.on_curve(vault.P256_G))
        self.assertIsNone(vault.point_times(vault.P256_N, vault.P256_G))        # G has the order n
        self.assertTrue(vault.on_curve(RFC_KEY))
        n = vault.P256_N
        for message, r, s in RFC_SIGNED:
            digest = hashlib.sha256(message).digest()
            self.assertTrue(vault.ecdsa_verified(RFC_KEY, digest, r, s))
            self.assertFalse(vault.ecdsa_verified(RFC_KEY, hashlib.sha256(message + b".").digest(), r, s))
            self.assertFalse(vault.ecdsa_verified(RFC_KEY, digest, s, r))
            # r and s are in 1..n-1: s + n would be the same signature to a verifier that did not check it
            for halves_out_of_range in ((r, 0), (0, s), (n, s), (r, n), (r + n, s), (r, s + n)):
                self.assertFalse(vault.ecdsa_verified(RFC_KEY, digest, *halves_out_of_range))

    def test_a_signature_of_either_owner_key_verifies_and_no_other(self):
        self.assertTrue(vault.owner_signed(self.owners, PIN_1, SIG_PIN_1))          # key A
        self.assertTrue(vault.owner_signed(self.owners, PIN_2, SIG_PIN_2))          # key B: any owner key may sign
        self.assertFalse(vault.owner_signed(self.owners, PIN_2, SIG_PIN_1))         # a signature of another statement
        self.assertFalse(vault.owner_signed({"owner_keys": [OWNER_B]}, PIN_1, SIG_PIN_1))
        self.assertFalse(vault.owner_signed(self.owners, PIN_1, SIG_PIN_1_STRANGER))
        # The stranger's signature is a real one, of a key that is not the owner's.
        self.assertTrue(vault.owner_signed({"owner_keys": [STRANGER]}, PIN_1, SIG_PIN_1_STRANGER))

    def test_a_damaged_signature_is_refused(self):
        r, s = halves(SIG_PIN_1)
        n = vault.P256_N
        self.assertEqual(der(r, s), SIG_PIN_1)          # the test's own DER is CryptoKit's
        unpadded = SIG_UNPIN_3[:-2] + "1="              # other unused bits: the same bytes to a loose reader
        self.assertEqual(base64.b64decode(unpadded), base64.b64decode(SIG_UNPIN_3))
        for bad in (der(r ^ 1, s), der(r, s ^ (1 << 77)),                       # a flipped bit in r, in s
                    der(r, 0), der(0, s), der(n, s), der(r, n), der(r + n, s), der(r, s + n),     # out of 1..n-1
                    base64.b64encode(base64.b64decode(SIG_PIN_1) + b"\x00").decode(),         # a byte after the DER
                    SIG_PIN_1 + "\n", " " + SIG_PIN_1, SIG_UNPIN_3.rstrip("="), "", "not base64"):
            self.assertFalse(vault.owner_signed(self.owners, PIN_1, bad), bad)
        self.assertFalse(vault.owner_signed(self.owners, UNPIN_3, unpadded))
        self.assertTrue(vault.owner_signed(self.owners, UNPIN_3, SIG_UNPIN_3))
        # There is no low-s rule: CryptoKit can make either s, and (r, n - s) is the same signature.
        self.assertTrue(vault.owner_signed(self.owners, PIN_1, der(r, n - s)))

    def test_der_is_read_strictly(self):
        self.assertEqual(vault.der_signature(bytes.fromhex("3006020101020101")), (1, 1))
        self.assertEqual(vault.der_signature(bytes.fromhex("300702020080020101")), (128, 1))     # a needed zero byte
        for bad in ("3006020101020101" + "00",          # a byte after the sequence
                    "3106020101020101",                 # not a SEQUENCE
                    "308106020101020101",               # the long form of a short length
                    "3007020101020101", "3005020101020101",      # a length that is not the content's
                    "3009020101020101020101",           # three numbers
                    "3003020101",                       # one number
                    "3006020180020101",                 # a negative r
                    "300702020001020101",               # r with a zero byte that it does not need
                    "3006020100020101", "3006020101020100",      # r = 0, s = 0
                    "30050200020101",                   # a number of no bytes
                    "3006040101020101",                 # an OCTET STRING where a number belongs
                    "", "30", "3000"):
            self.assertIsNone(vault.der_signature(bytes.fromhex(bad)), bad)

    def test_an_owner_key_must_be_a_point_of_the_curve(self):
        self.assertTrue(vault.on_curve(vault.owner_key(OWNER_A)))
        raw, p = base64.b64decode(OWNER_A), vault.P256_P
        x, y = raw[1:33], int.from_bytes(raw[33:], "big")

        def b64(data):
            return base64.b64encode(data).decode()
        for bad in (b64(b"\x04" + x + ((y + 1) % p).to_bytes(32, "big")),     # a key not on the curve
                    b64(b"\x02" + x), b64(b"\x03" + raw[1:]),                 # a compressed key, another prefix
                    b64(raw[:-1]), b64(raw + b"\x00"),                        # 64 and 66 bytes
                    b64(b"\x04" + p.to_bytes(32, "big") + raw[33:]),          # x outside the field
                    b64(b"\x04" + bytes(64)),                                 # (0, 0)
                    OWNER_A.rstrip("="), OWNER_A + "\n", "", None, 7):
            with self.assertRaises(ValueError):
                vault.owner_key(bad)


class SecondOpinion(unittest.TestCase):
    """OpenSSL's ECDSA beside ours (the owner's "OpenSSL as a second check", 20 November 2026): an owner statement
    counts only when both take its signature, wherever the machine has an OpenSSL that passes the probe, for the
    central vault and for a machine broker's handover pin alike (both take it through owner_statement, which calls
    owner_signed_twice). owner_signed stays our ECDSA alone; the door and the hub take owner_signed_twice too."""

    owners = {"owner_keys": [OWNER_A, OWNER_B]}

    def setUp(self):
        vault._openssl.clear()
        self.addCleanup(vault._openssl.clear)
        self.logged = []
        logging = patch.object(vault, "log", self.logged.append)
        logging.start()
        self.addCleanup(logging.stop)

    def openssl(self):
        """The first OpenSSL or LibreSSL at an OpenSSL place (each one verifies P-256), found without the probe, which
        must take it: a fault of ours that makes the probe refuse every program (a wrong key head, swapped files, a
        wrong line) fails these tests, where a skip would hide it."""
        for program in vault.OPENSSL_PLACES:
            try:
                said = subprocess.run([program, "version"], capture_output=True, text=True, timeout=30).stdout
            except (OSError, subprocess.SubprocessError):
                continue
            if said.startswith(("OpenSSL ", "LibreSSL ")):
                self.assertEqual(vault.owner_verifier(), program)
                return program
        self.skipTest("this machine has no OpenSSL or LibreSSL")

    def test_a_forged_statement_is_refused_even_where_our_own_check_would_take_it(self):
        """The point of the second check: a fault of our ECDSA that takes a bad signature lets no machine key or
        recovery key that the owner did not sign into the central vault, on a machine that has OpenSSL."""
        self.openssl()
        with patch.object(vault, "ecdsa_verified", lambda *_: True):
            self.assertIs(vault.owner_signed_twice(self.owners, PIN_2, SIG_PIN_1), False)     # another statement's
            self.assertIs(vault.owner_signed_twice({"owner_keys": [OWNER_B]}, PIN_1, SIG_PIN_1), False)
            self.assertIs(vault.owner_signed_twice(self.owners, PIN_1, SIG_PIN_1), True)

    def test_openssl_reads_the_key_statement_and_signature_as_ours_does(self):
        """The key goes to OpenSSL as a P-256 public key and the signature as DER: RFC 6979's signatures, which
        nothing of ours made, and the owner's, verify there; a changed message or another key does not."""
        program = self.openssl()
        for message, r, s in RFC_SIGNED:
            self.assertIs(vault.openssl_verify_p256(program, RFC_KEY, message, vault.der_of(r, s)), True)
            self.assertIs(vault.openssl_verify_p256(program, RFC_KEY, message + b".", vault.der_of(r, s)), False)
        self.assertEqual(vault.der_of(*halves(SIG_PIN_1)), base64.b64decode(SIG_PIN_1))
        self.assertIs(vault.owner_signed_twice(self.owners, PIN_1, SIG_PIN_1), True)

    def test_a_probe_that_failed_once_is_tried_again_at_the_next_check(self):
        """A short fault of the first probe (a time-out under load, a full /tmp) does not turn the second check off
        for the life of the central vault."""
        program = self.openssl()
        vault._openssl.clear()
        real, calls = vault.openssl_verify_p256, []

        def faulty_once(*args):
            calls.append(args)
            return False if len(calls) == 1 else real(*args)
        with patch.object(vault, "openssl_verify_p256", faulty_once), \
                patch.object(vault, "OPENSSL_PLACES", (program,)):
            self.assertIsNone(vault.owner_verifier())
            self.assertEqual(vault.owner_verifier(), program)

    def test_a_program_that_takes_everything_is_no_second_opinion(self):
        """The probe's changed signature keeps out a program that says yes to everything, which would turn the second
        check off with no sign."""
        self.openssl()
        with patch.object(vault, "openssl_verify_p256", lambda *_: True):
            self.assertIsNone(vault.owner_verifier(again=True))

    def test_an_openssl_that_cannot_be_asked_refuses_this_statement_and_the_next_check_asks_it_again(self):
        """Loading the machine until a run runs out of time does not turn the second check off: an OpenSSL that is there
        and could not be asked refuses this one statement with None, the cause that owner_statement names, and a line
        in the log, with one run also where the owner's key is listed twice (one call stays within the hub's wait for
        the vault, under its one request lock). The program stays kept, so the next check asks it again and opens no
        probe that one failure could end: a forged statement that our ECDSA takes is still refused when OpenSSL then
        fails once on the probe's good signature. owner_signed runs no OpenSSL; the door and the hub take
        owner_signed_twice, and keep each statement's answer, so that OpenSSL runs once for each."""
        program = self.openssl()
        calls = []
        twice = {"owner_keys": [OWNER_A, OWNER_A, OWNER_B]}
        with patch.object(vault, "openssl_verify_p256", lambda *a: calls.append(a)):     # None: could not be asked
            self.assertTrue(vault.owner_signed(twice, PIN_1, SIG_PIN_1))
            self.assertIsNone(vault.owner_signed_twice(twice, PIN_1, SIG_PIN_1))
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(self.logged), 1)
        self.assertIn("OpenSSL could not be asked", self.logged[0])
        self.assertEqual(vault._openssl, [program])
        real, probes = vault.openssl_verify_p256, []

        def fails_once_on_the_probe(program, point, message, signature, until=None):
            if message == b"sample":
                probes.append(signature)
                if len(probes) == 1:
                    return False        # one failure with a normal exit, as after a fault inside OpenSSL
            return real(program, point, message, signature, until)
        with patch.object(vault, "openssl_verify_p256", fails_once_on_the_probe), \
                patch.object(vault, "OPENSSL_PLACES", (program,)), \
                patch.object(vault, "ecdsa_verified", lambda *_: True):
            self.assertIs(vault.owner_signed_twice(self.owners, PIN_2, SIG_PIN_1), False)     # another statement's
        self.assertIs(vault.owner_signed_twice(self.owners, PIN_1, SIG_PIN_1), True)
        self.assertEqual(vault.owner_verifier(), program)

    def test_a_probe_that_could_not_ask_refuses_and_a_place_with_no_program_leaves_it_to_ours(self):
        """A probe whose run could not be asked is no "none" (which would leave our own ECDSA alone), and it keeps the
        program that was kept; a place where no program can be started is a none."""
        program = self.openssl()
        with patch.object(vault, "openssl_verify_p256", lambda *_: None):
            self.assertEqual(vault.owner_verifier(again=True), vault.UNKNOWN)
        self.assertEqual(vault._openssl, [program])
        vault._openssl.clear()
        with patch.object(vault, "openssl_verify_p256", lambda *_: None):
            self.assertEqual(vault.owner_verifier(), vault.UNKNOWN)
            self.assertIsNone(vault.owner_signed_twice(self.owners, PIN_1, SIG_PIN_1))
        folder = tempfile.mkdtemp(prefix="fleet-p256-test-")
        self.addCleanup(shutil.rmtree, folder, True)
        missing, empty = os.path.join(folder, "openssl"), os.path.join(folder, "empty")
        with open(empty, "w") as f:
            f.write("")
        os.chmod(empty, 0o755)
        signature = vault.der_of(*RFC_SIGNED[0][1:])
        self.assertEqual(vault.openssl_verify_p256(missing, RFC_KEY, b"sample", signature), vault.ABSENT)
        self.assertEqual(vault.openssl_verify_p256(empty, RFC_KEY, b"sample", signature), vault.ABSENT)
        with patch.object(vault, "OPENSSL_PLACES", (missing, empty)):
            self.assertIsNone(vault.owner_verifier(again=True))
            self.assertIs(vault.owner_signed_twice(self.owners, PIN_1, SIG_PIN_1), True)
        self.assertEqual(vault.owner_verifier(again=True), program)

    def test_the_runs_of_one_check_share_its_time(self):
        """One check stays within the hub's wait for the central vault (it holds the vault's one request lock),
        however many OpenSSL places it probes: its runs share OPENSSL_WAIT, the run that is not done when it ends is
        ended, and the check refuses. Each place here holds a program that takes 0.2 seconds to take nothing: three
        runs cannot end in 0.5 seconds together, and with a full wait for each run they would, and our own ECDSA would
        decide alone."""
        folder = tempfile.mkdtemp(prefix="fleet-p256-test-")
        self.addCleanup(shutil.rmtree, folder, True)
        places = tuple(os.path.join(folder, name) for name in ("first", "second", "third"))
        for place in places:
            with open(place, "w") as f:
                f.write("#!/bin/sh\nexec sleep 0.2\n")
            os.chmod(place, 0o755)
        with patch.object(vault, "OPENSSL_PLACES", places), patch.object(vault, "OPENSSL_WAIT", 0.5):
            self.assertIsNone(vault.openssl_takes(RFC_KEY, b"sample", vault.der_of(*RFC_SIGNED[0][1:])))

    def test_a_program_that_stops_working_after_its_probe_refuses_nothing_by_itself(self):
        """An OpenSSL that passed its probe and later cannot run does not refuse every statement until a restart: a
        new probe finds none, and our own ECDSA decides, as on a machine with none. A program that the new probe finds,
        and that is gone by the check's last run, refuses as one that could not be asked (None, with its own words),
        not as a bad signature."""
        program = self.openssl()
        with patch.object(vault, "openssl_verify_p256", lambda *_: False):
            self.assertIs(vault.owner_signed_twice(self.owners, PIN_1, SIG_PIN_1), True)
            self.assertIs(vault.owner_signed_twice(self.owners, PIN_2, SIG_PIN_1), False)
        self.assertEqual(vault.owner_verifier(), program)          # the new probe found none: one is kept again
        said = iter([False, False, True, False, vault.ABSENT])     # the statement, the probe's good signature, the
        with patch.object(vault, "openssl_verify_p256", lambda *_: next(said)), \
                patch.object(vault, "OPENSSL_PLACES", (program,)):  # new probe's two, and the last run
            self.assertIsNone(vault.owner_signed_twice(self.owners, PIN_1, SIG_PIN_1))


class Configuration(unittest.TestCase):
    """The central vault's configuration, and a machine's broker's, which loads as it did."""

    def setUp(self):
        self.dir = Path(private_temp("fcc-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.dir.chmod(0o755)
        for name in ("age", "curl"):
            (self.dir / name).write_text("#!/bin/sh\nexit 0\n")
            (self.dir / name).chmod(0o755)
        self.good = {"central": True, "hub_uid": HUB_UID, "fleet": FLEET, "owner_keys": [OWNER_A, OWNER_B],
                     "age": str(self.dir / "age"), "age_key": "/var/lib/fleet-vault-central/age.key",
                     "store": "/var/lib/fleet-vault-central/store.age",
                     "store_key": "/var/lib/fleet-vault-central/store.key",
                     "socket": "/run/fleet-vault-central/vault.sock",
                     "state": "/var/lib/fleet-vault-central/central.json"}

    def written(self, conf):
        path = self.dir / "vault.json"
        path.write_text(json.dumps(conf) + "\n")
        path.chmod(0o644)
        return str(path)

    def refused(self, conf):
        with self.assertRaises(SystemExit) as refused:
            vault.load_config(self.written(conf))
        return str(refused.exception)

    def test_a_central_configuration_loads_and_admits_only_the_hubs_user(self):
        conf = vault.load_config(self.written(self.good))
        self.assertEqual(conf, self.good)
        self.assertTrue(vault.admitted(conf, HUB_UID))
        for uid in (os.getuid(), HUB_UID + 1, 0):
            self.assertFalse(vault.admitted(conf, uid))

    def test_a_central_configuration_of_any_other_shape_is_refused(self):
        for key in sorted(vault.CENTRAL_KEYS):                                    # one missing
            self.assertIn("needs exactly", self.refused({k: v for k, v in self.good.items() if k != key}), key)
        for extra in ({"hub": "http://100.80.1.2:8765"}, {"worker_uid": 1001}, {"worker_group": "fleet-agents"},
                      {"agent": "vps"}, {"region": "eu"}, {"token_file": "/var/lib/fleet-vault/bws-token"},
                      {"bws": "/usr/local/bin/bws"}, {"bws_config": "/etc/fleet-vault/bws.toml"},
                      {"curl": "/usr/bin/curl"}, {"ssh": "/usr/bin/ssh"}, {"sdk": "/usr/local/lib/x.so"},
                      {"sdk_sha256": "a" * 64}, {"write_project": "c0ffee00-0000-4000-8000-0000000000ea"}):
            self.assertIn("needs exactly", self.refused(dict(self.good, **extra)), extra)
        for central in (False, "true", 1, None):
            self.assertIn("needs exactly", self.refused(dict(self.good, central=central)), central)
        for uid in (os.getuid(), -1, True, "998", None):
            self.assertIn("hub_uid", self.refused(dict(self.good, hub_uid=uid)), uid)
        for fleet in (FLEET.upper(), FLEET[:-1], FLEET + "0", "g" * 16, 7):
            self.assertIn("fleet must be", self.refused(dict(self.good, fleet=fleet)), fleet)
        raw = base64.b64decode(OWNER_A)
        off_curve = base64.b64encode(raw[:-1] + bytes([raw[-1] ^ 1])).decode()       # Y one bit off: no point
        for keys in ([], [OWNER_A] * 9, OWNER_A, None):
            self.assertIn("owner_keys must list", self.refused(dict(self.good, owner_keys=keys)), keys)
        for keys in ([off_curve], [OWNER_A, off_curve], [OWNER_A.rstrip("=")], [OWNER_A, 7],
                     [base64.b64encode(b"\x02" + raw[1:33]).decode()]):
            self.assertIn("point of the curve", self.refused(dict(self.good, owner_keys=keys)), keys)
        for key in ("age", "age_key", "store", "store_key", "socket", "state"):
            self.assertIn(f"{key} must be an absolute path", self.refused(dict(self.good, **{key: "vault.file"})))
        loose = self.dir / "loose-age"                          # an age that another user could replace
        loose.write_text("#!/bin/sh\nexit 0\n")
        loose.chmod(0o777)
        self.assertIn("The age program", self.refused(dict(self.good, age=str(loose))))

    def test_a_machines_live_configuration_still_loads_as_it_did(self):
        """The shape of /etc/fleet-vault/vault.json on a machine today: its own store, its agents' group, curl and
        ssh. Nothing of the central vault changes it."""
        live = {"hub": "http://100.80.1.2:8765", "age_key": "/var/lib/fleet-vault/age.key",
                "socket": "/run/fleet-vault/vault.sock", "age": str(self.dir / "age"), "worker_group": "fleet-agents",
                "store": "/var/lib/fleet-vault/store.age", "store_key": "/var/lib/fleet-vault/store.key",
                "curl": str(self.dir / "curl"), "ssh": "/usr/bin/ssh"}
        me = pwd.getpwuid(os.getuid())
        agents = type("Group", (), {"gr_mem": ["fleet-vps"], "gr_gid": me.pw_gid + 9000})()
        with patch.object(vault.grp, "getgrnam", return_value=agents):
            conf = vault.load_config(self.written(live))
            self.assertEqual(conf, live)
            self.assertFalse(vault.admitted(conf, HUB_UID))
            with patch.object(vault.pwd, "getpwuid", return_value=type("User", (), {"pw_name": "fleet-vps",
                                                                                    "pw_gid": 5})()):
                self.assertTrue(vault.admitted(conf, 4242))
            # but never with a Bitwarden project: Founderizer has no Bitwarden backend any more, and the broker does
            # not start on one
            bitwarden = {k: v for k, v in live.items() if k not in ("store", "store_key")}
            bitwarden.update(region="eu", token_file="/var/lib/fleet-vault/bws-token", bws="/usr/local/bin/bws",
                             bws_config="/etc/fleet-vault/bws.toml")
            with self.assertRaises(SystemExit) as refused:
                vault.load_config(self.written(bitwarden))
            self.assertIn("Founderizer has no Bitwarden backend any more", str(refused.exception))


class CentralFixture:
    """A central vault for one test, as the hub's user asks it, with a stand-in age and its own store."""

    def setUp(self):
        self.dir = Path(private_temp("fc-"))                    # short: a Unix socket path has at most 104 bytes
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.dir.chmod(0o700)
        state = self.dir / "state"
        state.mkdir(mode=0o700)
        self.age = self.dir / "age"
        self.age.write_text(FAKE_AGE.format(python=sys.executable))
        self.age.chmod(0o755)
        self.keys = {}
        # The vault's two keys, in its state folder, and the keys that open its copies, which are not the vault's.
        for public in (CENTRAL_KEY, STORE_KEY, R1, R2, RR):
            path = (state if public in (CENTRAL_KEY, STORE_KEY) else self.dir) / f"{public[4]}.key"
            path.write_text(f"# created: 2026-10-24T00:00:00Z\n# public key: {public}\n"
                            f"AGE-SECRET-KEY-1FAKE{public[4].upper()}\n")
            path.chmod(0o600)
            self.keys[public] = path
        store = state / "store.age"
        store.write_text(self.lock(STORE_KEY, EMPTY))
        store.chmod(0o600)
        self.conf = {"central": True, "hub_uid": HUB_UID, "fleet": FLEET, "owner_keys": [OWNER_A, OWNER_B, OWNER_C],
                     "age": str(self.age), "age_key": str(self.keys[CENTRAL_KEY]), "store": str(store),
                     "store_key": str(self.keys[STORE_KEY]), "socket": str(self.dir / "c.sock"),
                     "state": str(state / "central.json")}
        self.logged = []
        for p in (patch.object(vault, "log", self.logged.append),
                  patch.object(vault, "hub", side_effect=AssertionError("the central vault called the hub"))):
            p.start()
            self.addCleanup(p.stop)

    # ---- helpers
    def lock(self, recipient, text):
        """A copy locked with the stand-in age: what the owner's app seals, or what the vault keeps."""
        return subprocess.run([str(self.age), "-a", "-r", recipient], input=text, capture_output=True, text=True,
                              check=True).stdout

    def opened(self, ciphertext, recipient):
        """What a copy holds for the holder of this key; None when that key does not open it."""
        r = subprocess.run([str(self.age), "-d", "-i", str(self.keys[recipient])], input=ciphertext,
                           capture_output=True, text=True)
        return r.stdout if r.returncode == 0 else None

    def ask(self, op, uid=HUB_UID, **fields):
        return vault.handle(self.conf, json.dumps(dict({"v": vault.PROTOCOL, "op": op}, **fields)), uid)

    def refused(self, op, **fields):
        with self.assertRaises(vault.Refused) as refused:
            self.ask(op, **fields)
        return str(refused.exception)

    def intake_fields(self, value=LOGIN, ref=REF, title="example.org · pilot-b", item="login", prints=None,
                      to=CENTRAL_KEY):
        return {"login": ref, "title": title, "item": item, "ciphertext": self.lock(to, json.dumps(value)),
                "salts": SALTS, "fingerprints": registered(value) if prints is None else prints}

    def intake(self, **given):
        return self.ask("intake", **self.intake_fields(**given))

    def items(self):
        return vault.LocalStore(self.conf).opened()

    def signed(self, op, statement, signature):
        return self.ask(op, statement=statement, signature=signature)

    def granted(self, statement, op=None):
        """One statement of the signed grants, signed with the third owner key here."""
        return self.ask(op or json.loads(statement)["kind"], statement=statement, signature=owner_sign(statement))

    def state(self):
        return json.loads(Path(self.conf["state"]).read_text())

    def beside(self, name):
        """A file beside the vault's state."""
        return Path(self.conf["state"]).parent / name


class CentralVault(CentralFixture, unittest.TestCase):
    """The central vault's operations."""

    # ---- who may ask, and what
    def test_only_the_hubs_user_may_ask(self):
        for uid in (os.getuid(), HUB_UID + 1, 0):           # the vault's own user, another user, root
            with self.assertRaises(vault.Refused) as refused:
                self.ask("status", uid=uid)
            self.assertEqual(str(refused.exception), "only the hub's user may ask the central vault")
        self.assertIs(self.ask("status")["central"], True)

    def test_a_central_vault_serves_nothing_of_a_machines_broker(self):
        for op in ("handover", "deposit", "withdraw", "read", "probe", "create", "request", "cancel", "place", "signin",
                   "nonsense", None, ["pin"]):
            self.assertEqual(self.refused(op, job=1, agent="vps", agent_key=AKEY), "unknown operation")

    def test_the_status_says_what_the_hub_needs_and_no_value(self):
        self.intake()
        initial_status = self.ask("status")
        vault.owner_key(initial_status.pop("door_sign_public"))
        self.assertEqual(initial_status, {"ok": True, "v": 2, "central": True, "recipient": CENTRAL_KEY,
                                          "store_recipient": STORE_KEY, "fleet": FLEET, "owner_keys": 3,
                                          "pins": {}, "recovery": None, "grants": [], "pool": [], "items": 1,
                                          "money": [], "stored": [REF], "unpooled": [], "default_pools": True,
                                          "removes": True, "replaces": True, "key_addresses": True,
                                          "hub_keys": True, "scan_tags": "v1", "hub_key_ids": {}, "values": {},
                                          "makes": True,
                                          "made": {}, "lists": True, "clients": None, "launches": True,
                                          "launch_pins": [], "source": None})
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        status = self.ask("status")
        self.assertEqual((status["pins"], status["recovery"]), ({"vps": {"recipient": R1, "at": T1}}, RR))
        self.assertNotIn(LOGIN["password"], json.dumps(status))
        self.assertNotIn("example.org", json.dumps(status))             # no title either

    # ---- the key of the hub's Google file (hub_key, UI-API.md 1.202)
    def test_hub_key_makes_the_key_of_the_hubs_google_file_once_and_gives_it_to_the_hubs_user_alone(self):
        first = self.ask("hub_key", name="google")
        self.assertEqual(set(first), {"ok", "key"})
        self.assertRegex(first["key"], r"^[0-9a-f]{64}$")
        path = Path(self.conf["state"]).parent / "hub-google.key"
        self.assertEqual((stat.S_IMODE(path.stat().st_mode), path.read_text()), (0o600, first["key"] + "\n"))
        self.assertEqual(self.ask("hub_key", name="google"), first)     # made once, never replaced
        vault.hub_key_make(str(path))           # two requests that make it at once: the link keeps the first key
        self.assertEqual(path.read_text(), first["key"] + "\n")
        self.assertEqual([p.name for p in path.parent.iterdir() if p.name.endswith(".new")], [])
        self.assertEqual(self.logged.count("hub_key: the key of the hub's google file"), 2)
        for uid in (os.getuid(), HUB_UID + 1, 0):           # the vault's own user, another user, root
            with self.assertRaises(vault.Refused):
                self.ask("hub_key", uid=uid, name="google")
        for name in ("mcp", None, "../google", "GOOGLE", ["google"]):
            self.assertEqual(self.refused("hub_key", name=name), "name must be one of: google, secret_scan")
        self.assertIs(self.ask("status")["hub_keys"], True)
        # The status names the key's id as the hub's atrest.key_id makes it (no key), so a running hub asks again
        # when the key that it holds is not this one; a key file that cannot be read has no id there.
        self.assertEqual(self.ask("status")["hub_key_ids"], {"google": atrest.key_id(bytes.fromhex(first["key"]))})
        # A key file that another user may read, or that holds no key, is refused, and never made again over.
        path.chmod(0o640)
        self.assertIn("mode 600", self.refused("hub_key", name="google"))
        self.assertEqual(self.ask("status")["hub_key_ids"], {})
        path.chmod(0o600)
        path.write_text("not a key\n")
        self.assertEqual(self.refused("hub_key", name="google"), "the vault google key file does not hold one key")
        self.assertEqual(path.read_text(), "not a key\n")
        path.write_text(first["key"] + "\n")
        # It is no value of the owner's: no export carries it.
        self.intake()
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        self.assertNotIn(first["key"], json.dumps(self.ask("export")))
        # A machine's broker serves no hub_key (it is one of the central vault's operations).
        self.assertIn("hub_key", vault.CENTRAL_OPERATIONS)

    # ---- the hub's scan key and the tags of its search (R14)
    def test_scan_tags_gives_the_tags_of_the_held_values_under_the_scan_key_that_hub_key_gave(self):
        """The hub's search finds a login in one pass over a text by the tag of its value (vault.scan_tag), which only a
        holder of the value can make: the central vault makes it, under the scan key that hub_key gave the hub, for
        each eligible value of the logins that the hub names with their salts, with the fingerprint that names the
        hub's row of it. None before the hub's first hub_key of that key (a tag of another key would find nothing),
        none for a login that the store does not hold, none for a value that a tag would give too much of (fewer than
        24 characters), none for a seed's form that is not its canonical one (an otpauth:// URI: a second view of the
        seed's characters), and no value or title in the answer. Each tag names its version (v1), so that a hub of
        another version finds that login by its hash; a vault whose functions do not give their known answer serves
        none (vault.SCAN_SOUND)."""
        seed = "JBSWY3DPEHPK3PXPGEZDGNBVGY3TQOJQ"
        value = dict(LOGIN, totp="otpauth://totp/x?secret=JBSW-Y3DP-EHPK-3PXP-GEZD-GNBV-GY3T-QOJQ")    # two forms
        self.intake(value=value, prints=vault.fingerprints(value, SALTS))
        logins = {REF: SALTS, OTHER_REF: SALTS}
        self.assertEqual(self.refused("scan_tags", logins=logins),
                         "the hub has no scan key from this vault yet: hub_key comes first")
        key = bytes.fromhex(self.ask("hub_key", name="secret_scan")["key"])
        self.assertEqual(self.ask("status")["hub_key_ids"], {"secret_scan": atrest.key_id(key)})
        with patch.object(vault, "SCAN_SOUND", False):
            self.assertIn("known answer of v1", self.refused("scan_tags", logins=logins))
            self.assertIsNone(self.ask("status")["scan_tags"])
        self.assertEqual(self.ask("status")["scan_tags"], "v1")
        answer = self.ask("scan_tags", logins=logins)
        secrets_of = {hashlib.sha256((SALTS[kind] + secret).encode()).hexdigest(): (kind, secret)
                      for kind, secret in (("password", value["password"]), ("totp", value["totp"]), ("totp", seed))}
        self.assertEqual(sorted(secrets_of[tag["hash"]][1] for tag in answer["tags"]),
                         sorted((value["password"], seed)))
        for tag in answer["tags"]:
            kind, secret = secrets_of[tag["hash"]]
            self.assertEqual(tag, {"login": REF, "kind": kind, "hash": tag["hash"], "len": len(secret),
                                   "tag": vault.scan_tag(key, secret)})
            self.assertTrue(tag["tag"].startswith("v1:" + atrest.key_id(key) + ":"))
        for secret in (value["password"], seed, "example.org"):
            self.assertNotIn(secret, json.dumps(answer))
        for logins in ({}, [REF], {REF: {"password": SALTS["password"]}}, {"bws://x": SALTS},
                       {f"bws://{n:08x}-5d6e-4f70-8a9b-0c1d2e3f4a5b": SALTS for n in range(vault.SCAN_TAGS_MOST + 1)}):
            self.assertIn("scan_tags names 1 to", self.refused("scan_tags", logins=logins))
        self.assertIn("scan_tags", vault.CENTRAL_OPERATIONS)

    # ---- intake
    def test_intake_saves_the_owners_value_under_its_reference(self):
        # the answer names the fingerprints of the value that the store holds now: no secret, the hub has them
        prints = sorted(registered(LOGIN), key=lambda x: (x["kind"], x["hash"], x["len"]))
        self.assertEqual(self.intake(), {"ok": True, "login": REF, "saved": "new", "fingerprints": prints})
        item = self.items()[SID]
        self.assertEqual((item["key"], item["note"]), ("example.org · pilot-b", "taken from the owner"))
        self.assertEqual(item["value"], canon(LOGIN))                   # the canonical JSON of the value
        self.assertEqual(self.intake(), {"ok": True, "login": REF, "saved": "same", "fingerprints": prints})   # a retry
        self.assertEqual(self.intake(ref=REF.upper().replace("BWS://", "bws://"))["login"], REF)
        other = dict(LOGIN, password="AnotherFakePassword-123456")      # another value under the same reference
        with self.assertRaises(vault.Refused) as refused:
            self.intake(value=other)
        self.assertIn("holds another value under this reference", str(refused.exception))
        self.assertEqual(self.items()[SID]["value"], canon(LOGIN))
        key = {"password": API_KEY}                                     # an API key needs no address
        self.assertEqual(self.intake(value=key, ref=KEY_REF, title="OPENAI_API_KEY", item="api_key")["saved"], "new")
        self.assertEqual(self.items()[KEY_SID]["value"], canon(key))
        on_disk = Path(self.conf["store"]).read_text()
        for secret in (LOGIN["password"], LOGIN["totp"], API_KEY):
            self.assertNotIn(secret, on_disk)

    def test_intake_refuses_a_value_that_is_not_the_one_the_owner_registered(self):
        mine = registered(LOGIN)
        self.assertEqual(len(mine), 2)                                  # the password and the authenticator seed
        other = registered(dict(LOGIN, password="AnotherFakePassword-123456"))
        for prints in (other, mine[:1], mine[1:], [],                   # another value's; the seed's or the password's
                       registered(LOGIN, {"password": "11" * 16, "totp": "22" * 16}),    # missing; none; other salts
                       [dict(mine[0], len=mine[0]["len"] + 1), mine[1]]):
            with self.assertRaises(vault.Refused) as refused:
                self.intake(prints=prints)
            self.assertEqual(str(refused.exception), "the value does not match what the owner registered")
        self.assertEqual(self.items(), {})
        # The rule of a deposit: each of the value's own fingerprints is registered, so the rows of a reference that
        # the owner registered more than once, or one row twice, still take the value that one of them describes.
        self.assertEqual(self.intake(prints=other + mine + [mine[0]])["saved"], "new")

    def test_intake_refuses_a_copy_that_it_cannot_open_or_read(self):
        def refusal(**changes):
            fields = dict(self.intake_fields(), **changes)
            with self.assertRaises(vault.Refused) as refused:
                self.ask("intake", **fields)
            return str(refused.exception)
        self.assertIn("cannot be opened with the central vault's key",
                      refusal(ciphertext=self.lock(R1, json.dumps(LOGIN))))           # sealed to another key
        self.assertIn("cannot be opened", refusal(ciphertext=vault.ARMOR + "\nbm90IGEgY29weQ==\n"))
        self.assertIn("holds no item", refusal(ciphertext=self.lock(CENTRAL_KEY, "not json")))
        self.assertIn("the login is invalid",                                          # a login with no address
                      refusal(ciphertext=self.lock(CENTRAL_KEY, json.dumps({"password": "x" * 9}))))
        for bad in ({"ciphertext": json.dumps(LOGIN)}, {"ciphertext": vault.ARMOR + "x" * vault.COPY_MAX},
                    {"ciphertext": None}, {"login": "sealed:4"}, {"login": "bws://not-a-uuid"}, {"title": ""},
                    {"title": "two\nlines"}, {"title": "x" * 201}, {"item": "card"}, {"salts": {"password": "0f" * 16}},
                    {"salts": None}, {"fingerprints": None}, {"fingerprints": [{"kind": "password"}]},
                    {"fingerprints": [dict(registered(LOGIN)[0], kind="pin")]}, {"fingerprints": registered(LOGIN) * 17},
                    {"fingerprints": [dict(registered(LOGIN)[0], len="26")]}):
            self.assertEqual(refusal(**bad), "the intake request is not valid", bad)
        self.assertEqual(self.items(), {})

    # ---- the owner's statements
    def test_a_pin_dated_more_than_a_day_ahead_is_not_kept(self):
        """Package 4 of the vault's gates: the central vault refuses a pin or an unpin whose `at` is more than a day after
        its own clock, so no pin from the future is recorded or kept, and the record before it stays. A statement is kept
        only when it is newer than the record, so a pin that the app signs now could not take the place of one from the
        future (the manager's reading of central_signed). Since choice C50 the same holds for each kind that
        central_signed takes (test_no_statement_of_any_kind_from_more_than_a_day_ahead_is_kept)."""
        now = int(time.time())

        def pinned(recipient, at):
            statement = pin(recipient, at)
            return {"statement": statement, "signature": owner_sign(statement)}
        self.assertEqual(self.refused("pin", **pinned(R2, now + 2 * 86400)),
                         "the owner's pin is dated more than a day after this vault's clock, so it is not kept")
        self.assertEqual(self.ask("status")["pins"], {})
        self.assertEqual(self.ask("pin", **pinned(R1, now + 86400 - 60))["saved"], "new")       # within a day: kept
        self.assertIn("as new or newer", self.refused("pin", **pinned(R2, now)))
        self.assertIn("as new or newer", self.refused("pin", **pinned(R2, now + 86400 - 60)))
        self.assertEqual(self.ask("status")["pins"], {"vps": {"recipient": R1, "at": now + 86400 - 60}})
        def unpinned(at):
            statement = canon({"v": 1, "kind": "unpin", "fleet": FLEET, "machine": "vps", "at": at})
            return {"statement": statement, "signature": owner_sign(statement)}
        self.assertEqual(self.refused("unpin", **unpinned(now + 3 * 86400)),
                         "the owner's unpin is dated more than a day after this vault's clock, so it is not kept")
        self.assertEqual(self.ask("status")["pins"], {"vps": {"recipient": R1, "at": now + 86400 - 60}})
        self.assertEqual(self.ask("unpin", **unpinned(now + 86400 - 30))["saved"], "removed")
        self.assertEqual(self.ask("status")["pins"], {})

    def test_no_statement_of_any_kind_from_more_than_a_day_ahead_is_kept(self):
        """Choice C50 (the review of 17 November 2026): the central vault keeps no statement of the owner's that is dated
        more than a day after its own clock, of any kind that central_signed takes, and the record before it stays. One
        from ahead would stay its record's newest until its time, so a later statement dated right, from a second Mac of
        the owner or after the app's GrantClock was cleared, could never end it. The app dates none so far ahead: at
        most GrantClock.ahead after its Mac's clock, and that clock and the hub's, which is the central vault's, differ
        by at most VaultPlan.clockSkew where the app checks them. A replace, which intake takes, is not checked so
        (VAULT.md, limit 24)."""
        now = int(time.time())
        far, near = now + 2 * 86400, now + 86400 - 60
        statements = {
            "grant": lambda at: grant(REF, "vps", "vps", at),
            "ungrant": lambda at: grant(REF, "vps", None, at, kind="ungrant"),
            "pool": lambda at: pooled(REF, at),
            "unpool": lambda at: pooled(REF, at, kind="unpool"),
            "recovery": lambda at: canon({"v": 1, "kind": "recovery", "fleet": FLEET, "recipient": RR, "at": at}),
        }
        for kind, make in statements.items():
            self.assertEqual(self.refused(kind, statement=make(far), signature=owner_sign(make(far))),
                             f"the owner's {kind} is dated more than a day after this vault's clock, so it is not kept")
        status = self.ask("status")
        self.assertEqual((status["grants"], status["pool"], status["recovery"]), ([], [], None))
        # within a day, each is kept as before, and one from further ahead still does not take its place
        self.assertEqual(self.granted(statements["grant"](near))["saved"], "new")
        self.assertEqual(self.granted(statements["pool"](near))["saved"], "new")
        self.assertEqual(self.granted(statements["recovery"](near))["saved"], "new")
        self.assertIn("more than a day after", self.refused("ungrant", statement=statements["ungrant"](far),
                                                            signature=owner_sign(statements["ungrant"](far))))
        status = self.ask("status")
        self.assertEqual(status["grants"], [{"login": REF, "agent": "vps", "machine": "vps"}])
        self.assertEqual(status["pool"], [REF])
        # the owner's app: a statement that it signs is never dated more than PIN_AHEAD after the vault's clock. A
        # published clone has no app folder, so nothing is held there; here a move of these Swift files fails the test
        app = os.path.join(leftovers.ROOT, "app", "Sources", "FleetCore")

        def constant(file, name):
            with open(os.path.join(app, file), encoding="utf-8") as f:
                found = re.findall(rf"public static let {name}(?:: Double)? = ([0-9][0-9 +-]*[0-9])\n", f.read())
            self.assertEqual(len(found), 1, f"{name} in {file}")
            return sum(int(term.replace(" ", "")) for term in re.findall(r"[+-]? *[0-9]+", found[0]))
        if os.path.isdir(os.path.join(leftovers.ROOT, "app")):
            self.assertLessEqual(constant("OwnerKey.swift", "ahead") + constant("CentralVaultPlan.swift", "clockSkew"),
                                 vault.PIN_AHEAD)

    def test_a_pin_is_kept_until_a_newer_statement_of_the_owner(self):
        self.assertEqual(self.signed("pin", PIN_1, SIG_PIN_1),
                         {"ok": True, "kind": "pin", "machine": "vps", "recipient": R1, "saved": "new"})
        self.assertEqual(self.signed("pin", PIN_1, SIG_PIN_1)["saved"], "same")             # a retry
        self.assertIn("as new or newer", self.refused("pin", statement=PIN_STALE, signature=SIG_PIN_STALE))
        self.assertEqual(self.signed("pin", PIN_2, SIG_PIN_2),                              # by the other owner key
                         {"ok": True, "kind": "pin", "machine": "vps", "recipient": R2, "saved": "replaced"})
        self.assertEqual(self.ask("status")["pins"], {"vps": {"recipient": R2, "at": T2}})
        self.assertEqual(self.signed("unpin", UNPIN_3, SIG_UNPIN_3),
                         {"ok": True, "kind": "unpin", "machine": "vps", "saved": "removed"})
        self.assertEqual(self.signed("unpin", UNPIN_3, SIG_UNPIN_3)["saved"], "same")
        self.assertEqual(self.ask("status")["pins"], {})
        # The unpin keeps its time, so the owner's older pins, which a hub could send again, stay old.
        for statement, signature in ((PIN_1, SIG_PIN_1), (PIN_2, SIG_PIN_2)):
            self.assertIn("as new or newer", self.refused("pin", statement=statement, signature=signature))
        self.assertEqual(self.state(), {"v": 1, "pins": {"vps": {"recipient": None, "at": T3}}, "recovery": None,
                                        "grants": {}, "pool": {}, "removed": {}})
        self.assertEqual(stat.S_IMODE(os.stat(self.conf["state"]).st_mode), 0o600)
        self.assertFalse(os.path.exists(self.conf["state"] + ".new"))

    def test_the_recovery_key_is_the_owners_too(self):
        self.assertEqual(self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1),
                         {"ok": True, "kind": "recovery", "recipient": RR, "saved": "new"})
        self.assertEqual(self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)["saved"], "same")
        self.assertIn("as new or newer",
                      self.refused("recovery", statement=RECOVERY_STALE, signature=SIG_RECOVERY_STALE))
        self.assertEqual(self.ask("status")["recovery"], RR)

    def test_a_statement_that_is_not_exactly_the_owners_is_refused(self):
        r, s = halves(SIG_PIN_1)
        cases = [
            ("pin", PIN_1, SIG_PIN_1_STRANGER, "valid signature of the owner"),        # a signature by another key
            ("pin", PIN_1, der(r ^ 1, s), "valid signature of the owner"),             # a flipped bit in r
            ("pin", PIN_1, der(r, 0), "valid signature of the owner"),                 # s = 0
            ("pin", PIN_1, der(r + vault.P256_N, s), "valid signature of the owner"),  # r >= n
            ("pin", PIN_1, base64.b64encode(base64.b64decode(SIG_PIN_1) + b"\x00").decode(),
             "valid signature of the owner"),                                         # a byte after the DER
            ("pin", pin(R2, T1), SIG_PIN_1, "valid signature of the owner"),          # another key than was signed
            ("pin", PIN_OTHER_FLEET, SIG_PIN_OTHER_FLEET, "for another fleet"),       # signed, for another fleet
            ("pin", PIN_NOT_CANONICAL, SIG_NOT_CANONICAL, "canonical form"),          # signed, not canonical
            ("pin", PIN_1 + " ", SIG_PIN_1, "canonical form"),
            ("unpin", PIN_1, SIG_PIN_1, "not a valid unpin statement"),               # a statement of another kind
            ("recovery", PIN_1, SIG_PIN_1, "not a valid recovery statement"),
            ("pin", UNPIN_3, SIG_UNPIN_3, "not a valid pin statement"),
            ("pin", canon(dict(json.loads(PIN_1), kind="unpin")), SIG_PIN_1, "not a valid pin statement"),
            ("pin", canon(dict(json.loads(PIN_1), v=True)), SIG_PIN_1, "not a valid pin statement"),
            ("pin", canon(dict(json.loads(PIN_1), at=float(T1))), SIG_PIN_1, "not a valid pin statement"),
            ("pin", canon(dict(json.loads(PIN_1), machine="VPS")), SIG_PIN_1, "not a valid pin statement"),
            ("pin", canon(dict(json.loads(PIN_1), recipient="age1short")), SIG_PIN_1, "not a valid pin statement"),
            ("pin", canon(dict(json.loads(PIN_1), note="x")), SIG_PIN_1, "not a valid pin statement"),
            ("pin", "[1]", SIG_PIN_1, "canonical form"),
            ("pin", None, SIG_PIN_1, "needs its statement and its signature"),
            ("pin", PIN_1, None, "needs its statement and its signature"),
        ]
        for op, statement, signature, said in cases:
            text = self.refused(op, statement=statement, signature=signature)
            self.assertIn(said, text, (op, statement, signature))
            for content in (R1, R2, FLEET, OTHER_FLEET, SIG_PIN_1, "vps", str(T1)):  # no error repeats the statement
                self.assertNotIn(content, text)
        # The owner's own signature, while this machine's OpenSSL cannot be asked: refused with that cause, which is
        # not the owner's signature.
        with patch.object(vault, "OPENSSL_PLACES", (sys.executable,)), \
                patch.object(vault, "openssl_verify_p256", lambda *_: None):
            text = self.refused("pin", statement=PIN_1, signature=SIG_PIN_1)
        self.assertIn("the vault could not check the owner's signature this time", text)
        self.assertNotIn("valid signature of the owner", text)
        self.assertFalse(os.path.exists(self.conf["state"]))             # nothing was kept
        self.assertEqual(self.signed("pin", PIN_1, der(r, vault.P256_N - s))["saved"], "new")    # no low-s rule

    def test_a_state_that_another_user_can_read_or_that_is_damaged_is_refused(self):
        self.signed("pin", PIN_1, SIG_PIN_1)
        state = Path(self.conf["state"])
        state.chmod(0o640)
        self.assertIn("mode 600", self.refused("status"))
        state.chmod(0o600)
        for damaged in ("{}", "not json", json.dumps({"v": 1, "pins": {"vps": {"recipient": "age1x", "at": T1}},
                                                       "recovery": None}),
                        json.dumps({"v": 1, "pins": {}, "recovery": None, "removed": {REF.upper(): T1}}),
                        json.dumps({"v": 1, "pins": {}, "recovery": None, "removed": {REF: "today"}}),
                        json.dumps({"v": 1, "pins": {}, "recovery": None, "values": {REF: {"sha256": "0" * 64}}}),
                        json.dumps({"v": 1, "pins": {}, "recovery": None, "values": {REF: {"sha256": "0" * 63, "at": T1}}}),
                        json.dumps({"v": 1, "pins": {}, "recovery": None,
                                    "values": {REF.upper(): {"sha256": "0" * 64, "at": T1}}}),
                        json.dumps({"v": 1, "pins": {}, "recovery": None, "values": {REF: {"sha256": "0" * 64, "at": "now"}}}),
                        json.dumps({"v": 1, "pins": {}, "recovery": None, "values": [REF]})):
            state.write_text(damaged)
            self.assertEqual(self.refused("seal", login=REF, machine="vps"), "the central vault's state cannot be read")

    # ---- seal
    def test_seal_locks_a_value_only_to_the_key_the_owner_pinned_for_that_machine(self):
        self.intake()
        self.granted(grant(REF, "vps", "vps", T1))
        self.assertIn("has not pinned a key for this machine", self.refused("seal", login=REF, machine="vps"))
        self.signed("pin", PIN_1, SIG_PIN_1)
        sealed = self.ask("seal", login=REF, machine="vps")
        self.assertEqual(set(sealed), {"ok", "login", "machine", "recipient", "title", "ciphertext", "sha256"})
        self.assertEqual((sealed["login"], sealed["machine"], sealed["recipient"], sealed["title"]),
                         (REF, "vps", R1, "example.org · pilot-b"))
        self.assertEqual(sealed["sha256"], hashlib.sha256(sealed["ciphertext"].encode()).hexdigest())
        self.assertEqual(self.opened(sealed["ciphertext"], R1), canon(LOGIN))   # the stored text, unchanged
        for other in (R2, CENTRAL_KEY, STORE_KEY):
            self.assertIsNone(self.opened(sealed["ciphertext"], other))
        self.assertNotIn(LOGIN["password"], json.dumps(sealed))
        # what a machine's broker does with it: deposit reads it as a delivered login
        self.assertEqual(vault.delivered(self.opened(sealed["ciphertext"], R1), "login"), LOGIN)
        self.granted(grant(OTHER_REF, "vps", "vps", T1))       # a grant of this machine's opens no other secret
        self.assertIn("has not pinned", self.refused("seal", login=REF, machine="studio"))
        self.assertEqual(self.refused("seal", login=OTHER_REF, machine="vps"), "the central vault has no such login")
        for bad in ({"login": "sealed:4", "machine": "vps"}, {"login": REF, "machine": "VPS"}, {"login": REF},
                    {"machine": "vps"}, {"login": REF, "machine": "vps\n"}, {"login": REF, "machine": 7}):
            self.assertEqual(self.refused("seal", **bad), "a seal request needs a login and a machine", bad)
        self.signed("pin", PIN_2, SIG_PIN_2)                    # a new key of the machine: the next copy is for it
        self.assertEqual(self.ask("seal", login=REF, machine="vps")["recipient"], R2)
        self.signed("unpin", UNPIN_3, SIG_UNPIN_3)
        self.assertIn("has not pinned", self.refused("seal", login=REF, machine="vps"))

    def test_seal_for_the_door_binds_login_target_digest_and_owner_grant_inside_the_ciphertext(self):
        """R06: a copy sealed for `door` embeds `door_envelope` signed by `central_vault`'s P-256 `door_sign` key and
        pins the first-seen `target` in `door_targets.json` so a compromised hub cannot later re-seal a `db:` secret as
        an `app:` setting, also not by the title of the owner's replace, which their statement does not sign."""
        self.intake(value={"password": "db-pass-123"}, ref=REF, title="DOOR_DB_SHOP_DB_KEY", item="api_key")
        status_pub = self.ask("status")["door_sign_public"]
        vault.owner_key(status_pub)
        door_pin = canon({"v": 1, "kind": "pin", "fleet": FLEET, "machine": "door", "recipient": R1, "at": T1})
        self.signed("pin", door_pin, owner_sign(door_pin))
        door_grant = grant(REF, "door", "door", T1)
        self.granted(door_grant)
        sealed = self.ask("seal", login=REF, machine="door", target="db:shop-db")
        opened = json.loads(self.opened(sealed["ciphertext"], R1))
        self.assertEqual(opened["password"], "db-pass-123")     # backward-compatible top-level password
        env = opened[vault.DOOR_ENVELOPE]
        self.assertEqual((env["v"], env["fleet"], env["machine"], env["login"], env["target"], env["central_pub"]),
                         (1, FLEET, "door", REF, "db:shop-db", status_pub))
        self.assertEqual(env["sha256"], hashlib.sha256(b"db-pass-123").hexdigest())
        self.assertTrue(vault.owner_signed({"owner_keys": [status_pub]}, env["central_statement"], env["central_sig"]))
        said = json.loads(env["central_statement"])     # the kind of key is signed: the door keeps it out of an app
        self.assertEqual((said["title"], said["login_shaped"], env["title"]), ("DOOR_DB_SHOP_DB_KEY", False,
                                                                              "DOOR_DB_SHOP_DB_KEY"))
        self.assertEqual(env["grant"]["statement"], door_grant)
        self.assertTrue(vault.owner_signed_twice(self.conf, env["grant"]["statement"], env["grant"]["signature"]))
        # First-seen target stays pinned in central_vault: omitting target keeps db:shop-db; changing target is refused
        again = json.loads(self.opened(self.ask("seal", login=REF, machine="door")["ciphertext"], R1))
        self.assertEqual(again[vault.DOOR_ENVELOPE]["target"], "db:shop-db")
        self.assertIn("already bound to another door target",
                      self.refused("seal", login=REF, machine="door", target="app:shop:LEAK"))
        self.assertIn("door seal target", self.refused("seal", login=REF, machine="door", target="bad target"))
        # The owner's replace with a title of the hub's that names an app's setting: refused, and the pin stays
        rotated = {"password": "db-pass-789"}
        forged = self.replace_fields(rotated, T2, title="app:shop:LEAK", item="api_key")
        self.assertIn("bound to another door target than its title names", self.refused("intake", **forged))
        self.assertEqual(vault.held_door_targets(self.conf)["targets"], {REF: "db:shop-db"})
        self.assertIn("already bound to another door target",
                      self.refused("seal", login=REF, machine="door", target="app:shop:LEAK"))
        # the same replace with the secret's own title: the value changes, the pin stays
        kept = self.replace_fields(rotated, T2, title="DOOR_DB_SHOP_DB_KEY", item="api_key")
        self.assertEqual(self.ask("intake", **kept)["saved"], "replaced")
        renewed = json.loads(self.opened(self.ask("seal", login=REF, machine="door")["ciphertext"], R1))
        self.assertEqual((renewed["password"], renewed[vault.DOOR_ENVELOPE]["target"]), ("db-pass-789", "db:shop-db"))
        self.intake(value=dict(LOGIN, password="db-pass-456"), ref=OTHER_REF, title="DOOR_DB_TWO_KEY")     # a login
        self.granted(grant(OTHER_REF, "door", "door", T1))
        self.assertIn("does not match the secret's kind",
                      self.refused("seal", login=OTHER_REF, machine="door", target="app:shop:LEAK"))
        login_env = json.loads(self.opened(self.ask("seal", login=OTHER_REF, machine="door")["ciphertext"],
                                           R1))[vault.DOOR_ENVELOPE]
        self.assertNotIn("target", login_env)
        self.assertTrue(json.loads(login_env["central_statement"])["login_shaped"])

    def test_seal_needs_the_owners_signed_grant_to_an_agent_of_that_machine_or_the_pool(self):
        """DevOps plan V1: a hub that is broken into can no longer have any value sealed to any pinned machine. The
        vault seals a secret only to a machine where the owner signed its grant to an agent, or when he signed it
        into the grantable pool, which the manager may hand to an agent on any machine."""
        self.intake()
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))
        self.assertEqual(self.granted(grant(REF, "studio", "studio", T1)),      # another machine's agent
                         {"ok": True, "kind": "grant", "login": REF, "agent": "studio", "machine": "studio",
                          "saved": "new"})
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))
        self.granted(grant(REF, "vps", "vps", T1))
        self.assertEqual(self.ask("seal", login=REF, machine="vps")["recipient"], R1)
        self.assertEqual(self.granted(grant(REF, "vps", None, T2, kind="ungrant")),
                         {"ok": True, "kind": "ungrant", "login": REF, "agent": "vps", "saved": "removed"})
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))
        # an agent that moved: its grant names its old machine until the owner signs the new one
        self.granted(grant(REF, "vps", "vps-2", T3))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))
        self.assertEqual(self.granted(pooled(REF, T1)),
                         {"ok": True, "kind": "pool", "login": REF, "saved": "new"})
        self.assertEqual(self.ask("seal", login=REF, machine="vps")["recipient"], R1)
        self.granted(pooled(REF, T2, kind="unpool"))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))
        status = self.ask("status")
        self.assertEqual((status["grants"], status["pool"]),
                         ([{"login": REF, "agent": "studio", "machine": "studio"},
                           {"login": REF, "agent": "vps", "machine": "vps-2"}], []))

    def test_a_default_pool_never_undoes_the_owners_unpool(self):
        """Owner feature pool_default (the Door area's read of 24 November 2026): the owner's app signs a default_pool
        for each secret of the hub's default, and the vault takes it as a pool; the owner's own unpool ("Only you") is
        ended only by their own pool. Bug: a hub that is broken into drops their choice from team.json, their app pools the
        secret again under the hood, and their "Only you" is gone with no word."""
        self.intake()
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.assertEqual(self.granted(pooled(REF, T1, kind="default_pool")),
                         {"ok": True, "kind": "default_pool", "login": REF, "saved": "new"})
        self.assertEqual(self.ask("seal", login=REF, machine="vps")["recipient"], R1)
        status = self.ask("status")
        self.assertEqual((status["pool"], status["unpooled"], status["default_pools"]), ([REF], [], True))
        self.granted(pooled(REF, T2, kind="unpool"))                    # their "Only you"
        again = pooled(REF, T3, kind="default_pool")
        self.assertIn("only their own pool statement puts it back",
                      self.refused("default_pool", statement=again, signature=owner_sign(again)))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))
        self.assertEqual(self.ask("status")["unpooled"], [REF])
        self.assertEqual(self.granted(pooled(REF, T3))["saved"], "new")                    # their own pool, later
        self.assertEqual(self.ask("seal", login=REF, machine="vps")["recipient"], R1)
        self.assertEqual(self.ask("status")["unpooled"], [])

    def test_a_key_that_moves_money_is_named_by_its_value_and_never_pooled_by_default(self):
        """The supervisor's decision of 24 November 2026 on the pool default: a key whose value moves money (Stripe's
        unrestricted secret key, live or test) stays the owner's to give. The vault reads that from the value itself
        and refuses its default_pool, so neither a name nor a hub that hides the mark gets it pooled by a round; the
        owner's own pool still opens it. A restricted key and a webhook secret stay in the default. Bugs: the default
        pools a key that charges and refunds, or a misleading name decides."""
        tail = "4eC39HqLyjWDarjtT1zdp7dc"
        money, restricted = "sk_" + "live_" + tail, "rk_" + "live_" + tail       # no key's shape in this file
        self.intake(value={"password": money}, ref=KEY_REF, title="STRIPE_READ_KEY", item="api_key")
        self.intake(value={"password": restricted}, ref=OTHER_REF, title="STRIPE_SECRET_KEY", item="api_key")
        self.intake(value={"password": "whsec_" + tail}, title="STRIPE_WEBHOOK_SECRET", item="api_key")
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.assertEqual(self.ask("status")["money"], [KEY_REF])
        self.assertEqual(self.ask("status")["stored"], sorted([REF, KEY_REF, OTHER_REF]))
        statement = pooled(KEY_REF, T1, kind="default_pool")
        self.assertIn("moves money", self.refused("default_pool", statement=statement, signature=owner_sign(statement)))
        for ref in (OTHER_REF, REF):
            self.assertEqual(self.granted(pooled(ref, T1, kind="default_pool"))["saved"], "new")
        self.assertEqual(self.granted(pooled(KEY_REF, T2))["saved"], "new")       # the owner's own pool opens it
        self.assertEqual(self.ask("seal", login=KEY_REF, machine="vps")["recipient"], R1)
        # a key that the owner gave the door: no default pools it, and a pool from before the grant seals it nowhere
        self.assertEqual(self.ask("seal", login=OTHER_REF, machine="vps")["recipient"], R1)
        self.granted(grant(OTHER_REF, "door", "door", T2))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=OTHER_REF, machine="vps"))
        statement = pooled(OTHER_REF, T3, kind="default_pool")
        self.assertIn("gave this secret to the door",
                      self.refused("default_pool", statement=statement, signature=owner_sign(statement)))
        # a default_pool for a name that holds no value yet: a later intake could put such a key under it
        empty = "bws://" + "9c4d5e6f-7a8b-4c3d-8e4f-5a6b7c8d9e0f"
        self.assertNotIn(empty, (REF, KEY_REF, OTHER_REF))
        statement = pooled(empty, T1, kind="default_pool")
        self.assertIn("holds no value of this secret yet",
                      self.refused("default_pool", statement=statement, signature=owner_sign(statement)))
        # the owner's replace of a pooled value with such a key takes it out of the pool: only their own pool ends that
        self.assertEqual(self.ask("intake", **self.replace_fields({"password": money}, T3, ref=REF,
                                                                  title="STRIPE_WEBHOOK_SECRET", item="api_key"))["saved"],
                         "replaced")
        self.assertEqual(self.state()["pool"][REF]["in"], False)
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))

    def test_the_owners_grant_to_the_door_ends_a_pool_from_before_it(self):
        """The Door area's read of the pool default: a secret that the owner gave the door goes by no pool, whichever
        came first. Bug: the grant only hides a pool from before it, so their later ungrant of the door, or a pool
        statement of theirs from before the grant that a hub held back, brings that pool back with no new word of
        theirs, and the next seal gives the door's key to an agent's machine."""
        self.intake()
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.granted(pooled(REF, T0, kind="default_pool"))
        self.granted(grant(REF, "door", "door", T2))
        held_back = pooled(REF, T1)                     # signed before the grant to the door
        self.assertIn("as new or newer", self.refused("pool", statement=held_back, signature=owner_sign(held_back)))
        self.granted(grant(REF, "door", None, T3, kind="ungrant"))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=REF, machine="vps"))
        again = pooled(REF, T3, kind="default_pool")
        self.assertIn("only their own pool statement puts it back",
                      self.refused("default_pool", statement=again, signature=owner_sign(again)))
        self.assertEqual(self.ask("status")["unpooled"], [REF])         # the hub keeps it the owner's (vault_unpooled)
        self.assertEqual(self.granted(pooled(REF, T3))["saved"], "new")                    # their own pool, later
        self.assertEqual(self.ask("seal", login=REF, machine="vps")["recipient"], R1)

    def test_a_signed_grant_is_kept_until_a_newer_statement_and_never_taken_from_the_hub_alone(self):
        statement = grant(REF, "vps", "vps", T2)
        self.assertEqual(self.granted(statement)["saved"], "new")
        self.assertEqual(self.granted(statement)["saved"], "same")                  # a retry
        self.assertIn("as new or newer", self.refused("grant", statement=grant(REF, "vps", "studio", T1),
                                                       signature=owner_sign(grant(REF, "vps", "studio", T1))))
        self.granted(grant(REF, "vps", None, T3, kind="ungrant"))
        old = grant(REF, "vps", "vps", T2)                                          # the hub sends the old one again
        self.assertIn("as new or newer", self.refused("grant", statement=old, signature=owner_sign(old)))
        self.assertEqual(self.state()["grants"], {REF: {"vps": {"machine": None, "at": T3}}})
        # Only the owner's key signs: the hub's own statement, or one of another fleet, is refused
        stranger = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
        newer = grant(REF, "vps", "vps", T3 + 60)
        self.assertIn("valid signature of the owner",
                      self.refused("grant", statement=newer, signature=owner_sign(newer, stranger)))
        other = grant(REF, "vps", "vps", T3 + 60, fleet=OTHER_FLEET)
        self.assertIn("for another fleet", self.refused("grant", statement=other, signature=owner_sign(other)))
        for bad in (grant(REF.upper().replace("BWS", "bws"), "vps", "vps", T3 + 60),
                    grant(REF, "VPS", "vps", T3 + 60), grant("sealed:4", "vps", "vps", T3 + 60),
                    grant(REF, "vps\n", "vps", T3 + 60),       # match with $ took it (Door's `$` triage, S7)
                    canon({"v": 1, "kind": "grant", "fleet": FLEET, "login": REF, "agent": "vps", "at": T3 + 60}),
                    canon({"v": 1, "kind": "pool", "fleet": FLEET, "login": REF, "machine": "vps", "at": T3 + 60})):
            kind = json.loads(bad)["kind"]
            self.assertIn(f"not a valid {kind} statement", self.refused(kind, statement=bad,
                                                                           signature=owner_sign(bad)), bad)
        # What an older vault kept for "vps\n" stays, and neither file becomes unreadable for it: a state that cannot be
        # read holds every request, and a file of the door's grants that cannot be read loses each signed grant in it
        held = self.state()
        held["grants"][REF]["vps\n"] = held["grants"][REF]["vps"]
        Path(self.conf["state"]).write_text(json.dumps(held))
        entry = {"at": T3, "statement": "kept", "signature": "kept"}
        vault.keep_file(vault.beside(self.conf, vault.DOOR_GRANTS), {"v": 1, "grants": {REF: {"door\n": entry}}}, "door grants")
        self.granted(grant(REF, "vps", "vps", T3 + 60))
        self.assertEqual(set(self.state()["grants"][REF]), {"vps", "vps\n"})
        self.assertEqual(vault.held_door_grants(self.conf)["grants"], {REF: {"door\n": entry}})

    # ---- the typed model-key grant (model_grant)
    GROK = "https://api.x.ai"
    GROK_SID, ROUTER_SID = "d4e5f6a7-2b3c-4d4e-8f5a-6b7c8d9e0f1a", "e5f6a7b8-3c4d-4e5f-9a6b-7c8d9e0f1a2b"
    GROK_REF, ROUTER_REF = "bws://" + GROK_SID, "bws://" + ROUTER_SID

    def model_key(self, ref, url, password="fake-model-key-only-central-20261201", title="GROK_API_KEY"):
        """An API key that the owner saved with its site, as the app's key page saves it (ModelProvider.keySite)."""
        value = {"password": password} if url is None else {"password": password, "url": url}
        return self.intake(value=value, ref=ref, title=title, item="api_key")

    def test_the_model_sites_are_the_sites_of_lifecycles_key_providers(self):
        """The central vault's copy of the providers' sites (MODEL_SITES), which it runs alone, and the vector of the
        apps' signers (app/vectors/owner-model-grant.json), which holds the Mac's table to them. Bugs: a provider joins
        lifecycle.KEY_PROVIDERS and the vault refuses every model_grant of its key, or a site leaves and stays here;
        the vector is not made again, so an app signs a site that the vault refuses."""
        import lifecycle
        self.assertEqual(vault.MODEL_SITES, tuple(p["site"] for p in lifecycle.KEY_PROVIDERS.values()))
        if os.path.isdir(os.path.join(leftovers.ROOT, "app")):           # a published clone has no app folder
            with open(os.path.join(leftovers.ROOT, "app", "vectors", "owner-model-grant.json"), encoding="ascii") as f:
                held = json.load(f)
            self.assertEqual([(c["provider"], c["fields"]["site"]) for c in held["cases"]],
                             [(name, p["site"]) for name, p in lifecycle.KEY_PROVIDERS.items()])
            for case in held["cases"]:
                self.assertEqual(canon(case["fields"]), case["statement"])
                self.assertTrue(vault.owner_signed({"owner_keys": [held["public_key"]]}, case["statement"],
                                                   case["signature"]))

    def test_a_model_grant_is_kept_as_a_grant_for_a_key_saved_for_its_providers_site(self):
        """The typed model-key grant (1 December 2026): the owner's app signs model_grant where the hub names the key
        of an agent's account, and the vault keeps it as the record of a grant, with its signer, when the key's own
        saved site is the statement's. Bugs: a model_grant keeps no record, so seal never gives the agent its key; its
        signer is not kept; or a retry of it is refused."""
        self.model_key(self.GROK_REF, self.GROK + "/v1")       # a path of the site's: its origin is the site
        self.signed("pin", PIN_1, SIG_PIN_1)
        statement = model_grant(self.GROK_REF, self.GROK, T1)
        self.assertEqual(self.granted(statement), {"ok": True, "kind": "model_grant", "login": self.GROK_REF,
                                                   "agent": "vps", "machine": "vps", "saved": "new"})
        self.assertEqual(self.state()["grants"], {self.GROK_REF: {"vps": {"machine": "vps", "at": T1}}})
        signer = json.loads(self.beside("signers.json").read_text())["grants"][self.GROK_REF]["vps"]
        self.assertEqual((signer["by"], signer["at"]), (hashed(OWNER_C), T1))
        self.assertEqual(self.ask("seal", login=self.GROK_REF, machine="vps")["recipient"], R1)
        self.assertEqual(self.granted(statement)["saved"], "same")                  # a retry
        older = model_grant(self.GROK_REF, self.GROK, T0)
        self.assertIn("as new or newer", self.refused("model_grant", statement=older, signature=owner_sign(older)))
        self.granted(grant(self.GROK_REF, "vps", None, T2, kind="ungrant"))         # the owner's ungrant ends it
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=self.GROK_REF, machine="vps"))
        # the kind is in the signed bytes: a grant is no model_grant, and a model_grant no grant
        plain = grant(self.GROK_REF, "vps", "vps", T3)
        self.assertIn("not a valid model_grant statement",
                      self.refused("model_grant", statement=plain, signature=owner_sign(plain)))
        typed = model_grant(self.GROK_REF, self.GROK, T3)
        self.assertIn("not a valid grant statement",
                      self.refused("grant", statement=typed, signature=owner_sign(typed)))
        for bad in (canon(dict(json.loads(typed), site=7)), canon({k: v for k, v in json.loads(typed).items()
                                                                  if k != "site"})):
            self.assertIn("not a valid model_grant statement",
                          self.refused("model_grant", statement=bad, signature=owner_sign(bad)))
        # CEX-12a: anchored vault & onboard regexes must reject trailing newline with .match()
        import onboard
        self.assertIsNone(vault.GROUP_NAME.match("staff\n"))
        self.assertIsNone(vault.AGENT_NAME.match("alice\n"))
        self.assertIsNone(onboard.USER_RE.match("root\n"))
        self.assertIsNone(onboard.GENERATION_RE.match("gen1\n"))
        # AUD-06 (Z3 INV-14A/B): replacing a model_grant secret with a money/login/other-site secret must revoke it
        ref_r = "bws://c9d0e1f2-7a8b-4c9d-9e0f-1a2b3c4d5e6f"
        self.model_key(ref_r, self.GROK, title="GROK_REPLACE_KEY")
        self.assertEqual(self.granted(model_grant(ref_r, self.GROK, T1))["saved"], "new")
        self.assertEqual(self.ask("seal", login=ref_r, machine="vps")["recipient"], R1)
        stripe_val = {"password": "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc", "url": self.GROK}
        self.ask("intake", **self.replace_fields(stripe_val, T2, ref=ref_r, title="GROK_REPLACE_KEY", item="api_key"))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=ref_r, machine="vps"))
        ref_l = "bws://d0e1f2a3-8b9c-4d0e-9f0a-2b3c4d5e6f7a"
        self.model_key(ref_l, self.GROK, title="GROK_LOGIN_KEY")
        self.assertEqual(self.granted(model_grant(ref_l, self.GROK, T1))["saved"], "new")
        login_val = dict(LOGIN, url=self.GROK)
        self.ask("intake", **self.replace_fields(login_val, T2, ref=ref_l, title="GROK_LOGIN_KEY"))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=ref_l, machine="vps"))
        # Origin-change replace revokes model_grant; URL-less rotation of a non-money key keeps it via kept_address
        ref_o = "bws://e1f2a3b4-9c0d-4e1f-8a0b-3c4d5e6f7a8b"
        self.model_key(ref_o, self.GROK, title="GROK_ORIGIN_KEY")
        self.assertEqual(self.granted(model_grant(ref_o, self.GROK, T1))["saved"], "new")
        self.ask("intake", **self.replace_fields({"password": "rotated-grok-key-value"}, T2, ref=ref_o,
                                                 title="GROK_ORIGIN_KEY", item="api_key"))
        self.assertEqual(self.ask("seal", login=ref_o, machine="vps")["recipient"], R1)
        self.ask("intake", **self.replace_fields({"password": "other-site-key", "url": "https://api.example.com"},
                                                 T3, ref=ref_o, title="GROK_ORIGIN_KEY", item="api_key"))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=ref_o, machine="vps"))
        # Adding a DOOR_MACHINE grant AFTER a model_grant revokes the model_grant (even if pooled)
        ref_d = "bws://f2a3b4c5-0d1e-4f2a-9b1c-4d5e6f7a8b9c"
        self.model_key(ref_d, self.GROK, title="GROK_DOOR_KEY")
        self.assertEqual(self.granted(model_grant(ref_d, self.GROK, T1))["saved"], "new")
        p_stmt = pooled(ref_d, T1)
        self.ask("pool", statement=p_stmt, signature=owner_sign(p_stmt))
        d_stmt = grant(ref_d, "door", "door", T2)
        self.ask("grant", statement=d_stmt, signature=owner_sign(d_stmt))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=ref_d, machine="vps"))
        # Retiring a site from MODEL_SITES fails closed in seal() for that site only, without wiping other model_grants
        ref_ret = "bws://a3b4c5d6-1e2f-4a3b-8c2d-5e6f7a8b9c0d"
        self.model_key(ref_ret, self.GROK, title="GROK_RETIRE_KEY")
        self.assertEqual(self.granted(model_grant(ref_ret, self.GROK, T1))["saved"], "new")
        with patch.object(vault, "MODEL_SITES", tuple(s for s in vault.MODEL_SITES if s != self.GROK)):
            self.assertIn("no valid grant", self.refused("seal", login=ref_ret, machine="vps"))
        # Corrupt model_grants.json fails closed in seal() rather than upgrading model_grants to unrestricted grants
        mg_path = vault.beside(self.conf, vault.MODEL_GRANTS)
        good_mg = Path(mg_path).read_text()
        Path(mg_path).write_text("{corrupt")
        try:
            self.assertIn("model_grants", self.refused("seal", login=ref_ret, machine="vps"))
        finally:
            Path(mg_path).write_text(good_mg)
        # Owner plain grant supersedes model_grant cleanly
        plain_g = grant(ref_ret, "vps", "vps", T2)
        self.ask("grant", statement=plain_g, signature=owner_sign(plain_g))
        self.assertNotIn(ref_ret, vault.held_model_grants(self.conf)["grants"])

    def test_a_model_grant_gives_no_secret_but_a_key_of_its_providers_site(self):
        """The typed model-key grant: a hub that is broken into names any secret as an account's key, and the owner's
        app signs model_grant for it. The vault keeps none for a site that is no model provider's, a reference with no
        value, a value saved for another site or with none, a sign-in login, a key that moves money, the door's
        machine, or a key that the owner gave the door. Bug: one of these checks is gone, and one press of Try again
        gives that agent's server the secret."""
        def refused(ref, site=self.GROK, at=T1):
            statement = model_grant(ref, site, at)
            return self.refused("model_grant", statement=statement, signature=owner_sign(statement))
        self.signed("pin", PIN_1, SIG_PIN_1)
        # a site that is no model provider's, also for a key saved for that very site
        self.model_key(KEY_REF, "https://api.stripe.com", title="PAYMENTS_KEY")
        self.assertIn("is not a model provider's", refused(KEY_REF, site="https://api.stripe.com"))
        # a reference that holds no value yet: a later intake could put any key under it
        self.assertIn("holds no value of this secret yet", refused(self.GROK_REF))
        # a value saved for another site, for none, or for the site with another scheme or port
        self.model_key(self.ROUTER_REF, "https://openrouter.ai", title="OPENROUTER_API_KEY")
        self.assertIn("not saved for the site of this model_grant", refused(self.ROUTER_REF))
        self.assertIn("not saved for the site of this model_grant", refused(KEY_REF))
        self.intake()                                                           # a login of example.org
        self.assertIn("not saved for the site of this model_grant", refused(REF))
        # the owner's sign-in at a model site that takes one (a user name and a seed): a login, never a key
        signin = "bws://b8c9d0e1-6f7a-4b8c-8d9e-0f1a2b3c4d5e"
        self.intake(value=dict(LOGIN, url="https://openrouter.ai"), ref=signin, title="openrouter.ai · owner")
        self.assertIn("is a sign-in login, not a key", refused(signin, site="https://openrouter.ai"))
        for n, url in enumerate((None, "http://api.x.ai", "https://api.x.ai:8443", "https://eu.api.x.ai")):
            ref = f"bws://f6a7b8c9-4d5e-4f6a-8b7c-8d9e0f1a2b3{n}"
            self.model_key(ref, url, title=f"GROK_API_KEY_{n}")
            self.assertIn("not saved for the site of this model_grant", refused(ref), url)
        # a key that moves money, saved for a model site: its value says so, never its name
        tail = "4eC39HqLyjWDarjtT1zdp7dc"
        money = "bws://a7b8c9d0-5e6f-4a7b-9c8d-9e0f1a2b3c4d"
        self.model_key(money, self.GROK, password="sk_" + "live_" + tail, title="GROK_API_KEY_M")
        self.assertIn("moves money", refused(money))
        # a key for the door's machine: the door's grants are the owner's own
        self.model_key(self.GROK_REF, self.GROK)
        statement = model_grant(self.GROK_REF, self.GROK, T1, agent="door", machine="door")
        self.assertIn("never to the door", self.refused("model_grant", statement=statement,
                                                        signature=owner_sign(statement)))
        # a key that the owner gave the door
        self.granted(grant(self.GROK_REF, "door", "door", T1))
        self.assertIn("gave this secret to the door", refused(self.GROK_REF, at=T2))
        # nothing of these is a grant now, and no copy of them goes to the agent's server
        self.assertEqual(self.ask("status")["grants"], [{"login": self.GROK_REF, "agent": "door", "machine": "door"}])
        for ref in (KEY_REF, self.ROUTER_REF, REF, signin, money, self.GROK_REF):
            self.assertIn("has signed no grant of this secret", self.refused("seal", login=ref, machine="vps"))

    def test_a_sealed_copy_that_holds_a_value_in_plain_is_not_given(self):
        self.intake()
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.granted(pooled(REF, T1))
        with patch.object(vault, "run", leaky_age(vault.run)):
            self.assertEqual(self.refused("seal", login=REF, machine="vps"),
                             "the sealed copy was not locked, so it is not given")

    # ---- inventory and export
    def test_the_inventory_names_the_references_and_nothing_else(self):
        self.assertEqual(self.ask("inventory"), {"ok": True, "logins": []})
        self.intake(value={"password": API_KEY}, ref=KEY_REF, title="OPENAI_API_KEY", item="api_key")
        self.intake()
        self.assertEqual(self.ask("inventory"), {"ok": True, "logins": sorted([REF, KEY_REF])})

    # ---- remove (Remove from Founderizer, 6 November 2026)
    def test_remove_takes_out_only_a_value_that_no_grant_or_pool_of_the_owner_names(self):
        """A removal needs no statement of the owner's, because it gives no value to anybody. But while his signed
        grant or pool names a secret, a hub that is broken into cannot take it away."""
        self.intake()
        self.intake(value={"password": API_KEY}, ref=KEY_REF, title="OPENAI_API_KEY", item="api_key")
        self.granted(grant(REF, "vps", "vps", T1))
        self.assertEqual(self.refused("remove", login=REF),
                         "a grant or the pool that the owner signed still names this login, so it is not removed")
        self.granted(grant(REF, "vps", None, T2, kind="ungrant"))
        self.granted(pooled(REF, T2))
        self.assertIn("still names this login", self.refused("remove", login=REF))
        self.assertEqual(sorted(self.items()), sorted([SID, KEY_SID]))         # a refusal removes nothing
        self.granted(pooled(REF, T3, kind="unpool"))
        self.assertEqual(self.ask("remove", login="bws://" + SID.upper()),
                         {"ok": True, "login": REF, "removed": "removed"})
        self.assertEqual(self.ask("inventory"), {"ok": True, "logins": [KEY_REF]})
        self.assertEqual(self.ask("status")["items"], 1)
        self.assertEqual(self.ask("remove", login=REF), {"ok": True, "login": REF, "removed": "absent"})   # asked again
        self.assertEqual(self.items()[KEY_SID]["value"], canon({"password": API_KEY}))     # the other value stays
        # A removed name takes no value again, not even the same one: else a hub that is broken into could remove a
        # value that nobody holds yet and put its own under the owner's name, for his next grant to send.
        for value in (LOGIN, dict(LOGIN, password="TheHubsOwnFakePassword-1")):
            self.assertEqual(self.refused("intake", **self.intake_fields(value=value)),
                             "this login was removed from the fleet, so no value is taken under its name again")
        self.assertEqual(set(self.state()["removed"]), {REF})
        self.assertEqual(self.intake(value={"password": API_KEY}, ref=KEY_REF, title="OPENAI_API_KEY",
                                     item="api_key")["saved"], "same")                    # another name: as before
        for bad in ({}, {"login": "sealed:4"}, {"login": 7}, {"login": REF + "\n"}, {"login": [REF]}):
            self.assertEqual(self.refused("remove", **bad), "a remove request needs a login", bad)
        self.assertEqual([line for line in self.logged if line.startswith("remove:")],
                         [f"remove: {REF} removed", f"remove: {REF} absent"])

    def test_a_removal_that_stops_halfway_still_keeps_the_name(self):
        """The name is kept before the value goes, so a store that cannot be written leaves the value and the name,
        and the next removal ends it."""
        self.intake()
        with patch.object(vault.LocalStore, "keep", side_effect=vault.Refused("the vault store could not be saved")):
            self.assertEqual(self.refused("remove", login=REF), "the vault store could not be saved")
        self.assertIn(SID, self.items())
        self.assertEqual(set(self.state()["removed"]), {REF})
        self.assertIn("removed from the fleet", self.refused("intake", **self.intake_fields()))
        self.assertEqual(self.ask("remove", login=REF)["removed"], "removed")
        self.assertEqual(self.ask("inventory"), {"ok": True, "logins": []})

    # ---- replace: a new value under a reference that the vault holds, only with the owner's signed statement
    def replace_fields(self, value, at, ref=REF, sign=owner_sign, said=None, **given):
        """An intake with the owner's replace statement about its own sealed copy, signed with the third owner key.
        said: fields of the statement that are other than the right ones."""
        fields = self.intake_fields(value=value, ref=ref, **given)
        statement = canon(dict({"v": 1, "kind": "replace", "fleet": FLEET, "login": ref, "at": at,
                                "sha256": hashlib.sha256(fields["ciphertext"].encode()).hexdigest()}, **(said or {})))
        return dict(fields, statement=statement, signature=sign(statement))

    def test_a_signed_replace_puts_the_new_value_in_the_place_of_the_old_one(self):
        self.intake()
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.assertNotIn("values", self.state())        # until the first replace, a file that the old program reads
        new = dict(LOGIN, password="TheNewFakePassword-20261113")
        fields = self.replace_fields(new, T2)
        self.assertEqual(self.ask("intake", **fields),
                         {"ok": True, "login": REF, "saved": "replaced",
                          "fingerprints": sorted(registered(new), key=lambda x: (x["kind"], x["hash"], x["len"]))})
        item = self.items()[SID]
        self.assertEqual((item["value"], item["note"]), (canon(new), "taken from the owner"))
        self.assertEqual(len(self.items()), 1)                          # the same reference: no second item
        self.assertNotIn(LOGIN["password"], json.dumps(self.items()))   # the old value left the store
        self.assertNotIn(LOGIN["password"], Path(self.conf["store"]).read_text())
        self.assertEqual(self.state()["values"], {REF: {"sha256": json.loads(fields["statement"])["sha256"], "at": T2}})
        self.assertEqual(self.ask("intake", **fields)["saved"], "same")     # the same statement again: a retry
        # what the owner signed before stays: the pin, and a seal gives the new value
        self.granted(grant(REF, "vps", "vps", T2))
        sealed = self.ask("seal", login=REF, machine="vps")
        self.assertEqual(json.loads(self.opened(sealed["ciphertext"], R1)), new)
        # with a statement, a login that the store does not hold is saved as new
        key = {"password": API_KEY}
        self.assertEqual(self.ask("intake", **self.replace_fields(key, T2, ref=KEY_REF, title="OPENAI_API_KEY",
                                                                  item="api_key"))["saved"], "new")
        self.assertEqual([line for line in self.logged if line.startswith("intake:")][1:3],
                         [f"intake: {REF} replaced, with the owner's replace statement",
                          f"intake: {REF} same, with the owner's replace statement"])

    def test_a_replace_keeps_the_address_of_the_key_when_the_new_value_names_none(self):
        """The owner saved a key with the address of its service, and an agent's vault sends the key there for it
        (call_api). In Add secret the address is optional, so the new value of a replace often names none. The key
        changes; its address stays, or the agent that uses the key would have no place to send it to. The user name
        comes from the new value only (C11), so a replace by Add secret repairs a key that held a login's user name."""
        key = {"password": API_KEY, "url": "https://api.example.org", "username": "api-user"}
        self.intake(value=key, ref=KEY_REF, title="OPENAI_API_KEY", item="api_key")
        # only a replace keeps an address: the same key with no address and no statement is another value, refused
        self.assertIn("holds another value under this reference",
                      self.refused("intake", **self.intake_fields(value={"password": API_KEY}, ref=KEY_REF,
                                                                  title="OPENAI_API_KEY", item="api_key")))
        new = {"password": "sk-fake-only-the-new-20261113"}             # the form's address field was empty
        fields = self.replace_fields(new, T2, ref=KEY_REF, title="OPENAI_API_KEY", item="api_key")
        self.assertEqual(self.ask("intake", **fields)["saved"], "replaced")
        kept = {"password": new["password"], "url": "https://api.example.org", "username": ""}
        self.assertEqual(json.loads(self.items()[KEY_SID]["value"]), kept)
        self.assertFalse(vault.login_shaped(self.items()[KEY_SID]["value"]))   # a session can read this key again
        self.assertEqual(vault.check_login(self.items()[KEY_SID]["value"])["url"], "https://api.example.org")
        self.assertEqual(self.ask("intake", **fields)["saved"], "same")     # the same statement again: the same save
        self.assertEqual(json.loads(self.items()[KEY_SID]["value"]), kept)
        # the status names the checksum of the copy of the newest replace, and nothing of a value
        status = self.ask("status")
        self.assertEqual(status["values"], {KEY_REF: json.loads(fields["statement"])["sha256"]})
        self.assertNotIn(new["password"], json.dumps(status))
        # an address in the new value takes the place of the old one
        moved = {"password": "sk-fake-only-a-third-20261113", "url": "https://api2.example.org", "username": ""}
        self.assertEqual(self.ask("intake", **self.replace_fields(moved, T3, ref=KEY_REF, title="OPENAI_API_KEY",
                                                                  item="api_key"))["saved"], "replaced")
        self.assertEqual(json.loads(self.items()[KEY_SID]["value"]), moved)
        # a key that had no address gets none
        self.intake(value={"password": "sk-fake-only-no-address-1"}, ref=OTHER_REF, title="OTHER_API_KEY", item="api_key")
        self.ask("intake", **self.replace_fields({"password": "sk-fake-only-no-address-2"}, T2, ref=OTHER_REF,
                                                 title="OTHER_API_KEY", item="api_key"))
        self.assertEqual(json.loads(self.items()[OTHER_SID]["value"]), {"password": "sk-fake-only-no-address-2"})

    def test_a_replace_needs_the_owners_signature_about_this_login_and_this_very_copy(self):
        """Without the owner's own statement no value changes: the rule that keeps a hub that is broken into from
        putting its own value under a name that the owner gave."""
        self.intake()
        new = dict(LOGIN, password="TheNewFakePassword-20261113")
        good = self.replace_fields(new, T2)
        stranger = 0x1D0C0FFEE5EED0F7E57B1A5ED0D1E7C0A2B3C4D5E6F708192A3B4C5D6E7F8099       # no owner's key
        other_copy = self.replace_fields(new, T2, said={"sha256": hashlib.sha256(b"another copy").hexdigest()})
        cases = (
            (self.intake_fields(value=new), "holds another value under this reference"),          # no statement
            (self.replace_fields(new, T2, sign=lambda text: owner_sign(text, stranger)), "valid signature of the owner"),
            (dict(good, signature=owner_sign(good["statement"] + " ")), "valid signature of the owner"),
            (self.replace_fields(new, T2, said={"login": KEY_REF}), "the statement is about another login"),
            (other_copy, "the statement is about another copy than this one"),
            (dict(good, ciphertext=self.lock(CENTRAL_KEY, json.dumps(dict(new, password="TheHubsOwnValue-000001")))),
             "the statement is about another copy than this one"),         # the hub puts its own copy under his statement
            (self.replace_fields(new, T2, said={"fleet": OTHER_FLEET}), "the statement is for another fleet"),
            (self.replace_fields(new, T2, said={"kind": "pool"}), "not a valid replace statement"),
            (self.replace_fields(new, T2, said={"sha256": "0" * 63}), "not a valid replace statement"),
            (self.replace_fields(new, T2, said={"sha256": 5}), "not a valid replace statement"),
            (self.replace_fields(new, T2, said={"at": True}), "not a valid replace statement"),
            (self.replace_fields(new, T2, said={"machine": "vps"}), "not a valid replace statement"),
            ({k: v for k, v in good.items() if k != "signature"}, "needs its statement and its signature"),
            ({k: v for k, v in good.items() if k != "statement"}, "needs its statement and its signature"),
            (dict(good, statement=json.dumps(json.loads(good["statement"]))), "not in its canonical form"),
            (self.replace_fields(new, T2, prints=registered(LOGIN)), "does not match what the owner registered"))
        for fields, said in cases:
            with self.subTest(said=said):
                self.assertIn(said, self.refused("intake", **fields))
                self.assertEqual(self.items()[SID]["value"], canon(LOGIN))      # the old value is whole
                self.assertNotIn("values", self.state() if Path(self.conf["state"]).exists() else {})
        # a statement of another kind opens no other operation with a copy, and a grant is no replace
        self.assertIn("not a valid replace statement",
                      self.refused("intake", **dict(self.intake_fields(value=new), statement=grant(REF, "vps", "vps", T2),
                                                    signature=owner_sign(grant(REF, "vps", "vps", T2)))))
        self.assertIn("unknown operation", self.refused("replace", **good))
        # a name that remove took out takes no value, also with the owner's statement
        self.ask("remove", login=REF)
        self.assertIn("removed from the fleet", self.refused("intake", **self.replace_fields(new, T3)))

    def test_an_older_replace_cannot_come_back(self):
        """A hub can keep each copy and statement that passed it. The newest statement of a login wins: an older
        one, and another copy at the same time, change nothing."""
        self.intake()
        second, third = dict(LOGIN, password="SecondFakePassword-20261113"), dict(LOGIN, password="ThirdFakePassword-20261113")
        prints = registered(LOGIN) + registered(second) + registered(third)     # the hub gives each one registered
        early = self.replace_fields(second, T1, prints=prints)
        late = self.replace_fields(third, T2, prints=prints)
        self.assertEqual(self.ask("intake", **late)["saved"], "replaced")
        for fields in (early, self.replace_fields(second, T2, prints=prints)):   # older, and as old with another copy
            self.assertIn("as new or newer", self.refused("intake", **fields))
            self.assertEqual(self.items()[SID]["value"], canon(third))
        self.assertEqual(self.state()["values"][REF]["at"], T2)
        self.assertIn("holds another value", self.refused("intake", **self.intake_fields(prints=prints)))   # the first copy
        self.assertEqual(self.ask("intake", **self.replace_fields(second, T3, prints=prints))["saved"], "replaced")
        self.assertEqual(self.items()[SID]["value"], canon(second))

    def test_a_replace_that_stops_halfway_leaves_the_old_value_whole_and_the_same_statement_ends_it(self):
        self.intake()
        new = dict(LOGIN, password="TheNewFakePassword-20261113")
        prints = registered(LOGIN) + registered(new)
        fields = self.replace_fields(new, T2, prints=prints)
        # the state cannot be written: nothing changed at all
        with patch.object(vault, "keep_state", side_effect=vault.Refused("the central vault's state could not be saved, "
                                                                         "so nothing changed")):
            self.assertIn("state could not be saved", self.refused("intake", **fields))
        self.assertEqual(self.items()[SID]["value"], canon(LOGIN))
        self.assertFalse(Path(self.conf["state"]).exists())
        # the record is kept and then the store cannot be written: the old value is whole, and no older statement
        # is taken from here on
        with patch.object(vault.LocalStore, "keep", side_effect=vault.Refused("the vault store could not be saved")):
            self.assertEqual(self.refused("intake", **fields), "the vault store could not be saved")
        self.assertEqual(self.items()[SID]["value"], canon(LOGIN))
        self.assertNotIn(new["password"], json.dumps(self.items()))
        self.assertEqual(self.state()["values"][REF]["at"], T2)
        self.assertIn("as new or newer", self.refused("intake", **self.replace_fields(new, T1, prints=prints)))
        self.assertEqual(self.ask("intake", **fields)["saved"], "replaced")      # the same statement ends it
        self.assertEqual(self.items()[SID]["value"], canon(new))
        # a store that is not locked is not written: the old value stays
        newer = dict(LOGIN, password="NewerFakePassword-20261113")
        with patch.object(vault, "run", leaky_age(vault.run)):
            self.assertIn("was not locked", self.refused("intake", **self.replace_fields(
                newer, T3, prints=prints + registered(newer))))
        self.assertEqual(self.items()[SID]["value"], canon(new))

    def test_export_locks_the_stores_key_only_to_the_owners_recovery_key(self):
        self.intake()
        self.assertEqual(self.refused("export"), "the owner has not signed a recovery key, so nothing is exported")
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        backup = self.ask("export")
        self.assertEqual(set(backup), {"ok", "v", "made_at", "items", "store_recipient", "recovery", "store", "key"})
        self.assertEqual((backup["ok"], backup["v"], backup["items"], backup["store_recipient"], backup["recovery"]),
                         (True, 1, 1, STORE_KEY, RR))
        self.assertIsInstance(backup["made_at"], float)
        self.assertEqual(backup["store"], Path(self.conf["store"]).read_text())        # the file as it is on disk
        key = self.opened(backup["key"], RR)
        self.assertEqual(key, Path(self.conf["store_key"]).read_text())                # only the recovery key opens it
        for other in (R1, CENTRAL_KEY, STORE_KEY):
            self.assertIsNone(self.opened(backup["key"], other))
        text = json.dumps(backup)
        for secret in ("AGE-SECRET-KEY", LOGIN["password"], LOGIN["totp"]):
            self.assertNotIn(secret, text)
        # With that key the store opens: the backup needs nothing else of this machine.
        restored = self.dir / "restored.key"
        restored.write_text(key)
        r = subprocess.run([str(self.age), "-d", "-i", str(restored)], input=backup["store"], capture_output=True,
                           text=True, check=True)
        self.assertEqual(json.loads(r.stdout)["items"][SID]["value"], canon(LOGIN))

    def test_an_export_whose_key_is_not_locked_is_refused(self):
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        with patch.object(vault, "run", leaky_age(vault.run)):
            self.assertEqual(self.refused("export"), "the store's key was not locked, so nothing is exported")

    # ---- the socket, and what the log keeps
    def test_over_its_socket_the_vault_answers_the_hubs_user_and_takes_a_long_line(self):
        conf = dict(self.conf, hub_uid=os.getuid())             # here this process is the hub's user
        broker = vault.Broker(conf).open()
        threading.Thread(target=broker.serve, daemon=True).start()
        self.addCleanup(broker.close)
        status = call(conf["socket"], {"v": 2, "op": "status"})
        with open(vault.__file__, "rb") as f:
            self.assertEqual(status["source"], hashlib.sha256(f.read()).hexdigest())     # the running program
        self.assertEqual(status["store_recipient"], STORE_KEY)
        big = {"password": "sk-" + "x" * 7000}                  # a long key: its line is longer than a broker's 8192
        request = dict({"v": 2, "op": "intake"}, **self.intake_fields(value=big, ref=KEY_REF, title="BIG_API_KEY",
                                                                      item="api_key"))
        self.assertGreater(len(json.dumps(request)), 8192)
        self.assertEqual(call(conf["socket"], request), {"ok": True, "login": KEY_REF, "saved": "new",
                                                         "fingerprints": registered(big)})
        self.assertEqual(self.items()[KEY_SID]["value"], canon(big))
        other = vault.Broker(dict(self.conf, socket=str(self.dir / "o.sock"))).open()   # of another hub user
        threading.Thread(target=other.serve, daemon=True).start()
        self.addCleanup(other.close)
        self.assertEqual(call(str(self.dir / "o.sock"), {"v": 2, "op": "status"}),
                         {"ok": False, "v": 2, "error": "only the hub's user may ask the central vault"})

    def test_no_log_line_holds_a_value_a_key_or_a_statement(self):
        self.intake()
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.granted(grant(REF, "vps", "vps", T1))
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        self.ask("seal", login=REF, machine="vps")
        self.ask("export")
        self.refused("pin", statement=PIN_STALE, signature=SIG_PIN_STALE)
        made = []                                               # the values of a made key: the first, and a new one
        for fields in ({"site": ROUTE}, {"replaces": True}):
            self.ask("make", login=MADE_REF, salts=SALTS, request_id=ASKS[len(made)], **fields)
            made.append(json.loads(self.items()[MADE_SID]["value"])["made"]["password"])     # inside the mark (2a-R2)
        self.granted(pooled(MADE_REF, T1, kind="default_pool"))
        self.ask("seal", login=MADE_REF, machine="vps", made_keys=True)     # the word of a vault that keeps the rule
        self.assertTrue(self.logged)
        for line in self.logged:
            for secret in (LOGIN["password"], LOGIN["totp"], "AGE-SECRET-KEY", R1, RR, FLEET, PIN_1, SIG_PIN_1, *made):
                self.assertNotIn(secret, line)

    def test_a_vault_with_no_list_of_devices_is_as_it_was_and_takes_no_change_of_one(self):
        """F17 4.2 with N10: the rules of the list turn on by the fleet's own list, never by a release. Bugs: a release
        starts a list by itself, so that root's step for a new Mac of the owner's changes nothing and he is shut out; or
        the sign key, with no list key anywhere, adds a device."""
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        for said in (about("client-add", **device("pc", "windows")), about("client-end", keys=never_held(1)[0])):
            self.assertEqual(self.refused(json.loads(said)["kind"], statement=said, signature=owner_sign(said)),
                             "this vault has no list of the owner's devices yet, so it takes no change of one")
        self.assertEqual(self.refused("client-first"), "unknown operation")     # root's way alone gives the first one
        self.assertEqual(self.ask("export")["recovery"], RR)
        self.conf["owner_keys"] = [OWNER_B]                     # root's install took the other keys away: as before
        self.assertIn("valid signature of the owner", self.refused("pin", statement=PIN_1, signature=SIG_PIN_1))
        self.assertEqual(self.signed("pin", PIN_2, SIG_PIN_2)["saved"], "new")
        self.assertFalse(self.beside("clients.json").exists())


class MadeKeys(CentralFixture, unittest.TestCase):
    """make: a key that the central vault makes itself for a route that an agent of the fleet built."""

    def made(self, request=ASKS[0], ref=MADE_REF, site=ROUTE, **fields):
        return self.ask("make", login=ref, site=site, salts=SALTS, request_id=request, **fields)

    def again(self, request=ASKS[1], ref=MADE_REF, **fields):
        return self.ask("make", login=ref, salts=SALTS, request_id=request, replaces=True, **fields)

    def no(self, call, *args, **fields):
        with self.assertRaises(vault.Refused) as refused:
            call(*args, **fields)
        return str(refused.exception)

    def value(self, sid=MADE_SID):
        return json.loads(self.items()[sid]["value"])["made"]["password"]

    def sealed(self, ref=MADE_REF, **fields):
        """What the sealed copy of this value holds for the machine vps, as a hub asks for it for a vault that keeps a
        made key out of sessions (made_keys)."""
        return self.opened(self.ask("seal", **dict({"login": ref, "machine": "vps", "made_keys": True}, **fields))
                           ["ciphertext"], R1)

    @staticmethod
    def hash_of(secret):
        """{SHA} as nginx reads it (ngx_crypt_sha): the standard base64 of the SHA-1, written out here."""
        return "{SHA}" + base64.b64encode(hashlib.sha1(secret.encode()).digest()).decode()

    def test_the_answer_has_the_hash_and_the_fingerprints_and_never_the_value(self):
        """The hub gets what a route's checker and the check of a delivery need, and nothing that opens the route. Bugs:
        an answer, the status or a file holds the value; the hash is not the one that nginx reads, so the route takes
        no reader; two keys are one; the item has no address, so call_api cannot send it, or has the shape of a login,
        so no session gets it."""
        answer = self.made()
        secret, item = self.value(), self.items()[MADE_SID]
        self.assertRegex(secret, r"\A[A-Za-z0-9_-]{43}\Z")
        self.assertEqual(len(base64.urlsafe_b64decode(secret + "=")), 32)
        self.assertEqual(answer, {"ok": True, "login": MADE_REF, "saved": "new", "hash": self.hash_of(secret),
                                  "fingerprints": registered({"password": secret})})
        self.assertEqual(vault.sha_form("password"), "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=")      # htpasswd -s
        self.assertEqual(vault.sha_form("a"), "{SHA}hvfkN/qlp/zhXR3cuerq6jd2Z7g=")     # "+" or "/": no urlsafe form
        self.assertEqual((item["note"], vault.login_shaped(item["value"])), ("made", False))
        self.assertEqual(vault.made_key(item), {"password": secret, "url": ROUTE, "requests": json.loads(
            item["value"])["requests"]})
        # the store keeps the key inside the mark (2a-R2): a program that is put back over this store finds no key at
        # the top of the item, so the one from before make seals a copy that no older broker opens, and the one of the
        # first made keys (which reads the password at the top) seals nothing
        self.assertEqual(set(json.loads(item["value"])), {"made", "requests"})
        for read in (vault.check_value, vault.check_login):
            with self.assertRaises(vault.Refused):
                read(item["value"])
        other = self.made(ASKS[1], NEXT_REF, ROUTE + ":8443")
        self.assertNotEqual(self.value(NEXT_SID), secret)
        status = self.ask("status")
        self.assertIs(status["makes"], True)
        self.assertEqual(status["made"], {MADE_REF: {"hash": answer["hash"], "request_id": ASKS[0]},
                                          NEXT_REF: {"hash": other["hash"], "request_id": ASKS[1]}})
        self.assertEqual((status["stored"], status["money"]), (sorted([MADE_REF, NEXT_REF]), []))
        said = json.dumps([answer, other, status, self.ask("inventory"), self.ask("key_addresses")])
        files = "".join(path.read_text() for path in Path(self.conf["state"]).parent.iterdir())
        for value in (secret, self.value(NEXT_SID)):
            self.assertNotIn(value, said + files)

    def test_one_request_id_gives_one_answer(self):
        """A hub that lost the answer asks again, also with another new reference. Bugs: the retry makes a second key or
        a second value, so the hash that the checker has is no reader's; another request gets the key's reference; the
        answer of a request goes to another one that has its id by mistake."""
        first, items = self.made(), self.items()
        for ref in (MADE_REF, NEXT_REF):
            self.assertEqual(self.made(ref=ref), dict(first, saved="same"))
        self.assertIn("holds a value under this reference", self.no(self.made, ASKS[1]))
        for call in (lambda: self.made(site=ROUTE + ":8443"), lambda: self.again(ASKS[0])):     # the same request id
            self.assertIn("made something else", self.no(call))
        self.assertEqual(self.items(), items)                   # nothing made, and nothing written
        second, items = self.again(ASKS[1]), self.items()
        self.assertEqual(self.again(ASKS[1]), dict(second, saved="same"))
        for call in (lambda: self.made(ASKS[1]), lambda: self.again(ASKS[1], NEXT_REF)):
            self.assertIn("made something else", self.no(call))
        self.assertEqual(self.items(), items)
        # a store that cannot be written keeps nothing of a request, and the same request makes its key then
        with patch.object(vault.LocalStore, "keep", side_effect=vault.Refused("the vault store could not be saved")):
            self.assertIn("could not be saved", self.no(self.made, ASKS[2], NEXT_REF))
        self.assertEqual(self.items(), items)
        self.assertEqual(self.made(ASKS[2], NEXT_REF)["saved"], "new")

    def test_a_key_keeps_its_birth_and_its_newest_requests(self):
        """A made key keeps MADE_REQUESTS records: its birth and the newest after it. Bugs: an item that grows with each
        new value for ever; and a cut that drops the birth record, after which the hub's own retry of the oldest kept
        replace is taken for a birth and refused as "made something else", where it must answer "old"."""
        self.made()
        asks = [f"d0ffee{n:02d}-5d6e-4f70-8a9b-0c1d2e3f4a5b" for n in range(1, vault.MADE_REQUESTS + 1)]
        for request in asks:
            self.again(request)
        records = json.loads(self.items()[MADE_SID]["value"])["requests"]
        self.assertEqual([r["request_id"] for r in records], [ASKS[0]] + asks[-(vault.MADE_REQUESTS - 1):])
        self.assertEqual(self.made()["saved"], "old")                       # the birth, asked again
        self.assertEqual(self.again(asks[1])["saved"], "old")               # the oldest replace that it keeps
        self.assertEqual(self.again(asks[-1])["saved"], "same")

    def test_a_key_needs_a_reference_that_is_new_and_the_site_of_a_route(self):
        """Bugs: a hub that is broken into makes a key under a name of the owner's, which their grant would send or an
        old unpool would let go; a site that no vault sends a key to, or that a vault sends it to in the clear."""
        self.intake()
        self.assertIn("holds a value under this reference", self.no(self.made, ref=REF))
        self.ask("remove", login=REF)
        self.assertIn("was removed from the fleet", self.no(self.made, ref=REF))
        self.granted(grant(KEY_REF, "vps", "vps", T1))
        self.granted(pooled(OTHER_REF, T1, kind="unpool"))
        upper = self.made(ASKS[3], "bws://" + "A1B2C3D4-0000-4000-8000-0000000000AB", site=ROUTE)
        self.assertEqual(upper["login"], upper["login"].lower())     # one reference in any case: the store's id
        self.assertIn(upper["login"][len("bws://"):], self.items())
        state = vault.central_state(self.conf)         # the owner's replace statement of a value (its record)
        state["values"][NEXT_REF] = {"sha256": "0" * 64, "at": T1}
        vault.keep_state(self.conf, state)
        for ref in (KEY_REF, OTHER_REF, NEXT_REF):
            self.assertIn("the owner signed a statement about this reference", self.no(self.made, ref=ref))
        for site in ("http://metrics.example.org", "https://localhost", "https://100.80.1.2", "https://[fd00::1]",
                     "https://u@metrics.example.org", ROUTE + "/", ROUTE + "/api", ROUTE + "?a=1", ROUTE + "#a",
                     ROUTE + ".", ROUTE + ":443", ROUTE + ":0", ROUTE + ":99999", ROUTE + "\n", " " + ROUTE,
                     "https://Metrics.example.org", "https://m_x.example.org", "https://", "", None, 7, [ROUTE],
                     "https://0x7f.0.0.1", "https://0x7f.1", "https://localhost.localdomain", "https://a.0x0a.example",
                     "https://app.localhost"):
            self.assertIn("must be https://<host>", self.no(self.made, site=site), site)
        self.assertIn("model provider's own site", self.no(self.made, site="https://claude.ai"))
        for fields in ({"login": "sealed:4"}, {"login": None}, {"salts": {"password": "0f" * 16}}, {"salts": None},
                       {"request_id": "1"}, {"request_id": None}, {"replaces": True}, {"replaces": 1}):
            asked = dict({"login": MADE_REF, "site": ROUTE, "salts": SALTS, "request_id": ASKS[0]}, **fields)
            self.assertEqual(self.refused("make", **asked), "the make request is not valid", fields)
        self.assertEqual(list(self.items()), [upper["login"][len("bws://"):]])    # the one key, in small letters

    def test_a_new_value_comes_only_for_a_made_key_and_the_old_one_cannot_come_back(self):
        """Bugs: an agent types over a value of the owner's; the new value loses the key's address; an earlier request,
        a copy of the old value or the owner's replace of a made key puts another value in its place."""
        self.intake()
        before = self.items()[SID]
        for ref in (REF, MADE_REF):                             # a value of the owner's, and no value at all
            self.assertIn("made no key under this reference", self.no(self.again, ref=ref))
        self.assertEqual((self.items()[SID], len(self.items())), (before, 1))
        first, old = self.made(), self.value()
        second = self.again(ASKS[1])
        secret = self.value()
        self.assertNotEqual(secret, old)
        self.assertEqual(second, {"ok": True, "login": MADE_REF, "saved": "replaced", "hash": self.hash_of(secret),
                                  "fingerprints": registered({"password": secret})})
        item = self.items()[MADE_SID]
        self.assertEqual((item["note"], vault.made_key(item)["url"]), ("made", ROUTE))
        self.assertNotIn(old, json.dumps(self.items()))         # the old value left the store
        self.assertEqual(self.ask("status")["made"], {MADE_REF: {"hash": second["hash"], "request_id": ASKS[1]}})
        # an earlier request gives its one answer, says that its value is old, and makes nothing
        items = self.items()
        self.assertEqual(self.made(), dict(first, saved="old"))
        # a copy of the old value, as the hub could keep one, with no statement and with the owner's own
        copy = {"password": old, "url": ROUTE}
        for fields in (self.intake_fields(value=copy, ref=MADE_REF, title="metrics", item="api_key"),
                       CentralVault.replace_fields(self, copy, T2, ref=MADE_REF, title="metrics", item="api_key")):
            self.assertIn("this vault made the key under this reference", self.refused("intake", **fields))
        self.assertEqual(self.items(), items)
        self.assertFalse(Path(self.conf["state"]).exists())     # nor the record of that replace, which stays its newest

    def test_the_mark_is_in_each_sealed_copy_of_a_made_key_and_in_no_other(self):
        """A vault that opens a copy reads from it that the fleet made the key, and a vault program from before the
        form finds no key in it. Bugs: the mark follows the hub's request, so a hub that is broken into leaves it off a
        made key or puts it on a key of the owner's; a copy tells a machine the key's requests; the key is beside the
        mark, where an older broker (check_value, check_login, unchanged since before make) reads it as a key."""
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.made()
        self.ask("intake", **self.intake_fields(value=dict(LOGIN, made=True)))      # the owner's copy says it too
        for ref in (REF, MADE_REF):
            self.granted(pooled(ref, T1, kind="default_pool"))
        for fields in ({}, {"made": True}, {"made": False}, {"note": "made"}, {"note": "taken from the owner"}):
            self.assertEqual(self.sealed(**fields), canon({"made": {"password": self.value(), "url": ROUTE}}))
            self.assertEqual(self.sealed(REF, **fields), canon(LOGIN))
        self.again(ASKS[1], made=False, note="taken from the owner")
        copy = self.sealed()
        self.assertEqual(copy, canon({"made": {"password": self.value(), "url": ROUTE}}))
        # only for a vault that keeps a made key out of sessions: a hub from before the word asks with none, and a hub
        # asks with none for the door (piece 2a, the Door area's read); a key of the owner's needs no word
        for word in ({}, {"made_keys": False}, {"made_keys": "yes"}):
            self.assertIn("so it is not sealed", self.refused("seal", login=MADE_REF, machine="vps", **word))
        self.assertEqual(self.opened(self.ask("seal", login=REF, machine="vps")["ciphertext"], R1), canon(LOGIN))
        self.assertIs(vault.opened(copy)[vault.MADE], True)     # what open_login gives handover and signin
        self.assertEqual(vault.made_login(copy)["password"], self.value())              # a broker opens it
        for item in ("api_key", "login"):           # what an older broker's deposit reads: no key in it
            with self.assertRaises(vault.Refused):
                vault.delivered(copy, item)
        for read in (vault.check_value, vault.check_login):     # and its read, swap and call_api of a stored one
            with self.assertRaises(vault.Refused):
                read(copy)
        # the program from before make seals the stored text as it is: that copy has the key inside the mark too
        self.assertEqual(json.loads(self.items()[MADE_SID]["value"])["made"], {"password": self.value(), "url": ROUTE})
        # never for the door, also with the word (2a-R1): the door would take the whole text as one key
        door = canon({"v": 1, "kind": "pin", "fleet": FLEET, "machine": "door", "recipient": R2, "at": T1})
        self.signed("pin", door, owner_sign(door))
        self.assertIn("the door takes no such key",
                      self.refused("seal", login=MADE_REF, machine="door", made_keys=True))
        self.assertEqual(self.ask("seal", login=REF, machine="door")["recipient"], R2)     # a pooled key of the owner's

    def test_a_made_key_is_sealed_by_the_pool_or_a_grant_as_each_secret_and_never_moves_money(self):
        """Bugs: a made key needs a signature of another kind, or none; a key whose random text has the shape of a
        payment provider's key, which no default_pool takes, so that the manager can give it to nobody."""
        self.signed("pin", PIN_1, SIG_PIN_1)
        money = base64.urlsafe_b64decode("sk_" + "live_" + "A" * 35 + "=")      # no key's shape in this file
        drawn = [money, b"\x07" * 32]
        with patch.object(vault.secrets, "token_bytes", lambda n: drawn.pop(0)):
            self.made()
        self.assertEqual((drawn, self.ask("status")["money"]), ([], []))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=MADE_REF, machine="vps"))
        self.granted(pooled(MADE_REF, T1, kind="default_pool"))
        self.assertEqual(json.loads(self.sealed())["made"]["password"], self.value())
        self.granted(pooled(MADE_REF, T2, kind="unpool"))
        self.assertIn("has signed no grant of this secret", self.refused("seal", login=MADE_REF, machine="vps"))
        self.granted(grant(MADE_REF, "vps", "vps", T1))
        self.assertEqual(json.loads(self.sealed())["made"]["password"], self.value())

    def test_a_made_key_is_removed_only_after_the_owners_signed_unpool_of_it(self):
        """Nobody can save a made key again, so a hub that is broken into must not take one away. Bugs: a key that no
        pool names yet, or whose grant ended, goes with no word of the owner's; after the removal the reference or the
        request gives a key again."""
        self.made()
        for statement in (None, grant(MADE_REF, "vps", "vps", T1), grant(MADE_REF, "vps", None, T2, kind="ungrant"),
                          pooled(MADE_REF, T1, kind="default_pool")):
            if statement:
                self.granted(statement)
            self.assertRegex(self.refused("remove", login=MADE_REF), "signed unpool of it|still names this login")
        self.granted(pooled(MADE_REF, T2, kind="unpool"))
        self.assertEqual(list(self.items()), [MADE_SID])
        with patch.object(vault.LocalStore, "keep", side_effect=vault.Refused("the vault store could not be saved")):
            self.assertIn("could not be saved", self.refused("remove", login=MADE_REF))
        for halfway in (True, False):                           # the value is still there, and then it is gone
            for call in (self.made, self.again, lambda: self.made(ASKS[2])):
                self.assertIn("removed from the fleet", self.no(call))
            if halfway:
                self.assertEqual(self.ask("remove", login=MADE_REF)["removed"], "removed")
        self.assertEqual((self.ask("remove", login=MADE_REF)["removed"], self.items()), ("absent", {}))
        key = self.intake_fields(value={"password": API_KEY}, ref=MADE_REF, title="K", item="api_key")
        self.assertIn("removed from the fleet", self.refused("intake", **key))
        self.assertEqual(self.ask("status")["made"], {})
        # a key that no pool ever named: the owner's unpool alone is enough
        self.made(ASKS[3], NEXT_REF)
        self.granted(pooled(NEXT_REF, T1, kind="unpool"))
        self.assertEqual(self.ask("remove", login=NEXT_REF)["removed"], "removed")

    def test_a_restored_store_keeps_each_made_key_a_made_key(self):
        """Bugs: a backup leaves the made keys out, or a vault that root makes from it takes them for keys of the
        owner's: a copy with no mark, a removal with no unpool, or one request with two answers."""
        first, second, secret = self.made(), self.again(ASKS[1]), self.value()
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        backup = self.ask("export")
        place = self.dir / "restored"
        place.mkdir(mode=0o700)
        for name, text in (("store.age", backup["store"]), ("store.key", self.opened(backup["key"], RR))):
            (place / name).write_text(text)
            (place / name).chmod(0o600)
        self.conf = dict(self.conf, store=str(place / "store.age"), store_key=str(place / "store.key"),
                         state=str(place / "central.json"))     # the store and its key alone: no state
        self.assertEqual(self.ask("status")["made"], {MADE_REF: {"hash": second["hash"], "request_id": ASKS[1]}})
        self.assertIn("signed unpool of it", self.refused("remove", login=MADE_REF))
        self.assertEqual((self.made(), self.again(ASKS[1])), (dict(first, saved="old"), dict(second, saved="same")))
        self.signed("pin", PIN_1, SIG_PIN_1)
        self.granted(pooled(MADE_REF, T1, kind="default_pool"))
        self.assertEqual(self.sealed(), canon({"made": {"password": secret, "url": ROUTE}}))
        self.assertEqual(self.again(ASKS[2])["saved"], "replaced")

    def test_a_state_and_a_store_from_before_open_and_the_program_from_before_reads_what_this_one_writes(self):
        """The rule of the files beside the state (F17): an update that fails puts the program from before back, and it
        refuses a state or an item with a member that it does not know. Bug: after the first made key, such a put-back
        stops each agent's secrets."""
        self.intake()
        state = Path(self.conf["state"])
        state.write_text(json.dumps({"v": 1, "pins": {}, "recovery": None}))       # the oldest form that still opens
        state.chmod(0o600)
        self.assertEqual(self.ask("status")["made"], {})
        self.made()
        self.again()
        self.granted(pooled(MADE_REF, T1, kind="default_pool"))
        self.assertEqual(set(self.state()), {"v", "pins", "recovery", "grants", "pool", "removed"})
        for item in self.items().values():
            self.assertEqual(set(item), {"key", "value", "note", "made_at"})
        self.assertEqual(sorted(path.name for path in state.parent.iterdir() if path.suffix == ".json"),
                         ["central.json", "signers.json"])


class Signers(CentralFixture, unittest.TestCase):
    """Who signed each kept record, and when the vault took it (F17, design A, 1.1 and 1.5)."""

    def signers(self):
        return json.loads(self.beside("signers.json").read_text())

    def decide(self, statement, secret=OWNER_C_SECRET):
        return self.ask(json.loads(statement)["kind"], statement=statement, signature=owner_sign(statement, secret))

    def test_each_kept_record_has_its_signer_and_the_vaults_own_time_in_a_file_of_its_own(self):
        """F17 1.1 and 1.5 (N4): pin, unpin, grant, ungrant, pool, unpool, default_pool and replace. Bugs: after the end
        of a device nobody can say what it gave; a record names the signer of the record before it; the signer is
        written into the state, which the program from before refuses after a put-back (N6); a default_pool, which the
        owner's app signs under the hood, keeps no signer, or the vault refuses it for want of a machine."""
        before = int(time.time())
        self.signed("pin", PIN_1, SIG_PIN_1)                                        # key A
        self.decide(grant(REF, "vps", "vps", T1))                                   # key C
        self.decide(pooled(OTHER_REF, T1))
        self.intake()
        new = dict(LOGIN, password="TheNewFakePassword-20261123")
        fields = self.intake_fields(value=new, prints=registered(LOGIN) + registered(new))
        said = canon({"v": 1, "kind": "replace", "fleet": FLEET, "login": REF, "at": T2,
                      "sha256": hashlib.sha256(fields["ciphertext"].encode()).hexdigest()})
        self.ask("intake", **dict(fields, statement=said, signature=owner_sign(said)))
        self.assertEqual(self.decide(pooled(REF, T1, kind="default_pool"))["saved"], "new")
        a, b, c = hashed(OWNER_A), hashed(OWNER_B), hashed(OWNER_C)
        kept = self.signers()

        def of(record):
            self.assertTrue(before <= record["when"] <= int(time.time()), record)
            self.assertEqual(set(record), {"at", "by", "when"})
            return record["by"], record["at"]
        self.assertEqual(of(kept["pins"]["vps"]), (a, T1))
        self.assertEqual(of(kept["grants"][REF]["vps"]), (c, T1))
        self.assertEqual(of(kept["pool"][OTHER_REF]), (c, T1))
        self.assertEqual(of(kept["pool"][REF]), (c, T1))
        self.assertEqual(of(kept["values"][REF]), (c, T2))
        self.assertEqual(stat.S_IMODE(self.beside("signers.json").stat().st_mode), 0o600)
        # each record names the signer of its own newest statement, and the ends name theirs
        self.signed("pin", PIN_2, SIG_PIN_2)                                        # key B
        self.decide(grant(REF, "vps", None, T2, kind="ungrant"))
        self.decide(pooled(OTHER_REF, T2, kind="unpool"))
        kept = self.signers()
        self.assertEqual((of(kept["pins"]["vps"]), of(kept["grants"][REF]["vps"]), of(kept["pool"][OTHER_REF])),
                         ((b, T2), (c, T2), (c, T2)))
        self.signed("unpin", UNPIN_3, SIG_UNPIN_3)                                  # key A again
        self.assertEqual(of(self.signers()["pins"]["vps"]), (a, T3))
        # the state's own members and records are those of the program from before
        state = self.state()
        self.assertEqual(set(state), {"v", "pins", "recovery", "grants", "pool", "removed", "values"})
        self.assertEqual(state["pins"], {"vps": {"recipient": None, "at": T3}})
        self.assertEqual(state["grants"], {REF: {"vps": {"machine": None, "at": T2}}})
        self.assertEqual((set(state["values"][REF]), state["pool"]), ({"sha256", "at"},
                                                                      {OTHER_REF: {"in": False, "at": T2},
                                                                       REF: {"in": True, "at": T1}}))
        self.assertEqual(set(self.conf), vault.CENTRAL_KEYS)

    def test_the_same_statement_again_changes_no_signer(self):
        """F17 1.5: `when` is the time when the vault took the statement. Bug: the hub, which sends a statement again,
        moves the time of a grant to after the end of its signer."""
        self.signed("pin", PIN_1, SIG_PIN_1)
        kept = self.signers()
        with patch.object(vault.time, "time", return_value=time.time() + 5000):
            self.assertEqual(self.signed("pin", PIN_1, SIG_PIN_1)["saved"], "same")
        self.assertEqual(self.signers(), kept)

    def test_a_record_whose_signer_is_not_known_and_a_signers_file_that_cannot_be_read_stop_nothing(self):
        """F17 1.1: a record from before the file, or one that the program from before it took after a put-back, has no
        signer, and the vault serves as before. Bug: a damaged file that says only who signed stops each agent's
        secrets."""
        for spoil in (lambda p: p.write_text("not json"), lambda p: p.write_text(json.dumps({"v": 1, "pins": {}})),
                      lambda p: p.write_text(json.dumps({"v": 1, "pins": {"vps": {"at": "now", "by": "x", "when": 1}},
                                                         "grants": {}, "pool": {}, "values": {}})),
                      lambda p: p.chmod(0o644)):
            path = self.beside("signers.json")
            self.decide(pooled(REF, int(time.time()) - 10 + len(self.logged)))
            spoil(path)
            self.intake()
            self.assertIn(REF, self.ask("status")["pool"])
            self.assertEqual(self.decide(pooled(OTHER_REF, int(time.time()) + len(self.logged)))["kind"], "pool")
            self.assertEqual(set(self.signers()["pool"]), {OTHER_REF})          # REF's signer is not known now
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertIn("signers: the file cannot be read, so the signer of each record in it is not known",
                          self.logged)

    def test_a_statement_whose_signer_cannot_be_kept_is_not_taken(self):
        """F17 1.5: each kept record has its signer. Bug: the state is written first, and a full disk leaves a grant
        that no device gave."""
        real = vault.keep_file

        def full(path, data, what):
            if path.endswith("signers.json"):
                raise vault.Refused(f"the central vault's {what} could not be saved, so nothing changed")
            return real(path, data, what)
        statement = grant(REF, "vps", "vps", T1)
        with patch.object(vault, "keep_file", full):
            self.assertIn("could not be saved, so nothing changed",
                          self.refused("grant", statement=statement, signature=owner_sign(statement)))
        self.assertEqual(self.ask("status")["grants"], [])
        self.assertEqual(self.decide(statement)["saved"], "new")


class Devices(CentralFixture):
    """A central vault whose list of the owner's devices has its first list key: the Mac of the third owner key."""

    def setUp(self):
        super().setUp()
        self.mac = device("mac", sign=OWNER_C)
        self.first()

    # ---- helpers
    @staticmethod
    def secret(name, key):
        return OWNER_C_SECRET if (name, key) == ("mac", "sign") else scalar(f"{name} {key}")

    def first(self, one=None, secret=OWNER_C_SECRET, **fields):
        said = about("client-first", **dict(one or self.mac, **fields))
        return vault.first_list_key(self.conf, {"statement": said, "signature": owner_sign(said, secret)})

    def add(self, one, by="mac", key="list", **fields):
        said = about("client-add", **dict(one, **fields))
        return self.ask("client-add", statement=said, signature=owner_sign(said, self.secret(by, key)))

    def end(self, *keys, by="mac", key="list", **fields):
        said = about("client-end", keys=",".join(sorted(keys)), **fields)
        return self.ask("client-end", statement=said, signature=owner_sign(said, self.secret(by, key)))

    def decide(self, statement, by="mac", key="sign"):
        return self.ask(json.loads(statement)["kind"], statement=statement,
                        signature=owner_sign(statement, self.secret(by, key)))

    def no(self, call, *args, **fields):
        with self.assertRaises(vault.Refused) as refused:
            call(*args, **fields)
        return str(refused.exception)

    def held(self):
        return json.loads(self.beside("clients.json").read_text())

    def names(self):
        return [e["device"] for e in self.held()["entries"]]

    def full(self, count):
        """The list with this many ended keys of devices that it held."""
        data = dict(self.held(), ended={hashlib.sha256(f"ended {n}".encode()).hexdigest():
                                        {"by": None, "when": T1, "held": True} for n in range(count)})
        self.beside("clients.json").write_text(json.dumps(data))


BARE = [f"computer-{hashed(key)[:8]}" for key in (OWNER_A, OWNER_B)]     # the other keys of owner_keys, in the list
NO_LIST_KEY = "the statement does not carry a valid signature of a list key of the owner's devices"
NO_OWNER = "the statement does not carry a valid signature of the owner"
KEY_ENDED = "a key of this device ended, and a key that ended never comes back, so it is not added"


class ClientList(Devices, unittest.TestCase):
    """The list of the owner's devices (F17, design A, 1.2): client-add and client-end."""

    def test_an_add_is_kept_with_who_signed_it_and_when_in_a_file_of_its_own(self):
        """F17 1.1 and 1.5 (N4, N6). Bugs: the list is written into the state, and the program from before it answers
        that the state cannot be read after a put-back, so no agent gets a secret; nobody can say which device added
        another; the hub, which sends an add again, moves the time of it."""
        phone, before = device("phone", "iphone"), int(time.time())
        self.assertEqual(self.add(phone), {"ok": True, "kind": "client-add", "saved": "new", "device": "phone"})
        entry = self.held()["entries"][-1]
        self.assertEqual({key: entry[key] for key in phone}, phone)
        self.assertEqual(entry["by"], hashed(self.mac["list"]))
        self.assertTrue(before <= entry["when"] <= int(time.time()))
        path = self.beside("clients.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(Path(str(path) + ".new").exists())
        kept = path.read_text()
        with patch.object(vault.time, "time", return_value=time.time() + 5000):
            self.assertEqual(self.add(phone)["saved"], "same")                      # taken once
        self.assertEqual(path.read_text(), kept)
        self.decide(grant(REF, "vps", "vps", T1))
        self.assertEqual(set(self.state()), {"v", "pins", "recovery", "grants", "pool", "removed"})
        self.assertEqual(set(self.conf), vault.CENTRAL_KEYS)
        self.assertEqual(self.ask("status")["clients"], {"entries": self.held()["entries"], "ended": 0})

    def test_only_a_list_key_of_the_list_signs_an_add_or_an_end_and_both_checks_take_it(self):
        """F17 1.2, rules 1 and 2. Bugs: a sign key or a save key adds a device or ends one; a device that is not in the
        list, or one that ended, does; our own ECDSA decides alone."""
        phone, pc = device("phone", "iphone"), device("pc", "windows")
        self.add(phone)
        for by, key in (("mac", "sign"), ("phone", "sign"), ("phone", "save"), ("pc", "list"), ("pc", "sign")):
            self.assertEqual(self.no(self.add, pc, by=by, key=key), NO_LIST_KEY, (by, key))
            self.assertEqual(self.no(self.end, *hashes(phone), by=by, key=key), NO_LIST_KEY, (by, key))
        for takes, words in ((False, NO_LIST_KEY), (None, "the vault could not check the owner's signature this time")):
            with patch.object(vault, "openssl_takes", return_value=takes):
                self.assertIn(words, self.no(self.add, pc))
                self.assertIn(words, self.no(self.end, *hashes(phone)))
        self.assertEqual(self.names(), ["mac"] + BARE + ["phone"])
        self.end(*hashes(phone))
        self.assertEqual(self.no(self.add, pc, by="phone"), NO_LIST_KEY)            # its list key ended
        self.assertEqual(self.names(), ["mac"] + BARE)

    def test_a_statement_of_another_fleet_of_more_than_a_day_ahead_or_not_canonical_is_refused(self):
        """F17 1.2, rule 1. Bugs: an add of another fleet counts here; a clock that runs ahead makes a statement that
        the app cannot take back; a text that only reads the same is taken with another's bytes."""
        pc, now = device("pc", "windows"), int(time.time())
        for kind, call in (("client-add", lambda **f: self.add(pc, **f)),
                           ("client-end", lambda **f: self.end(hashed(OWNER_A), **f))):
            self.assertEqual(self.no(call, fleet=OTHER_FLEET), "the statement is for another fleet")
            self.assertEqual(self.no(call, at=now + 2 * 86400),
                             f"the owner's {kind} is dated more than a day after this vault's clock, so it is not kept")
        loose = json.dumps(json.loads(about("client-add", **pc)), sort_keys=True)
        self.assertEqual(self.refused("client-add", statement=loose, signature=owner_sign(loose, scalar("mac list"))),
                         "the statement is not in its canonical form")
        self.assertEqual(self.names(), ["mac"] + BARE)
        self.assertEqual(self.add(pc, at=now + 86400 - 60)["saved"], "new")
        self.assertEqual(self.end(*hashes(pc), at=1)["saved"], "ended")             # no time is too old for an end

    def test_an_end_counts_at_once_and_for_ever_whatever_its_time_and_what_it_gave_stays(self):
        """F17 1.2, rule 3, and 1.5. Bugs: an ended device still signs a grant; a newer add or another device brings an
        ended key back; an end that comes again takes the first one's record away; the grants of a sold Mac stop."""
        pc = device("pc", "windows")
        self.add(pc, at=T3)
        self.assertEqual(self.decide(grant(REF, "vps", "vps", T2), by="pc")["saved"], "new")
        self.assertEqual(self.end(*hashes(pc), at=T0),
                         {"ok": True, "kind": "client-end", "saved": "ended", "devices": ["pc"], "left_out": 0})
        self.assertEqual(self.names(), ["mac"] + BARE)
        for statement in (grant(REF, "vps", "studio", T3), grant(REF, "vps", "vps", T2), pooled(REF, T3)):
            self.assertEqual(self.no(self.decide, statement, by="pc"), NO_OWNER)    # also the one that it signed before
        self.assertEqual(self.ask("status")["grants"], [{"login": REF, "agent": "vps", "machine": "vps"}])
        first = self.held()["ended"]
        self.assertEqual({key: x["by"] for key, x in first.items()},
                         {key: hashed(self.mac["list"]) for key in hashes(pc)})
        self.assertEqual(self.no(self.add, pc, at=T3 + 60), KEY_ENDED)
        for key in ("sign", "list"):
            self.assertEqual(self.no(self.add, device("other", **{key: pc[key]})), KEY_ENDED)
        self.assertEqual(self.end(*hashes(pc))["saved"], "same")
        self.end(hashed(OWNER_A))
        self.assertEqual({key: x for key, x in self.held()["ended"].items() if key in first}, first)    # it only grows
        self.assertEqual(len(self.held()["ended"]), 3)

    def test_an_end_before_the_add_of_its_device_counts_when_the_hub_brings_the_add(self):
        """F17 1.2, rule 4 (N2): an end is kept for a key that this vault never held. Bug: a hub that is broken into
        holds back the add of a phone, the owner ends the stolen phone, and the old add then makes it an owner."""
        phone = device("phone", "iphone")
        self.assertEqual(self.end(*hashes(phone)),
                         {"ok": True, "kind": "client-end", "saved": "ended", "devices": [], "left_out": 0})
        self.assertEqual(self.no(self.add, phone, at=T0), KEY_ENDED)
        self.assertEqual(self.no(self.add, device("other", "iphone", save=phone["save"])), KEY_ENDED)

    def test_an_end_that_names_one_key_of_a_device_ends_the_whole_device(self):
        """F17 1.2: an end picks devices. Bug: the ending client did not know the lost Mac's list key, and that key
        still adds a device."""
        pc = device("pc", "windows")
        self.add(pc)
        self.assertEqual(self.end(hashed(pc["sign"]))["devices"], ["pc"])
        self.assertEqual(set(self.held()["ended"]), set(hashes(pc)))
        self.assertEqual(self.no(self.add, device("next"), by="pc"), NO_LIST_KEY)

    def test_no_end_names_the_device_that_signs_it(self):
        """F17 1.2, rule 5 (R2-1). Bug: an end from his phone names each device that the sold Mac added, the phone too,
        and the owner is shut out."""
        pc = device("pc", "windows")
        self.add(pc)
        for keys in (hashes(self.mac), hashes(self.mac) + hashes(pc), [hashed(self.mac["sign"])]):
            self.assertEqual(self.no(self.end, *keys), "an end never names the device that signs it, so nothing ended")
        self.assertEqual((self.names(), self.held()["ended"]), (["mac"] + BARE + ["pc"], {}))

    def test_a_signer_ends_at_most_16_keys_that_the_vault_never_held_and_each_device_of_the_list(self):
        """F17 1.2, rule 4, and 1.6. Bugs: a thief who passed the touch one time fills the set; or the cap refuses the
        end of a device of the list that stands in the same statement."""
        phone, pc, unknown = device("phone", "iphone"), device("pc", "windows"), sorted(never_held(20))
        self.add(phone)
        self.add(pc)
        self.assertEqual(self.end(*unknown[:10])["left_out"], 0)
        self.assertEqual(self.end(*unknown[10:], *hashes(pc)),
                         {"ok": True, "kind": "client-end", "saved": "ended", "devices": ["pc"], "left_out": 4})
        self.assertEqual(set(self.held()["ended"]), set(unknown[:16]) | set(hashes(pc)))
        self.assertEqual(self.no(self.end, *unknown[16:]), "this list key ended as many keys that this vault never held "
                                                           "as it may, so nothing ended")
        self.assertEqual(self.end(*unknown[16:], by="phone")["left_out"], 0)        # another signer has its own 16
        self.assertEqual(self.end(*hashes(phone))["devices"], ["phone"])            # and no count refuses this one
        self.assertEqual(len(self.held()["ended"]), 20 + 2 + 3)

    def test_the_set_holds_1024_keys_and_an_add_is_refused_before_an_end_is(self):
        """F17 1.2, rule 4, and 1.6. Bugs: an add takes the room that the end of a device of the list needs, so a stolen
        device cannot end; a full set refuses an end; the keys that this vault never held take that room."""
        phone, pc = device("phone", "iphone"), device("pc", "windows")
        held = 4                                            # the Mac's two keys and one of each other entry
        self.full(1024 - held - 1)
        room = "the list has no more room for the end of a new device, so this device is not added"
        self.assertEqual(self.no(self.add, pc), room)
        self.full(1024 - held - 2)                          # room for a PC's two keys, and not for an iPhone's three
        self.assertEqual(self.no(self.add, phone), room)
        self.assertEqual(self.add(pc)["saved"], "new")
        self.assertIn("never held", self.no(self.end, *never_held(1)))
        answer = self.end(*never_held(1), *hashes(pc))
        self.assertEqual((answer["devices"], answer["left_out"]), (["pc"], 1))
        self.assertEqual(len(self.held()["ended"]), 1024 - held)
        self.full(1024)                                     # also a set that is full: an end of the list is taken
        self.assertEqual(self.end(hashed(OWNER_A))["saved"], "ended")

    def test_the_list_holds_eight_devices(self):
        """F17 1.6. Bug: a list that grows without an end, or one that refuses the ninth device after an end made room."""
        for n in range(5):
            self.add(device(f"pc-{n}", "windows"))
        ninth = device("pc-5", "windows")
        self.assertEqual(self.no(self.add, ninth),
                         "the list holds 8 devices, which is the most, so this device is not added")
        self.assertEqual(self.add(device("studio", sign=OWNER_B))["saved"], "replaced")     # the place of an entry
        self.end(*hashes(device("pc-0", "windows")))
        self.assertEqual(self.add(ninth)["saved"], "new")

    def test_the_first_end_wins_between_two_devices_that_end_each_other(self):
        """F17 1.2, rule 7 (N32). Bug: a stolen Mac's end, which comes second, ends the device that ended it."""
        pc = device("pc", "windows")
        self.add(pc)
        self.assertEqual(self.end(*hashes(self.mac), by="pc")["devices"], ["mac"])
        self.assertEqual(self.no(self.end, *hashes(pc)), NO_LIST_KEY)
        self.assertEqual(self.no(self.decide, grant(REF, "vps", "vps", T1)), NO_OWNER)
        self.assertEqual(self.names(), BARE + ["pc"])

    def test_a_key_or_a_name_that_another_device_has_is_not_added(self):
        """F17 1.2: each key is one device's. Bugs: a list key that is another Mac's sign key signs an add with no
        touch; an end of one device ends another one."""
        pc = device("pc", "windows")
        self.add(pc)
        self.assertEqual(self.no(self.add, dict(device("other"), device="pc")),
                         "another device of the list has this name, so this device is not added")
        for key, taken in (("sign", pc["list"]), ("list", pc["sign"]), ("list", OWNER_C), ("list", OWNER_A),
                           ("list", pc["list"])):
            self.assertEqual(self.no(self.add, device("other", **{key: taken})),
                             "another device of the list has a key of this device, so it is not added", key)
        self.assertIn("has a key of this device", self.no(self.add, dict(pc, label="Another label")))
        self.assertEqual(self.names(), ["mac"] + BARE + ["pc"])

    def test_a_second_mac_of_the_owner_keys_gets_its_list_key_by_an_add_of_the_first(self):
        """F17 1.2, rule 9 with R2-2: root's way gives one list key. Bug: the fleet's second Mac, whose sign key the
        list has already, can get no list key at all."""
        studio = device("studio", sign=OWNER_B)
        self.assertEqual(self.add(studio)["saved"], "replaced")
        self.assertEqual(self.names(), ["mac", BARE[0], "studio"])
        self.assertEqual(self.end(*hashes(self.mac), by="studio")["devices"], ["mac"])

    def test_with_a_list_the_configurations_owner_keys_count_no_more(self):
        """F17 1.1 (R3.3 point 6). Bugs: an install's --owner-key, which a person with the Mac's root SSH runs, puts a
        key of his own beside the list; or an end leaves the key in force through owner_keys."""
        self.conf["owner_keys"] = [owner_point(scalar("thief sign"))]
        statement = grant(REF, "vps", "vps", T1)
        self.assertEqual(self.no(self.decide, statement, by="thief"), NO_OWNER)
        self.assertEqual(self.decide(statement)["saved"], "new")                    # the Mac's, which the list has
        self.assertEqual(self.signed("pin", PIN_1, SIG_PIN_1)["saved"], "new")      # key A, an entry with no list key
        self.assertEqual(self.ask("status")["owner_keys"], 3)
        self.conf["owner_keys"] = [OWNER_A]
        self.end(hashed(OWNER_A))
        self.assertEqual(self.refused("unpin", statement=UNPIN_3, signature=SIG_UNPIN_3), NO_OWNER)

    def test_a_list_that_cannot_be_read_is_refused_and_owner_keys_never_take_its_place(self):
        """F17 1.2, rule 3: an end is for ever. Bug: one damaged file brings back each key that ended, with owner_keys."""
        path, good = self.beside("clients.json"), self.held()
        mac = dict(good["entries"][0])
        for damaged in ("not json", "{}", json.dumps(dict(good, v=2)), json.dumps(dict(good, entries={})),
                        json.dumps(dict(good, entries=[dict(mac, list="BAAA")])),
                        json.dumps(dict(good, entries=[dict(mac, os="iphone")])),
                        json.dumps(dict(good, entries=[dict(mac, by="nobody")])),
                        json.dumps(dict(good, ended={"x": {"by": None, "when": 1, "held": True}})),
                        json.dumps(dict(good, ended={hashed(OWNER_A): {"by": None, "when": 1}}))):
            path.write_text(damaged)
            for call in (lambda: self.decide(grant(REF, "vps", "vps", T1)), lambda: self.ask("status"),
                         lambda: self.end(hashed(OWNER_A)), lambda: self.ask("export")):
                self.assertEqual(self.no(call), "the central vault's list of the owner's devices cannot be read", damaged)
        path.write_text(json.dumps(good))
        path.chmod(0o640)
        self.assertIn("mode 600", self.no(self.decide, grant(REF, "vps", "vps", T1)))
        path.chmod(0o600)
        self.assertEqual(self.decide(grant(REF, "vps", "vps", T1))["saved"], "new")

    def test_a_phone_signs_the_owners_decisions_with_its_save_key_alone(self):
        """F17 1.3: on a phone the save key, which asks for the face, signs a pin, a grant, a pool and their ends. Bug:
        the sign key, which signs a yes from a notification with no face, gives a secret."""
        self.add(device("phone", "iphone"))
        for key in ("sign", "list"):
            self.assertEqual(self.no(self.decide, pooled(REF, T1), by="phone", key=key), NO_OWNER)
        self.assertEqual(self.decide(pooled(REF, T1), by="phone", key="save")["saved"], "new")

    def test_a_vault_with_a_list_takes_no_recovery_key_and_makes_no_copy_of_its_store(self):
        """F17 4.2 and 1.5 (K6 ends, N17, N26): after the end of a device no key that it signed opens a copy. Bug: a
        thief's device signs a recovery key, it ends, and each later backup opens with the thief's key. The status still
        names the key of before, for which an older app asks."""
        self.beside("clients.json").unlink()
        self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)
        self.assertEqual(self.ask("export")["recovery"], RR)
        self.first()
        newer = canon({"v": 1, "kind": "recovery", "fleet": FLEET, "recipient": RR2, "at": T3})
        for call in (lambda: self.decide(newer), lambda: self.signed("recovery", RECOVERY_1, SIG_RECOVERY_1)):
            self.assertEqual(self.no(call), "this vault has the list of the owner's devices, so it takes no recovery key "
                                            "any more")
        self.assertEqual(self.refused("export"), "this vault has the list of the owner's devices, so it makes no copy of "
                                                 "its store any more")
        self.assertEqual((self.ask("status")["recovery"], self.state()["recovery"]["recipient"]), (RR, RR))

    def test_no_log_line_of_the_list_holds_a_key_a_hash_or_a_label(self):
        """The vault's log says what it did, and no more. Bug: the log, which root's other programs read, lists the
        owner's devices and their keys."""
        pc = device("pc", "windows")
        self.add(pc)
        self.end(*hashes(pc), *never_held(2))
        self.no(self.add, pc)
        self.assertGreaterEqual(len(self.logged), 3)
        for line in self.logged:
            for part in [pc["sign"], pc["list"], pc["label"], FLEET] + hashes(pc) + never_held(2) + hashes(self.mac):
                self.assertNotIn(part, line)


class RootsWay(CentralFixture, unittest.TestCase):
    """`vault.py owner`: the first list key of the owner's devices, which root gives one time (F17 1.2 rule 9)."""

    def setUp(self):
        super().setUp()
        self.conf["owner_keys"] = [OWNER_C, owner_point(scalar("studio sign"))]
        self.mac = device("mac", sign=OWNER_C)
        self.program, self.config = self.dir / "vault.py", self.dir / "vault.json"
        for path, text in ((self.program, "x"), (self.config, json.dumps(self.conf))):
            path.write_text(text)
            path.chmod(0o644)
        for p in (patch.object(vault, "CENTRAL_PROGRAM", os.path.realpath(self.program)),
                  patch.object(vault, "CENTRAL_CONF_PATH", str(self.config))):
            p.start()
            self.addCleanup(p.stop)

    def owner(self, said, secret=OWNER_C_SECRET, program=None, euid=None, config=None):
        """Root's command: (its status, its one JSON line)."""
        args = argparse.Namespace(config=str(config or self.config), statement=said, signature=owner_sign(said, secret))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = vault.owner_main(args, euid=euid, program=str(program or self.program))
        return code, json.loads(out.getvalue())

    def held(self):
        return json.loads(self.beside("clients.json").read_text())

    def refuses(self, words, said, **how):
        code, answer = self.owner(said, **how)
        self.assertEqual((code, answer["ok"]), (1, False), answer)
        self.assertIn(words, answer["error"])
        return answer["error"]

    def test_root_gives_the_first_list_key_and_the_list_has_each_owner_key(self):
        """F17 1.2, rule 9, and 1.1: the list is made from owner_keys with the first list key, and it counts at the next
        request. Bugs: the fleet's second Mac signs nothing from that moment; a file that the vault's own user cannot
        read stops the vault; the running vault needs a restart before the list counts."""
        before = int(time.time())
        said = about("client-first", **self.mac)
        out = io.StringIO()
        with patch.object(vault, "__file__", str(self.program)), contextlib.redirect_stdout(out):
            self.assertEqual(vault.main(["owner", "--statement", said, "--signature", owner_sign(said)]), 0)
        self.assertEqual(json.loads(out.getvalue()),
                         {"ok": True, "kind": "client-first", "saved": "new", "device": "mac"})
        mac, studio = self.held()["entries"]
        self.assertEqual({key: mac[key] for key in self.mac}, self.mac)
        self.assertEqual(mac["by"], hashed(OWNER_C))
        self.assertTrue(before <= mac["when"] <= int(time.time()))
        self.assertEqual({key: studio[key] for key in ("os", "label", "sign", "list", "by")},
                         {"os": None, "label": "", "sign": owner_point(scalar("studio sign")), "list": None, "by": None})
        self.assertEqual(self.held()["ended"], {})
        self.assertEqual(stat.S_IMODE(self.beside("clients.json").stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.beside("x").parent.iterdir() if p.name.endswith(".new")], [])
        grown = about("client-add", **device("phone", "iphone"))                    # the vault that serves
        self.assertEqual(self.ask("client-add", statement=grown,
                                  signature=owner_sign(grown, scalar("mac list")))["saved"], "new")
        statement = grant(REF, "vps", "vps", T1)
        self.assertEqual(self.ask("grant", statement=statement, signature=owner_sign(
            statement, scalar("studio sign")))["saved"], "new")                     # the second Mac signs on

    def test_a_second_first_list_key_is_refused(self):
        """F17 1.2, rule 9 (R2-2). Bug: a person at the unlocked Mac uses the Mac's root to put a list key of his own
        into the list, for this Mac or for another one of owner_keys."""
        said = about("client-first", **self.mac)
        self.assertEqual(self.owner(said)[1]["saved"], "new")
        kept = self.beside("clients.json").read_text()
        self.assertEqual(self.owner(said), (0, {"ok": True, "kind": "client-first", "saved": "same", "device": "mac"}))
        second = "the list of the owner's devices has its first list key, so a second one is refused"
        self.refuses(second, about("client-first", **dict(self.mac, list=owner_point(scalar("thief list")))))
        studio = device("studio")
        self.refuses(second, about("client-first", **studio), secret=scalar("studio sign"))
        self.refuses(second, about("client-first", **dict(self.mac, label="Another label")))
        # and a run that another run overtook between its read and its write
        real, seen = vault.held_clients, iter([None])
        with patch.object(vault, "held_clients", lambda conf: next(seen, real(conf))):
            self.refuses(second, about("client-first", **studio), secret=scalar("studio sign"))
        self.assertEqual(self.beside("clients.json").read_text(), kept)

    def test_the_first_list_key_needs_an_owner_key_that_signs_for_itself(self):
        """F17 1.2, rules 1 and 9. Bugs: root, or a person who has the Mac's root and not its key, makes a list key with
        no signature of an owner key; a list key that another Mac's sign key is adds a device with no touch."""
        stranger = device("stranger")
        self.refuses(NO_OWNER, about("client-first", **stranger), secret=scalar("stranger sign"))
        self.refuses(NO_OWNER, about("client-first", **self.mac), secret=scalar("mac list"))
        self.refuses("the statement names another key than the one that signed it",
                     about("client-first", **device("studio")))                     # the first Mac signs for the second
        self.refuses("the list key is a key that signs the owner's decisions",
                     about("client-first", **dict(self.mac, list=owner_point(scalar("studio sign")))))
        self.refuses("the statement is for another fleet", about("client-first", fleet=OTHER_FLEET, **self.mac))
        self.refuses("dated more than a day after", about("client-first", at=int(time.time()) + 2 * 86400, **self.mac))
        self.refuses("not a valid client-first statement", about("client-add", **self.mac))
        with patch.object(vault, "openssl_takes", return_value=False):
            self.refuses(NO_OWNER, about("client-first", **self.mac))
        self.assertFalse(self.beside("clients.json").exists())

    def test_the_command_runs_only_as_the_vaults_own_user_and_as_the_installed_program(self):
        """E1b (F8-vault-read.md R3.4): root's own program, root's configuration, and the user of the vault's files. Bugs:
        a checkout that the hub's user writes runs as root's word; a list that root wrote stops the vault, which reads
        only its own user's files."""
        said = about("client-first", **self.mac)
        self.refuses("never as root", said, euid=0)
        self.refuses("the user that the vault's files belong to", said, euid=os.geteuid() + 7)
        other = self.dir / "checkout.py"
        other.write_text("x")
        self.refuses("only as the installed program", said, program=other)
        copy = self.dir / "other.json"
        copy.write_text(json.dumps(self.conf))
        self.refuses("only the central vault's own configuration", said, config=copy)
        self.program.chmod(0o666)
        self.refuses("writable by no one else", said)
        self.program.chmod(0o644)
        self.config.write_text(json.dumps(dict(self.conf, hub_uid=os.getuid())))
        self.refuses("hub_uid must be the user ID of the hub's user", said)
        self.assertFalse(self.beside("clients.json").exists())


class ClientVectors(unittest.TestCase):
    """app/vectors/client-list.json: the texts that the apps sign about the list of the owner's devices. The apps' own
    tests read the same file with their piece. A published clone has no app folder, so nothing is held there."""

    FOLDER = os.path.join(leftovers.ROOT, "app", "vectors")

    @unittest.skipUnless(os.path.isdir(os.path.join(leftovers.ROOT, "app")), "this clone has no app folder")
    def test_the_vectors_are_what_the_vault_checks_and_what_their_maker_writes(self):
        """F17 1.2 and 1.3: the canonical text of exactly the fields. Bugs: the vault changes a field or an order, and
        each device's statement is refused; the committed file is not what the maker writes; the vault takes a form that
        the file refuses (a list key that is the sign key, an end whose keys are not sorted)."""
        with open(os.path.join(self.FOLDER, "client-list.json"), encoding="ascii") as f:
            text = f.read()
        held = json.loads(text)
        fleet = held["cases"][0]["fields"]["fleet"]

        def says(case):
            with self.assertRaises(vault.Refused) as refused:
                vault.signed_statement({"fleet": fleet}, {"statement": case["statement"], "signature": ""},
                                       case["kind"], [])
            return str(refused.exception)
        self.assertEqual({case["kind"] for case in held["cases"]}, {"client-add", "client-end", "client-first"})
        for case in held["cases"]:
            self.assertEqual(canon(case["fields"]), case["statement"], case["name"])
            self.assertEqual(hashlib.sha256(case["statement"].encode("utf-8")).hexdigest(),
                             case["statement_sha256_hex"], case["name"])
            self.assertEqual(says(case), NO_OWNER, case["name"])            # its form is right, and nobody signed it
        for case in held["refused"]:
            self.assertEqual(says(case), f"the statement is not a valid {case['kind']} statement", case["name"])
        for case in held["keys"]:
            self.assertEqual((hashed(case["key"]), vault.key_hash(case["key"])), (case["hash"],) * 2)
        spec = importlib.util.spec_from_file_location("client_list", os.path.join(self.FOLDER, "makers",
                                                                                    "client_list.py"))
        maker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(maker)
        made = maker.python(None, vault, None, None)
        self.assertEqual({name: json.dumps(value, indent=2, ensure_ascii=True) + "\n" for name, value in made.items()},
                         {"client-list.json": text})


class Withdrawals(unittest.TestCase):
    """withdraw on a machine's own broker (helper feature secret_withdrawals): the hub confirms one job and names the
    reference, and only an item that a deposit saved is removed."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="fw-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.dir.chmod(0o700)
        state = self.dir / "state"
        state.mkdir(mode=0o700)
        age = self.dir / "age"
        age.write_text(FAKE_AGE.format(python=sys.executable))
        age.chmod(0o755)
        for name, public in (("age.key", VPS_STORE), ("store.key", STORE_KEY)):
            (state / name).write_text(f"# public key: {public}\nAGE-SECRET-KEY-1FAKE\n")
            (state / name).chmod(0o600)
        store = state / "store.age"
        store.write_text(subprocess.run([str(age), "-a", "-r", STORE_KEY], input=EMPTY, capture_output=True,
                                        text=True, check=True).stdout)
        store.chmod(0o600)
        self.conf = {"hub": "http://100.80.1.2:8765", "worker_uid": os.getuid(), "age_key": str(state / "age.key"),
                     "socket": str(self.dir / "w.sock"), "age": str(age), "store": str(store),
                     "store_key": str(state / "store.key")}
        self.asked, self.answer = [], None

        def hub(conf, method, path, body=None):     # the hub's helper route, as the other half of Release 2 answers
            self.asked.append((conf.get("agent"), conf.get("agent_key"), method, path, body))
            return self.answer
        for p in (patch.object(vault, "hub", hub), patch.object(vault, "log", lambda text: None)):
            p.start()
            self.addCleanup(p.stop)

    def saved(self, sid, note):
        return vault.LocalStore(self.conf).put(sid, "OPENAI_API_KEY", canon({"password": API_KEY}), note)

    def confirms(self, ref, job=7):
        self.answer = (200, {"ok": True, "job": job, "kind": "withdraw", "login": ref})

    def withdraw(self, conf=None, **fields):
        request = dict({"v": 2, "op": "withdraw", "job": 7, "agent": "vps", "agent_key": AKEY}, **fields)
        return vault.handle(conf or self.conf, json.dumps(request), os.getuid())

    def refused(self, conf=None, **fields):
        with self.assertRaises(vault.Refused) as refused:
            self.withdraw(conf, **fields)
        return str(refused.exception)

    def test_a_machines_broker_says_that_it_takes_secrets_and_gives_them_back(self):
        status = vault.handle(self.conf, json.dumps({"v": 2, "op": "status"}), os.getuid())
        self.assertEqual((status["backend"], status["deposits"], status["withdrawals"]), ("store", True, True))
        self.assertNotIn("central", status)

    def test_a_delivered_secret_is_removed_and_then_is_absent(self):
        self.assertEqual(self.saved(KEY_SID, vault.DELIVERED), "new")
        self.saved(SID, vault.DELIVERED)                        # another delivered secret, which stays
        self.confirms(KEY_REF)
        self.assertEqual(self.withdraw(), {"ok": True, "v": 2, "withdrawal": 7, "login": KEY_REF, "removed": "removed"})
        self.assertEqual(self.asked, [("vps", AKEY, "POST", "/helper/vault/vps", {"job": 7, "kind": "withdraw"})])
        self.assertEqual(sorted(vault.LocalStore(self.conf).opened()), [SID])
        self.assertEqual(self.withdraw()["removed"], "absent")  # asked again, it ends the same way
        self.assertNotIn(API_KEY, Path(self.conf["store"]).read_text())

    def test_a_login_that_was_not_delivered_here_is_not_removed(self):
        for note in ("", "fleet-create:vps:5c2f9a10-7d41-4c88-9b55-0e3a1f6c2d90", "taken from the owner",
                     vault.DELIVERED + " "):
            sid = vault.LocalStore(self.conf).add("the owner's own", canon({"password": API_KEY}), note)
            self.confirms("bws://" + sid)
            self.assertEqual(self.refused(), "this login was not delivered here, so it is not removed")
            self.assertIn(sid, vault.LocalStore(self.conf).opened())

    def test_the_hub_must_confirm_this_withdrawal_and_name_a_valid_login(self):
        self.saved(KEY_SID, vault.DELIVERED)
        for answer, said in (((409, {"error": "no such withdrawal waits for this agent"}),
                              "the hub did not confirm this withdrawal: no such withdrawal waits for this agent"),
                             ((200, {"ok": True, "job": 8, "kind": "withdraw", "login": KEY_REF}),
                              "the hub did not confirm this withdrawal"),
                             ((200, {"ok": True, "job": 7, "kind": "deposit", "login": KEY_REF}),
                              "the hub did not confirm this withdrawal"),
                             ((200, {"ok": True, "job": 7, "kind": "withdraw", "login": "sealed:3"}),
                              "the hub named no valid login for this withdrawal")):
            self.answer = answer
            self.assertEqual(self.refused(), said)
        self.assertIn(KEY_SID, vault.LocalStore(self.conf).opened())

    def test_a_withdrawal_needs_its_caller_and_its_job(self):
        self.confirms(KEY_REF)
        line = json.dumps({"v": 2, "op": "withdraw", "job": 7})
        with self.assertRaises(vault.Refused) as refused:
            vault.handle(dict(self.conf, agent="vps"), line, os.getuid())
        self.assertEqual(str(refused.exception), "a withdrawal needs the caller fields")
        for job in (0, -1, True, "7", None):
            self.assertEqual(self.refused(job=job), "a withdrawal needs the number of its job")
        self.assertEqual(self.asked, [])

    def test_a_machines_broker_refuses_the_central_vaults_operations_as_unknown(self):
        for op in vault.CENTRAL_OPERATIONS:
            for caller in ({}, {"agent": "vps", "agent_key": AKEY}):
                line = json.dumps(dict({"v": 2, "op": op, "login": KEY_REF, "machine": "vps"}, **caller))
                with self.assertRaises(vault.Refused) as refused:
                    vault.handle(self.conf, line, os.getuid())
                self.assertEqual(str(refused.exception), "unknown operation", op)
        self.assertEqual(self.asked, [])


class Replacing(unittest.TestCase):
    """deposit on a machine's own broker, for a value that the owner replaced: the hub's answer for the delivery says
    `replaces`, and the broker puts the new value in the place of the one that an earlier delivery saved. Nothing in
    the helper's request can say it."""

    def setUp(self):
        Withdrawals.setUp(self)
        self.replaces, self.value, self.confirmed = True, {"password": "sk-fake-only-the-new-20261113"}, True

        def hub(conf, method, path, body=None):     # the hub's two helper routes of a delivery
            self.asked.append((path, body))
            if path.endswith("/fingerprints"):
                return (200, {"ok": True, "deposit": body["deposit"]}) if self.confirmed else \
                    (409, {"error": "this copy holds another value than the one the owner saved under this reference, "
                                    "so it is not kept"})
            copy = subprocess.run([self.conf["age"], "-a", "-r", VPS_STORE], input=json.dumps(self.value),
                                  capture_output=True, text=True, check=True).stdout
            return 200, dict({"ok": True, "job": body["job"], "kind": "deposit", "login": KEY_REF,
                              "title": "OPENAI_API_KEY", "item": "api_key", "ciphertext": copy, "fingerprint_salts": SALTS},
                             **({"replaces": True} if self.replaces else {}))
        p = patch.object(vault, "hub", hub)
        p.start()
        self.addCleanup(p.stop)

    saved = Withdrawals.saved

    def deposit(self, **fields):
        request = dict({"v": 2, "op": "deposit", "job": 9, "agent": "vps", "agent_key": AKEY}, **fields)
        return vault.handle(self.conf, json.dumps(request), os.getuid())

    def held(self):
        return json.loads(vault.LocalStore(self.conf).opened()[KEY_SID]["value"])

    def test_a_machines_broker_says_that_it_replaces(self):
        self.assertIs(vault.handle(self.conf, json.dumps({"v": 2, "op": "status"}), os.getuid())["replaces"], True)

    def test_a_delivery_that_the_hub_marks_so_replaces_the_delivered_value(self):
        self.assertEqual(self.saved(KEY_SID, vault.DELIVERED), "new")       # the old value, from an earlier delivery
        self.assertEqual(self.deposit(), {"ok": True, "v": 2, "deposit": 9, "login": KEY_REF, "saved": "replaced"})
        self.assertEqual(self.held(), self.value)
        self.assertEqual(len(vault.LocalStore(self.conf).opened()), 1)
        self.assertNotIn(API_KEY, json.dumps(vault.LocalStore(self.conf).opened()))     # the old value left the store
        self.assertEqual(self.deposit()["saved"], "same")                   # asked again, it ends the same way
        self.assertEqual(vault.LocalStore(self.conf).opened()[KEY_SID]["note"], vault.DELIVERED)

    def test_without_the_hubs_word_another_value_is_refused_as_before(self):
        self.saved(KEY_SID, vault.DELIVERED)
        self.replaces = False
        for request in ({}, {"replaces": True}, {"replace": True}):         # the helper's request cannot say it
            with self.assertRaises(vault.Refused) as refused:
                self.deposit(**request)
            self.assertIn("holds another value under this reference", str(refused.exception))
            self.assertEqual(self.held(), {"password": API_KEY})

    def test_a_delivery_replaces_only_what_a_delivery_saved(self):
        """A login that this vault made, or that the owner saved here himself, is not the hub's to change."""
        for note in ("", "fleet-create:vps:5c2f9a10-7d41-4c88-9b55-0e3a1f6c2d90", "taken from the owner"):
            vault.LocalStore(self.conf).remove(KEY_SID, note) if KEY_SID in vault.LocalStore(self.conf).opened() else None
            self.saved(KEY_SID, note)
            with self.assertRaises(vault.Refused) as refused:
                self.deposit()
            self.assertIn("did not come here from the owner's vault, so it is not replaced", str(refused.exception))
            self.assertEqual(self.held(), {"password": API_KEY})
            vault.LocalStore(self.conf).remove(KEY_SID, note)

    def test_a_replace_that_fails_leaves_the_old_value_whole(self):
        self.saved(KEY_SID, vault.DELIVERED)
        self.confirmed = False                      # the hub does not confirm the value: nothing is saved
        with self.assertRaises(vault.Refused):
            self.deposit()
        self.assertEqual(self.held(), {"password": API_KEY})
        self.confirmed = True
        with patch.object(vault.LocalStore, "keep", side_effect=vault.Refused("the vault store could not be saved")), \
                self.assertRaises(vault.Refused):
            self.deposit()
        self.assertEqual(self.held(), {"password": API_KEY})        # a store that cannot be written: the old one, whole
        with patch.object(vault, "run", leaky_age(vault.run)), self.assertRaises(vault.Refused):
            self.deposit()                                          # a store that is not locked is not written
        self.assertEqual(self.held(), {"password": API_KEY})
        self.assertEqual(self.deposit()["saved"], "replaced")
        self.assertEqual(self.held(), self.value)


class MadeDeposit(unittest.TestCase):
    """deposit on a machine's own broker of a copy of a key that the central vault made (piece 2a of the read routes):
    the broker keeps the key in its own form {"made": {"password", "url"}} in its store, from the copy's own text
    alone, and says to the hub in each request of a copy that it keeps such a key out of sessions."""

    def setUp(self):
        Withdrawals.setUp(self)
        self.copy, self.beside = None, {}

        def hub(conf, method, path, body=None):     # the hub's two helper routes of a delivery
            self.asked.append((path, body))
            if path.endswith("/fingerprints"):
                return 200, {"ok": True, "deposit": body["deposit"]}
            copy = subprocess.run([self.conf["age"], "-a", "-r", VPS_STORE], input=self.copy, capture_output=True,
                                  text=True, check=True).stdout
            return 200, dict({"ok": True, "job": body["job"], "kind": "deposit", "login": KEY_REF, "title": "ROUTE_KEY",
                              "item": "api_key", "ciphertext": copy, "fingerprint_salts": SALTS}, **self.beside)
        p = patch.object(vault, "hub", hub)
        p.start()
        self.addCleanup(p.stop)

    deposit = Replacing.deposit

    def held(self):
        item = vault.LocalStore(self.conf).opened().get(KEY_SID)
        return (json.loads(item["value"]), item["note"]) if item else None

    def test_a_made_copy_keeps_its_form_from_its_own_text_and_the_vault_says_its_word(self):
        """Bugs: deposit keeps only the members of a login (delivered, check_login), so the form is lost and the key
        reaches a session as a value later (read); it stores the key beside the mark, where a broker put back to an
        older program reads it as a key; the mark comes from the hub's answer beside the copy, so a hub puts it on
        another key or takes it off; a member "made" in another form counts as a made key, or as none; the broker
        asks for a copy without its word, so the hub keeps each made key from it."""
        key = {"password": "made-only-in-this-test-" + "m" * 20, "url": ROUTE}
        self.copy = vault.canonical({"made": key})          # a copy as the central vault seals it (copy_text)
        self.assertEqual(self.deposit()["saved"], "new")
        self.assertEqual(self.held(), ({"made": key}, vault.DELIVERED))
        self.assertEqual(self.asked[0], ("/helper/vault/vps", {"job": 9, "kind": "deposit", "made_keys": True}))
        vault.LocalStore(self.conf).remove(KEY_SID, vault.DELIVERED)
        plain = {"password": "plain-only-in-this-test-" + "p" * 20, "url": ROUTE}
        self.copy, self.beside = json.dumps(plain), {"made": True}      # no mark in the copy: the hub's word is none
        self.assertEqual(self.deposit()["saved"], "new")
        self.assertEqual(self.held(), (dict(plain, username=""), vault.DELIVERED))
        vault.LocalStore(self.conf).remove(KEY_SID, vault.DELIVERED)
        self.beside = {}
        for wrong in ({"made": True, **key}, {"made": key, "password": key["password"]},      # no copy of the
                      {"made": {"password": key["password"]}}, {"made": dict(key, username="pilot-b")},   # central
                      {"made": "yes"}, {"made": None}, {"made": [key]},                            # vault's
                      *({"made": dict(key, url=url)} for url in ("http://metrics.example.org", "https://100.80.1.2",
                                                                 ROUTE + ":0", ROUTE + ":443", ROUTE + "/api"))):
            self.copy = json.dumps(wrong)
            with self.subTest(wrong), self.assertRaisesRegex(vault.Refused, 'that is not a key that the fleet made'):
                self.deposit()
        self.assertIsNone(self.held())                       # nothing is saved


class CentralSetup(unittest.TestCase):
    """What root runs to set the central vault up: store-init, the unit, and serve."""

    def setUp(self):
        self.dir = Path(private_temp("fcs-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.dir.chmod(0o755)
        for name, text in (("age", FAKE_AGE), ("age-keygen", FAKE_KEYGEN)):
            (self.dir / name).write_text(text.format(python=sys.executable))
            (self.dir / name).chmod(0o755)
        self.state = self.dir / "state"                         # store-init makes it
        self.user = pwd.getpwuid(os.getuid()).pw_name

    def config(self, **changes):
        conf = dict({"central": True, "hub_uid": HUB_UID, "fleet": FLEET, "owner_keys": [OWNER_A],
                     "age": str(self.dir / "age"), "age_key": str(self.state / "age.key"),
                     "store": str(self.state / "store.age"), "store_key": str(self.state / "store.key"),
                     "socket": "/run/fleet-vault-central/vault.sock", "state": str(self.state / "central.json")},
                    **changes)
        path = self.dir / "vault.json"
        path.write_text(json.dumps(conf) + "\n")
        path.chmod(0o644)
        return str(path)

    def test_store_init_makes_the_vaults_key_its_store_key_and_an_empty_store_and_keeps_them(self):
        config = self.config()
        made = vault.store_init(config, self.user, keygen=str(self.dir / "age-keygen"))
        self.assertEqual(made["made"], ["folder", "key", "age_key", "store"])
        self.assertRegex(made["recipient"], vault.RECIPIENT)
        self.assertNotEqual(made["recipient"], made["public_key"])         # two keys, not one
        self.assertEqual(made["age_key"], str(self.state / "age.key"))
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        for name in ("age.key", "store.key", "store.age"):
            self.assertEqual(stat.S_IMODE((self.state / name).stat().st_mode), 0o600, name)
        status = vault.handle(vault.load_config(config), json.dumps({"v": 2, "op": "status"}), HUB_UID)
        self.assertEqual((status["recipient"], status["store_recipient"], status["items"], status["pins"]),
                         (made["recipient"], made["public_key"], 0, {}))
        before = [(self.state / name).read_text() for name in ("age.key", "store.key", "store.age")]
        again = vault.store_init(config, self.user, keygen="/nonexistent/age-keygen")
        self.assertEqual(again["made"], [])                     # nothing is replaced: a new key would lose every value
        self.assertEqual([(self.state / name).read_text() for name in ("age.key", "store.key", "store.age")], before)
        (self.state / "age.key").unlink()
        with self.assertRaises(SystemExit) as refused:
            vault.store_init(config, self.user, keygen="/nonexistent/age-keygen")
        self.assertIn("The central vault's key could not be made", str(refused.exception))

    def test_store_init_gives_a_central_store_to_the_central_vaults_user_when_none_is_named(self):
        """The unit runs the central vault as founderizer-vault, so a store-init that left out --user and gave the
        files to fleet-vault would leave a vault that reads none of them."""
        with patch.object(vault.pwd, "getpwnam", side_effect=KeyError) as asked, self.assertRaises(SystemExit):
            vault.store_init(self.config(), keygen=str(self.dir / "age-keygen"))
        self.assertEqual(asked.call_args[0][0], "founderizer-vault")
        machine = dict(json.loads(Path(self.config()).read_text()), hub="http://100.80.1.2:8765",
                       worker_uid=HUB_UID)
        for key in ("central", "hub_uid", "fleet", "owner_keys", "state"):
            machine.pop(key)
        (self.dir / "machine.json").write_text(json.dumps(machine))
        (self.dir / "machine.json").chmod(0o644)
        with patch.object(vault.pwd, "getpwnam", side_effect=KeyError) as asked, self.assertRaises(SystemExit):
            vault.store_init(str(self.dir / "machine.json"), keygen=str(self.dir / "age-keygen"))
        self.assertEqual(asked.call_args[0][0], "fleet-vault")          # a machine's broker: as before

    def test_store_init_keeps_every_key_of_the_central_vault_in_its_state_folder(self):
        for key in ("age_key", "state"):
            with self.assertRaises(SystemExit) as refused:
                vault.store_init(self.config(**{key: str(self.dir / "elsewhere")}), self.user,
                                 keygen=str(self.dir / "age-keygen"))
            self.assertIn("age_key and state must be in the central vault's state folder", str(refused.exception))
        self.assertFalse(self.state.exists())                   # refused before anything was made

    def test_the_unit_of_the_central_vault_has_every_hardening_line(self):
        config = self.config()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(vault.main(["unit", "--central", "--config", config, "--group", "fleet"]), 0)
        lines = out.getvalue().splitlines()
        for line in ("User=founderizer-vault", "Group=fleet",
                     f"ExecStart=/usr/bin/python3 /usr/local/lib/fleet-vault-central/vault.py serve --config {config}",
                     "RuntimeDirectory=fleet-vault-central", "RuntimeDirectoryMode=0750",
                     "StateDirectory=fleet-vault-central", "StateDirectoryMode=0700", "UMask=0077",
                     "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                     "PrivateDevices=yes", "LimitCORE=0", "ProtectProc=invisible", "ProcSubset=pid",
                     "RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any", "Restart=on-failure",
                     "WantedBy=multi-user.target"):
            self.assertIn(line, lines)
        self.assertFalse([line for line in lines if "network" in line])          # it needs no network
        with contextlib.redirect_stdout(io.StringIO()):
            vault.main(["unit", "--central", "--config", config, "--group", "fleet", "--user", "founderizer-vault"])
            for wrong in (["unit", "--config", config, "--group", "fleet"],            # a central one needs --central
                          ["unit", "--central", "--config", config, "--group", "fleet", "--user", "fleet-vault"]):
                with self.assertRaises(SystemExit):
                    vault.main(wrong)
            machine = self.dir / "machine.json"
            machine.write_text(json.dumps({"hub": "http://100.80.1.2:8765"}))
            with self.assertRaises(SystemExit):                 # and a machine's broker gets no central unit
                vault.main(["unit", "--central", "--config", str(machine), "--group", "fleet"])

    def test_serve_runs_a_central_configuration(self):
        said, served = [], []

        class Stub:
            def __init__(self, conf):
                self.conf = conf

            def open(self):
                return self

            def serve(self):
                served.append(self.conf)
        program = self.dir / "vault.py"         # as root installs it: serve refuses a checkout in /tmp
        program.write_text("x")
        program.chmod(0o644)
        with patch.object(vault, "Broker", Stub), patch.object(vault, "log", said.append), \
                patch.object(vault, "__file__", str(program)):
            self.assertEqual(vault.main(["serve", "--config", self.config()]), 0)
        self.assertIs(served[0]["central"], True)
        self.assertEqual(said, ["central vault on /run/fleet-vault-central/vault.sock"])


if __name__ == "__main__":
    unittest.main()
