"""The shared engine of an offline-signed policy: one canonical form of its bytes, one envelope, one Ed25519 check and
one record of the highest counter that this machine has taken (slate item T-M1, brief 1.3).

A policy is a JSON object with at least `kind` (which reader it is for), `counter` (an integer that only goes up),
`issued` and `expires` (whole seconds since the epoch). Its envelope is the canonical bytes of the JSON object
`{"format": FORMAT, "payload": <the policy object>, "signature": <base64 of 64 bytes>}`, readable as it stands, and the
signed message is DOMAIN followed by the canonical bytes of the payload, so a signature of a release manifest or an
entitlement can never be read as one of a policy. An envelope that is not its own canonical form is invalid.

Each rule fails closed and says why with PolicyRefused.code:
- `invalid`: the envelope or the payload has a wrong shape, or the payload bytes are not their own canonical form;
- `bad_signature`: no trusted key signed it (our own Ed25519 and, where the machine has one, OpenSSL must both agree);
- `wrong_kind`: it is a policy for another reader;
- `expired`: now >= expires (the second of expiry itself is expired) or it was issued after it expires;
- `rollback`: its counter is below the highest that this machine has taken;
- `equivocation`: its counter is the highest taken, with other bytes;
- `state_damaged`: the record of the highest counter cannot be read. A missing record is a first start.

The signer's private key is never on a hub or a helper: sign() is for the offline release step and the tests, which use
a test-only seed. Standard library and releases.py only."""
import base64
import binascii
import hashlib
import json
import os
import tempfile
import time

import releases

FORMAT = "founderizer-signed-policy/1"
DOMAIN = b"founderizer-signed-policy/1\n"
MAX_ENVELOPE = 1024 * 1024
CODES = ("invalid", "bad_signature", "wrong_kind", "expired", "rollback", "equivocation", "state_damaged")


class PolicyRefused(Exception):
    def __init__(self, code, detail=""):
        assert code in CODES, code
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code, self.detail = code, detail


def _plain(value, depth=0):
    """True for a JSON value of the canonical form: objects with text keys, lists, text, whole numbers, booleans and
    null. A float is refused: two languages can write one float two ways, and a signed byte form must have one."""
    if depth > 64:
        return False
    if value is None or isinstance(value, (bool, str)):
        return True
    if isinstance(value, int):
        return True
    if isinstance(value, list):
        return all(_plain(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and _plain(item, depth + 1) for key, item in value.items())
    return False


def canonical(value):
    """The one byte form of a JSON value: keys sorted by code point, no space, UTF-8 with non-ASCII characters as they
    are (no \\u escapes). ValueError for a value outside _plain."""
    if not _plain(value):
        raise ValueError("not a canonical JSON value")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _strict_loads(data):
    def pairs(items):
        seen = {}
        for key, item in items:
            if key in seen:
                raise ValueError("a key twice")
            seen[key] = item
        return seen

    def no_constant(name):
        raise ValueError("not JSON: " + name)
    return json.loads(data, object_pairs_hook=pairs, parse_constant=no_constant)


def sign(seed, payload):
    """The envelope bytes of `payload`, signed with a 32-byte Ed25519 seed. For the offline step and tests only."""
    signature = releases.sign(seed, DOMAIN + canonical(payload))
    return canonical({"format": FORMAT, "payload": payload, "signature": base64.b64encode(signature).decode("ascii")})


def _b64(text, size=None):
    if not isinstance(text, str):
        raise ValueError("not text")
    data = base64.b64decode(text.encode("ascii"), validate=True)
    if size is not None and len(data) != size:
        raise ValueError("wrong size")
    return data


def open_envelope(envelope, keys):
    """(payload dict, payload bytes) of a signed envelope, with its signature checked against `keys` (32-byte public
    keys). No counter and no clock: verify() adds them."""
    try:
        if not isinstance(envelope, bytes) or len(envelope) > MAX_ENVELOPE:
            raise ValueError("size")
        outer = _strict_loads(envelope.decode("utf-8"))
        if not isinstance(outer, dict) or set(outer) != {"format", "payload", "signature"} or outer["format"] != FORMAT:
            raise ValueError("envelope")
        payload, signature = outer["payload"], _b64(outer["signature"], 64)
        if not isinstance(payload, dict):
            raise ValueError("payload")
        data = canonical(payload)
        # One byte form of the whole envelope: the same policy has one envelope per signature, and the bytes that the
        # reviewer reads are the bytes that were signed
        if canonical(outer) != envelope:
            raise ValueError("envelope is not canonical")
    except (ValueError, UnicodeError, binascii.Error) as error:
        raise PolicyRefused("invalid", str(error)) from None
    message = DOMAIN + data
    signer = next((key for key in keys if releases.verify_signature(key, message, signature)), None)
    if signer is None or not releases.openssl_agrees(signer, message, signature):
        raise PolicyRefused("bad_signature")
    return payload, data


def _whole(value):
    return isinstance(value, int) and not isinstance(value, bool)


class CounterStore:
    """The highest counter of one kind that this machine has taken, with the SHA-256 of its payload bytes, in one JSON
    file that only the reader's own user can write. The file is written whole (a new name, fsync, rename) before the
    policy is used, so a crash leaves the old record or the new one."""

    def __init__(self, path):
        self.path = path

    def read(self, kind):
        """(counter, sha256) or None for a first start. PolicyRefused state_damaged for a record that cannot be read."""
        try:
            with open(self.path, "rb") as handle:
                data = handle.read(65536)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise PolicyRefused("state_damaged", type(error).__name__) from None
        try:
            record = _strict_loads(data.decode("utf-8"))
            if not isinstance(record, dict) or record.get("kind") != kind or not _whole(record.get("counter")) \
                    or record["counter"] < 1 or not isinstance(record.get("sha256"), str) \
                    or len(record["sha256"]) != 64 or set(record) != {"kind", "counter", "sha256"}:
                raise ValueError("shape")
            int(record["sha256"], 16)
        except (ValueError, UnicodeError):
            raise PolicyRefused("state_damaged", "unreadable record") from None
        return record["counter"], record["sha256"]

    def write(self, kind, counter, sha256):
        folder = os.path.dirname(os.path.abspath(self.path))
        handle, temporary = tempfile.mkstemp(prefix=".counter-", dir=folder)
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(canonical({"kind": kind, "counter": counter, "sha256": sha256}))
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise


def verify(envelope, *, keys, kind, store, now=time.time, check=None):
    """The payload of a signed policy that this machine may use now, or PolicyRefused. `now` is a function (a test
    passes its own clock). `check` is the reader's own shape check of the payload, which raises PolicyRefused: it runs
    before the counter moves, so a signed policy that its reader refuses can never lock out a good one. On a higher
    counter the store is written before the payload is returned."""
    payload, data = open_envelope(envelope, keys)
    if payload.get("kind") != kind:
        raise PolicyRefused("wrong_kind", repr(payload.get("kind"))[:60])
    counter, issued, expires = payload.get("counter"), payload.get("issued"), payload.get("expires")
    if not (_whole(counter) and counter >= 1 and _whole(issued) and _whole(expires)):
        raise PolicyRefused("invalid", "counter, issued and expires are whole numbers")
    if issued >= expires or now() >= expires:
        raise PolicyRefused("expired")
    checked = check(payload) if check else payload
    digest = hashlib.sha256(data).hexdigest()
    seen = store.read(kind)
    if seen is not None:
        if counter < seen[0]:
            raise PolicyRefused("rollback", "%d < %d" % (counter, seen[0]))
        if counter == seen[0] and digest != seen[1]:
            raise PolicyRefused("equivocation", "counter %d" % counter)
    if seen is None or counter > seen[0]:
        store.write(kind, counter, digest)
    return checked


def still_valid(payload, now=time.time):
    """False once a payload that verify() gave has expired: a reader asks again at each use, not only at load."""
    return now() < payload["expires"]
