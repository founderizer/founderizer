# hub/backup_seal.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the format of a
# sealed full backup: a file that only the owner's Recovery Code opens. No route and no backup uses it yet.

import atrest, hashlib, hmac, re, secrets, struct


# ---------------------------------------------------------------- a sealed full backup
# A full copy of the fleet holds each conversation, also the private ones, so the file that leaves the hub is sealed to
# the owner's one Recovery Code (app/Sources/FleetCore/RecoveryCode.swift). The hub knows only the code's public key,
# an age1... recipient: each backup gets a new random content key, which is sealed to that public key in the file's
# header and then forgotten, so nothing on the hub opens a backup that it made.
#
# The file, with each number in big-endian order. The header has BACKUP_SEAL_HEAD = 165 bytes:
#
#     offset  bytes
#          0      8  the magic, ASCII "FZBACKUP"
#          8      1  the version, 1
#          9     16  backup_id, random
#         25     16  fleet_id, the 16 characters 0-9 and a-f of the fleet, in ASCII: a new server that restores the
#                    copy does not know it, and each piece is bound to it
#         41     32  recipient_fingerprint: the SHA-256 of the 32 bytes of the recipient's X25519 public key
#         73     32  the ephemeral X25519 public key of this backup
#        105     60  the sealed content key: nonce (12), ciphertext (32), tag (16)
#
# The content key is sealed with ChaCha20-Poly1305. Its key is HKDF-SHA-256 of the X25519 secret of the ephemeral key
# and the recipient, with salt = ephemeral public key + recipient public key, info = "founderizer backup key v1" and 32
# bytes. Its associated data is the 105 bytes of the header before it, so a changed header does not open.
#
# Then the plain bytes in pieces of 1 MiB, as the blob store has them (BlobWriter). Each piece is nonce (12),
# ciphertext and tag (16), sealed with the content key, and its associated data is "founderizer backup piece v1", a zero
# byte, fleet_id (16), backup_id (16), the piece's index from 0 (8 bytes) and 1 for the last piece, else 0 (1 byte). Each
# piece but the last is full. The last holds 1 byte to 1 MiB, and is empty only as the one piece of an empty backup.
# Nothing follows it. So a piece that is changed, moved, left out, added or of another backup does not open.
#
# app/vectors/backup-seal.json holds whole files of this format, and files that each reader refuses.

BACKUP_SEAL_MAGIC = b"FZBACKUP"
BACKUP_SEAL_VERSION = 1
BACKUP_SEAL_PIECE = 1024 * 1024
BACKUP_SEAL_BOUND = 105             # the header's bytes before the sealed content key, which are its associated data
BACKUP_SEAL_EXTRA = atrest.NONCE_BYTES + atrest.TAG_BYTES       # what the seal of one piece adds to it
BACKUP_SEAL_HEAD = BACKUP_SEAL_BOUND + atrest.KEY_BYTES + BACKUP_SEAL_EXTRA
BACKUP_SEAL_KEY_INFO = b"founderizer backup key v1"
BACKUP_SEAL_PIECE_LABEL = b"founderizer backup piece v1\0"
BACKUP_SEAL_FLEET = re.compile(r"[0-9a-f]{16}")                 # fleet_id()'s form
RECOVERY_SYMBOLS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"           # Crockford's base32: no I, L, O and U
RECOVERY_LENGTH = 26
BECH32_SYMBOLS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
X25519_P = 2 ** 255 - 19


class BackupSealFault(ValueError):
    """Why a sealed backup is not made or not opened. reason: "form" (no sealed backup, or a value of a wrong form),
    "version" (a format that this code does not know), "code" (sealed to another Recovery Code) or "damaged" (a changed
    or cut file, or a wrong content key). No text of it holds a key or a code."""

    def __init__(self, reason, text):
        super().__init__(text)
        self.reason = reason


def x25519(scalar, point):
    """RFC 7748, section 5: the 32 bytes of the scalar times the point of 32 bytes, by its Montgomery ladder."""
    if len(scalar) != 32 or len(point) != 32:
        raise ValueError("X25519 takes a scalar and a point of 32 bytes")
    k = (int.from_bytes(scalar, "little") & ~7 & ((1 << 255) - 1)) | 1 << 254
    u = (int.from_bytes(point, "little") & ((1 << 255) - 1)) % X25519_P
    x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = k >> t & 1
        if swap != bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % X25519_P, b * b % X25519_P, d * a % X25519_P, c * b % X25519_P
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % X25519_P, u * (da - cb) ** 2 % X25519_P
        x2, z2 = aa * bb % X25519_P, e * (aa + 121665 * e) % X25519_P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, X25519_P - 2, X25519_P) % X25519_P).to_bytes(32, "little")


def x25519_public(private):
    return x25519(private, (9).to_bytes(32, "little"))


def hkdf_sha256(secret, salt, info, length=32):
    """RFC 5869: extract, then expand."""
    key = hmac.new(salt or bytes(32), secret, hashlib.sha256).digest()
    out, block, count = b"", b"", 1
    while len(out) < length:
        block = hmac.new(key, block + info + bytes([count]), hashlib.sha256).digest()
        out, count = out + block, count + 1
    return out[:length]


def bech32_sum(values):
    """BIP 173's checksum over the 5-bit values after the prefix "age" (as the prefix expands): 1 for a whole text."""
    check = 1
    for value in [3, 3, 3, 0, 1, 7, 5] + list(values):      # "age": the high bits of each letter, 0, the low bits
        top, check = check >> 25, (check & 0x1ffffff) << 5 ^ value
        for i, word in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            check ^= word if top >> i & 1 else 0
    return check


def age_recipient(public):
    """The age1... text of an X25519 public key."""
    number = int.from_bytes(public, "big") << 4             # 52 values of 5 bits hold 256 bits and 4 zero bits
    values = [number >> 5 * i & 31 for i in range(51, -1, -1)]
    check = bech32_sum(values + [0] * 6) ^ 1
    return "age1" + "".join(BECH32_SYMBOLS[v] for v in values + [check >> 5 * i & 31 for i in range(5, -1, -1)])


def age_public(recipient):
    """The 32 bytes of an age1... recipient, or a BackupSealFault for a text that is not one (a wrong letter fails its
    checksum, so a mistyped recipient never gets a backup that nobody can open)."""
    values = None
    if isinstance(recipient, str) and AGE_RECIPIENT.fullmatch(recipient):
        values = [BECH32_SYMBOLS.find(c) for c in recipient[4:]]
    if not values or -1 in values or bech32_sum(values) != 1 or values[51] & 15:
        raise BackupSealFault("form", "the recovery recipient is not an age1 public key")
    number = 0
    for value in values[:52]:
        number = number << 5 | value
    return (number >> 4).to_bytes(32, "big")


def recovery_private(code):
    """The X25519 private key of a Recovery Code as a person types it, by the rules of RecoveryCode.swift: any case,
    with or without "-" and white space, and I, L and O read as 1, 1 and 0."""
    text = "".join(c for c in str(code).upper() if c != "-" and (not c.isspace() or "\x1c" <= c <= "\x1f"))
    text = text.replace("I", "1").replace("L", "1").replace("O", "0")
    if len(text) != RECOVERY_LENGTH or any(c not in RECOVERY_SYMBOLS for c in text):
        raise BackupSealFault("form", f"a Recovery Code has {RECOVERY_LENGTH} letters and digits")
    return hkdf_sha256(text.encode("ascii"), b"founderizer recovery v1", b"age X25519")


def backup_seal_size(plain):
    """The bytes of the sealed file of `plain` bytes."""
    return BACKUP_SEAL_HEAD + plain + BACKUP_SEAL_EXTRA * max(1, -(-plain // BACKUP_SEAL_PIECE))


def backup_seal_wrap(private, public, ephemeral, recipient):
    """The key that seals the content key: from (ephemeral private, recipient) on the hub, and from (recipient's
    private, ephemeral) for the owner. A point of small order gives the zero secret, which anybody knows."""
    secret = x25519(private, public)
    if not any(secret):
        raise BackupSealFault("damaged", "the backup's key exchange is not valid")
    return hkdf_sha256(secret, ephemeral + recipient, BACKUP_SEAL_KEY_INFO)


def backup_seal_aad(fleet, backup, index, last):
    return BACKUP_SEAL_PIECE_LABEL + fleet.encode("ascii") + backup + struct.pack(">QB", index, 1 if last else 0)


class BackupSealer:
    """One sealed backup in the making, written to the binary file `out`: plain bytes in (write), then finish, after
    which `size` and `sha256` are those of the whole sealed file. The caller removes the file after a fault: a file
    without finish has no last piece, and no reader takes it. It holds at most one piece and what one write gives it.
    random(n) gives each random value, and only a test or a vector gives another one."""

    def __init__(self, out, recipient, fleet, random=secrets.token_bytes):
        public = age_public(recipient)
        if not (isinstance(fleet, str) and BACKUP_SEAL_FLEET.fullmatch(fleet)):
            raise BackupSealFault("form", "a fleet id has 16 characters 0-9 and a-f")
        self.out, self.fleet, self.random = out, fleet, random
        self.backup, self.key, private = random(16), random(atrest.KEY_BYTES), random(32)
        self.index, self.size, self.digest, self.sha256 = 0, 0, hashlib.sha256(), None
        self.buffer = bytearray()
        ephemeral = x25519_public(private)
        head = (BACKUP_SEAL_MAGIC + bytes([BACKUP_SEAL_VERSION]) + self.backup + fleet.encode("ascii")
                + hashlib.sha256(public).digest() + ephemeral)
        wrap = backup_seal_wrap(private, public, ephemeral, public)
        self.put(head + atrest.seal(wrap, self.key, head, random(atrest.NONCE_BYTES)))

    def put(self, data):
        self.out.write(data)
        self.digest.update(data)
        self.size += len(data)

    def seal(self, piece, last):
        aad = backup_seal_aad(self.fleet, self.backup, self.index, last)
        self.put(atrest.seal(self.key, piece, aad, self.random(atrest.NONCE_BYTES)))
        self.index += 1

    def write(self, data):
        if self.key is None:
            raise ValueError("this sealed backup is finished")
        self.buffer += data
        while len(self.buffer) > BACKUP_SEAL_PIECE:     # a piece that is just full waits: it can be the last
            self.seal(bytes(memoryview(self.buffer)[:BACKUP_SEAL_PIECE]), False)
            del self.buffer[:BACKUP_SEAL_PIECE]

    def finish(self):
        if self.key is None:
            raise ValueError("this sealed backup is finished")
        self.seal(bytes(self.buffer), True)
        self.key, self.buffer = None, bytearray()       # nothing on the hub opens the file from here on
        self.sha256 = self.digest.hexdigest()
        return self.sha256


def backup_seal_read(source, size):
    """The next `size` bytes of the binary file `source`, fewer only at its end: one read can give less."""
    data = bytearray()
    while len(data) < size:
        more = source.read(size - len(data))
        if not more:
            break
        data += more
    return bytes(data)


def backup_seal_head(source):
    """The header of the sealed backup that `source` starts with, which it leaves at the first piece: {"version",
    "backup_id", "fleet_id", "fingerprint", "ephemeral", "bound", "sealed_key"}. It is what the file says: only an opened
    content key or piece proves it."""
    head = backup_seal_read(source, BACKUP_SEAL_HEAD)
    if not head.startswith(BACKUP_SEAL_MAGIC):
        raise BackupSealFault("form", "the file is not a sealed backup")
    if len(head) > 8 and head[8] != BACKUP_SEAL_VERSION:
        raise BackupSealFault("version", "the sealed backup has a newer format than this version reads")
    if len(head) != BACKUP_SEAL_HEAD:
        raise BackupSealFault("damaged", "the sealed backup is cut in its header")
    fleet = head[25:41].decode("latin-1")
    if not BACKUP_SEAL_FLEET.fullmatch(fleet):
        raise BackupSealFault("damaged", "the sealed backup names no fleet")
    return {"version": head[8], "backup_id": head[9:25], "fleet_id": fleet, "fingerprint": head[41:73],
            "ephemeral": head[73:BACKUP_SEAL_BOUND], "bound": head[:BACKUP_SEAL_BOUND],
            "sealed_key": head[BACKUP_SEAL_BOUND:]}


def backup_seal_key(head, private):
    """The content key of the backup with the header `head` (backup_seal_head), by the X25519 private key of the
    owner's Recovery Code (recovery_private)."""
    public = x25519_public(private)
    if not hmac.compare_digest(hashlib.sha256(public).digest(), head["fingerprint"]):
        raise BackupSealFault("code", "the backup is sealed to another Recovery Code")
    wrap = backup_seal_wrap(private, head["ephemeral"], head["ephemeral"], public)
    try:
        return atrest.unseal(wrap, head["sealed_key"], head["bound"])
    except atrest.Unopened:
        raise BackupSealFault("damaged", "the header of the sealed backup was changed") from None


def backup_seal_pieces(source, head, key):
    """The plain bytes of the backup, piece by piece, from `source` as backup_seal_head left it and with the content
    key. Each piece is opened before it is given, but only the end of this generator says that the file is whole: the
    caller keeps nothing of a backup that raised."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != atrest.KEY_BYTES:
        raise BackupSealFault("form", f"a backup's content key has {atrest.KEY_BYTES} bytes")
    full, index = BACKUP_SEAL_PIECE + BACKUP_SEAL_EXTRA, 0
    sealed, last = backup_seal_read(source, full), False
    while not last:
        following = backup_seal_read(source, full) if len(sealed) == full else b""
        last = not following
        if len(sealed) < BACKUP_SEAL_EXTRA + (1 if index else 0):
            raise BackupSealFault("damaged", "the sealed backup is cut")
        aad = backup_seal_aad(head["fleet_id"], head["backup_id"], index, last)
        try:
            plain = atrest.unseal(key, sealed, aad)
        except atrest.Unopened:
            raise BackupSealFault("damaged", f"piece {index + 1} of the sealed backup does not open: the file was "
                                             "changed or cut, or the key is another one") from None
        yield plain
        sealed, index = following, index + 1
