"""Encryption at rest of the hub's own files (UI-API.md, "The file on the hub machine" of Google, version 1.202).

The cipher is AEAD_CHACHA20_POLY1305 as RFC 8439 defines it, written here with the Python standard library alone:
the standard library has no cipher, and the hub needs no package outside it. seal and unseal take a faster
implementation of the same cipher where the machine has one (_fast): the `cryptography` package, or OpenSSL's
libcrypto.so.3, which Python's own TLS uses on most Linux systems, at hundreds of MiB a second. Without both they run
this code, at some 12 MiB a second. All give and open the same bytes: test_atrest.py holds each of them to the RFC's own
test vectors and to the others.

A text is sealed with a key of 32 random bytes and a nonce of 12 random bytes, which each sealing draws again. The
caller's file is written seldom (a Connect, a Disconnect, a new secret of Founderizer's Google app), so random nonces
stay far below the limit of RFC 8439 section 4 for one key. push.py seals the sealed part of each ping to the
owner's phone with this cipher too, with the phone's own key and no additional data: many seals for one key, and
random 96-bit nonces stay far below that limit at any count of pings that a fleet makes. The code here checks the tag
before it decrypts any byte. OpenSSL, below both faster ways, decrypts while it checks, into memory of that call alone.
With each of them a text whose tag is wrong gives no byte to the caller, and tags are compared in constant time.

Python's integers are not constant time, so this code does not hide its timing from a process on the same machine.
Such a process can read the file and the key anyway, when it runs as the hub's user, and cannot read either when it
does not.
"""
import hashlib
import hmac
import secrets
import struct
import sys
import threading

KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
MAX_TEXT = 64 * 1024 * 1024     # bytes: far more than a file of the hub needs, far less than the cipher's limit
_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)    # "expand 32-byte k"
_M = 0xFFFFFFFF
_P = (1 << 130) - 5
_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
_QUARTERS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),      # the column rounds (2.3)
             (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))      # the diagonal rounds
_BATCH = 1024                   # the most blocks that _stream makes at once, 64 KiB of a text: more is not faster
# RFC 8439's own value of the whole cipher (2.8.2), which a faster implementation must give before its first use
_RFC_KEY, _RFC_NONCE = bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647")
_RFC_PLAIN = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen "
              b"would be it.")
_RFC_AAD = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
_RFC_SEALED = bytes.fromhex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b29"
    "05d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b"
    "61161ae10b594f09e26a7e902ecbd0600691")


class Unopened(ValueError):
    """A sealed text that this key and these associated bytes do not open: another key, or bytes that changed."""


def _stream(key_words, counter, nonce_words, blocks):
    """ChaCha20's block function (RFC 8439, 2.3) for `blocks` blocks at once, the first with the number `counter`: 64
    bytes of key stream for each. One word of the state is one long integer here, with 64 bits for each block: the low
    32 hold that block's word, and the high 32 take what an addition carries and a rotation moves out of it, or into it
    from the next block's word. `low` cuts that off after each step, so no block reaches another. Python adds, XORs and
    shifts such an integer in one call, whatever its length: that is what makes this code fast."""
    ones = int.from_bytes(b"\x01\x00\x00\x00\x00\x00\x00\x00" * blocks, "little")
    low = ones * _M
    state = [word * ones for word in (*_SIGMA, *key_words, counter & _M, *nonce_words)]
    state[12] = (state[12] + int.from_bytes(struct.pack(f"<{blocks}Q", *range(blocks)), "little")) & low
    x = list(state)
    for _ in range(10):
        for a, b, c, d in _QUARTERS:
            xa, xb, xc, xd = x[a], x[b], x[c], x[d]
            xa = (xa + xb) & low; xd ^= xa; xd = (xd << 16 | xd >> 16) & low
            xc = (xc + xd) & low; xb ^= xc; xb = (xb << 12 | xb >> 20) & low
            xa = (xa + xb) & low; xd ^= xa; xd = (xd << 8 | xd >> 24) & low
            xc = (xc + xd) & low; xb ^= xc; xb = (xb << 7 | xb >> 25) & low
            x[a], x[b], x[c], x[d] = xa, xb, xc, xd
    words = [(mixed + first) & low for mixed, first in zip(x, state)]
    out = bytearray(64 * blocks)
    eights = memoryview(out).cast("Q")
    for at in range(8):         # two words of a block are 8 bytes of its key stream; the next block's lie 64 further on
        two = words[2 * at] | words[2 * at + 1] << 32
        eights[at::8] = memoryview(two.to_bytes(8 * blocks, "little")).cast("Q")
    return out


def _words(key, nonce):
    if not (isinstance(key, (bytes, bytearray)) and len(key) == KEY_BYTES):
        raise ValueError(f"a key has {KEY_BYTES} bytes")
    if not (isinstance(nonce, (bytes, bytearray)) and len(nonce) == NONCE_BYTES):
        raise ValueError(f"a nonce has {NONCE_BYTES} bytes")
    return struct.unpack("<8I", key), struct.unpack("<3I", nonce)


def chacha20(key, counter, nonce, data):
    """ChaCha20 (RFC 8439, 2.4): `data` with the key stream from block `counter` on, XORed; the same call decrypts."""
    key_words, nonce_words = _words(key, nonce)
    if len(data) > MAX_TEXT:
        raise ValueError(f"at most {MAX_TEXT} bytes")
    out = []
    for start in range(0, len(data), 64 * _BATCH):
        chunk = data[start:start + 64 * _BATCH]
        stream = _stream(key_words, counter + start // 64, nonce_words, -(-len(chunk) // 64))[:len(chunk)]
        out.append((int.from_bytes(chunk, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(chunk), "little"))
    return b"".join(out)


def poly1305(key, message):
    """Poly1305 (RFC 8439, 2.5): the 16-byte tag of `message` under a one-time key of 32 bytes."""
    if len(key) != 32:
        raise ValueError("a Poly1305 key has 32 bytes")
    r = int.from_bytes(key[:16], "little") & _CLAMP
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for start in range(0, len(message), 16):
        acc = (acc + int.from_bytes(message[start:start + 16] + b"\x01", "little")) * r % _P
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(n):
    return b"\x00" * (-n % 16)


def _tag(key, nonce, aad, ciphertext):
    """The AEAD's tag (RFC 8439, 2.8): Poly1305 under the one-time key of block 0 (2.6), over the associated bytes,
    the ciphertext, each padded to 16 bytes, and their two lengths."""
    key_words, nonce_words = _words(key, nonce)
    one_time = _stream(key_words, 0, nonce_words, 1)[:32]
    return poly1305(one_time, aad + _pad16(len(aad)) + ciphertext + _pad16(len(ciphertext)) +
                    struct.pack("<QQ", len(aad), len(ciphertext)))


def encrypt(key, plain, aad=b"", nonce=None):
    """AEAD_CHACHA20_POLY1305 (RFC 8439, 2.8): nonce, ciphertext and tag in one bytes object. The nonce is 12 random
    bytes unless a test gives one."""
    nonce = secrets.token_bytes(NONCE_BYTES) if nonce is None else bytes(nonce)
    ciphertext = chacha20(key, 1, nonce, bytes(plain))
    return nonce + ciphertext + _tag(key, nonce, bytes(aad), ciphertext)


def decrypt(key, sealed, aad=b""):
    """The plain bytes of `encrypt`'s output, or Unopened when the tag does not match: the text, the nonce or the
    associated bytes changed, or the key is another one. Nothing is decrypted before the tag is checked."""
    sealed = bytes(sealed)
    if len(sealed) < NONCE_BYTES + TAG_BYTES:
        raise Unopened("the sealed text is too short")
    nonce, ciphertext, tag = sealed[:NONCE_BYTES], sealed[NONCE_BYTES:-TAG_BYTES], sealed[-TAG_BYTES:]
    if not hmac.compare_digest(_tag(key, nonce, bytes(aad), ciphertext), tag):
        raise Unopened("this key does not open the sealed text, or the text changed")
    return chacha20(key, 1, nonce, ciphertext)


class _Libcrypto:
    """The same cipher from OpenSSL's libcrypto.so.3, called through ctypes, in the form of the `cryptography` package's
    ChaCha20Poly1305: encrypt gives the ciphertext and the tag, and decrypt gives the plain bytes, or Unopened. The key
    stays in this process's memory. `lib` is the library with the types of each function declared (_libcrypto)."""
    lib = None

    def __init__(self, key):
        self.key = key

    def encrypt(self, nonce, plain, aad):
        return b"".join(self.run(1, nonce, plain, aad, None))

    def decrypt(self, nonce, sealed, aad):
        if len(sealed) < TAG_BYTES:
            raise Unopened("the sealed text is too short")
        return self.run(0, nonce, sealed[:-TAG_BYTES], aad, sealed[-TAG_BYTES:])[0]

    def run(self, sealing, nonce, text, aad, tag):
        """(the text sealed or opened, its tag). `sealing` is 1 or 0, as EVP_CipherInit_ex takes it. libcrypto reads as
        many bytes as it is told and ctypes checks no length, so each length is checked here first. Its answer that a
        tag is wrong is Unopened; any other fault of it is a RuntimeError and says nothing about the text. The context
        goes in each case, and after a fault also what libcrypto noted of it: the next TLS call of this thread would
        read that note as its own."""
        import ctypes
        _words(self.key, nonce)
        if max(len(text), len(aad)) > MAX_TEXT:
            raise ValueError(f"at most {MAX_TEXT} bytes")
        lib, done, whole = self.lib, ctypes.c_int(0), False
        out, made = ctypes.create_string_buffer(len(text)), ctypes.create_string_buffer(TAG_BYTES)
        context = lib.EVP_CIPHER_CTX_new()
        try:
            if not context:
                raise RuntimeError("libcrypto gave no context for the cipher")
            right = lib.EVP_CipherInit_ex(context, lib.EVP_chacha20_poly1305(), None, self.key, nonce, sealing) == 1
            if right and not sealing:
                right = lib.EVP_CIPHER_CTX_ctrl(context, _SET_TAG, TAG_BYTES, tag) == 1
            for into, part in ((None, aad), (out, text)):       # a part with no place for its output is associated
                if right and part:
                    right = lib.EVP_CipherUpdate(context, into, ctypes.byref(done), part, len(part)) == 1 \
                        and done.value == len(part)
            if not right:
                raise RuntimeError("libcrypto did not take the key, the nonce or the text")
            if lib.EVP_CipherFinal_ex(context, made, ctypes.byref(done)) != 1:
                if sealing:
                    raise RuntimeError("libcrypto did not end the sealing")
                raise Unopened("this key does not open the sealed text, or the text changed")
            if done.value or sealing and lib.EVP_CIPHER_CTX_ctrl(context, _GET_TAG, TAG_BYTES, made) != 1:
                raise RuntimeError("libcrypto gave no tag, or more bytes than the text has")
            whole = True
            return out.raw, made.raw
        finally:
            lib.EVP_CIPHER_CTX_free(context)
            if not whole:
                lib.ERR_clear_error()


_GET_TAG, _SET_TAG = 0x10, 0x11         # EVP_CTRL_AEAD_GET_TAG and EVP_CTRL_AEAD_SET_TAG of openssl/evp.h
# The system's own library folders, which only root writes: Debian and Ubuntu on their two kinds of machine, Fedora and
# its relatives, Arch and Alpine. A name without its folder is looked for in LD_LIBRARY_PATH too, so a folder of
# another user there could give the library that gets the hub's keys.
_LIBRARIES = ("/usr/lib/x86_64-linux-gnu/libcrypto.so.3", "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
              "/usr/lib64/libcrypto.so.3", "/usr/lib/libcrypto.so.3")


def _libcrypto():
    """(_Libcrypto, Unopened), with the library loaded from the first of _LIBRARIES that is there for this machine, and
    the types of each function that it calls declared. Linux alone: macOS has no such file in a folder of its own."""
    if not sys.platform.startswith("linux"):
        raise OSError("libcrypto.so.3 is looked for on Linux alone")
    import ctypes
    for path in _LIBRARIES:
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError:             # not there, or for another kind of machine
            continue
    else:
        raise OSError("no libcrypto.so.3 that loads in the system's library folders")
    pointer, number, data = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
    count = ctypes.POINTER(number)
    lib.EVP_CIPHER_CTX_new.argtypes, lib.EVP_CIPHER_CTX_new.restype = [], pointer
    lib.EVP_CIPHER_CTX_free.argtypes, lib.EVP_CIPHER_CTX_free.restype = [pointer], None
    lib.EVP_chacha20_poly1305.argtypes, lib.EVP_chacha20_poly1305.restype = [], pointer
    lib.EVP_CipherInit_ex.argtypes = [pointer, pointer, pointer, data, data, number]
    lib.EVP_CipherInit_ex.restype = number
    lib.EVP_CIPHER_CTX_ctrl.argtypes, lib.EVP_CIPHER_CTX_ctrl.restype = [pointer, number, number, pointer], number
    lib.EVP_CipherUpdate.argtypes, lib.EVP_CipherUpdate.restype = [pointer, pointer, count, data, number], number
    lib.EVP_CipherFinal_ex.argtypes, lib.EVP_CipherFinal_ex.restype = [pointer, pointer, count], number
    lib.ERR_clear_error.argtypes, lib.ERR_clear_error.restype = [], None
    _Libcrypto.lib = lib
    return _Libcrypto, Unopened


def _package():
    """(ChaCha20Poly1305, InvalidTag) of the `cryptography` package, where it is installed."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305, InvalidTag


def _proven(cipher, refusal):
    """Whether this implementation gives RFC 8439's own value, opens it, and refuses it with a changed tag."""
    one = cipher(_RFC_KEY)
    if one.encrypt(_RFC_NONCE, _RFC_PLAIN, _RFC_AAD) != _RFC_SEALED or \
            one.decrypt(_RFC_NONCE, _RFC_SEALED, _RFC_AAD) != _RFC_PLAIN:
        return False
    try:
        one.decrypt(_RFC_NONCE, _RFC_SEALED[:-1] + bytes([_RFC_SEALED[-1] ^ 1]), _RFC_AAD)
    except refusal:
        return True
    return False


_FAST = []          # [(a class with encrypt and decrypt, what it raises for a wrong tag) or None], after the first seal
_FAST_LOCK = threading.Lock()       # held by the one thread that fills _FAST


def _fast():
    """The first of the `cryptography` package and libcrypto that this machine has and that is right (_proven), else
    None: then the code above does the work, and one line in the log says so. All are the same cipher, so the bytes of
    one open with each other one. A text that one of them refuses is refused: nobody asks another one."""
    if _FAST:
        return _FAST[0]
    with _FAST_LOCK:
        if _FAST:                   # another thread's first seal chose while this one waited
            return _FAST[0]
        fault = ""
        for way in (_package, _libcrypto):
            try:
                found = way()
                if _proven(*found):
                    break
                fault = "other bytes than RFC 8439 gives"
            except Exception as e:  # noqa: BLE001 (not installed, or one that does not load or work here)
                fault = type(e).__name__
        else:
            found = None
        _FAST.append(found)
    if found is None:
        _say_slow(fault)
    return found


def _say_slow(fault):
    """One line on stderr, which a service's log keeps: this process seals a hundred times slower than it could, and
    why. It holds the kind of the last fault alone, never its text. A program whose stderr is gone still seals."""
    if sys.stderr is None:
        return
    try:
        print("atrest: files are sealed with the slow code (some 12 MiB a second) until this program starts again. No "
              f"faster code works here: the `cryptography` package or libcrypto.so.3 (last fault: {fault})",
              file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def _way(text, aad):
    """_fast's answer for a text of `text` bytes and associated bytes of `aad`, or None: the code above does the work,
    also where libcrypto is the fast way and one of the two is larger than it is given at once (MAX_TEXT). That code
    takes associated bytes of any size, so what it sealed before the hub used libcrypto still opens."""
    fast = _fast()
    return None if fast and fast[0] is _Libcrypto and max(text, aad) > MAX_TEXT else fast


def seal(key, plain, aad=b"", nonce=None):
    """encrypt's bytes, from a faster implementation where this machine has one (_way), else from encrypt itself."""
    fast = _way(len(plain), len(aad))
    if fast is None:
        return encrypt(key, plain, aad, nonce)
    nonce = secrets.token_bytes(NONCE_BYTES) if nonce is None else bytes(nonce)
    _words(key, nonce)
    if len(plain) > MAX_TEXT:
        raise ValueError(f"at most {MAX_TEXT} bytes")
    return nonce + fast[0](bytes(key)).encrypt(nonce, bytes(plain), bytes(aad))


def unseal(key, sealed, aad=b"", nonce=None):
    """decrypt's answer for seal's or encrypt's bytes, from a faster implementation where this machine has one (_way):
    the plain bytes, or Unopened when the tag does not match. nonce: given apart, when `sealed` is the rest of seal's
    bytes, which then needs no copy (a piece of the blob store is 1 MiB: hub.py's blob_pieces)."""
    sealed = bytes(sealed)
    if nonce is None:
        nonce, sealed = sealed[:NONCE_BYTES], sealed[NONCE_BYTES:]
    else:
        nonce = bytes(nonce)
    if len(nonce) != NONCE_BYTES or len(sealed) < TAG_BYTES:
        raise Unopened("the sealed text is too short")
    fast = _way(len(sealed) - TAG_BYTES, len(aad))
    if fast is None:
        return decrypt(key, nonce + sealed, aad)
    _words(key, nonce)
    try:
        return fast[0](bytes(key)).decrypt(nonce, sealed, bytes(aad))
    except fast[1]:
        raise Unopened("this key does not open the sealed text, or the text changed") from None


def new_key():
    """A new key: 32 random bytes from the system's source."""
    return secrets.token_bytes(KEY_BYTES)


def key_id(key):
    """A short name of a key, for a file that says which key sealed it: 16 hex characters of a SHA-256 that is used
    for nothing else. It tells two keys apart, and it opens nothing."""
    return hashlib.sha256(b"founderizer key id\x00" + bytes(key)).hexdigest()[:16]
