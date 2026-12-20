# hub/backup_open.py, a part of the hub package (hub/__init__.py says how a part runs; `import hub`, never this file).
# It is the reader's side of hub/backup_seal.py, for a restore: the key as the owner gives it, and the sealed file
# opened into a plain one. No restore calls it yet.

import argparse, contextlib, getpass, hashlib, hmac, os, stat, sys

import atrest


# ---------------------------------------------------------------- a sealed full backup, opened
# "It opens" proves that the file is whole and was sealed to this key. It does not prove who made it: the public key is
# enough to seal one, with any fleet_id. So a restore shows what open_backup gives (the fleet, the backup's id and the
# file's SHA-256) before it replaces anything.

IDENTITY_HEAD = "AGE-SECRET-KEY-"
RECOVERY_INPUT = 4096               # the most bytes of a key file or of stdin: a code or an age identity with comments
X25519_BASE = (9).to_bytes(32, "little")
_FAST_X25519 = []                   # [(X25519PrivateKey, X25519PublicKey) or None], after the first look


def x25519_package():
    """The X25519 classes of the `cryptography` package where it is installed, else None (as atrest._fast)."""
    if not _FAST_X25519:
        try:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
            _FAST_X25519.append((X25519PrivateKey, X25519PublicKey))
        except Exception:           # noqa: BLE001 (no package, or one that does not load here)
            _FAST_X25519.append(None)
    return _FAST_X25519[0]


def x25519_exchange(private, point):
    """x25519's bytes, from the package where it is installed. The owner's long-term key meets a point that the file
    chose, and the package takes the same time for each key, which Python's integers do not. The package raises for the
    zero secret of a small-order point: here it is 32 zero bytes, as x25519 gives, and the caller refuses them."""
    package = x25519_package()
    if package is None:
        return x25519(private, point)
    mine, other = package[0].from_private_bytes(bytes(private)), package[1].from_public_bytes(bytes(point))
    try:
        return mine.exchange(other)
    except ValueError:
        return bytes(32)


def identity_private(text):
    """The X25519 private key of an AGE-SECRET-KEY-1... text (RecoveryCode.swift's `identity`), by its checksum."""
    symbols = text[len(IDENTITY_HEAD) + 1:].lower()
    values = [BECH32_SYMBOLS.find(c) for c in symbols]
    head = [ord(c) >> 5 for c in IDENTITY_HEAD.lower()] + [0] + [ord(c) & 31 for c in IDENTITY_HEAD.lower()]
    check = 1
    for value in head + values:
        top, check = check >> 25, (check & 0x1ffffff) << 5 ^ max(value, 0)
        for i, word in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            check ^= word if top >> i & 1 else 0
    if not text.startswith(IDENTITY_HEAD + "1") or text != text.upper() or len(values) != 58 or -1 in values \
            or check != 1 or values[51] & 15:
        raise BackupSealFault("form", "that is not a whole AGE-SECRET-KEY-1 key")
    number = 0
    for value in values[:52]:
        number = number << 5 | value
    return (number >> 4).to_bytes(32, "big")


def recovery_key(text):
    """(the X25519 private key, its age1... recipient) of what the owner gives: the Recovery Code as a person types it,
    or its AGE-SECRET-KEY-1... form. No text of a refusal repeats what was given."""
    text = text.strip()
    private = identity_private(text) if text.upper().startswith(IDENTITY_HEAD) else recovery_private(text)
    return private, age_recipient(x25519_exchange(private, X25519_BASE))


def recovery_text(data):
    """The one line with a key in the bytes of a key file or of stdin; empty lines and "#" lines, as age-keygen writes
    them, are passed over."""
    if len(data) > RECOVERY_INPUT:
        raise BackupSealFault("form", "that is too long for a Recovery Code")
    try:
        lines = [line.strip() for line in data.decode("utf-8-sig").splitlines()]
    except UnicodeDecodeError:
        raise BackupSealFault("form", "that is not the text of a Recovery Code") from None
    lines = [line for line in lines if line and not line.startswith("#")]
    if len(lines) != 1:
        raise BackupSealFault("form", "give the Recovery Code, or its AGE-SECRET-KEY-1 key, on one line")
    return lines[0]


def read_recovery_key(key_file=None, stdin=None):
    """recovery_key of the file `key_file`, else of stdin: a command line is in `ps` and in the shell's history, so no
    option takes the key itself. At a terminal it is asked for and not shown. The file is the caller's own and has mode
    600, read from the open file, so no other file takes its place after the look. No refusal names the path: a person
    can have typed the code there."""
    if key_file is None:
        stdin = sys.stdin if stdin is None else stdin
        if stdin.isatty():
            typed = getpass.getpass("Recovery Code (not shown): ")
            return recovery_key(recovery_text(typed.encode("utf-8", "replace")))
        return recovery_key(recovery_text(backup_seal_read(stdin.buffer, RECOVERY_INPUT + 1)))
    try:
        # O_NONBLOCK: a named pipe is refused below and does not hold the open
        held = os.open(os.path.expanduser(key_file), os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except (OSError, ValueError) as e:
        raise BackupSealFault("form", "the key file could not be read: "
                                      f"{getattr(e, 'strerror', None) or 'not a path'}") from None
    try:
        found = os.fstat(held)
        if not stat.S_ISREG(found.st_mode):
            raise BackupSealFault("form", "the key file is not a file")
        if found.st_uid != os.geteuid() or stat.S_IMODE(found.st_mode) != 0o600:
            raise BackupSealFault("form", "the key file must be your own, with mode 600 (chmod 600)")
        with os.fdopen(held, "rb", closefd=False) as f:
            return recovery_key(recovery_text(backup_seal_read(f, RECOVERY_INPUT + 1)))
    finally:
        os.close(held)


NO_KEY_MESSAGE = "the Recovery Code is never given on the command line: use stdin or --key-file"
GENERIC_CLI_ERROR = "this command line is not accepted (values are not shown)"


class KeySafeParser(argparse.ArgumentParser):
    """An ArgumentParser that forces `allow_abbrev=False` and `exit_on_error=True`, and redacts command-line errors
    through a strict allow-list so a typo like `--ke=CODE`, a failing `type=` converter, a `@file` read error, or a
    subparser error never echoes a Recovery Code on stderr. The root parser must be a `KeySafeParser`; subparsers
    created via `add_subparsers()` inherit `KeySafeParser` automatically."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.allow_abbrev = False
        if not self.exit_on_error:
            raise TypeError("KeySafeParser requires exit_on_error=True")

    def add_subparsers(self, **kwargs):
        parser_class = kwargs.setdefault("parser_class", type(self))
        if not (isinstance(parser_class, type) and issubclass(parser_class, KeySafeParser)):
            raise TypeError("KeySafeParser subparsers must use a KeySafeParser subclass")
        return super().add_subparsers(**kwargs)

    def _declared_options(self):
        names = set()
        for action in self._actions:
            if action.option_strings:
                names.add("/".join(action.option_strings))
                names.update(action.option_strings)
        return names

    def _declared_required_names(self):
        names = set()
        for action in self._actions:
            if action.dest == argparse.SUPPRESS:
                continue
            if action.option_strings:
                names.add("/".join(action.option_strings))
                names.update(action.option_strings)
            else:
                label = action.metavar if isinstance(action.metavar, str) else action.dest
                if label:
                    names.add(label)
        return names

    def _safe_error_text(self, message):
        text = str(message)
        if text == NO_KEY_MESSAGE:
            return NO_KEY_MESSAGE
        req_prefix = "the following arguments are required: "
        if text.startswith(req_prefix):
            items = [part.strip() for part in text[len(req_prefix):].split(",")]
            declared = self._declared_required_names()
            if items and all(item in declared for item in items):
                return text
            return GENERIC_CLI_ERROR
        if text.startswith("argument ") and ": " in text:
            head, detail = text.split(": ", 1)
            option = head[len("argument "):]
            if option in self._declared_options():
                if detail == "expected one argument":
                    return f"argument {option}: expected one argument"
                return f"argument {option}: value not accepted (not shown)"
        return GENERIC_CLI_ERROR

    def error(self, message):
        super().error(self._safe_error_text(message))


class NoKeyOption(argparse.Action):
    """`--key`: refused explicitly so it gives a direct Recovery Code guidance message."""

    def __call__(self, parser, namespace, values, option_string=None):
        parser.error(NO_KEY_MESSAGE)


def key_file_option(parser):
    """The one option of a command for the key: --key-file. Without it the command reads stdin (read_recovery_key).
    Requires a `KeySafeParser` with `exit_on_error=True` so prefix abbreviation stays off and no error echoes values."""
    if not isinstance(parser, KeySafeParser):
        raise TypeError("key_file_option requires a KeySafeParser")
    if not parser.exit_on_error:
        raise TypeError("key_file_option requires exit_on_error=True")
    parser.allow_abbrev = False
    parser.add_argument("--key-file", metavar="FILE", help="a file of mode 600 with the Recovery Code or its "
                                                           "AGE-SECRET-KEY-1 key; without it, stdin gives the key")
    parser.add_argument("--key", action=NoKeyOption, nargs="?", help=argparse.SUPPRESS)


def backup_open_key(head, private):
    """backup_seal_key's content key and its refusals, with the package's X25519 (x25519_exchange)."""
    public = x25519_exchange(private, X25519_BASE)
    if not hmac.compare_digest(hashlib.sha256(public).digest(), head["fingerprint"]):
        raise BackupSealFault("code", "the backup is sealed to another Recovery Code")
    secret = x25519_exchange(private, head["ephemeral"])
    if not any(secret):             # a point of small order: anybody knows this secret
        raise BackupSealFault("damaged", "the backup's key exchange is not valid")
    wrap = hkdf_sha256(secret, head["ephemeral"] + public, BACKUP_SEAL_KEY_INFO)
    try:
        return atrest.unseal(wrap, head["sealed_key"], head["bound"])
    except atrest.Unopened:
        raise BackupSealFault("damaged", "the header of the sealed backup was changed") from None


class HashedSource:
    """`source` with the count and the SHA-256 of what was read from it."""

    def __init__(self, source):
        self.source, self.digest, self.size = source, hashlib.sha256(), 0

    def read(self, size):
        data = self.source.read(size)
        self.digest.update(data)
        self.size += len(data)
        return data


def empty_again(out):
    """Takes every plain byte out of `out` after a fault. A full disk also fails the flush that a seek makes, so the
    file is then cut below its buffer first, which makes the room for that flush."""
    for _ in range(2):
        try:
            out.seek(0)
            out.truncate(0)
            return
        except (OSError, ValueError):
            with contextlib.suppress(OSError, ValueError):
                os.ftruncate(out.fileno(), 0)


def open_backup(source, out, private, fleet):
    """Opens the sealed backup in the binary file `source`, from its first byte to its end, into `out`: an empty binary
    file of the caller's, which can seek. Gives {"fleet_id", "backup_id" (hex), "plain_bytes", "sealed_bytes",
    "sealed_sha256"}, and only that answer says that `out` holds a backup. Each fault raises, and `out` is empty again:
    a restore reads nothing of it before this returns, and removes it after a fault.

    private: recovery_key's. fleet: the fleet whose backup it must be, or None where nobody can know it (a new server):
    the caller then shows the fleet_id to the person. A BackupSealFault has backup_seal's reasons, and "fleet" for a
    whole header of another fleet."""
    if out.seek(0, os.SEEK_END):
        raise ValueError("a backup opens into an empty file")
    source, plain_bytes = HashedSource(source), 0
    try:
        head = backup_seal_head(source)
        key = backup_open_key(head, private)        # from here on the header is as its writer sealed it
        if fleet is not None and head["fleet_id"] != fleet:
            raise BackupSealFault("fleet", "the backup is of another fleet")
        for piece in backup_seal_pieces(source, head, key):
            if out.write(piece) != len(piece):      # a file with no buffer can take less
                raise OSError("the opened backup could not be written whole")
            plain_bytes += len(piece)
        out.flush()                                 # a full disk says so here, not after the answer
    except BaseException:
        empty_again(out)
        raise
    return {"fleet_id": head["fleet_id"], "backup_id": head["backup_id"].hex(), "plain_bytes": plain_bytes,
            "sealed_bytes": source.size, "sealed_sha256": source.digest.hexdigest()}
