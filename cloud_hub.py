"""Founderizer Cloud Hub CA, device P-256 certificate issuance, atomic revocation writer, and Unix-socket server (Track B · B1).

Pairs directly with `cloud_gate.py` (Track B · B0):
- Issues per-fleet P-256 Hub CA certificates (`CA:TRUE,pathlen:0`, locked `init_ca` that refuses partial/corrupted CA
  directories) and device client certificates (`CA:FALSE`, `keyUsage=digitalSignature`, `extendedKeyUsage=clientAuth`),
  ignoring any extensions/subjects inside incoming CSRs.
- Issues server certificates from the fleet's second CA, the worker CA (`issue_worker_cert`, B-48), which root makes
  (`hubsetup.cloud_worker_ca`). No route issues or takes one yet.
- Verifies incoming CSRs cryptographically: pure-Python ASN.1 DER parsing of `SubjectPublicKeyInfo` requiring exact
  OIDs `id-ecPublicKey` (1.2.840.10045.2.1) + `prime256v1` (1.2.840.10045.3.1.7) (never scanning subject text), plus
  version-proof proof-of-possession signature verification (`openssl req -verify -noout` requiring `verify OK` on
  both LibreSSL and OpenSSL 3+). Certificate signing (`issue_device_cert`) requires OpenSSL 3+ (standard on Linux
  cloud hubs; refuses LibreSSL explicitly rather than silently failing).
- Keys device identity and revocation strictly on the SHA-256 of the signed `tbsCertificate` DER bytes (matching
  `cloud_gate.tbs_sha256` byte-for-byte, invariant under ECDSA `s -> n - s` malleability).
- Atomically writes `revoked.txt` via temp file + `fsync` + `os.replace` terminated by `# end`, keeping every revoked
  certificate for `REVOKE_SKEW_GRACE` (24 hours) past `notAfter` so clock skew on the gate never re-admits a revoked
  device, and provides `read_revocation_list()` for startup/restore merge.
- Creates the hub's cloud Unix domain socket with restrictive permissions (`0o600` default, never world-accessible,
  checking parent folder safety and optional peer UID verification via `SO_PEERCRED`/`LOCAL_PEERCRED`).
- Wave C2b: takes the gate versions of this release and the one before (`GATE_VERSIONS`, C-M9), holds revoked.txt's
  shared flock with root's `cloud-reclaim` (`revocation_lock`, C2a-M2), and checks root's `hub.json` (`hub_config`,
  C-M8) and `bootstrap-owner.json` (`bootstrap_owner`, C-M1) and the fleet's private addresses (C-M3).
"""

import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

# The protocol versions of cloud_gate.py (its VERSION, sent as X-Cloud-Gate-Version) that this hub takes (C-M9): the
# version of this release and the version of the release before it. A release moves the hub's checkout first and the
# root-owned gate later (hubsetup.maintain_cloud_gate, root's maintenance), so a hub that took only its own version
# refused every owner request in between. A release that changes cloud_gate.VERSION adds the new version here and keeps
# the one before for one more release (test_cloud_hub_mode.GateVersions holds both). Version 2 is here one release
# before a gate sends it: that gate names the CA of each certificate (X-Cloud-CA). A gate of version 1 knows the
# owner's CA alone and names none.
GATE_VERSIONS = frozenset({"1", "2"})
GATE_HEADERS = ("X-Cloud-Gate-Version", "X-Cloud-CA", "X-Cloud-Device-TBS-SHA256", "X-Cloud-Device-CN",
                "X-Cloud-Source")
HEX64 = re.compile(r"[0-9a-f]{64}")
DEVICE_CN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
WORKER_ID = re.compile(r"[a-z][a-z0-9-]{1,30}")     # a server's name on the hub (hub/servers.py SERVER_NAME)
WORKER_ID_RESERVED = frozenset(("hub", "owner", "door"))    # as hub/servers.py cloud_join_input
WORKER_CERT_DAYS = 90       # the most days of a server's certificate: one that was away for longer enrolls again
HEALTH_PATH = "/health"
UI_PATH = re.compile(r"^/ui/[A-Za-z0-9._/-]{1,240}$")
CLOUD_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE")
REVOKED_END = "# end"
CSR_MAX_BYTES = 16384
REVOKE_SKEW_GRACE = 86400  # 24h margin past notAfter before dropping a revoked cert from revoked.txt
REVOKED_LOCK_WAIT = 10.0   # seconds the hub waits for revoked.txt's shared lock: root holds it for one read and write

# hub.json and bootstrap-owner.json (C-M8, C-M1, C2a-M2, C2a-S7): root's first boot and reclaim write them
# (hubsetup.cloud_hub_text, cloud_owner_text), and their form is frozen in lanes/cloud-bootstrap.md and here.
CONFIG_MOST = 65536                     # bytes of either file that the hub reads
CONFIG_OWNERS = (0,)                    # the owner of either file: root (a test's own folder adds its user)
FLEET_ID = re.compile(r"[0-9a-f]{16}")  # hub.fleet_id()'s form: sixteen lowercase hex characters
HOSTNAME = re.compile(r"(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
FILE_PATH = re.compile(r"/[A-Za-z0-9._/-]{1,240}")
HOSTS_MOST = 8
RFC1918 = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
HUB_CONFIG_DEFAULTS = {"bootstrap_owner": "/etc/founderizer/cloud/bootstrap-owner.json",
                       "revoked_lock": "/var/lib/founderizer-cloud/revoked.lock"}
BOOTSTRAP_KEYS = frozenset(("v", "fleet_id", "owner_key_sha256", "owner_cert_tbs_sha256", "owner_cert_cn",
                            "owner_cert_not_after", "reclaimed", "revoke_before"))

OID_EC_PUBLIC_KEY = bytes((0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01))        # 1.2.840.10045.2.1
OID_PRIME256V1 = bytes((0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07))     # 1.2.840.10045.3.1.7

_SOCKET_BIND_LOCK = threading.Lock()
_CA_LOCK = threading.Lock()
_OPENSSL_LOCK = threading.Lock()
_OPENSSL_CACHE = None

# Absolute candidate paths for OpenSSL 3+ (avoiding PATH surprises under launchd/systemd).
_OPENSSL_CANDIDATES = (
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
    "/usr/bin/openssl",
    "/bin/openssl",
)


def _openssl_info():
    """Return (absolute_binary_path, version_line, is_openssl3_plus), cached after first probe."""
    global _OPENSSL_CACHE
    with _OPENSSL_LOCK:
        if _OPENSSL_CACHE is not None:
            return _OPENSSL_CACHE
        best = None
        candidates = list(_OPENSSL_CANDIDATES)
        found = shutil.which("openssl")
        if found and found not in candidates:
            candidates.append(found)
        for path in candidates:
            if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
                continue
            try:
                res = subprocess.run([path, "version"], capture_output=True, timeout=5)
                ver = (res.stdout + res.stderr).decode("utf-8", "replace").strip().splitlines()[0] if res.returncode == 0 else ""
            except (OSError, subprocess.SubprocessError, IndexError):
                continue
            is_libressl = "libressl" in ver.lower()
            m_ver = re.search(r"\bopenssl\s+(\d+)\.", ver, re.IGNORECASE)
            is_openssl3_plus = (not is_libressl) and bool(m_ver and int(m_ver.group(1)) >= 3)
            if is_openssl3_plus:
                _OPENSSL_CACHE = (path, ver, True)
                return _OPENSSL_CACHE
            if best is None:
                best = (path, ver, False)
        if best is None:
            raise ValueError("openssl binary not found")
        _OPENSSL_CACHE = best
        return _OPENSSL_CACHE


def _der_read_tlv(data, pos, expected_tag=None):
    if pos + 2 > len(data):
        raise ValueError("truncated DER header")
    tag = data[pos]
    if expected_tag is not None and tag != expected_tag:
        raise ValueError(f"unexpected DER tag 0x{tag:02x}")
    first_len = data[pos + 1]
    if first_len < 0x80:
        length, val_start = first_len, pos + 2
    elif first_len == 0x80:
        raise ValueError("indefinite DER length not allowed")
    else:
        nbytes = first_len & 0x7F
        if nbytes > 4 or pos + 2 + nbytes > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[pos + 2:pos + 2 + nbytes], "big")
        val_start = pos + 2 + nbytes
    end_pos = val_start + length
    if end_pos > len(data):
        raise ValueError("truncated DER value")
    return tag, val_start, end_pos


def tbs_sha256(cert_der):
    """Lowercase 64-hex SHA-256 of the signed `tbsCertificate` TLV inside a DER X.509 certificate."""
    _, outer_val, outer_end = _der_read_tlv(cert_der, 0, expected_tag=0x30)
    if outer_end != len(cert_der):
        raise ValueError("trailing bytes after X.509 certificate")
    _, _, tbs_end = _der_read_tlv(cert_der, outer_val, expected_tag=0x30)
    return hashlib.sha256(cert_der[outer_val:tbs_end]).hexdigest()


def tbs_sha256_pem(pem_text):
    """Compute `tbsCertificate` SHA-256 of a PEM string holding exactly one X.509 certificate."""
    begins = re.findall(r"-----BEGIN [^-]+-----", pem_text)
    ends = re.findall(r"-----END [^-]+-----", pem_text)
    if begins != ["-----BEGIN CERTIFICATE-----"] or ends != ["-----END CERTIFICATE-----"]:
        raise ValueError("PEM must contain exactly one certificate")
    return tbs_sha256(ssl.PEM_cert_to_DER_cert(pem_text))


def csr_pem_to_der(csr_pem):
    """Decode a PEM string containing exactly one CERTIFICATE REQUEST block into DER bytes."""
    if not isinstance(csr_pem, str) or len(csr_pem) > CSR_MAX_BYTES:
        raise ValueError("CSR must be a PEM string up to 16 KiB")
    begins = re.findall(r"-----BEGIN [^-]+-----", csr_pem)
    ends = re.findall(r"-----END [^-]+-----", csr_pem)
    if begins != ["-----BEGIN CERTIFICATE REQUEST-----"] or ends != ["-----END CERTIFICATE REQUEST-----"]:
        raise ValueError("CSR must contain exactly one CERTIFICATE REQUEST block")
    body = csr_pem.split("-----BEGIN CERTIFICATE REQUEST-----", 1)[1].split("-----END CERTIFICATE REQUEST-----", 1)[0]
    try:
        return base64.b64decode("".join(body.split()), validate=True)
    except ValueError:
        raise ValueError("CSR base64 payload is malformed") from None


def verify_csr_p256_spki(csr_der):
    """Verify via strict ASN.1 DER parsing that a PKCS#10 CSR's SubjectPublicKeyInfo is ECDSA P-256 (prime256v1).
    Returns that SubjectPublicKeyInfo's DER bytes."""
    _, outer_val, outer_end = _der_read_tlv(csr_der, 0, expected_tag=0x30)
    if outer_end != len(csr_der):
        raise ValueError("trailing bytes after CSR")
    _, cri_val, _ = _der_read_tlv(csr_der, outer_val, expected_tag=0x30)
    _, _, ver_end = _der_read_tlv(csr_der, cri_val, expected_tag=0x02)        # version INTEGER
    _, _, subj_end = _der_read_tlv(csr_der, ver_end, expected_tag=0x30)       # subject Name SEQUENCE
    _, spki_val, spki_end = _der_read_tlv(csr_der, subj_end, expected_tag=0x30)  # SubjectPublicKeyInfo SEQUENCE
    _, alg_val, alg_end = _der_read_tlv(csr_der, spki_val, expected_tag=0x30)    # AlgorithmIdentifier SEQUENCE
    _, oid1_val, oid1_end = _der_read_tlv(csr_der, alg_val, expected_tag=0x06)
    if csr_der[oid1_val:oid1_end] != OID_EC_PUBLIC_KEY:
        raise ValueError("device CSR must use an ECDSA P-256 (prime256v1) key")
    if oid1_end >= alg_end:
        raise ValueError("device CSR ECDSA key must specify named curve prime256v1")
    _, oid2_val, oid2_end = _der_read_tlv(csr_der, oid1_end, expected_tag=0x06)
    if oid2_end != alg_end or csr_der[oid2_val:oid2_end] != OID_PRIME256V1:
        raise ValueError("device CSR must use an ECDSA P-256 (prime256v1) key")
    _, _, pub_end = _der_read_tlv(csr_der, alg_end, expected_tag=0x03)        # subjectPublicKey BIT STRING
    if pub_end != spki_end:
        raise ValueError("malformed CSR SubjectPublicKeyInfo")
    return csr_der[subj_end:spki_end]


def csr_spki_sha256(csr_pem):
    """The SHA-256 (lowercase hex) of the SubjectPublicKeyInfo DER of a P-256 CSR in PEM, which an owner certificate's
    binding names (cloud_recovery.owner_cert_binding, B4); ValueError for a CSR that verify_csr_p256_spki refuses."""
    return hashlib.sha256(verify_csr_p256_spki(csr_pem_to_der(csr_pem))).hexdigest()


def _openssl(*args, stdin_bytes=None, cwd=None, require_openssl3=False, timeout=15):
    exe, ver, is_openssl3_plus = _openssl_info()
    if require_openssl3 and not is_openssl3_plus:
        raise ValueError(f"OpenSSL 3+ is required for certificate signing (found {ver})")
    try:
        res = subprocess.run(
            [exe, *args],
            input=stdin_bytes,
            cwd=cwd,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise ValueError(f"openssl {args[0]} timed out after {timeout}s") from None
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"openssl {args[0]} failed: {err[:240]}")
    return res.stdout


def _verify_csr_pop(csr_file, timeout=15):
    """Version-proof CSR self-signature verification (catches bad signatures on BOTH LibreSSL and OpenSSL 3+)."""
    exe, _, _ = _openssl_info()
    try:
        res = subprocess.run([exe, "req", "-in", str(csr_file), "-verify", "-noout"],
                             capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError("CSR proof-of-possession signature verification timed out") from None
    combined = (res.stdout + b"\n" + res.stderr).decode("utf-8", "replace")
    low = combined.lower()
    if res.returncode != 0 or "verify ok" not in low or "does not match" in low or "did not match" in low or "failure" in low:
        raise ValueError("CSR proof-of-possession signature verification failed")


def cert_not_after(cert_pem):
    """Return the X.509 `notAfter` Unix timestamp (float seconds) for one PEM certificate."""
    out = _openssl("x509", "-noout", "-enddate", stdin_bytes=cert_pem.encode("ascii")).decode("ascii", "replace").strip()
    if not out.startswith("notAfter="):
        raise ValueError("certificate has no readable notAfter")
    return float(ssl.cert_time_to_seconds(out.split("=", 1)[1].strip()))


def init_ca(ca_dir, cn="founderizer-hub-ca", days=3650, log=None):
    """Ensure the per-fleet P-256 Hub CA exists in `ca_dir` (`hub-ca.key` 0600, `hub-ca.crt` 0644, pathlen:0).

    Serialized with both an in-process lock and `fcntl.flock` so concurrent first enrolls never interleave key/cert
    pairs. Refuses to regenerate if exactly one of `hub-ca.key` / `hub-ca.crt` exists (fail-closed on corruption).
    """
    if not isinstance(cn, str) or not DEVICE_CN.fullmatch(cn):
        raise ValueError("invalid CA common name")
    folder = Path(ca_dir)
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    key_path = folder / "hub-ca.key"
    crt_path = folder / "hub-ca.crt"
    lock_path = folder / ".ca-init.lock"
    with _CA_LOCK:
        with open(lock_path, "a+", encoding="ascii") as lf:
            os.chmod(lock_path, 0o600)
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                has_key, has_crt = key_path.exists(), crt_path.exists()
                if has_key and has_crt:
                    return {"key_path": str(key_path), "cert_path": str(crt_path), "created": False}
                if has_key != has_crt:
                    raise ValueError("incomplete CA directory (missing key or cert); refusing to regenerate CA")
                with tempfile.TemporaryDirectory(dir=str(folder), prefix=".ca-init-") as td:
                    tmp = Path(td)
                    tmp_key = tmp / "hub-ca.key"
                    tmp_crt = tmp / "hub-ca.crt"
                    cfg = tmp / "ca.cnf"
                    cfg.write_text(
                        f"[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n"
                        f"[dn]\nCN = {cn}\n"
                        f"[ext]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n"
                        f"keyUsage = critical,keyCertSign,cRLSign\n",
                        encoding="ascii",
                    )
                    _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(tmp_key))
                    os.chmod(tmp_key, 0o600)
                    _openssl(
                        "req", "-x509", "-new", "-key", str(tmp_key), "-sha256",
                        "-days", str(int(days)), "-config", str(cfg), "-out", str(tmp_crt),
                    )
                    os.chmod(tmp_crt, 0o644)
                    # Move key first, then cert, while holding the exclusive flock so no reader sees a torn pair.
                    os.replace(tmp_key, key_path)
                    os.replace(tmp_crt, crt_path)
                if log is not None:
                    log(f"initialized new Founderizer Cloud Hub CA in {folder} (cn={cn})")
                return {"key_path": str(key_path), "cert_path": str(crt_path), "created": True}
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _sign_client_cert(ca_dir, key_path, crt_path, csr_pem, cn, days):
    """A client certificate for this CSR by the CA of these two files: the CN given, `CA:FALSE`, `digitalSignature` and
    `clientAuth`, and nothing that the CSR asked for, after the CSR's proof of possession. The caller checked the CN,
    the days and the CSR's key. Returns {cert_pem, ca_pem, tbs_sha256, cn, not_after}."""
    with tempfile.TemporaryDirectory(dir=str(ca_dir), prefix=".cert-sign-") as td:
        tmp = Path(td)
        csr_file = tmp / "device.csr"
        ext_file = tmp / "device.ext"
        out_file = tmp / "device.crt"
        csr_file.write_text(csr_pem, encoding="ascii")
        _verify_csr_pop(csr_file)
        ext_file.write_text(
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = critical,clientAuth\n",
            encoding="ascii",
        )
        serial = "0x" + secrets.token_hex(16)
        _openssl(
            "x509", "-req", "-in", str(csr_file),
            "-CA", str(crt_path), "-CAkey", str(key_path), "-set_serial", serial,
            "-copy_extensions", "none",
            "-subj", f"/CN={cn}", "-days", str(days), "-sha256",
            "-extfile", str(ext_file), "-out", str(out_file),
            require_openssl3=True,
        )
        cert_pem = out_file.read_text(encoding="ascii")
    return {
        "cert_pem": cert_pem,
        "ca_pem": Path(crt_path).read_text(encoding="ascii"),
        "tbs_sha256": tbs_sha256_pem(cert_pem),
        "cn": cn,
        "not_after": cert_not_after(cert_pem),
    }


def issue_device_cert(ca_dir, csr_pem, cn, days=90, log=None):
    """Sign a device's P-256 CSR with the fleet Hub CA under strict `CA:FALSE` + `clientAuth` extensions.

    Ignores every requested subject/extension in the CSR so a device can never obtain `CA:TRUE`, `serverAuth`,
    or another device's CN. Returns {cert_pem, ca_pem, tbs_sha256, cn, not_after}.
    """
    if not isinstance(cn, str) or not DEVICE_CN.fullmatch(cn):
        raise ValueError("invalid device certificate CN")
    if isinstance(days, bool) or not isinstance(days, int) or not (1 <= days <= 365):
        raise ValueError("days must be between 1 and 365")
    verify_csr_p256_spki(csr_pem_to_der(csr_pem))
    ca = init_ca(ca_dir, log=log)
    return _sign_client_cert(ca_dir, ca["key_path"], ca["cert_path"], csr_pem, cn, days)


def issue_worker_cert(ca_dir, csr_pem, server_id, days=WORKER_CERT_DAYS):
    """Sign a server's P-256 CSR with the fleet's worker CA (`worker-ca.key` and `worker-ca.crt` in `ca_dir`), for
    WORKER_CERT_DAYS at most. The CN is `server_id`, which the caller takes from what it verified and never from the
    CSR, whose subject and extensions are ignored.

    Root alone makes this CA (hubsetup.cloud_worker_ca), because root gives its certificate to the gate: a folder
    without both files is refused and gets no CA. Who may ask, the record of each certificate and its revocation are the
    caller's. Returns {cert_pem, ca_pem, tbs_sha256, cn, not_after}.
    """
    if not isinstance(server_id, str) or not WORKER_ID.fullmatch(server_id) or server_id in WORKER_ID_RESERVED:
        raise ValueError("invalid server id for a worker certificate")
    if isinstance(days, bool) or not isinstance(days, int) or not (1 <= days <= WORKER_CERT_DAYS):
        raise ValueError(f"days must be between 1 and {WORKER_CERT_DAYS}")
    verify_csr_p256_spki(csr_pem_to_der(csr_pem))
    key_path, crt_path = Path(ca_dir) / "worker-ca.key", Path(ca_dir) / "worker-ca.crt"
    if not (key_path.is_file() and crt_path.is_file()):
        raise ValueError("the worker CA is not complete on this hub; root makes it (hubsetup.cloud_worker_ca)")
    return _sign_client_cert(ca_dir, key_path, crt_path, csr_pem, server_id, days)


def read_revocation_list(path):
    """Read all 64-hex revoked digests from an existing `revoked.txt` file (empty set if absent).

    Fails closed (`ValueError` / `UnicodeDecodeError`) if an existing file is truncated (missing the
    trailing `# end` sentinel) or contains any non-comment line that is not a valid 64-hex digest.
    """
    target = Path(path)
    if not target.exists():
        return set()
    digests = set()
    saw_end = False
    with open(target, "r", encoding="ascii") as fh:
        for raw in fh:
            stripped = raw.strip()
            if stripped == REVOKED_END:
                saw_end = True
                continue
            if saw_end and stripped:
                raise ValueError("unexpected trailing data after # end in revocation list")
            line = raw.split("#", 1)[0].strip().lower()
            if not line:
                continue
            if not HEX64.fullmatch(line):
                raise ValueError(f"malformed digest in revocation list: {line!r}")
            digests.add(line)
    if not saw_end:
        raise ValueError("revocation list is missing trailing # end sentinel (truncated)")
    return digests


def write_revocation_list(path, entries, now_ts=None, grace=REVOKE_SKEW_GRACE):
    """Atomically write `revoked.txt` terminated by `# end` via temp file + fsync + os.replace.

    `entries` may contain plain 64-hex digests or `(tbs_sha256, not_after)` tuples (in which case expired
    certificates are kept for `grace` seconds past `not_after`, default 24 h, before pruning).
    """
    now_ts = time.time() if now_ts is None else float(now_ts)
    grace = max(0.0, float(grace))
    active = set()
    for item in entries:
        if isinstance(item, (tuple, list)):
            digest, expiry = item[0], item[1]
            if expiry is not None and float(expiry) + grace <= now_ts:
                continue
        else:
            digest = item
        if not isinstance(digest, str) or not HEX64.fullmatch(digest.lower()):
            raise ValueError(f"invalid revocation digest {digest!r}")
        active.add(digest.lower())

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(f"{d}\n" for d in sorted(active)) + REVOKED_END + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".revoked-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return len(active)


@contextlib.contextmanager
def revocation_lock(lock_path, wait=None, clock=time.monotonic, sleep=time.sleep):
    """revoked.txt's shared lock (C2a-M2): an exclusive flock of `lock_path`, which root's `cloud-reclaim`
    (hubsetup.cloud_revoke) holds too, each from its read of revoked.txt to its write, so neither writes over the
    digests that the other added. The file is opened with no link followed and must be a plain file with one name, as
    root opens it (hubsetup.cloud_revoked_lock). Raises OSError (TimeoutError after `wait` seconds)."""
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o660)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError(f"{lock_path} is not a plain file of its own")
        wait = REVOKED_LOCK_WAIT if wait is None else wait
        end = clock() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if clock() >= end:
                    raise TimeoutError(f"another process holds {lock_path} for more than {wait:g} seconds") from None
                sleep(0.05)
        yield
    finally:
        os.close(fd)        # and the flock with it


def _once(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("a key comes twice")
    return dict(pairs)


def read_json_file(path, most=CONFIG_MOST):
    """One JSON object of root's (hub.json, bootstrap-owner.json): a plain file, no link, that root owns
    (CONFIG_OWNERS) and that neither its group nor others can write (root's 640 as hubsetup writes it, or 644 or 600),
    at most `most` bytes, no key twice. Raises FileNotFoundError when the file is not there, OSError when it cannot be
    read, ValueError for any other file or text: a file that another user could write would choose the hub's CA, its
    revoked.txt and its owner."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path} is not a plain file")
        if info.st_uid not in CONFIG_OWNERS:
            raise ValueError(f"{path} is not root's")
        if info.st_mode & 0o022:
            raise ValueError(f"{path} can be written by its group or by others")
        raw = fh.read(most + 1)
    if len(raw) > most:
        raise ValueError(f"{path} is larger than {most} bytes")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_once)
    except (UnicodeDecodeError, RecursionError) as e:
        raise ValueError(f"{path} is not JSON: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def private_network(text):
    """The fleet's private range (hub.json private_cidr): an RFC 1918 IPv4 network in its one written form, /16 to
    /28, the range that root's first boot takes (hubsetup.cloud_range): a hub.json that root wrote is never refused
    here."""
    try:
        network = ipaddress.IPv4Network(text, strict=True) if isinstance(text, str) else None
    except ValueError:
        network = None
    if network is None or str(network) != text or not 16 <= network.prefixlen <= 28 \
            or not any(network.subnet_of(n) for n in RFC1918):
        raise ValueError("private_cidr must be an RFC 1918 IPv4 network, /16 to /28, in its one written form")
    return network


def private_host(text, network, hub_ip=None):
    """One host address of the fleet's private range, in its one dotted form: never the network's own address, its
    broadcast or the hub's address (`hub_ip`). The rule of root's first boot (hubsetup.cloud_private_ip), so the hub
    refuses no address that root took: a provider's gateway is no VM's address, so a code for it is never used."""
    try:
        ip = ipaddress.IPv4Address(text) if isinstance(text, str) else None
    except ValueError:
        ip = None
    if ip is None or str(ip) != text or ip not in network:
        raise ValueError(f"the address must be an IPv4 address of {network} in its one dotted form")
    if ip in (network.network_address, network.broadcast_address):
        raise ValueError(f"{text} is the network's own address or its broadcast")
    if hub_ip is not None and text == hub_ip:
        raise ValueError(f"{text} is the hub's own address")
    return text


def _config_path(conf, key):
    value = conf.get(key, HUB_CONFIG_DEFAULTS.get(key))
    if not isinstance(value, str) or not FILE_PATH.fullmatch(value) or ".." in value.split("/"):
        raise ValueError(f"{key} must be an absolute path")
    return value


def hub_config(conf):
    """hub.json, checked whole: the values that the hub uses, or ValueError for a file that is not a cloud hub's.
    `cloud_mode` false gives {"cloud_mode": False} alone. `listen` (the gate's address, which root's maintenance reads)
    and any key of a later release are left alone. socket_mode is an integer (0o660 is 432), never world-accessible,
    and git_daemon must be false: a cloud hub serves its code with a key only (C-S6). gate_uid is the gate user's uid,
    never null: the hub asks each peer on its socket for it (backlog 46 L1)."""
    if type(conf.get("v")) is not int or conf["v"] != 1:
        raise ValueError("hub.json is not of version 1")
    if type(conf.get("cloud_mode")) is not bool:
        raise ValueError("cloud_mode must be true or false")
    if not conf["cloud_mode"]:
        return {"cloud_mode": False}
    fleet, name = conf.get("fleet_id"), conf.get("hub_hostname")
    if not isinstance(fleet, str) or not FLEET_ID.fullmatch(fleet):
        raise ValueError("fleet_id must be 16 lowercase hex characters")
    if not isinstance(name, str) or not HOSTNAME.fullmatch(name):
        raise ValueError("hub_hostname must be a lowercase DNS name")
    network = private_network(conf.get("private_cidr"))
    hub_ip = private_host(conf.get("hub_private_ip"), network)
    mode, uid, hosts = conf.get("socket_mode"), conf.get("gate_uid"), conf.get("hosts")
    if type(mode) is not int or not 0 < mode <= 0o777 or mode & 0o007:
        raise ValueError("socket_mode must be an integer mode with no bit for others (0o660 is 432)")
    if type(uid) is not int or uid < 0:        # never null or absent: root's first boot writes it (backlog 46 L1)
        raise ValueError("gate_uid must be the gate user's uid")
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= HOSTS_MOST or name not in hosts \
            or not all(isinstance(h, str) and HOSTNAME.fullmatch(h) for h in hosts):
        raise ValueError("hosts must list the hub's lowercase DNS names, hub_hostname among them")
    if conf.get("git_daemon") is not False:
        raise ValueError("git_daemon must be false on a cloud hub")
    return {"cloud_mode": True, "fleet_id": fleet, "hub_hostname": name, "private_cidr": str(network),
            "hub_private_ip": hub_ip, "socket": _config_path(conf, "socket"), "socket_mode": mode, "gate_uid": uid,
            "ca_dir": _config_path(conf, "ca_dir"), "revoked": _config_path(conf, "revoked"),
            "revoked_lock": _config_path(conf, "revoked_lock"),
            "bootstrap_owner": _config_path(conf, "bootstrap_owner"), "hosts": sorted(set(hosts))}


def bootstrap_owner(conf, fleet_id):
    """bootstrap-owner.json, checked whole for this fleet: the owner that the hub takes at its start (C-M1), and after
    a reclaim (C2a-M2) `reclaimed` true and `revoke_before`, the reclaim's time in Unix seconds. A first boot writes
    false and 0. `owner_p256_pub` is the central vault's (hubsetup's central_install), so the hub does not read it."""
    missing = sorted(BOOTSTRAP_KEYS - set(conf))
    if missing:
        raise ValueError(f"bootstrap-owner.json has no {missing[0]}")
    if type(conf["v"]) is not int or conf["v"] != 1:
        raise ValueError("bootstrap-owner.json is not of version 1")
    if conf["fleet_id"] != fleet_id:
        raise ValueError("bootstrap-owner.json is for another fleet")
    for key in ("owner_key_sha256", "owner_cert_tbs_sha256"):
        if not isinstance(conf[key], str) or not HEX64.fullmatch(conf[key]):
            raise ValueError(f"{key} must be 64 lowercase hex characters")
    if not isinstance(conf["owner_cert_cn"], str) or not DEVICE_CN.fullmatch(conf["owner_cert_cn"]):
        raise ValueError("owner_cert_cn is not a certificate's name")
    not_after, reclaimed, before = conf["owner_cert_not_after"], conf["reclaimed"], conf["revoke_before"]
    if type(not_after) is not int or not_after <= 0:
        raise ValueError("owner_cert_not_after must be a Unix time in whole seconds")
    if type(reclaimed) is not bool or type(before) is not int or before < 0 or (reclaimed and before == 0):
        raise ValueError("reclaimed is true or false, and revoke_before a Unix time (more than 0 after a reclaim)")
    return {k: conf[k] for k in sorted(BOOTSTRAP_KEYS)}


def bootstrap_mark(said):
    """The mark of one bootstrap-owner.json that the hub took (C2b-S8): the SHA-256 of the canonical JSON of the three
    values that decide what taking it does (`reclaimed`, `revoke_before`, `owner_cert_tbs_sha256`), and of no other
    key. A later release that reads one more key of the file then finds the same mark, and never takes a reclaim
    again, which would revoke each certificate that the owner's devices got since."""
    return hashlib.sha256(json.dumps({"owner_cert_tbs_sha256": said["owner_cert_tbs_sha256"],
                                      "reclaimed": bool(said["reclaimed"]), "revoke_before": said["revoke_before"]},
                                     sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def cloud_route_allowed(method, raw_path):
    """Defense-in-depth Hub cloud Unix-socket route boundary matching cloud_gate.route_allowed."""
    if method not in CLOUD_METHODS:
        return False
    path = raw_path.split("?", 1)[0]
    if "%" in path or "//" in path or "\\" in path:
        return False
    if path == HEALTH_PATH:
        return method in ("GET", "HEAD")
    if not UI_PATH.fullmatch(path):
        return False
    segments = path.split("/")[1:]
    return all(seg not in ("", ".", "..") for seg in segments)


def sanitize_source_ip(raw_src):
    if not raw_src or not isinstance(raw_src, str):
        return None
    try:
        return str(ipaddress.ip_address(raw_src.strip()))
    except ValueError:
        return None


def parse_cloud_headers(headers):
    """Parse and strictly validate `X-Cloud-*` headers stamped by `cloud_gate.py` on the cloud Unix socket. `ca` is
    the CA that the gate checked the certificate against, and it is always `owner`: a certificate of the worker CA has
    no route on this hub yet, so a request that names it is refused here, before anybody looks for its device."""
    for name in GATE_HEADERS:
        if len(headers.get_all(name) or ()) > 1:
            raise ValueError(f"more than one {name}")
    version = (headers.get("X-Cloud-Gate-Version") or "").strip()
    if version not in GATE_VERSIONS:
        raise ValueError("unsupported or missing X-Cloud-Gate-Version")
    if headers.get("X-Cloud-CA") != (None if version == "1" else "owner"):
        raise ValueError(f"X-Cloud-CA does not name the owner's CA as gate version {version} does")
    digest = (headers.get("X-Cloud-Device-TBS-SHA256") or "").strip().lower()
    if not HEX64.fullmatch(digest):
        raise ValueError("missing or malformed X-Cloud-Device-TBS-SHA256")
    cn = (headers.get("X-Cloud-Device-CN") or "").strip()
    if not DEVICE_CN.fullmatch(cn):
        raise ValueError("missing or malformed X-Cloud-Device-CN")
    return {"version": version, "ca": "owner", "tbs_sha256": digest, "cn": cn,
            "source": sanitize_source_ip(headers.get("X-Cloud-Source"))}


def peer_uid(conn):
    """Return the local OS peer UID of a connected Unix domain socket, or None if unsupported."""
    try:
        if sys.platform == "darwin":
            # macOS LOCAL_PEERCRED = 0x001 on SOL_LOCAL = 0: struct xucred { u_int cr_version; uid_t cr_uid; ... }
            raw = conn.getsockopt(0, 0x001, 76)
            _, uid = struct.unpack_from("II", raw, 0)
            return int(uid)
        if hasattr(socket, "SO_PEERCRED"):
            # Linux SO_PEERCRED: struct ucred { pid_t pid; uid_t uid; gid_t gid; }
            raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", raw)
            return int(uid)
    except OSError:
        return None
    return None


class CloudUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def socket_live(path, timeout=1.0):
    """True when a process answers a connect() on the Unix socket `path` (C2b-M1): a live hub holds it. Only a refused
    connect (ECONNREFUSED: nobody listens there) or a path that went (ENOENT) is a stale socket; any other answer (a
    full backlog's timeout, a permission refused) counts as held, so a doubt never unlinks the fleet's own socket."""
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(timeout)
    try:
        probe.connect(str(path))
    except (ConnectionRefusedError, FileNotFoundError):
        return False
    except OSError:
        return True
    finally:
        probe.close()
    return True


def create_cloud_socket(socket_path, handler_cls, mode=0o600, allow_uid=None):
    """Bind a CloudUnixServer on `socket_path` with restrictive permissions (`0o600` default, never world-accessible).

    Sets umask directly to `0o777 ^ mode` around bind inside a lock (no post-bind chmod symlink race) and stores
    optional `allow_uid` on the server so handlers can verify the connecting gate's OS peer UID. A socket that is there
    is unlinked only when it is stale (socket_live): a second hub on the machine (a test's, the self-test's) never
    takes the path of the hub that serves the owner (C2b-M1), and raises OSError instead.
    """
    if mode & 0o007 or mode == 0:
        raise ValueError("cloud hub Unix socket mode must be non-zero and never world-accessible")
    path = Path(socket_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    parent_mode = stat.S_IMODE(os.lstat(path.parent).st_mode)
    if parent_mode & 0o022:
        raise ValueError("cloud hub Unix socket parent folder must not be group- or world-writable")
    if path.exists() or path.is_symlink():
        st = os.lstat(path)
        if not stat.S_ISSOCK(st.st_mode):
            raise ValueError(f"refusing to unlink non-socket path {socket_path}")
        if socket_live(path):
            raise OSError("cloud socket is already held by a live hub")
        path.unlink()
    with _SOCKET_BIND_LOCK:
        old_umask = os.umask(0o777 & ~mode)
        try:
            server = CloudUnixServer(str(path), handler_cls)
        finally:
            os.umask(old_umask)
    server.cloud_gate_uid = allow_uid
    return server
