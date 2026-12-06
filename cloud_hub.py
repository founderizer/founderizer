"""Founderizer Cloud Hub CA, device P-256 certificate issuance, atomic revocation writer, and Unix-socket server (Track B · B1).

Pairs directly with `cloud_gate.py` (Track B · B0):
- Issues per-fleet P-256 Hub CA certificates (`CA:TRUE,pathlen:0`, locked `init_ca` that refuses partial/corrupted CA
  directories) and device client certificates (`CA:FALSE`, `keyUsage=digitalSignature`, `extendedKeyUsage=clientAuth`),
  ignoring any extensions/subjects inside incoming CSRs.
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
"""

import base64
import fcntl
import hashlib
import ipaddress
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

GATE_VERSION = "1"
HEX64 = re.compile(r"[0-9a-f]{64}")
DEVICE_CN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
HEALTH_PATH = "/health"
UI_PATH = re.compile(r"^/ui/[A-Za-z0-9._/-]{1,240}$")
CLOUD_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE")
REVOKED_END = "# end"
CSR_MAX_BYTES = 16384
REVOKE_SKEW_GRACE = 86400  # 24h margin past notAfter before dropping a revoked cert from revoked.txt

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
    """Verify via strict ASN.1 DER parsing that a PKCS#10 CSR's SubjectPublicKeyInfo is ECDSA P-256 (prime256v1)."""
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


def issue_device_cert(ca_dir, csr_pem, cn, days=90, log=None):
    """Sign a device's P-256 CSR with the fleet Hub CA under strict `CA:FALSE` + `clientAuth` extensions.

    Ignores every requested subject/extension in the CSR so a device can never obtain `CA:TRUE`, `serverAuth`,
    or another device's CN. Returns {cert_pem, ca_pem, tbs_sha256, cn, not_after}.
    """
    if not isinstance(cn, str) or not DEVICE_CN.fullmatch(cn):
        raise ValueError("invalid device certificate CN")
    if isinstance(days, bool) or not isinstance(days, int) or not (1 <= days <= 365):
        raise ValueError("days must be between 1 and 365")
    csr_der = csr_pem_to_der(csr_pem)
    verify_csr_p256_spki(csr_der)

    ca = init_ca(ca_dir, log=log)
    key_path, crt_path = ca["key_path"], ca["cert_path"]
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
            "-CA", crt_path, "-CAkey", key_path, "-set_serial", serial,
            "-copy_extensions", "none",
            "-subj", f"/CN={cn}", "-days", str(days), "-sha256",
            "-extfile", str(ext_file), "-out", str(out_file),
            require_openssl3=True,
        )
        cert_pem = out_file.read_text(encoding="ascii")
    digest = tbs_sha256_pem(cert_pem)
    not_after = cert_not_after(cert_pem)
    ca_pem = Path(crt_path).read_text(encoding="ascii")
    return {
        "cert_pem": cert_pem,
        "ca_pem": ca_pem,
        "tbs_sha256": digest,
        "cn": cn,
        "not_after": not_after,
    }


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
    """Parse and strictly validate `X-Cloud-*` headers stamped by `cloud_gate.py` on the cloud Unix socket."""
    version = (headers.get("X-Cloud-Gate-Version") or "").strip()
    if version != GATE_VERSION:
        raise ValueError("unsupported or missing X-Cloud-Gate-Version")
    digest = (headers.get("X-Cloud-Device-TBS-SHA256") or "").strip().lower()
    if not HEX64.fullmatch(digest):
        raise ValueError("missing or malformed X-Cloud-Device-TBS-SHA256")
    cn = (headers.get("X-Cloud-Device-CN") or "").strip()
    if not DEVICE_CN.fullmatch(cn):
        raise ValueError("missing or malformed X-Cloud-Device-CN")
    return {"version": version, "tbs_sha256": digest, "cn": cn, "source": sanitize_source_ip(headers.get("X-Cloud-Source"))}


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


def create_cloud_socket(socket_path, handler_cls, mode=0o600, allow_uid=None):
    """Bind a CloudUnixServer on `socket_path` with restrictive permissions (`0o600` default, never world-accessible).

    Sets umask directly to `0o777 ^ mode` around bind inside a lock (no post-bind chmod symlink race) and stores
    optional `allow_uid` on the server so handlers can verify the connecting gate's OS peer UID.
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
        path.unlink()
    with _SOCKET_BIND_LOCK:
        old_umask = os.umask(0o777 & ~mode)
        try:
            server = CloudUnixServer(str(path), handler_cls)
        finally:
            os.umask(old_umask)
    server.cloud_gate_uid = allow_uid
    return server
