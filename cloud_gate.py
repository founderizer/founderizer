"""The TLS 1.3 mTLS door for Founderizer Cloud hubs (Track B · B0).

Terminates TLS 1.3 with mandatory client certificates (`ssl.CERT_REQUIRED`, session tickets disabled) signed by the
fleet's own Hub CA and forwards only `/health` and `/ui/*` requests over a Unix domain socket to the hub's cloud
socket (to be wired in B1). No byte from the public Internet ever enters the hub's TCP `Handler`, so source IP
authorization on the hub's private TCP port is never weakened.

Trust and isolation boundary:
- This process holds the server's TLS private key and the fleet Hub CA public certificate, and reads the configured
  revoked-device TBS digest file. It holds no hub database and no vault secret. Client `Authorization` headers pass
  through unchanged inside the TLS-terminated connection; the gate itself parses or mints no bearer tokens.
- No outbound TCP client connection: it listens on one configured address and connects only to the hub's Unix
  domain socket (`test_cloud_gate.py` verifies its AST across every function and method).
- Python standard library only.
- Device identity and revocation are keyed on the SHA-256 of the signed `tbsCertificate` DER bytes (never the
  outer certificate DER, which is malleable under ECDSA `s -> n - s`). Run `--tbs-sha256 <cert.pem>` to compute
  the exact revocation digest for a device certificate.
- Per-device route authorization (e.g. Mac vs iPhone/Windows `device_may` rules) stays in the hub's cloud
  Unix-socket handler (B1), which will read `X-Cloud-Device-TBS-SHA256` and `X-Cloud-Device-CN`; this gate enforces
  TLS 1.3 mTLS, live revocation (before headers, right before forwarding after body read, and mid-stream),
  pre-handshake per-address caps, strict HTTP/1.1 framing, browser-header refusal (`Origin` / `Sec-Fetch-Site`),
  and the `/health` + `/ui/*` boundary (blocking `/bridge/*`, `/helper/*`, `/git/*`, and traversal/encoding tricks).
- Production deployments bind `--listen` directly to the host's public address (not behind an L4 proxy that
  collapses every peer IP to `127.0.0.1`, where `PER_SOURCE` would apply to all clients jointly).
- Ordinary UI JSON requests are capped at `BODY_MAX` (1 MiB); `POST /ui/restore` (which streams arbitrary backup
  archives locally) is deliberately NOT exempted here so a single device cannot allocate unbounded gate memory.
- The hub may stay silent for `HUB_TIME` (60 s); only `GET /ui/backup`, whose hub packs the whole fleet copy before
  its first byte, may stay silent for `BACKUP_HUB_TIME` (3,600 s). Revocation and expiry checks continue meanwhile.
- The service runs as its own non-root user `founderizer-gate` with `AmbientCapabilities=CAP_NET_BIND_SERVICE` for
  port 443, and takes its settings only from the explicit flags below (no configuration file).

    python3 -I cloud_gate.py --name fleet-1.cloud.example.com \\
        --cert /etc/founderizer-cloud/server.crt --key /etc/founderizer-cloud/server.key \\
        --ca /etc/founderizer-cloud/hub-ca.crt --revoked /etc/founderizer-cloud/revoked.txt \\
        [--listen 127.0.0.1] [--port 8443] [--socket /var/lib/founderizer-cloud/hub.sock]

    python3 -I cloud_gate.py --tbs-sha256 /path/to/device.crt
"""

import argparse
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import sys
import threading
import time

VERSION = "1"                           # X-Cloud-Gate-Version
LISTEN = "127.0.0.1"
PORT = 8443
SOCKET = "/var/lib/founderizer-cloud/hub.sock"
LINE_MAX = 4096                         # bytes of request line and of any single header line
HEAD_MAX = 16384                        # bytes of all header lines combined
BODY_MAX = 1024 * 1024                  # bytes of an ordinary UI JSON request body (matches hub MIB cap)
KNOWLEDGE_BODY_MAX = 4 * 1024 * 1024    # bytes on POST /ui/knowledge (matches hub ui_knowledge_change limit=4*MIB)
BLOB_BODY_MAX = 24 * 1024 * 1024        # bytes on PUT/POST /ui/blobs/<sha256> (matches hub BLOB_MAX)
UPLOAD_BODY_MAX = 25 * 1024 * 1024      # bytes on POST /ui/attachments (matches hub ATTACH_MAX)
CONNECTIONS = 128                       # concurrent TLS connections; excess closed before handshake
HANDSHAKE_TIME = 5                      # seconds allowed for the TLS 1.3 mTLS handshake
HEAD_TIME = 3                           # seconds to read request line and headers after handshake
BODY_TIME = 3                           # seconds a body may wait before bytes and between chunks
BODY_RATE = 16384                       # bytes/second minimum trickle rate for body reads
PER_SOURCE = 32                         # concurrent connections (including pre-handshake) per IPv4 or IPv6 /64
REVOKE_CHECK_EVERY = 2.0                # seconds between mid-stream revocation checks during long streams
RETRY_AFTER = 2
FULL_EVERY = 60
TLS_LOG_WINDOW = 60                     # seconds per rate-limit window for handshake failure logs
TLS_LOG_BURST = 10                      # max handshake failure log lines emitted per window
TRAILERS_MAX = HEAD_MAX
HUB_TIME = 60                           # seconds of silence from hub during response relay
BACKUP_HUB_TIME = 3600                  # seconds of hub silence on GET /ui/backup (the hub packs the copy first)
WRITE_TIME = 10                         # seconds allowed for client to accept forwarded response chunk

METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE")
NO_BODY_METHODS = ("GET", "HEAD", "DELETE")
HEALTH_PATH = "/health"
BACKUP_PATH = "/ui/backup"
UPLOAD_PATH = "/ui/attachments"
KNOWLEDGE_PATH = "/ui/knowledge"
BLOB_PATH = re.compile(r"^/ui/blobs/[0-9a-f]{64}$")
# Strict /ui/ subpath: ASCII path chars only, allowing uppercase/dots needed by /ui/pages/PG-123/files/report.pdf,
# while banning percent escapes, backslashes, repeated slashes, trailing slashes, and dot segments in `route_allowed`.
UI_PATH = re.compile(r"^/ui/[A-Za-z0-9._/-]{1,240}$")

# Client headers allowed through (lowercase -> canonical wire name). Any client-forged X-Cloud-*, X-Gate-*,
# X-Forwarded-*, X-Fleet-Caller-User, or Tailscale-Funnel-Request header is dropped by this allowlist.
KEPT = {
    "host": "Host",
    "authorization": "Authorization",
    "content-type": "Content-Type",
    "accept": "Accept",
    "accept-encoding": "Accept-Encoding",
    "if-none-match": "If-None-Match",
    "user-agent": "User-Agent",
    "x-request-id": "X-Request-Id",
    "x-fleet-client": "X-Fleet-Client",
    "x-fleet-request-id": "X-Fleet-Request-Id",
    "x-fleet-name": "X-Fleet-Name",
    "x-fleet-session": "X-Fleet-Session",
    "x-fleet-draws": "X-Fleet-Draws",
    "x-fleet-present": "X-Fleet-Present",
    "x-fleet-from-card": "X-Fleet-From-Card",
    "x-fleet-zip64": "X-Fleet-Zip64",           # hub.COPY_ZIP64: this client reads a copy (GET /ui/backup) over 2 GiB
}
BROWSER_HEADERS = ("origin", "sec-fetch-site")

NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
DEVICE_CN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
HEX64 = re.compile(r"[0-9a-f]{64}")
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
REQUEST_LINE = re.compile(r"([A-Z]{1,16}) (/[\x21-\x7e]*) HTTP/1\.([01])")
VALUE = re.compile(r"[\x20-\x7e\t]*")
REVOKED_END = "# end"

REASONS = {
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    408: "Request Timeout",
    413: "Content Too Large",
    414: "URI Too Long",
    421: "Misdirected Request",
    431: "Request Header Fields Too Large",
    501: "Not Implemented",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


class Answer(Exception):
    """A request that the gate answers itself without forwarding anything to the hub."""
    def __init__(self, status, text, detail=""):
        super().__init__(text)
        self.status, self.text, self.detail = status, text, detail


def plain(status, text):
    body = (text + "\n").encode("ascii", "replace")
    later = f"Retry-After: {RETRY_AFTER}\r\n" if status == 503 else ""
    return (
        f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Cache-Control: no-store\r\n"
        f"{later}Connection: close\r\n\r\n"
    ).encode("ascii") + body


def _der_read_tlv(data, pos, expected_tag=None):
    """Parse one definite-length DER TLV starting at `pos`; return (tag, value_start, end_pos)."""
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


def tbs_certificate_bytes(cert_der):
    """Extract the exact signed `tbsCertificate` TLV bytes from a DER-encoded X.509 certificate.

    Hashing `tbsCertificate` (rather than the outer certificate DER) makes device identity and revocation
    invariant under ECDSA signature malleability (`s -> n - s`).
    """
    _, outer_val, outer_end = _der_read_tlv(cert_der, 0, expected_tag=0x30)
    if outer_end != len(cert_der):
        raise ValueError("trailing bytes after X.509 certificate")
    _, _, tbs_end = _der_read_tlv(cert_der, outer_val, expected_tag=0x30)
    return bytes(cert_der[outer_val:tbs_end])


def tbs_sha256(cert_der):
    """Lowercase 64-hex SHA-256 digest of a certificate's signed `tbsCertificate` DER bytes."""
    return hashlib.sha256(tbs_certificate_bytes(cert_der)).hexdigest()


def tbs_sha256_pem_file(pem_path):
    """Read a PEM X.509 file containing exactly one certificate and return its 64-hex `tbsCertificate` SHA-256."""
    with open(pem_path, "r", encoding="ascii") as fh:
        pem = fh.read()
    begins = re.findall(r"-----BEGIN [^-]+-----", pem)
    ends = re.findall(r"-----END [^-]+-----", pem)
    if begins != ["-----BEGIN CERTIFICATE-----"] or ends != ["-----END CERTIFICATE-----"]:
        raise ValueError("PEM file must contain exactly one certificate")
    return tbs_sha256(ssl.PEM_cert_to_DER_cert(pem))


def route_allowed(method, path):
    """True only for exact GET/HEAD /health or strict /ui/... paths with no traversal, percent escapes, or //."""
    if method not in METHODS:
        return False
    if "%" in path or "//" in path or "\\" in path:
        return False
    if path == HEALTH_PATH:
        return method in ("GET", "HEAD")
    if not UI_PATH.fullmatch(path):
        return False
    segments = path.split("/")[1:]
    return all(seg not in ("", ".", "..") for seg in segments)


def body_limit(method, path):
    if method in NO_BODY_METHODS:
        return 0
    if method == "POST" and path == UPLOAD_PATH:
        return UPLOAD_BODY_MAX
    if method in ("PUT", "POST") and BLOB_PATH.fullmatch(path):
        return BLOB_BODY_MAX
    if method == "POST" and path == KNOWLEDGE_PATH:
        return KNOWLEDGE_BODY_MAX
    return BODY_MAX


def build_tls_context(cert_path, key_path, ca_path):
    """Build a strict TLS 1.3 server context requiring client certificates signed by `ca_path`, no session tickets."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.options |= ssl.OP_NO_COMPRESSION
    if hasattr(ctx, "num_tickets"):
        ctx.num_tickets = 0
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    ctx.load_verify_locations(cafile=ca_path)
    return ctx


def peer_identity(ssl_conn):
    """Extract (tbs_sha256_hex, common_name, not_after_epoch) from a verified TLS 1.3 mTLS peer, or raise Answer(403)."""
    der = ssl_conn.getpeercert(binary_form=True)
    if not der:
        raise Answer(403, "a verified device certificate is required")
    try:
        digest = tbs_sha256(der)
    except ValueError:
        raise Answer(403, "malformed device certificate") from None
    info = ssl_conn.getpeercert() or {}
    cns = [
        val
        for rdn in info.get("subject", ())
        for key, val in rdn
        if key == "commonName"
    ]
    if len(cns) != 1 or not isinstance(cns[0], str) or not DEVICE_CN.fullmatch(cns[0]):
        raise Answer(403, "the device certificate has no valid device name")
    not_after_raw = info.get("notAfter")
    if not isinstance(not_after_raw, str):
        raise Answer(403, "the device certificate has no expiry")
    try:
        not_after = ssl.cert_time_to_seconds(not_after_raw)
    except ValueError:
        raise Answer(403, "the device certificate has an invalid expiry") from None
    return digest, cns[0], not_after


class RevocationList:
    """Live-reloading set of revoked 64-hex `tbsCertificate` SHA-256 digests.

    Requires an explicit `# end` sentinel as the last non-blank line so a truncated, mid-write, or naively
    appended file (`echo ... >> revoked.txt`) fails closed (503) rather than silently permitting revoked devices.
    Reload stamp includes inode, ctime, mtime, and size so atomic same-size replacements are detected immediately.
    """
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.stamp = None
        self.revoked = frozenset()

    def _refresh_locked(self):
        st = os.stat(self.path)
        stamp = (st.st_ino, st.st_ctime_ns, st.st_mtime_ns, st.st_size)
        if stamp == self.stamp:
            return
        loaded, saw_end = set(), False
        with open(self.path, "r", encoding="ascii") as fh:
            for raw in fh:
                stripped = raw.strip()
                if saw_end:
                    if stripped:
                        raise ValueError("trailing data after # end sentinel")
                    continue
                if stripped == REVOKED_END:
                    saw_end = True
                    continue
                line = stripped.split("#", 1)[0].strip().lower()
                if not line:
                    continue
                if not HEX64.fullmatch(line):
                    raise ValueError("malformed digest in revocation file")
                loaded.add(line)
        if not saw_end:
            raise ValueError("revocation file missing # end sentinel")
        self.revoked = frozenset(loaded)
        self.stamp = stamp

    def load(self):
        """Eagerly validate and load the revocation file at startup; returns entry count (or None if disabled)."""
        if self.path is None:
            return None
        with self.lock:
            self._refresh_locked()
            return len(self.revoked)

    def is_revoked(self, digest):
        if self.path is None:
            return False
        with self.lock:
            try:
                self._refresh_locked()
            except (OSError, ValueError) as e:
                why = type(e).__name__ if isinstance(e, OSError) else str(e)
                raise Answer(503, "revocation list unavailable", detail=f" revocation-error={why}") from None
            return digest in self.revoked


class Reader:
    """Bounded deadline reader over one TLS connection."""
    def __init__(self, conn, deadline):
        self.conn, self.deadline, self.data = conn, deadline, bytearray()
        self.rate, self.cap = None, None

    def budget(self, start, size, rate):
        now = time.monotonic()
        self.rate, self.cap = rate, now + start + size / rate
        self.deadline = min(self.cap, now + start + len(self.data) / rate)

    def more(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Answer(408, "the request took too long")
        self.conn.settimeout(left)
        try:
            chunk = self.conn.recv(65536)
        except socket.timeout:
            raise Answer(408, "the request took too long") from None
        if not chunk:
            raise ConnectionResetError("the client went away")
        self.data += chunk
        if self.rate:
            self.deadline = min(self.cap, self.deadline + len(chunk) / self.rate)

    def take(self, size):
        while len(self.data) < size:
            self.more()
        if len(self.data) == size:
            out = self.data
            self.data = bytearray()
            return out
        out = bytearray(self.data[:size])
        del self.data[:size]
        return out

    def line(self, limit, status):
        while True:
            end = self.data.find(b"\r\n")
            bare = self.data.find(b"\n")
            if 0 <= bare and (bare == 0 or self.data[bare - 1] != 13):
                raise Answer(400, "a line of the request ends with a bare LF")
            if 0 <= end:
                if end > limit:
                    raise Answer(status, "a line of the request is too long")
                out = bytes(self.data[:end])
                del self.data[:end + 2]
                return out
            if len(self.data) > limit + 1:
                raise Answer(status, "a line of the request is too long")
            self.more()


def read_head(reader):
    line = reader.line(LINE_MAX, 414)
    m = REQUEST_LINE.fullmatch(line.decode("latin-1"))
    if not m:
        raise Answer(400, "the request line is malformed")
    method, target = m.group(1), m.group(2)
    headers, total = [], 0
    while True:
        one = reader.line(LINE_MAX, 431)
        if not one:
            return method, target, headers
        total += len(one) + 2
        if total > HEAD_MAX:
            raise Answer(431, "the request's headers are too large")
        text = one.decode("latin-1")
        if "\r" in text or "\n" in text or "\x00" in text:
            raise Answer(400, "a header holds a line break or a NUL")
        name, colon, value = text.partition(":")
        if not colon or not TOKEN.fullmatch(name):
            raise Answer(400, "a header line is malformed")
        headers.append((name.lower(), value.strip(" \t")))


def one_value(headers, name):
    found = [v for k, v in headers if k == name]
    if len(found) > 1:
        raise Answer(400, f"the header {KEPT.get(name, name)} is there two times")
    return found[0] if found else None


def read_body(reader, headers, limit):
    length, coding = one_value(headers, "content-length"), one_value(headers, "transfer-encoding")
    if coding is not None:
        if length is not None:
            raise Answer(400, "a request has Content-Length or Transfer-Encoding, not both")
        if coding.lower() != "chunked":
            raise Answer(501, "the only transfer coding is chunked")
        body = bytearray()
        while True:
            size_line = reader.line(64, 400).split(b";", 1)[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size_line):
                raise Answer(400, "a chunk of the body is malformed")
            size = int(size_line, 16)
            if size == 0:
                total = 0
                while True:
                    trailer = reader.line(LINE_MAX, 431)
                    if not trailer:
                        return body
                    total += len(trailer) + 2
                    if total > TRAILERS_MAX:
                        raise Answer(431, "the body's trailers are too large")
            if len(body) + size > limit:
                raise Answer(413, f"the body is larger than {limit} bytes")
            body += reader.take(size)
            if reader.take(2) != b"\r\n":
                raise Answer(400, "a chunk of the body is malformed")
    if length is None:
        return b""
    if not re.fullmatch(r"[0-9]{1,10}", length):
        raise Answer(400, "Content-Length is malformed")
    size = int(length)
    if size > limit:
        raise Answer(413, f"the body is larger than {limit} bytes")
    return reader.take(size) if size else b""


def source_key(peer_ip):
    if not peer_ip:
        return "-"
    try:
        address = ipaddress.ip_address(peer_ip)
    except ValueError:
        return "-"
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


def body_size(headers, limit):
    found = [v for k, v in headers if k == "content-length"]
    if len(found) == 1 and re.fullmatch(r"[0-9]{1,10}", found[0]) and int(found[0]) <= limit:
        return int(found[0])
    return limit


def hub_connection(path, timeout):
    """The gate's only outbound connection: the hub's Unix domain socket."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(path)
    except BaseException:
        s.close()
        raise
    return s


def forwarded_head(method, target, headers, body_len, device_tbs_sha256, device_cn, peer_ip):
    """Build sanitized HTTP/1.1 head bytes for the hub's Unix socket (body sent separately to avoid copying 25 MiB)."""
    lines = [f"{method} {target} HTTP/1.1"]
    for name in KEPT:
        value = one_value(headers, name) if name != "accept" else (
            ", ".join(v for k, v in headers if k == "accept") or None
        )
        if value is None:
            continue
        if not VALUE.fullmatch(value):
            raise Answer(400, f"the header {KEPT[name]} holds a byte that is not ASCII")
        lines.append(f"{KEPT[name]}: {value}")
    lines.append(f"X-Cloud-Gate-Version: {VERSION}")
    lines.append(f"X-Cloud-Device-TBS-SHA256: {device_tbs_sha256}")
    lines.append(f"X-Cloud-Device-CN: {device_cn}")
    if peer_ip:
        lines.append(f"X-Cloud-Source: {peer_ip}")
    lines += [f"Content-Length: {body_len}", "Connection: close", "", ""]
    return "\r\n".join(lines).encode("ascii")


def linger(sock, seconds=0.5, limit=BODY_MAX):
    """Drain unread peer bytes briefly after a gate-authored refusal so a client with body bytes in flight reads it.

    Works on both plain sockets and CPython `SSLSocket`s (whose `shutdown(SHUT_WR)` drops the TLS layer and
    hands `recv` down to the raw TCP socket, avoiding a TCP RST per RFC 9112 §9.6).
    """
    try:
        sock.shutdown(socket.SHUT_WR)
        end, read = time.monotonic() + seconds, 0
        while read < limit:
            left = end - time.monotonic()
            if left <= 0:
                return
            sock.settimeout(left)
            chunk = sock.recv(65536)
            if not chunk:
                return
            read += len(chunk)
    except (OSError, ValueError):
        pass


def close_tls(conn, drain=False):
    """Send TLS close_notify via unwrap(), drain unread peer bytes when requested, then close cleanly."""
    if isinstance(conn, ssl.SSLSocket):
        try:
            conn.settimeout(1.0)
            conn.unwrap()
        except (OSError, ValueError):
            pass
    if drain:
        linger(conn)
    try:
        conn.close()
    except OSError:
        pass


def listening_socket(listen_addr, port):
    """The gate's listening TCP socket (never connects outbound)."""
    addr = ipaddress.ip_address(listen_addr)
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM) if addr.version == 6 else socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((str(addr), port))
        s.listen(128)
    except BaseException:
        s.close()
        raise
    return s


class CloudGate:
    """TLS 1.3 mTLS listener forwarding verified device requests to the hub's Unix socket."""
    def __init__(
        self,
        name,
        cert_path,
        key_path,
        ca_path,
        socket_path=SOCKET,
        listen=LISTEN,
        port=PORT,
        revoked_path=None,
        connections=CONNECTIONS,
        handshake_time=HANDSHAKE_TIME,
        head_time=HEAD_TIME,
        body_time=BODY_TIME,
        body_rate=BODY_RATE,
        per_source=PER_SOURCE,
        hub_time=HUB_TIME,
        backup_hub_time=BACKUP_HUB_TIME,
        write_time=WRITE_TIME,
        revoke_check_every=REVOKE_CHECK_EVERY,
        log=None,
    ):
        if not isinstance(name, str) or len(name) > 253 or not NAME.fullmatch(name):
            raise ValueError("--name must be the fleet's full lowercase DNS name")
        self.name = name
        self.socket_path = socket_path
        self.tls = build_tls_context(cert_path, key_path, ca_path)
        self.revocations = RevocationList(revoked_path)
        self.revoked_count = self.revocations.load()
        self.handshake_time = handshake_time
        self.head_time = head_time
        self.body_time = body_time
        self.body_rate = body_rate
        self.hub_time = hub_time
        self.backup_hub_time = backup_hub_time
        self.write_time = write_time
        self.revoke_check_every = revoke_check_every
        self.slots = threading.BoundedSemaphore(connections)
        self.per_source = per_source
        self.sources = {}
        self.counting = threading.Lock()
        self.full_said = -FULL_EVERY
        self.tls_log_lock = threading.Lock()
        self.tls_log_start = 0.0
        self.tls_log_count = 0
        self.tls_log_suppressed = 0
        self.log = log if log is not None else (lambda line: print("cloud_gate: " + line, file=sys.stderr, flush=True))
        self.stopped = False
        self.sock = listening_socket(listen, port)
        self.port = self.sock.getsockname()[1]

    def close(self):
        self.stopped = True
        try:
            self.sock.close()
        except OSError:
            pass

    def serve_forever(self):
        while not self.stopped:
            try:
                raw_conn, peer = self.sock.accept()
            except OSError:
                if self.stopped:
                    return
                time.sleep(0.05)
                continue
            peer_ip = peer[0] if peer else None
            # Enforce per-source cap BEFORE taking a global slot or starting TLS handshake so one unauthenticated IP
            # opening silent TCP connections can never exhaust all 128 global places for legitimate devices.
            held = self.try_take_source(peer_ip)
            if held is None:
                self._busy_close(raw_conn, f"per-source limit reached for {source_key(peer_ip)}")
                continue
            if not self.slots.acquire(blocking=False):
                self.give_source(held)
                self._busy_close(raw_conn, "all places are full")
                continue
            try:
                threading.Thread(target=self.one, args=(raw_conn, peer_ip, held), daemon=True).start()
            except RuntimeError:
                self.slots.release()
                self.give_source(held)
                self._busy_close(raw_conn, "a thread could not start")

    def _safe_log(self, line):
        try:
            self.log(line)
        except Exception:
            pass

    def _busy_close(self, raw_conn, why):
        now = time.monotonic()
        if now >= self.full_said + FULL_EVERY:
            self.full_said = now
            self._safe_log(f"{why}: dropped connection before handshake")
        try:
            raw_conn.close()
        except OSError:
            pass

    def _log_tls_refused(self, peer_ip, exc_name):
        now = time.monotonic()
        emit = None
        with self.tls_log_lock:
            if now - self.tls_log_start >= TLS_LOG_WINDOW:
                suppressed = self.tls_log_suppressed
                self.tls_log_start = now
                self.tls_log_count = 1
                self.tls_log_suppressed = 0
                suffix = f" (suppressed {suppressed} prior)" if suppressed else ""
                emit = f"tls refused from={peer_ip or '-'} ({exc_name}){suffix}"
            elif self.tls_log_count < TLS_LOG_BURST:
                self.tls_log_count += 1
                emit = f"tls refused from={peer_ip or '-'} ({exc_name})"
            else:
                self.tls_log_suppressed += 1
        if emit is not None:
            self._safe_log(emit)

    def try_take_source(self, peer_ip):
        """Acquire one per-source slot non-blockingly before handshake; returns source key or None."""
        key = source_key(peer_ip)
        with self.counting:
            if self.sources.get(key, 0) >= self.per_source:
                return None
            self.sources[key] = self.sources.get(key, 0) + 1
        return key

    def give_source(self, key):
        with self.counting:
            left = self.sources.get(key, 1) - 1
            if left > 0:
                self.sources[key] = left
            else:
                self.sources.pop(key, None)

    def hub_timeout_for(self, method, path):
        """Seconds of hub silence allowed for one request: GET /ui/backup packs the fleet copy before its first byte."""
        if method == "GET" and path == BACKUP_PATH:
            return max(self.hub_time, self.backup_hub_time)
        return self.hub_time

    def _check_not_revoked(self, device_tbs):
        if self.revocations.is_revoked(device_tbs):
            raise Answer(403, "this device certificate has been revoked", detail=f" revoked={device_tbs[:12]}")

    def one(self, raw_conn, peer_ip, held):
        status, method, path, device_cn, conn, detail, drain = 0, "-", "-", "-", raw_conn, "", False
        try:
            raw_conn.settimeout(self.handshake_time)
            conn = self.tls.wrap_socket(raw_conn, server_side=True, do_handshake_on_connect=False)
            conn.do_handshake()
            try:
                device_tbs, device_cn, not_after = peer_identity(conn)
                self._check_not_revoked(device_tbs)
                reader = Reader(conn, time.monotonic() + self.head_time)
                method, target, headers = read_head(reader)
                path = target.split("?", 1)[0]
                if any(k in BROWSER_HEADERS for k, _ in headers):
                    raise Answer(403, "browser requests are not accepted on this address")
                hosts = [v for k, v in headers if k == "host"]
                if len(hosts) != 1:
                    raise Answer(400, "a request has one Host header")
                expected_hosts = {self.name, f"{self.name}:443", f"{self.name}:{self.port}"}
                if hosts[0].lower() not in expected_hosts:
                    raise Answer(421, "this address serves another name")
                if not route_allowed(method, path):
                    raise Answer(404, "not found")
                limit = body_limit(method, path)
                reader.budget(self.body_time, body_size(headers, limit), self.body_rate)
                body = read_body(reader, headers, limit)
                # Re-check revocation right before forwarding so a device revoked while its body trickled cannot land a write.
                self._check_not_revoked(device_tbs)
                head = forwarded_head(method, target, headers, len(body), device_tbs, device_cn, peer_ip)
            except Answer as e:
                status, detail, drain = e.status, e.detail, True
                conn.settimeout(5)
                conn.sendall(plain(e.status, e.text))
                return
            status = self.forward(conn, head, body, device_tbs, device_cn, not_after, peer_ip,
                                  self.hub_timeout_for(method, path))
        except ssl.SSLError as e:
            self._log_tls_refused(peer_ip, type(e).__name__)
        except (OSError, ValueError):
            pass
        except Exception as e:
            self._safe_log(f"fault {type(e).__name__} on {method} {path} dev={device_cn} from={peer_ip or '-'}")
        finally:
            try:
                if status:
                    self._safe_log(f"{status} {method} {path[:200]} dev={device_cn} from={peer_ip or '-'}{detail}")
            finally:
                try:
                    close_tls(conn, drain=drain)
                finally:
                    self.slots.release()
                    self.give_source(held)

    def forward(self, conn, head, body, device_tbs, device_cn, not_after, peer_ip, hub_time):
        """Relay the hub's answer; return its status for the log, or "-" for relayed bytes with no status line read."""
        who = f"dev={device_cn} from={peer_ip or '-'}"
        try:
            hub = hub_connection(self.socket_path, self.hub_time)
        except OSError:
            try:
                conn.settimeout(5)
                conn.sendall(plain(502, "the hub does not answer"))
            except OSError:
                pass
            return 502
        status, relayed = 0, False
        try:
            try:
                hub.sendall(head)
                if body:
                    hub.sendall(body)
            except OSError as e:
                self._safe_log(f"hub send failed={type(e).__name__} {who}")
                try:
                    conn.settimeout(5)
                    conn.sendall(plain(502, "the hub does not answer"))
                except OSError:
                    pass
                return 502
            conn.settimeout(self.write_time)
            # Poll in slices bounded by revoke_check_every so a device revoked or expired mid-stream (e.g. /ui/stream)
            # is cut off promptly even while the hub is idle between SSE events.
            slice_wait = min(hub_time, self.revoke_check_every)
            hub.settimeout(slice_wait)
            last_activity = time.monotonic()
            last_check = last_activity
            while True:
                now = time.monotonic()
                if now - last_check >= self.revoke_check_every:
                    last_check = now
                    if time.time() >= not_after:
                        self._safe_log(f"stream cut cert-expired {who}")
                        return status or 403
                    try:
                        if self.revocations.is_revoked(device_tbs):
                            self._safe_log(f"stream cut revoked={device_tbs[:12]} {who}")
                            return status or 403
                    except Answer as e:
                        self._safe_log(f"stream cut{e.detail or ' revocation-unavailable'} {who}")
                        return status or 503
                try:
                    chunk = hub.recv(65536)
                except socket.timeout:
                    if time.monotonic() - last_activity >= hub_time:
                        self._safe_log(f"stream cut hub-timeout {who}")
                        if not relayed:
                            try:
                                conn.settimeout(5)
                                conn.sendall(plain(502, "the hub timed out"))
                            except OSError:
                                pass
                            return 502
                        return status
                    continue
                except OSError as e:
                    self._safe_log(f"stream cut hub-read-error={type(e).__name__} {who}")
                    if not relayed:
                        try:
                            conn.settimeout(5)
                            conn.sendall(plain(502, "the hub does not answer"))
                        except OSError:
                            pass
                        return 502
                    return status
                if not chunk:
                    if not relayed:
                        self._safe_log(f"hub closed without answering {who}")
                        try:
                            conn.settimeout(5)
                            conn.sendall(plain(502, "the hub closed without answering"))
                        except OSError:
                            pass
                        return 502
                    return status
                last_activity = time.monotonic()
                if not relayed:
                    m = re.match(rb"HTTP/1\.[01] ([0-9]{3})", chunk)
                    status = int(m.group(1)) if m else "-"
                try:
                    conn.sendall(chunk)
                except (OSError, ValueError) as e:
                    self._safe_log(f"stream cut client-write-error={type(e).__name__} {who}")
                    return status
                relayed = True
        finally:
            hub.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="TLS 1.3 mTLS door for Founderizer Cloud hubs")
    ap.add_argument("--tbs-sha256", help="print the 64-hex tbsCertificate SHA-256 of a PEM certificate and exit")
    ap.add_argument("--name", help="the fleet's full lowercase DNS name")
    ap.add_argument("--cert", help="server TLS certificate PEM")
    ap.add_argument("--key", help="server TLS private key PEM")
    ap.add_argument("--ca", help="fleet Hub CA certificate PEM for client verification")
    rev_group = ap.add_mutually_exclusive_group()
    rev_group.add_argument("--revoked", help="revoked device TBS SHA-256 digest file (must end with '# end')")
    rev_group.add_argument("--no-revocation", action="store_true", help="explicitly disable revocation checking")
    ap.add_argument("--listen", default=LISTEN, help="listen IP address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--socket", default=SOCKET, help="hub Unix socket path")
    args = ap.parse_args(argv)
    if args.tbs_sha256:
        try:
            print(tbs_sha256_pem_file(args.tbs_sha256))
            return 0
        except (OSError, ValueError) as e:
            print("cloud_gate: " + str(e), file=sys.stderr)
            return 1
    missing = [flag for flag, val in (("--name", args.name), ("--cert", args.cert), ("--key", args.key), ("--ca", args.ca)) if not val]
    if missing:
        ap.error("missing required argument(s): " + ", ".join(missing))
    if not args.revoked and not args.no_revocation:
        ap.error("one of --revoked or --no-revocation is required")
    try:
        gate = CloudGate(
            args.name.lower(),
            cert_path=args.cert,
            key_path=args.key,
            ca_path=args.ca,
            socket_path=args.socket,
            listen=args.listen,
            port=args.port,
            revoked_path=None if args.no_revocation else args.revoked,
        )
    except (ValueError, OSError, ssl.SSLError) as e:
        print("cloud_gate: " + str(e), file=sys.stderr)
        return 1
    rev_desc = "revocation=disabled (--no-revocation)" if args.no_revocation else f"revocation={args.revoked} ({gate.revoked_count} entries)"
    loop_note = "; loopback only, pass --listen <public-ip> for public mTLS" if ipaddress.ip_address(args.listen).is_loopback else ""
    print(f"cloud_gate: version {VERSION} on {args.listen}:{gate.port} for {gate.name} ({rev_desc}{loop_note})", file=sys.stderr, flush=True)
    gate.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
