"""Remote MCP servers of the catalog: the address rules, the checked HTTP connection and its messages, and the client of
the direct-API runner of closed sessions.

- The address rules: which address a session may reach (mcp_address), and which entry a locked session of a person's
  work may load (mcp_remote, with LOCAL_NAME_ENDINGS). One copy: lifecycle.py keeps each name by an import from here.
- The checked connection (request) and the messages (clean_rpc, sse_events): tool_proxy.py imports them for the remote
  servers and the pages of the other runtimes.
- Client: one server of one closed session of the direct-API runner (Door's ruling (b), 4 December 2026), in the
  runner's own process. No program calls it yet.

That runner is to load this file from the bytes that the helper hashed, under `python3 -I`, with no other module of the
checkout. So this file imports the standard library only, at its start and later. The hidden module, which cleans each
text of a server, comes as an argument: the runner's own copy from verified bytes, or tool_proxy.py's.

A written limit (Door W5): a closed session of that runner loads remote public HTTPS servers only. A Claude task with
Shell off also loads program servers and the owner's internal HTTPS servers.
"""
import collections
import concurrent.futures
import contextlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.parse

MAX_BODY = 4 * 1024 * 1024
MAX_FRAME = 16 * 1024 * 1024
TIMEOUT = 15

# A chunk size below 0 ends the read of an answer (Door, 4 December 2026). http.client takes `-1` as a size and then
# reads all that the server sends, whatever the caller asked for (measured: 1,001 bytes asked, 32 MiB read), so one
# server could fill the memory of the hub. The rule is here because each program that reads the answer of a server of
# the catalog loads this file (lifecycle.py does). http.client makes IncompleteRead of the ValueError. A later Python
# may lack the method.
read_chunk_size = getattr(http.client.HTTPResponse, "_read_next_chunk_size", None)


def checked_chunk_size(response, read=read_chunk_size):        # bound at load: a reload of this file makes no recursion
    size = read(response)
    if size < 0:
        raise ValueError("a chunk size below 0")
    return size


if read_chunk_size is not None:
    http.client.HTTPResponse._read_next_chunk_size = checked_chunk_size


def mcp_address(value):
    """One url server's address, or None: https anywhere, http on 127.0.0.1 only, with a host, no user part and no
    fragment, at most 300 characters, and no backslash: Python reads https://a.example\\b.example/ with the
    backslash in its host, where a runtime's own url reader (Node, WHATWG) reads it as a slash and connects to
    a.example, so the two would name two hosts (the coordinator's validator, 26 November 2026: hub.kept_app reads
    the host). ASCII only, for the same reason: a host in Unicode (fullwidth letters) matches no host of
    hub.KEPT_APP_HOSTS, where IDNA connects to the real one (the Door area's read); an IDN host goes in its xn-- form."""
    if not isinstance(value, str) or not 1 <= len(value) <= 300 or value.strip() != value or \
            any(ord(c) < 0x21 or ord(c) == 0x7f or c.isspace() for c in value) or "\\" in value or not value.isascii():
        return None
    try:
        parts = urllib.parse.urlsplit(value)
        if parts.port == 0:
            return None
    except ValueError:
        return None
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost"):
        return None
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username is not None or \
            parts.password is not None or "@" in parts.netloc or parts.fragment:
        return None
    return value


# The endings of a name that only this machine or a private network resolves: mDNS on its link (.local), a cloud's
# internal names (.internal, as *.ec2.internal), a home or company network (.lan, .home.arpa, .intranet, .corp). One
# list for the hub's Find a server (hub.MCP_PRIVATE_HOSTS, which the app holds the same) and for mcp_remote
LOCAL_NAME_ENDINGS = (".local", ".localhost", ".localdomain", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")


def mcp_remote(tool):
    """True for a catalog entry that a locked session of a person's work may load (b5-privacy.md, R7): a url server
    (mcp_address) over https on a host that is not this machine, its network or the tailnet by its name or its number.
    So no localhost name or name with an ending of LOCAL_NAME_ENDINGS (a name that only this machine or a private
    network resolves: a locked session that a stranger's text steers could reach a service there; its TLS certificate
    is a second layer, not the rule), no name of one label (a name of the local network or of MagicDNS), no .ts.net
    or .beta.tailscale.net name (Tailscale's names, new and old, and `tailscale serve` behind them), no address that is
    not global (loopback, private, CGNAT 100.64.0.0/10, link-local, reserved), no host whose last label is a number or
    a hex number, which a browser and Node read as an IPv4 address (127.1, 2130706433, 0x7f000001) though Python does
    not, and no "%" in the address's host part, which Python keeps and Node decodes (127.0.0.%31, ts%2enet). A program
    server (command, package) runs as the agent's user beside the agent's other sessions, and so does a server on
    this machine's own address. The one rule of the hub (hub.remote_servers) and the helper
    (fleet.closed_task_command). A public name that its DNS gives a local address (as localtest.me) cannot be seen
    here: what stops it there is that the server must show a valid TLS certificate for that name."""
    url = tool.get("url") if isinstance(tool, dict) and not ({"command", "package"} & set(tool)) else None
    if not mcp_address(url):
        return False
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").rstrip(".").lower()
    endings = LOCAL_NAME_ENDINGS + (".ts.net", ".beta.tailscale.net")
    if parts.scheme != "https" or not host or "%" in parts.netloc or host.endswith(endings) or \
            host in {e.lstrip(".") for e in endings}:       # an ending itself too: localhost, home.arpa, ts.net
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version == 6:
            if ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            elif ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96") or \
                    ip in ipaddress.ip_network("64:ff9b:1::/48") or ip.is_site_local:
                return False
        return ip.is_global and not ip.is_multicast and not ip.is_reserved
    last = host.rsplit(".", 1)[-1]
    return "." in host and not re.fullmatch(r"[0-9]+|0x[0-9a-f]*", last)


def plain_id(hidden, ident):
    """True for a JSON-RPC id that passes unchanged. A filtered id could match another request."""
    if ident is None or isinstance(ident, int) and not isinstance(ident, bool):
        return True
    try:
        return isinstance(ident, str) and hidden.strip_hidden(ident)[0] == ident
    except Exception:
        return False


def rpc_error(hidden, message, reason):
    ident = message.get("id") if isinstance(message, dict) else None
    return {"jsonrpc": "2.0", "id": ident if plain_id(hidden, ident) else None,
            "error": {"code": -32000, "message": reason}}


def clean_rpc(hidden, message):
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return rpc_error(hidden, message, "Invalid MCP message.")
    if not plain_id(hidden, message.get("id")):
        return rpc_error(hidden, None, "The MCP message has an unsupported id.")
    try:
        # Check every member name. Keep the id exactly as it came.
        clean = hidden.clean_value(dict(message, id=None) if "id" in message else message, [0, 0])
    except Exception:
        return rpc_error(hidden, message, hidden.WITHHELD)
    if "id" in message:
        clean["id"] = message["id"]
    return clean


def public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped:
            return public(str(ip.ipv4_mapped))
        # Translation and transition addresses can name a different IPv4 destination.
        if ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96") or \
                ip in ipaddress.ip_network("64:ff9b:1::/48"):
            return False
        if ip.is_site_local:
            return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def lookup(host, port, wait):
    """getaddrinfo has no timeout. A slow lookup keeps only its own daemon thread."""
    answer = concurrent.futures.Future()

    def run():
        try:
            answer.set_result(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except Exception as error:
            answer.set_exception(error)
    threading.Thread(target=run, daemon=True).start()
    try:
        return answer.result(wait)
    except concurrent.futures.TimeoutError:
        raise TimeoutError("The host lookup timed out.") from None


def destination(url, permit, wait=TIMEOUT):
    parts = urllib.parse.urlsplit(url)
    port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
    addresses = lookup(parts.hostname, port, wait)
    if not addresses or any(not permit(a[4][0]) for a in addresses):
        raise PermissionError("The host does not have a permitted address.")
    return parts, port, addresses


def shutdown(sock):
    """End the connection of another thread. The plain socket's shutdown, also for TLS: SSLSocket.shutdown first drops
    its TLS state, and a send of the other thread in that moment would leave as clear text, its headers too."""
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)


@contextlib.contextmanager
def connected(addresses, timeout, watch, check_peer):
    for index, (family, kind, proto, _, addr) in enumerate(addresses):
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(timeout())
            try:
                sock.connect(addr)
            except OSError:
                if index + 1 == len(addresses):
                    raise
                continue
            if check_peer and sock.getpeername()[:2] != addr[:2]:
                raise PermissionError("The connection has another address.")
            # A shutdown cannot end a connect, which has its own timeout.
            with watch(sock):
                yield sock
            return


class Cancelled(Exception):
    pass


@contextlib.contextmanager
def request(url, method="GET", body=None, headers=None, *, permit, watch=None, timeout=None, patient=False,
            check_peer=False, leaving=None, wire=ssl.SSLSocket):
    """Pin the connection to a checked address. Verify TLS against the original host.
    timeout gives the seconds for each wait, or a function that gives them. A patient
    request waits for its response with no timeout, until its watch shuts the socket.
    check_peer compares the address of the connected socket with the checked one.
    leaving runs just before the request leaves: a later fault can be a lost answer.
    wire is the class of the TLS connection."""
    limit = timeout if callable(timeout) else lambda: TIMEOUT if timeout is None else timeout
    watch = watch or contextlib.nullcontext
    parts, port, addresses = destination(url, permit, limit())
    host = parts.hostname
    with contextlib.ExitStack() as stack:
        sock = stack.enter_context(connected(addresses, limit, watch, check_peer))
        if parts.scheme == "https":
            sock.settimeout(limit())
            context = ssl.create_default_context()
            context.sslsocket_class = wire
            sock = stack.enter_context(context.wrap_socket(
                sock, server_hostname=host, do_handshake_on_connect=False))
            stack.enter_context(watch(sock))
            sock.do_handshake()
        conn = stack.enter_context(contextlib.closing(http.client.HTTPConnection(host, port, timeout=limit())))
        conn.sock = sock
        conn.auto_open = 0      # http.client else opens a second connection by itself: no checked address and no TLS
        path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
        sock.settimeout(None if patient else limit())
        if leaving:
            leaving()
        conn.request(method, path, body=body, headers={**(headers or {}), "Accept-Encoding": "identity"})
        with conn.getresponse() as response:
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("Unsupported content encoding.")
            yield response


def mcp_request(url, method, headers, body=None, watch=None, timeout=None, patient=False, public_only=False):
    # A catalog can name a loopback or internal HTTPS server. A locked session
    # loads only mcp_remote entries, and their names must resolve to public IPs.
    if not mcp_address(url) or public_only and not mcp_remote({"url": url}):
        raise PermissionError("Invalid MCP endpoint.")
    if public_only:
        permit = public
    elif urllib.parse.urlsplit(url).hostname in ("127.0.0.1", "localhost", "::1"):
        permit = lambda address: ipaddress.ip_address(address).is_loopback
    else:
        permit = lambda address: True
    return request(url, method, body, headers, permit=permit, watch=watch, timeout=timeout, patient=patient)


def same_origin(url, location):
    endpoint = urllib.parse.urljoin(url, location)
    if urllib.parse.urlsplit(endpoint)[:2] != urllib.parse.urlsplit(url)[:2] or not mcp_address(endpoint):
        raise PermissionError("The MCP endpoint changed origin.")
    return endpoint


class BodyTooLarge(ValueError):
    pass


def read_body(response, limit=MAX_BODY, check=None):
    """Read in chunks. check runs before each chunk and at the end, so a
    socket that a deadline shut down never passes for the end of the body."""
    length = response.length
    if length is not None and length > limit:
        raise BodyTooLarge("The response exceeds the size limit.")
    body = bytearray()
    while len(body) <= limit:
        if check:
            check()
        chunk = response.read1(min(65536, limit + 1 - len(body)))
        if not chunk:
            break
        body += chunk
    if check:
        check()
    if length is not None and len(body) != length:
        raise ValueError("Incomplete HTTP response.")
    if len(body) > limit:
        raise BodyTooLarge("The response exceeds the size limit.")
    return bytes(body)


class OversizedFrame:
    """Read only the small top-level id member while discarding a large JSON object."""
    punctuation = re.compile(rb'\\.?|["{}\[\],]', re.S)

    def __init__(self, hidden):
        self.hidden = hidden
        self.depth = 0
        self.quoted = self.escape = False
        self.member = bytearray()
        self.id = None

    def feed(self, chunk):
        if self.id is not None:
            return
        start = 0
        # A quoted escape may cross a chunk boundary. Other punctuation in a
        # string has no effect on object depth or member boundaries.
        offset = int(self.escape)
        self.escape = False
        for match in self.punctuation.finditer(chunk, offset):
            mark = match.group()
            if mark.startswith(b"\\"):
                self.escape = len(mark) == 1
                continue
            if mark == b'"':
                self.quoted = not self.quoted
                continue
            if self.quoted:
                continue
            if self.depth == 1 and mark in (b",", b"}"):
                self.append(chunk, start, match.start())
                if self.member is not None:
                    try:
                        self.id = json.loads(b"{" + self.member + b"}").get("id")
                    except (ValueError, RecursionError):
                        pass
                if self.id is not None:
                    return
            if mark in (b"[", b"{"):
                self.depth += 1
            if self.depth == 1 and mark in (b"{", b","):
                self.member = bytearray()
                start = match.end()
            if mark in (b"}", b"]"):
                self.depth -= 1
        self.append(chunk, start, len(chunk))

    def append(self, chunk, start, end):
        if self.member is not None:
            if len(self.member) + end - start > 2048:
                self.member = None
            else:
                self.member.extend(chunk[start:end])

    def error(self):
        return rpc_error(self.hidden, {"id": self.id}, "The MCP frame exceeds the size limit.")


def sse_events(hidden, response):
    """Read one bounded SSE event at a time, including folded data lines and keepalives. An event with empty data has no
    message: a server with resumable streams sends one first, for its id alone (MCP 2025-11-25)."""
    size, name, data, large = 0, "message", bytearray(), None
    while True:
        line = response.readline(MAX_FRAME + 1 if large is None else 65536)
        if not line:
            return
        if line in (b"\n", b"\r\n"):
            if large is not None:
                yield "message", json.dumps(large.error())
            elif data.strip():
                yield name, data.decode("utf-8").rstrip("\n")
            size, name, data, large = 0, "message", bytearray(), None
            continue
        key, _, value = line.partition(b":")
        value = value.removeprefix(b" ")
        size += len(line)
        if size > MAX_FRAME:
            if large is None:
                large = OversizedFrame(hidden)
                large.feed(data)
                data.clear()
            while line:
                if key == b"data":
                    large.feed(value)
                if line.endswith(b"\n"):
                    break
                line = value = response.readline(65536)
        elif key == b"event":
            name = value.rstrip(b"\r\n").decode("utf-8")
        elif key == b"data":
            data.extend(value.rstrip(b"\r\n"))
            data.append(10)


def rpc_messages(hidden, response):
    if response.headers.get_content_type() == "text/event-stream":
        for name, data in sse_events(hidden, response):
            if name == "message":
                yield clean_rpc(hidden, json.loads(data))
    else:
        body = read_body(response, MAX_FRAME)
        if body:
            yield clean_rpc(hidden, json.loads(body.decode("utf-8")))


# ---------------------------------------------------------------- the client of the direct-API runner

POLL = 0.5                  # seconds between two looks at the runner's cancel
START_MOST = 120            # seconds of a whole start: the handshake and the tool list. No clock ends a tool call
CLOSE_MOST = 1
MESSAGE_MOST = 4 * 1024 * 1024  # bytes of one message: the clean can need about 35 bytes for each (an estimate)
WIRE_MOST = 64 * 1024 * 1024    # bytes of one answer on its connection
LINES_MOST = 100000         # lines of an event stream: a comment line counts too (Door), as no clock ends a tool call
ITEMS_MOST = 250000         # marks of JSON lists, objects and members in one message: about 400 bytes each (measured)
DEPTH_MOST = 64             # levels of lists and objects in one message
REQUESTS_MOST = 1000        # requests that a server may start while one answer is open
PINGS_MOST = 10000          # and its pings: each answer to one is a new connection. One each 10 s for 27 hours
PAGES_MOST = 4              # pages of a tool list
TOOLS_MOST = 128
DESCRIPTION_MOST = 4096
SCHEMA_MOST = 16 * 1024     # characters of one tool's parameters as JSON, as closed_api_runner.check_tools counts them
SCHEMA_DEPTH = 32           # levels of them: check_tools refuses the whole start for a deeper one
LIST_MOST = 128 * 1024      # characters of all tools as JSON: each model request of the session carries them
RESULT_MOST = 200000
ERROR_MOST = 500            # characters of a server's own error message
HEADERS_MOST = 8
VALUE_MOST = 16 * 1024      # the access token of a company's sign-in can be long
TOOL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")     # what OpenAI and Gemini take as a function's name
PREFIX = "mcp__%s__"        # what the runner puts before a tool's name, inside the same 64 characters
HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
# A secret is visible ASCII and at least 8 characters (Door A4, S8): http.client refuses another value with an exception
# that holds it, and the mask of a short one would hide common words
HEADER_VALUE = re.compile(r"(Bearer )?([\x21-\x7e]{8,})")
OWN_HEADERS = {"accept", "accept-encoding", "connection", "content-length", "content-type", "host",
               "mcp-protocol-version", "mcp-session-id", "transfer-encoding"}
# What can be a key in an address: a long part with a run of 8 letters and digits that has both (a name of several words
# has none). In the query also each value of a parameter whose name has one of these words, and no long value whose name
# ends in "id" or "ref"
KEY_PART = re.compile(r"(?s)(?=.{16})(.*[^A-Za-z0-9])?(?=[A-Za-z]*[0-9])(?=[0-9]*[A-Za-z])[A-Za-z0-9]{8}.*")
KEY_WORDS = {"key", "apikey", "token", "jwt", "secret", "auth", "password", "pass", "pwd", "sig", "signature", "code",
             "cred", "credential", "credentials", "session", "sid"}
KEY_LEAST = 8               # characters of such a value
NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")     # apiKey, API_KEY and api-key have two words each
MASK = "[hidden]"
CUT = " [cut]"
# Each text of a fault that leaves the Client (Door A4): never an exception's own text (http.client puts a whole header
# value into one), a URL, a header or a body
TEXTS = {"entry": "The entry is not a remote HTTPS server.",
         "header": "The entry has a header that is not permitted.",
         "address": "The server address is not permitted.",
         "timeout": "The connection to the server timed out.",
         "connection": "The connection to the server failed.",
         "late": "The server did not answer within the time limit.",
         "transport": "The server does not use the streamable HTTP transport.",
         "status": "The server answered with HTTP status %d.",
         "size": "The server's answer exceeds the size limit.",
         "answer": "The server sent an invalid answer.",
         "reply": "The server's answer ended without a reply.",
         "requests": "The server sent too many requests of its own.",
         "stop": "The session could not check for a stop.",
         "tool": "The server has no tool with this name.",
         "arguments": "The arguments of a tool call must be a JSON object, with no NaN and no Infinity."}
# After each fault of a tool call that came when its request could have left (mcp.LOST): a model else repeats a write
LOST = " The call can have reached the server. Check before you repeat it."


class StartRefused(ValueError):
    """A server that the closed session must not load, or that did not start. Its text is one of TEXTS."""


class Fault(Exception):
    """A fault with its own text of TEXTS."""

    def __init__(self, name, number=None):
        super().__init__(name)
        self.text = TEXTS[name] if number is None else TEXTS[name] % number


class SessionEnded(Fault):
    """A 404 to a request with a session id: the server ended that session, and the client starts a new one."""


def fault_text(error):
    """The fixed text of a fault, as tool_proxy.failure_message."""
    if isinstance(error, Fault):
        return error.text
    if isinstance(error, BodyTooLarge):
        return TEXTS["size"]
    if isinstance(error, TimeoutError):
        return TEXTS["timeout"]
    if isinstance(error, PermissionError):
        return TEXTS["address"]
    if isinstance(error, (OSError, http.client.HTTPException)):
        return TEXTS["connection"]
    return TEXTS["answer"]


def deeper(value, most):
    """True when a JSON value has more than `most` levels of lists and objects. No recursion, so no depth stops it."""
    level = [[value]]
    for _ in range(most + 1):
        level = [child for one in level for child in (one.values() if isinstance(one, dict) else one)
                 if isinstance(child, (dict, list))]
        if not level:
            return False
    return True


def refuse_constant(name):
    raise ValueError("NaN or Infinity")


def finite(text):
    """A JSON number that a later request can carry: 1e999 becomes an infinity, and no other JSON reader takes that."""
    if float(text) in (float("inf"), float("-inf")):
        raise ValueError("The number is too large.")
    return float(text) if {".", "e", "E"} & set(text) else int(text)


def strict_json(text):
    """One message of a server. A provider refuses each later request that holds NaN, Infinity or a too deep value."""
    marks = "".join(text.replace("\\\\", "").replace('\\"', "").split('"')[::2])      # what is outside its texts
    if marks.count("[") + marks.count("{") + marks.count(",") > ITEMS_MOST:
        raise BodyTooLarge("The message has too many items.")
    value = json.loads(text, parse_constant=refuse_constant, parse_float=finite, parse_int=finite)
    if deeper(value, DEPTH_MOST):
        raise ValueError("The message is too deep.")
    return value


def each_text(value, change, unique=None):
    """A copy of a JSON value with `change` on each text and each member name. When `unique` is given, raises
    ValueError if two member names in the same object collide under `unique` before `change`. No recursion."""
    root = [None]
    left = [(value, root, 0)]
    while left:
        item, into, key = left.pop()
        if isinstance(item, dict):
            into[key] = out = {}
            seen = set() if unique is not None else None
            for name, child in item.items():
                if seen is not None:
                    bare = unique(name)
                    if bare in seen:
                        raise ValueError("duplicate member name")
                    seen.add(bare)
                name = change(name)
                out[name] = None            # the order of the members stays
                left.append((child, out, name))
        elif isinstance(item, list):
            into[key] = out = [None] * len(item)
            left.extend((child, out, place) for place, child in enumerate(item))
        else:
            into[key] = change(item) if isinstance(item, str) else item
    return root[0]


def forms(secret):
    """A secret as a text can hold it: plain, in JSON, and in the JSON of Go, which writes &, < and > as escapes."""
    written = go = json.dumps(secret)[1:-1]
    for sign in "&<>":
        go = go.replace(sign, "\\u%04x" % ord(sign))
    return {secret, written, go}


def address_keys(url):
    """What can be a key in an address, and what is one by its parameter's name, each as written and decoded: some
    servers take a key in the query or in the path. The other words of an address are settings and ids: a text of the
    server with [hidden] in the place of one breaks a link or the next call."""
    parts = urllib.parse.urlsplit(url)
    found = [part for part in parts.path.split("/") if KEY_PART.fullmatch(urllib.parse.unquote(part))]
    sure = []
    for pair in parts.query.split("&"):
        name, value = pair.split("=", 1) if "=" in pair else ("", pair)
        words = [word.lower() for word in NAME_WORD.findall(urllib.parse.unquote(name))]
        plain = urllib.parse.unquote(value)
        named = KEY_WORDS & set(words) and len(plain) >= KEY_LEAST
        if named or KEY_PART.fullmatch(plain) and not {"id", "ref"} & set(words[-1:]):
            found.append(value)
        if named and re.fullmatch("(?s).*[0-9A-Z].*", plain):       # not the word of ?auth=required
            sure.append(value)
    return [{key for part in some for key in (part, urllib.parse.unquote(part), urllib.parse.unquote_plus(part))}
            for some in (found, sure)]


class Wire(ssl.SSLSocket):
    """The connection of a Client. Each byte that comes counts: http.client reads `100 Continue` answers and the lines
    after the last chunk in loops with no end, and no clock ends a tool call (Door)."""
    got = 0

    def recv_into(self, *place):
        size = super().recv_into(*place)
        self.got += size
        if self.got > WIRE_MOST:
            raise Fault("size")
        return size


class Stream:
    """The lines of one event stream for sse_events. They come by read1: http.client's readline waits for the end
    of a line, so the cap of a message would come too late (Door DM1)."""

    def __init__(self, response):
        self.response, self.came = response, bytearray()
        self.lines = self.event = 0

    def readline(self, most):
        """The next line. `most` is the cap of sse_events, which is above MESSAGE_MOST."""
        seen = 0
        while not (end := self.came.find(b"\n", seen) + 1):
            seen = len(self.came)
            if self.event + seen > MESSAGE_MOST or self.lines > LINES_MOST:
                raise BodyTooLarge("The stream exceeds a limit.")
            piece = self.response.read1(65536)
            if not piece:
                end = seen          # the server ended the stream
                break
            self.came += piece
        line = bytes(self.came[:end])
        del self.came[:end]
        self.lines += 1
        self.event = 0 if line in (b"\n", b"\r\n") else self.event + len(line)
        return line


def keep_alive(sock):
    """A dead server ends the wait for an answer, which has no clock, in 11 minutes: an outage of 2 ends no call. A
    quiet connection stays open on its way. The system's own times start after two hours."""
    with contextlib.suppress(AttributeError, OSError):      # a system without these names keeps its own times
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 10)
        try:
            idle = socket.TCP_KEEPIDLE
        except AttributeError:
            idle = socket.TCP_KEEPALIVE         # macOS
        sock.setsockopt(socket.IPPROTO_TCP, idle, 60)


class Exchange:
    """The network work of one start, call or close, and the sockets that end with it. A tool call has no time limit: it
    ends with its answer, its connection, a count or the runner's cancel."""

    def __init__(self, seconds=None):
        self.within(seconds)
        self.stopped = self.cut = False
        self.sent = None            # the id of the tool call that can have reached the server
        self.sockets = set()
        self.lock = threading.Lock()

    def within(self, seconds):
        self.end = float("inf") if seconds is None else time.monotonic() + seconds

    def leaves(self, ident):
        self.sent = ident

    def left(self):
        """The seconds of the next wait."""
        left = self.end - time.monotonic()
        if self.stopped or left <= 0:
            raise Fault("late")
        return min(TIMEOUT, left)

    @contextlib.contextmanager
    def watch(self, sock):
        with self.lock:
            if self.stopped:        # A connect can end after the stop: it sends no request.
                raise Fault("late")
            self.sockets.add(sock)
        keep_alive(sock)
        try:
            yield
        finally:
            with self.lock:
                self.sockets.discard(sock)

    def stop(self, done):
        """The end of the work, or of the wait for it (`cut`)."""
        with self.lock:
            self.stopped, self.cut = True, not done
            sockets = list(self.sockets)
        for sock in sockets:
            shutdown(sock)


def exchanged(exchange, work, cancelled):
    """The result of work(), which runs on a daemon thread: no wait for a lookup, a connect or a server holds the caller
    after its cancel (Cancelled) or the time limit of the exchange, whose connections end with the wait."""
    def look():
        try:
            stop = cancelled()
        except Exception:
            raise Fault("stop")         # no fault of the server
        if stop:
            raise Cancelled()
    look()
    result = concurrent.futures.Future()

    def run():
        try:
            result.set_result(work())
        except Exception as error:
            result.set_exception(error)
    threading.Thread(target=run, daemon=True).start()
    try:
        while not result.done():
            look()
            if time.monotonic() >= exchange.end:
                raise Fault("late")
            concurrent.futures.wait([result], POLL)
        return result.result()
    finally:
        exchange.stop(result.done())


def check_status(response):
    """A redirect is an error too: its target gets no request and no header (Door B1). No body is read (Door A4)."""
    if not 200 <= response.status <= 299:
        raise Fault("status", response.status)


def part_text(part):
    """The text of one part of a result, also of a file that the server embeds as a text."""
    kind = part.get("type") if isinstance(part, dict) else None
    holder = part.get("resource") if kind == "resource" else part
    if kind in ("text", "resource") and isinstance(holder, dict) and isinstance(holder.get("text"), str):
        return holder["text"]
    return "[%s not shown]" % (kind if kind in ("image", "audio", "resource") else "content")


class Client:
    """One remote server of the catalog for one closed session of the direct-API runner. `entry` is {"name", "url",
    "headers"} of the runner's start, `cancelled` a function of the runner, `hidden` its hidden module. The client asks
    nothing of the runner for the server and serves nothing (Door B3): it offers no capability, opens no GET stream, and
    the server's own requests get an error. One start, then one call at a time."""

    def __init__(self, entry, cancelled, hidden):
        if not mcp_remote(entry) or not isinstance(entry.get("name"), str):
            raise StartRefused(TEXTS["entry"])
        headers = entry.get("headers", {})
        if not isinstance(headers, dict) or len(headers) > HEADERS_MOST:
            raise StartRefused(TEXTS["header"])
        names, keys = set(OWN_HEADERS), set()
        for name, value in headers.items():
            found = HEADER_VALUE.fullmatch(value) if isinstance(value, str) and len(value) <= VALUE_MOST else None
            if not found or not isinstance(name, str) or not HEADER_NAME.fullmatch(name) or name.lower() in names:
                raise StartRefused(TEXTS["header"])
            names.add(name.lower())
            keys |= forms(found[2])
        masked, sure = address_keys(entry["url"])
        for key in sure:
            keys |= forms(key)
        self.keys = set(keys)       # each refuses a tool
        for key in masked:
            keys |= forms(key)
        self.url, self.cancelled, self.hidden = entry["url"], cancelled, hidden
        self.secrets = sorted(keys, key=len, reverse=True)
        self.room = 64 - len(PREFIX % entry["name"])
        self.headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **headers}
        self.session = {}           # the headers that the server's session adds
        self.names = set()
        self.asked = 0

    def start(self):
        """{"tools": [{"name", "description", "parameters"}], "refused", "dropped", "more"}: the tools of the one list
        that the session has, how many a rule refused, how many came after TOOLS_MOST, and True when the server has more
        pages than PAGES_MOST. StartRefused for each fault."""
        exchange = Exchange(START_MOST)
        try:
            listed = exchanged(exchange, lambda: self.begin(exchange), self.cancelled)
            self.names = {tool["name"] for tool in listed["tools"]}
            return listed
        except Cancelled:
            raise
        except Exception as error:
            text = fault_text(error)
        raise StartRefused(text)        # outside the except block, so that it carries no other exception

    def call(self, name, arguments):
        """{"text", "error"} of one call of a listed tool, or Cancelled. Never another exception."""
        exchange = Exchange()
        try:
            return exchanged(exchange, lambda: self.use(exchange, name, arguments), self.cancelled)
        except Cancelled:
            raise
        except Exception as error:
            return {"text": fault_text(error) + (LOST if exchange.sent else ""), "error": True}
        finally:
            self.withdraw(exchange)

    def close(self):
        """Ends the server's session, if it has one. Never an exception."""
        if "Mcp-Session-Id" in self.session:
            self.tell(CLOSE_MOST, "DELETE")

    def withdraw(self, exchange):
        """The end of a connection is no cancel for a server: this tells it to stop a call that the runner left, with no
        wait."""
        if exchange.sent and exchange.cut:
            message = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": exchange.sent}}
            with contextlib.suppress(RuntimeError):         # no new thread at the end of the process
                threading.Thread(target=self.tell, args=(TIMEOUT, "POST", message), daemon=True).start()

    def tell(self, seconds, method, message=None):
        """One request whose answer nobody needs. Never an exception."""
        exchange = Exchange(seconds)

        def work():
            with self.issue(exchange, self.session, method, message):
                pass
        with contextlib.suppress(Exception):
            exchanged(exchange, work, lambda: False)

    def begin(self, exchange):
        self.greet(exchange, self.session)
        return self.tools(exchange)

    def greet(self, exchange, session):
        """The handshake. `session` gets the headers of the new session."""
        _, answer = self.ask(exchange, session, "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "Founderizer-Fleet", "version": "1"}})
        version = answer["result"].get("protocolVersion")
        if isinstance(version, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version):
            session["MCP-Protocol-Version"] = version
        ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        with self.issue(exchange, session, "POST", ready) as response:
            check_status(response)

    def tools(self, exchange):
        names, found, seen, dropped, params = collections.Counter(), [], 0, 0, {}
        for _ in range(PAGES_MOST):
            raw, answer = self.ask(exchange, self.session, "tools/list", params)
            plain = clean_rpc(self.hidden, raw)         # with no mask: a masked schema asks for other arguments
            page = plain["result"]["tools"]
            if not isinstance(page, list):
                raise Fault("answer")
            for written, tool, shown in zip(raw["result"]["tools"], page, answer["result"]["tools"]):
                seen += 1
                if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                    names[tool["name"]] += 1
                tool = self.tool(written, tool, shown)
                if tool and len(found) < TOOLS_MOST:
                    found.append(tool)
                elif tool:
                    dropped += 1
            params = {"cursor": plain["result"].get("nextCursor")}
            if not params["cursor"]:
                break
        tools, room = [], LIST_MOST
        for tool in found:
            size = len(json.dumps(tool))
            if names[tool["name"]] == 1 and size <= room:       # no twin: a call gives a name
                tools.append(tool)
                room -= size
        return {"tools": tools, "refused": seen - dropped - len(tools), "dropped": dropped,
                "more": bool(params["cursor"])}

    def tool(self, written, tool, shown):
        """One tool for the runner, or None when it breaks a rule (Door B2). It comes as written, cleaned, and masked
        and cleaned. A name and a schema get no mask: a changed name could read as another tool's, and a changed schema
        asks for other arguments. So a secret in one refuses the tool. What only has the form of a key in the address
        does not: servers name their tools after their own path."""
        if not isinstance(tool, dict):
            return None
        name, about, schema = tool.get("name"), shown.get("description"), tool.get("inputSchema")
        if not isinstance(name, str) or name != written.get("name") or not TOOL_NAME.fullmatch(name) or \
                len(name) > self.room or not isinstance(schema, dict) or schema.get("type") != "object" or \
                deeper(schema, SCHEMA_DEPTH) or len(json.dumps(schema)) > SCHEMA_MOST:
            return None
        whole = json.dumps([name, schema, written.get("inputSchema")])
        if any(key in whole for key in self.keys):
            return None
        about = self.shown(about, DESCRIPTION_MOST) if isinstance(about, str) else ""
        return {"name": name, "description": about, "parameters": schema}

    def use(self, exchange, name, arguments):
        if name not in self.names:
            raise Fault("tool")
        if not isinstance(arguments, dict):
            raise Fault("arguments")
        try:
            json.dumps(arguments, allow_nan=False)
        except ValueError:
            raise Fault("arguments")
        params = {"name": name, "arguments": arguments}
        try:
            raw, answer = self.ask(exchange, self.session, "tools/call", params)
        except SessionEnded:                # the server did not take the call: a new session, and the call once more
            exchange.leaves(None)
            exchange.within(START_MOST)
            session = {}
            self.greet(exchange, session)
            self.session = session
            exchange.within(None)
            raw, answer = self.ask(exchange, session, "tools/call", params)
        if "error" in answer and "error" not in raw:
            raise Fault("answer")           # the clean refused the reply of a call that ran
        if "error" in answer:
            return {"text": self.shown(answer["error"]["message"], ERROR_MOST), "error": True}
        result = answer["result"]
        content = result.get("content")
        if content and isinstance(content, list):
            text = "\n".join([part_text(part) for part in content])
        elif "structuredContent" in result:
            text = json.dumps(result["structuredContent"], ensure_ascii=False)
        else:
            text = ""
        return {"text": self.shown(text, RESULT_MOST), "error": result.get("isError") is True}

    def mask(self, text):
        """The text with no header value and no key of the address. Its limits: it finds a whole value as forms() writes
        it, and no other coding of one (base64, or a JSON text with other escapes, such as a backslash before a /). It
        does not know a key of the address that address_keys does not take for one, such as one that is short or has
        letters only, in the path or in a parameter whose name does not say so. A plain word of 8 letters in a parameter
        such as `auth` or `code` counts as a key, so ?auth=required hides "required" in each text. And a tool's name has
        no mask: it can show a key of the path when the server puts it there."""
        for secret in self.secrets:
            text = text.replace(secret, MASK)
        return text

    def shown(self, text, most):
        """A text of the server for the runner: no secret, no hidden character, and at most `most` characters. The clean
        runs again for the whole: some of its limits are for one text, and the parts are joined now. It can take a
        character of a value or join one, so a mask comes before it and after it. The cut could leave most of a value,
        so it comes last."""
        text = self.mask(self.hidden.strip_hidden(self.mask(text), escapes=False)[0])
        return text if len(text) <= most else text[:most - len(CUT)] + CUT

    def issue(self, exchange, session, method, message=None, patient=False, leaving=None):
        """One HTTP request to the entry's own address, with each check of Door B1."""
        body = None if message is None else json.dumps(message, allow_nan=False).encode()
        return request(self.url, method, body, {**self.headers, **session}, permit=public, watch=exchange.watch,
                       timeout=exchange.left, patient=patient, check_peer=True, leaving=leaving, wire=Wire)

    def ask(self, exchange, session, method, params):
        """The server's reply to one request, as it came, and masked and cleaned (messages)."""
        self.asked += 1
        ident, requests, pings = self.asked, 0, 0
        message = {"jsonrpc": "2.0", "id": ident, "method": method, "params": params}
        leaving = (lambda: exchange.leaves(ident)) if method == "tools/call" else None
        with self.issue(exchange, session, "POST", message, patient=True, leaving=leaving) as response:
            if method == "initialize":
                if response.status in (404, 405):       # the older HTTP+SSE transport, which needs a GET stream
                    raise Fault("transport")
                number = response.getheader("Mcp-Session-Id")
                if number and 200 <= response.status <= 299:
                    if not re.fullmatch(r"[!-~]{1,1024}", number):
                        raise Fault("answer")
                    session["Mcp-Session-Id"] = number
            elif response.status == 404 and "Mcp-Session-Id" in session:
                raise SessionEnded("status", 404)
            check_status(response)
            for raw, answer in self.messages(response):
                # The raw one too: a message that the clean refuses has no method in its place, and can have this id
                if "method" not in answer and "method" not in raw:
                    if answer.get("id") == ident:
                        return raw, answer
                elif answer.get("id") is not None:
                    ping = answer.get("method") == "ping"
                    pings += ping
                    requests += not ping
                    if requests > REQUESTS_MOST or pings > PINGS_MOST:
                        raise Fault("requests")
                    self.reply(exchange, session, answer["id"], ping)
        raise Fault("reply")

    def reply(self, exchange, session, ident, ping):
        """The answer to each request that the server starts (Door B3): an error, and an empty result to a ping."""
        answer = {"result": {}} if ping else {"error": {"code": -32601, "message": "Method not found"}}
        with contextlib.suppress(OSError, ValueError, http.client.HTTPException):
            with self.issue(exchange, session, "POST", {"jsonrpc": "2.0", "id": ident, **answer}):
                pass

    def messages(self, response):
        """Each message of an answer, as it came, and masked and then cleaned whole (Door B2). The mask comes before the
        clean too: a clean can take a character of a value, such as the last digit of an escape form before it."""
        if response.headers.get_content_type() == "text/event-stream":
            events = sse_events(self.hidden, Stream(response))
            texts = (data for name, data in events if name == "message")
        else:
            body = read_body(response, MESSAGE_MOST)
            texts = [body.decode("utf-8")] if body else []
        for text in texts:
            raw = strict_json(text)
            if not isinstance(raw, dict):
                continue            # null, a number or a list is no message
            try:
                raw_strip = lambda s: self.hidden.strip_hidden(s, escapes=None)[0]
                pre = lambda s: self.mask(raw_strip(self.mask(s)))
                masked = each_text(raw, pre, unique=raw_strip)
                if "id" in raw:
                    masked["id"] = self.mask(raw["id"]) if isinstance(raw["id"], str) else raw["id"]
                yield raw, clean_rpc(self.hidden, masked)
            except Exception:
                yield raw, rpc_error(self.hidden, raw, self.hidden.WITHHELD)
