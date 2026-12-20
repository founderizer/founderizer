"""Filter external MCP messages and web responses before a runtime can read them.

mcp-stdio wraps a command. mcp-http bridges stdio to a remote MCP endpoint.
web-mcp offers checked page reads.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import functools
import http.client
import io
import ipaddress
import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from html.parser import HTMLParser

import hidden
import hook_hosts
import lifecycle
import remote_mcp
from remote_mcp import (MAX_BODY, MAX_FRAME, TIMEOUT, BodyTooLarge, Cancelled, OversizedFrame, mcp_request, public,
                        read_body, request, same_origin, shutdown)

# The checked HTTP MCP code is in remote_mcp.py, which the direct-API runner of closed sessions is to load too: one
# copy of the checks (Door's ruling (b), 4 December 2026). That file imports no module of the checkout, so each
# function that cleans text takes the hidden module as its first argument. Both files are in each checkout from
# which this program runs (fleet.proxy_server); no copy of the browser units holds tool_proxy.py.
plain_id = functools.partial(remote_mcp.plain_id, hidden)
rpc_error = functools.partial(remote_mcp.rpc_error, hidden)
clean_rpc = functools.partial(remote_mcp.clean_rpc, hidden)
sse_events = functools.partial(remote_mcp.sse_events, hidden)
rpc_messages = functools.partial(remote_mcp.rpc_messages, hidden)

PAGE_CHARS = 40000
PAGE_DEADLINE = 60          # seconds for one page read, with its lookups, redirects and body
WORKERS = 16                # runtime calls that can wait for a server or a page at once
REDIRECTS = {301, 302, 303, 307, 308}
RUNTIME_CLOSING = threading.Event()
CURRENT = threading.local()     # the runtime call that a worker thread serves
RENEW_WAIT = 90             # seconds that a call which got HTTP 401 waits for the helper's new token (--bearer-file)
RENEW_LOOK = .5             # seconds between two reads of the token file in that wait
RENEW_ASK_TIMEOUT = 10      # seconds for the helper's answer to that ask (--renew-socket)
RENEW_TOKEN = "FLEET_HELPER_TOKEN"      # the variable with the helper's socket token of the window (fleet.MINT_ASK_TOKEN)
BEARER = re.compile(r"[A-Za-z0-9._~+/=-]{8,4096}")     # a token of the file: one word (fleet.MINTED)
# The words of an HTTP 403 of a server that binds an MCP session to the token that opened it (the CRM), to a request of
# that session with another token: the server ran nothing, and a new session with the token of now takes the call.
SESSION_REFUSED = "MCP session belongs to a different authenticated agent"
READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}


class Output:
    """One thread writes stdout, so no input loop waits for the runtime to read."""

    def __init__(self):
        self.frames = collections.deque()
        self.size = 0
        self.ready = threading.Condition()
        self.broken = False
        self.thread = None

    def put(self, data, wait=True):
        with self.ready:
            if self.thread is None:
                self.thread = threading.Thread(target=self.run, daemon=True)
                self.thread.start()
            # A server's reader waits for room. An input loop does not: its frames are small.
            while wait and self.size > MAX_FRAME and not self.broken:
                self.ready.wait()
            if self.broken:
                raise BrokenPipeError("The runtime stopped reading.")
            self.frames.append(data)
            self.size += len(data)
            self.ready.notify_all()

    def run(self):
        while True:
            with self.ready:
                self.ready.wait_for(lambda: self.frames)
                data = self.frames[0]
            try:
                self.write(data)
            except OSError:
                with self.ready:
                    self.broken = True
                    self.frames.clear()
                    self.size = 0
                    self.ready.notify_all()
                return
            with self.ready:
                self.frames.popleft()
                self.size -= len(data)
                self.ready.notify_all()

    @staticmethod
    def write(data):
        remaining = memoryview(data)
        while remaining:
            try:
                remaining = remaining[os.write(1, remaining):]
            except BlockingIOError:
                # The runtime may stop reading its pipe when it closes stdin.
                if not select.select([], [1], [], 0.25)[1] and RUNTIME_CLOSING.is_set():
                    raise BrokenPipeError("The runtime stopped reading.")

    def drain(self, timeout=None):
        """True when the runtime has every frame or has stopped reading."""
        with self.ready:
            return self.ready.wait_for(lambda: not self.frames or self.broken, timeout)


OUTPUT = Output()


def write_rpc(message, wait=True):
    call = getattr(CURRENT, "call", None)
    if call is not None and call.cancelled:
        return          # The runtime cancelled this call and expects no reply.
    line = json.dumps(message, allow_nan=False, separators=(",", ":"))
    OUTPUT.put((line + "\n").encode(), wait)


class Call:
    """A runtime request in a worker. Its cancellation stops the request's network wait."""

    def __init__(self, key):
        self.key = key
        self.cancelled = False
        self.stops = set()
        self.lock = threading.Lock()

    def cancel(self):
        with self.lock:
            self.cancelled = True
            stops = list(self.stops)
        for stop in stops:
            stop()


@contextlib.contextmanager
def stop_on_cancel(stop):
    """Run stop if the runtime cancels the worker's call during this block."""
    call = getattr(CURRENT, "call", None)
    if call is None:
        yield
        return
    with call.lock:
        if call.cancelled:
            raise Cancelled("The runtime cancelled the call.")
        call.stops.add(stop)
    try:
        yield
    finally:
        with call.lock:
            call.stops.discard(stop)


def spawn(function, *args):
    """Run a job on a daemon thread. A wait for a lookup or a connect cannot delay exit."""
    future = concurrent.futures.Future()

    def run():
        try:
            future.set_result(function(*args))
        except Exception as error:
            future.set_exception(error)
    threading.Thread(target=run, daemon=True).start()
    return future


class Line:
    """One daemon thread that runs its jobs in order."""

    def __init__(self):
        self.jobs = collections.deque()
        self.ready = threading.Condition()
        threading.Thread(target=self.run, daemon=True).start()

    def submit(self, function, *args):
        future = concurrent.futures.Future()
        with self.ready:
            self.jobs.append((future, function, args))
            self.ready.notify()
        return future

    def run(self):
        while True:
            with self.ready:
                self.ready.wait_for(lambda: self.jobs)
                future, function, args = self.jobs.popleft()
            try:
                future.set_result(function(*args))
            except Exception as error:
                future.set_exception(error)


def lines(stream):
    """Keep the next frame readable after an oversized or unterminated line."""
    while True:
        line = stream.readline(MAX_FRAME + 1)
        if not line:
            return
        if len(line) <= MAX_FRAME:
            yield line
            continue
        large = OversizedFrame(hidden)
        while line:
            large.feed(line)
            if line.endswith(b"\n"):
                break
            line = stream.readline(65536)
        yield large


def diagnostic(line):
    if isinstance(line, OversizedFrame):
        return write_diagnostic("The diagnostic exceeds the size limit.")
    try:
        text = hidden.strip_hidden(line.decode("utf-8", "replace").rstrip("\r\n"))[0]
    except Exception:
        text = hidden.WITHHELD
    write_diagnostic(text)


def write_diagnostic(text):
    # A runtime can leave its stderr pipe unread. Never wait for room in it.
    # A single nonblocking write can drop a diagnostic, but never stalls stdout.
    fd = sys.stderr.fileno()
    with STDERR_LOCK:
        blocking = os.get_blocking(fd)
        try:
            os.set_blocking(fd, False)
            os.write(fd, (text[:4095] + "\n").encode())
        except (BrokenPipeError, BlockingIOError):
            pass
        finally:
            os.set_blocking(fd, blocking)


STDERR_LOCK = threading.Lock()


def group_runs(pgid):
    """Whether a member of the process group `pgid` still runs, for a signal that it refused (EPERM): macOS refuses any
    signal to a group whose members are all zombies that wait for their parent (Linux takes signal 0 there), so ps
    decides, as hub.kit_group_alive does: a member whose state does not begin with Z runs, and a ps that gives no
    answer reads as running (the stop then waits its short time and sends SIGKILL)."""
    try:
        r = subprocess.run(["ps", "-A", "-o", "pgid=,stat="], capture_output=True, text=True, timeout=10,
                           stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return True
    if r.returncode != 0:
        return True
    rows = [line.split() for line in r.stdout.split("\n")]
    return any(len(row) >= 2 and row[0] == str(pgid) and not row[1].startswith("Z") for row in rows)


def stop_group(child):
    """The group can still hold our pipes after its leader exits. A group of zombies only refuses each signal on macOS
    (PermissionError, which before 2 December 2026 came out of this stop): then ps decides whether a member runs."""
    deadline = time.monotonic() + 0.3       # set first, so that a slow ps is inside the stop's short wait
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        if not group_runs(child.pid):
            return
    while time.monotonic() < deadline:
        child.poll()
        try:
            os.killpg(child.pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            if not group_runs(child.pid):
                return
        time.sleep(0.02)
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(child.pid, signal.SIGKILL)


class Watched(io.RawIOBase):
    """A child's pipe that says how long its reader has waited for more bytes."""

    def __init__(self, raw):
        super().__init__()
        self.raw = raw
        self.since = None

    def readable(self):
        return True

    def readinto(self, buffer):
        self.since = time.monotonic()
        try:
            return self.raw.readinto(buffer)
        finally:
            self.since = None

    def idle(self):
        since = self.since
        return 0 if since is None else time.monotonic() - since

    def close(self):
        self.raw.close()
        super().close()


def mcp_stdio(command, env):
    gone = threading.Event()        # the runtime closed stdin
    ended = threading.Event()       # the server's stdout ended
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, start_new_session=True, bufsize=0) as child:
        pipe = Watched(child.stdout)

        def inputs():
            # A private buffered reader can remain asleep while the interpreter exits.
            with os.fdopen(os.dup(0), "rb") as source, io.BufferedWriter(child.stdin) as sink:
                reading = True
                try:
                    for line in lines(source):
                        if isinstance(line, OversizedFrame):
                            write_rpc(line.error(), wait=False)
                        elif reading:
                            try:
                                sink.write(line)
                                sink.flush()
                            except (OSError, ValueError):      # also our own close of its stdin, at the stop
                                reading = False     # Keep reading stdin to see the runtime leave.
                except (BrokenPipeError, ValueError):
                    pass
                finally:
                    with contextlib.suppress(BrokenPipeError, ValueError):
                        sink.close()
                    gone.set()

        def outputs():
            try:
                with io.BufferedReader(pipe, 65536) as source:
                    for line in lines(source):
                        if isinstance(line, OversizedFrame):
                            write_rpc(line.error())
                            continue
                        try:
                            message = json.loads(line.decode("utf-8"))
                        except (ValueError, RecursionError):
                            diagnostic(line)
                            continue
                        write_rpc(clean_rpc(message))
            except BrokenPipeError:
                pass
            finally:
                ended.set()

        def errors():
            with io.BufferedReader(child.stderr) as source:
                for line in lines(source):
                    diagnostic(line)

        def stop(signum, frame):
            raise SystemExit(128 + signum)

        old = {sig: signal.signal(sig, stop) for sig in (signal.SIGTERM, signal.SIGHUP)}
        # Observe a disconnected runtime even if the input thread is still
        # writing a request to a server that has stopped reading.
        hangup = select.poll()
        hangup.register(0, select.POLLHUP)

        def leaving():
            if hangup.poll(0):
                gone.set()
            return gone.is_set()

        readers = [threading.Thread(target=fn, daemon=True) for fn in (outputs, errors)]
        try:
            for thread in readers:
                thread.start()
            threading.Thread(target=inputs, daemon=True).start()
            while child.poll() is None and not ended.is_set() and not leaving():
                gone.wait(0.05)
            if gone.is_set():
                # Give a cooperating server time to return replies to its last input.
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=1)
            else:
                # The server ended first, and its runtime still reads. Pass on
                # each complete frame. A detached descendant can hold an idle pipe.
                while not ended.is_set() and pipe.idle() < 1 and not leaving():
                    ended.wait(0.05)
                while not OUTPUT.drain(0.05) and not leaving():
                    pass
        finally:
            RUNTIME_CLOSING.set()
            stop_group(child)
            # A server that the stop may not signal (another user's, as under sudo) still ends at the end of its
            # input: our end of its stdin closes before the wait, as Popen's own exit would close it.
            with contextlib.suppress(OSError, ValueError):
                child.stdin.close()
            status = child.wait()
            # The threads own their buffers so Popen can close its raw files
            # without taking a reader lock.
            for thread in readers:
                thread.join(1.0)
            for sig, handler in old.items():
                signal.signal(sig, handler)
        return status if status >= 0 else 128 - status


class FilterFault(Exception):
    pass


class PageTimeout(TimeoutError):
    pass


def failure_message(error):
    if isinstance(error, FilterFault):
        return hidden.WITHHELD
    if isinstance(error, BodyTooLarge):
        return "The response exceeds the size limit."
    if isinstance(error, PageTimeout):
        return "The page read exceeded its time limit."
    if isinstance(error, TimeoutError):
        return "The transport connection timed out."
    if isinstance(error, PermissionError):
        return "The server address is not permitted."
    if isinstance(error, (OSError, http.client.HTTPException)):
        return "The transport connection failed."
    return "Invalid response from the server."


class PageText(HTMLParser):
    omitted = {"head", "script", "style", "noscript", "template"}
    blocks = {"article", "aside", "br", "div", "footer", "header", "hr", "li", "main", "p", "pre",
              "section", "td", "th", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip = []

    def handle_starttag(self, tag, attrs):
        if self.skip == ["head"] and (tag == "body" or tag in self.blocks):
            self.skip.pop()  # HTML permits the closing head tag to be omitted.
        if tag in self.omitted:
            self.skip.append(tag)
        elif not self.skip and tag in self.blocks:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if self.skip:
            if tag == self.skip[-1]:
                self.skip.pop()
        elif tag in self.blocks:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)

    def unknown_decl(self, data):
        if data.startswith("CDATA["):
            self.handle_data(data[6:])

    def readable(self, source):
        self.feed(source)
        self.close()
        text = re.sub(r"[^\S\n]+", " ", "".join(self.parts))
        return re.sub(r" *(?:\n *)+", "\n", text).strip()


def clean_body(response, limit=MAX_BODY, check=None):
    kind = response.headers.get_content_type()
    if not re.fullmatch(r"[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+", kind):
        raise ValueError("Invalid content type.")
    body = read_body(response, limit, check)
    text = body.decode(response.headers.get_content_charset() or "utf-8", errors="replace")
    if kind in ("text/html", "text/xml", "application/xml") or kind.endswith("+xml"):
        kind, text = "text/plain", PageText().readable(text)
    elif not body:
        return kind, ""
    if kind == "application/json" or kind.endswith("+json"):
        value = json.loads(text)
        try:
            clean = hidden.clean_value(value, [0, 0])
        except Exception as error:
            raise FilterFault() from error
        return "application/json", json.dumps(clean, ensure_ascii=False)
    if kind.startswith("text/"):
        try:
            return kind, hidden.strip_hidden(text)[0]
        except Exception as error:
            raise FilterFault() from error
    raise ValueError("The response does not contain text.")


class PageRead:
    """One page read. Its timer shuts down its sockets at the deadline."""

    def __init__(self, seconds):
        self.end = time.monotonic() + seconds
        self.lock = threading.Lock()
        self.sockets = set()
        self.reason = None
        self.timer = threading.Timer(seconds, self.stop, (PageTimeout,))
        self.timer.daemon = True

    def check(self):
        if self.reason is not None:
            raise self.reason()

    def left(self):
        """The seconds for the next wait. Raise once the read stopped or the deadline passed."""
        self.check()
        left = self.end - time.monotonic()
        if left <= 0:
            raise PageTimeout()
        return min(TIMEOUT, left)

    @contextlib.contextmanager
    def watch(self, sock):
        with self.lock:
            self.check()
            self.sockets.add(sock)
        try:
            yield
        finally:
            with self.lock:
                self.sockets.discard(sock)

    def stop(self, reason):
        with self.lock:
            if self.reason is None:
                self.reason = reason
            sockets = list(self.sockets)
        for sock in sockets:
            shutdown(sock)


class ToolWebProxy:
    def __init__(self, hosts, *, test_loopback=False):
        # None is reserved for a session with unrestricted public web access.
        self.hosts = lifecycle.web_hosts(hosts) if hosts else hosts
        self.test_loopback = test_loopback
        self.reads = set()
        self.lock = threading.Lock()
        self.closed = False

    def check_url(self, url):
        if not isinstance(url, str) or not url.isascii() or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
            raise PermissionError("Invalid web address.")
        match = hook_hosts.PLAIN.fullmatch(url)
        if not match or self.hosts is not None and not hook_hosts.listed(match[1], self.hosts):
            raise PermissionError("The host is outside the list.")

    def permit(self, address):
        return public(address) or self.test_loopback and ipaddress.ip_address(address).is_loopback

    def fetch(self, url):
        """(status, content type, text) within PAGE_DEADLINE seconds, redirects included."""
        read = PageRead(PAGE_DEADLINE)
        with self.lock:
            if self.closed:
                raise ConnectionError("The page reader stopped.")
            self.reads.add(read)
        read.timer.start()
        try:
            with stop_on_cancel(lambda: read.stop(Cancelled)):
                return self.follow(url, read)
        except Exception:
            read.check()        # A stopped read reports why it stopped.
            raise
        finally:
            read.timer.cancel()
            with self.lock:
                self.reads.discard(read)

    def follow(self, url, read):
        for _ in range(6):
            self.check_url(url)
            with request(url, permit=self.permit, watch=read.watch, timeout=read.left) as response:
                if response.status in REDIRECTS and response.getheader("Location"):
                    url = urllib.parse.urljoin(url, response.getheader("Location"))
                    continue
                try:
                    kind, text = clean_body(response, check=read.left)
                    text.encode("utf-8")
                except Exception as error:
                    read.check()
                    return 502, "text/plain", failure_message(error)
                return response.status, kind, text
        raise PermissionError("Too many redirects.")

    def close(self):
        """The runtime left. Stop each page read."""
        with self.lock:
            self.closed = True
            reads = list(self.reads)
        for read in reads:
            read.stop(ConnectionError)


class RemoteMCP:
    def __init__(self, url, bearer, public_only=False, bearer_file=None, renew=None):
        self.url = url
        self.public_only = public_only
        self.headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if bearer:
            self.headers["Authorization"] = "Bearer " + os.environ[bearer]
        # A minted token, which the helper writes anew before it ends (fleet.Helper.renew_mints): each request takes
        # the file's token of now, and the variable's when the file cannot be read.
        self.bearer_file = bearer_file if bearer else None
        # How it asks the helper for a new token after an HTTP 401 (fleet.mint_ask): its socket, and the task's
        # window, generation and attempt, with the socket token of the variable RENEW_TOKEN. Without it, a 401 is the
        # reply at once, and the helper's own time brings the next token.
        self.renew = renew if self.bearer_file and renew and os.environ.get(RENEW_TOKEN) else None
        self.endpoint = url
        self.legacy = False
        self.lost = threading.Event()
        self.pending = {}
        self.closed = False
        self.sockets = set()
        self.reader = None
        self.lock = threading.Lock()
        # The MCP session as the runtime opened it (T-12616): its own initialize and notifications/initialized, which
        # a new session replays, the token that opened the session now, and a count of the sessions, so that a call
        # refused on a session that another call has replaced already takes that one. One new session at a time.
        self.opening, self.ready, self.session_token, self.generation = None, READY, None, 0
        self.reopen_lock = threading.Lock()

    @contextlib.contextmanager
    def watch(self, sock, reply=None, cancel=False):
        with self.lock:
            if self.closed or self.lost.is_set():
                raise OSError("The MCP session ended.")
            self.sockets.add(sock)
        if reply is not None:
            # The legacy reply can precede the HTTP acknowledgement on a different socket.
            reply.add_done_callback(lambda _: shutdown(sock))
        try:
            # A cancelled call frees its worker at once.
            with stop_on_cancel(lambda: shutdown(sock)) if cancel else contextlib.nullcontext():
                yield
        finally:
            with self.lock:
                self.sockets.discard(sock)

    def token(self):
        """The token of the bearer file now, or None when it has none that can be read."""
        try:
            with open(self.bearer_file, encoding="utf-8") as f:
                found = json.load(f).get("token")
        except (OSError, TypeError, ValueError, AttributeError):
            return None
        return found if isinstance(found, str) and BEARER.fullmatch(found) else None

    def authorized(self, headers):
        token = self.token() if self.bearer_file else None
        return dict(headers, Authorization="Bearer " + token) if token else headers

    def asked(self):
        """Ask the helper by its socket for a new token of the bearer file (fleet.Helper.ipc_renew_mint): True when it
        took the ask. A Mac box lets a session reach the socket and only read its token file."""
        sock_path, (task, generation, attempt) = self.renew
        request = {"op": "renew_mint", "task": task, "generation": generation, "attempt": attempt,
                   "token": os.environ.get(RENEW_TOKEN) or "", "file": os.path.basename(self.bearer_file)}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                cli.settimeout(RENEW_ASK_TIMEOUT)
                cli.connect(sock_path)
                cli.sendall((json.dumps(request) + "\n").encode("utf-8"))
                answer = b""
                while b"\n" not in answer and len(answer) < 4096:
                    chunk = cli.recv(4096)
                    if not chunk:
                        break
                    answer += chunk
            return json.loads(answer.decode("utf-8").strip() or "{}").get("ok") is True
        except (OSError, ValueError, AttributeError):
            return False

    def renewed(self, used):
        """After an HTTP 401 and an ask that the helper took (asked): wait at most RENEW_WAIT seconds for a token of
        the bearer file that is not `used`. True when one came."""
        call, end = getattr(CURRENT, "call", None), time.monotonic() + RENEW_WAIT
        while time.monotonic() < end and not self.closed and not (call is not None and call.cancelled):
            token = self.token()
            if token is not None and token != used:
                return True
            time.sleep(RENEW_LOOK)
        return False

    def request(self, url, method, headers, body=None, reply=None, patient=True, cancel=False, token=None):
        """Streams and requests wait without a timeout. A notification or reply waits for TIMEOUT. token: the bearer
        file's token that the caller read, sent as it is; None reads the file now (authorized)."""
        if self.closed:
            raise ConnectionError("The MCP session ended.")
        headers = dict(headers, Authorization="Bearer " + token) if token else self.authorized(headers)
        return mcp_request(url, method, headers, body, watch=lambda sock: self.watch(sock, reply, cancel),
                           patient=patient, public_only=self.public_only)

    def reopen(self, generation=None):
        """Open a new MCP session (T-12616) with the runtime's own initialize and notifications/initialized and the
        bearer file's token of now, and put its Mcp-Session-Id in the place of the old one, which gets a DELETE with
        its own token, best-effort. generation None: only when the file's token is not the one that opened the session
        (a renewal); a number: only when no other call replaced that session meanwhile (a refusal of it). Under
        reopen_lock, so parallel calls share one new session. Raises when the server opened none: the call that asked
        gets that error, and the next call tries again."""
        with self.reopen_lock:
            token = self.token() if self.bearer_file else None
            with self.lock:
                old, used = self.headers.get("Mcp-Session-Id"), self.session_token
                if generation is None and (token is None or token == used) or \
                        generation is not None and generation != self.generation:
                    return
                headers = {k: v for k, v in self.headers.items() if k not in ("Mcp-Session-Id", "MCP-Protocol-Version")}
            session = self.replay(headers, token)
            with self.lock:
                self.headers["Mcp-Session-Id"], self.session_token = session, token
                self.generation += 1
        if old:                 # with the token that opened it: the server refuses the old session any other
            gone = dict(self.headers, **{"Mcp-Session-Id": old})
            if used:
                gone["Authorization"] = "Bearer " + used
            with contextlib.suppress(OSError, ValueError, http.client.HTTPException):
                with mcp_request(self.url, "DELETE", gone, timeout=1, public_only=self.public_only):
                    pass

    def replay(self, headers, token):
        """The new session's Mcp-Session-Id: the runtime's initialize, whose result the runtime has already, and its
        notifications/initialized, with `token`. A message that the server starts meanwhile goes to the runtime."""
        message = self.opening      # not patient: a server that never answers holds the calls that wait for TIMEOUT
        with self.request(self.endpoint, "POST", headers, json.dumps(message).encode(), patient=False,
                          token=token) as res:
            session = res.getheader("Mcp-Session-Id")
            if not 200 <= res.status < 300 or not session or not re.fullmatch(r"[!-~]{1,1024}", session):
                _, text = clean_body(res, MAX_FRAME)
                raise ConnectionError(f"The MCP server opened no new session: HTTP {res.status}: {text}")
            opened = False
            for answer in rpc_messages(res):
                if "method" in answer:
                    write_rpc(answer)
                elif answer.get("id") == message.get("id"):
                    opened = isinstance(answer.get("result"), dict)
                    break
            if not opened:
                raise ConnectionError("The MCP server opened no new session.")
        headers = dict(headers, **{"Mcp-Session-Id": session})
        if "MCP-Protocol-Version" in self.headers:
            headers["MCP-Protocol-Version"] = self.headers["MCP-Protocol-Version"]
        with self.request(self.endpoint, "POST", headers, json.dumps(self.ready).encode(), patient=False,
                          token=token) as res:
            if not 200 <= res.status < 300:
                _, text = clean_body(res, MAX_FRAME)
                raise ConnectionError(f"The MCP server did not take the new session: HTTP {res.status}: {text}")
        return session

    def http_error(self, message, res, text):
        """The runtime's reply to an HTTP answer of 300 or more that is not an event stream, from its body `text`."""
        if res.headers.get_content_type() == "application/json":
            value = json.loads(text)
            if isinstance(value, dict) and value.get("jsonrpc") == "2.0" and isinstance(value.get("error"), dict):
                value["id"] = message.get("id")
                write_rpc(clean_rpc(value))
                return
        write_rpc(rpc_error(message, f"HTTP {res.status}: {text}"))

    def start_reader(self, target):
        with self.lock:
            if not self.closed and self.reader is None:
                self.reader = threading.Thread(target=target, daemon=True)
                self.reader.start()
                return True
            return False

    def receive_notifications(self):
        # A streamable HTTP server may initiate calls on a GET after the
        # handshake. Servers that use only POST can answer the GET with 405.
        try:
            with self.request(self.url, "GET", dict(self.headers, Accept="text/event-stream")) as res:
                if res.status == 200 and res.headers.get_content_type() == "text/event-stream":
                    for message in rpc_messages(res):
                        write_rpc(message)
        except Exception as error:
            if not self.closed:
                write_diagnostic(failure_message(error))

    def interrupt(self):
        """Under the session lock, wake both HTTP reads and legacy reply waits."""
        for sock in self.sockets:
            shutdown(sock)
        for waiter in self.pending.values():
            if not waiter.done():
                waiter.set_exception(ConnectionError("The MCP session ended."))

    def close(self):
        with self.lock:
            self.closed = True
            self.interrupt()
        if self.reader is not None:
            self.reader.join(timeout=1)
        if not self.legacy and self.headers.get("Mcp-Session-Id"):
            with contextlib.suppress(OSError, ValueError, http.client.HTTPException):
                with mcp_request(self.url, "DELETE", self.authorized(self.headers), timeout=1,
                                 public_only=self.public_only):
                    pass

    def start_legacy(self):
        stream = self.request(self.url, "GET", dict(self.headers, Accept="text/event-stream"))
        res = stream.__enter__()
        try:
            reader = sse_events(res)
            if res.status != 200 or res.headers.get_content_type() != "text/event-stream":
                raise ValueError("No MCP event stream.")
            name, endpoint = next(reader)
            if name != "endpoint":
                raise ValueError("Missing MCP endpoint.")
            self.endpoint = same_origin(self.url, endpoint)
        except BaseException:
            stream.__exit__(*sys.exc_info())
            raise
        self.legacy = True

        def receive():
            try:
                for name, data in reader:
                    if name != "message":
                        continue
                    answer = clean_rpc(json.loads(data))
                    if "id" in answer and "method" not in answer:
                        with self.lock:
                            waiter = self.pending.get(answer["id"])
                            if waiter and not waiter.done():
                                waiter.set_result(answer)
                    else:
                        write_rpc(answer)
            except Exception as error:
                if not self.closed:
                    write_diagnostic(failure_message(error))
            finally:
                stream.__exit__(None, None, None)
                with self.lock:
                    self.lost.set()
                    self.interrupt()
        if not self.start_reader(receive):
            stream.__exit__(None, None, None)
            raise OSError("The MCP session has no available reader.")

    def abandon(self, waiter):
        with self.lock:
            if not waiter.done():
                waiter.set_exception(Cancelled("The runtime cancelled the call."))

    def legacy_post(self, message):
        waiter = None
        if "id" in message and "method" in message:
            waiter = concurrent.futures.Future()
            with self.lock:
                if self.closed or self.lost.is_set():
                    raise OSError("The MCP stream ended.")
                if message["id"] in self.pending:
                    return  # The first POST owns this outstanding request and its reply.
                self.pending[message["id"]] = waiter
        try:
            # A cancellation ends the wait. A late reply then finds the wait over.
            with stop_on_cancel(lambda: self.abandon(waiter)) if waiter else contextlib.nullcontext():
                try:
                    with self.request(self.endpoint, "POST", self.headers, json.dumps(message).encode(),
                                      reply=waiter, patient=waiter is not None) as res:
                        if res.status != 202:
                            _, text = clean_body(res, MAX_FRAME)
                            if "id" in message:
                                write_rpc(rpc_error(message, f"HTTP {res.status}: {text}"))
                            return
                except (OSError, http.client.HTTPException):
                    # The reply or stream loss interrupts a pending HTTP acknowledgement.
                    if waiter is None or not waiter.done():
                        raise
                if waiter:
                    write_rpc(waiter.result())
        finally:
            if waiter:
                with self.lock:
                    self.pending.pop(message["id"], None)

    def call(self, message, again=True):
        if self.legacy:
            self.legacy_post(message)
            return
        init = message.get("method") == "initialize"
        asks = "id" in message and "method" in message
        body = json.dumps(message).encode()
        if self.opening is not None and not init:
            self.reopen()       # (T-12616) a token that did not open this session: a new one first, so nothing to retry
        used = self.token() if self.bearer_file else None
        with self.lock:
            headers, generation = dict(self.headers), self.generation
        stale = False
        with self.request(self.endpoint, "POST", headers, body, patient=asks, cancel=asks, token=used) as res:
            asked = res.status == 401 and again and self.renew is not None and self.asked()
            # the token ended and the helper took the ask: this one call goes again once, and only with a new token
            # (renewed); with none, this 401 is its reply, never a second send that is certain to fail (T-12358)
            retry = asked and self.renewed(used)
            if asked and getattr(getattr(CURRENT, "call", None), "cancelled", False):
                raise Cancelled("The runtime cancelled the call.")
            text = None
            if not retry and again and not init and self.opening is not None and headers.get("Mcp-Session-Id") and \
                    res.status in (403, 404) and res.headers.get_content_type() != "text/event-stream":
                _, text = clean_body(res, MAX_FRAME)
                # the server ran nothing: it does not know the session (404), or it holds it for the token that
                # opened it (SESSION_REFUSED). One new session, and this call once more; never a third send
                stale = res.status == 404 or SESSION_REFUSED in text
            if retry or stale:
                pass
            elif text is not None:
                self.http_error(message, res, text)     # another 403 or 404, as it came
                return
            elif init and res.status in (404, 405):
                pass                # Older HTTP+SSE transport. Only initialize may be retried.
            else:
                session_id = res.getheader("Mcp-Session-Id")
                if init and 200 <= res.status < 300 and session_id:
                    if not re.fullmatch(r"[!-~]{1,1024}", session_id):
                        raise ValueError("Invalid MCP session id.")
                    with self.lock:
                        self.headers["Mcp-Session-Id"], self.session_token = session_id, used
                        self.opening = message
                if 200 <= res.status < 300 and message.get("method") == "notifications/initialized":
                    self.ready = message
                    self.start_reader(self.receive_notifications)
                if res.status == 202:
                    if "id" in message and "method" in message:
                        write_rpc(rpc_error(message, "The server accepted the request without a reply."))
                    return
                if res.status >= 300 and res.headers.get_content_type() != "text/event-stream":
                    _, text = clean_body(res, MAX_FRAME)
                    self.http_error(message, res, text)
                    return
                for answer in rpc_messages(res):
                    if init and isinstance(answer.get("result"), dict):
                        version = answer["result"].get("protocolVersion")
                        if isinstance(version, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", version):
                            self.headers["MCP-Protocol-Version"] = version
                    if "method" in answer:
                        write_rpc(answer)
                    elif "id" in message and answer.get("id") == message["id"]:
                        write_rpc(answer)
                        return
                if "id" in message and "method" in message:
                    write_rpc(rpc_error(message, "The MCP response ended without a reply."))
                return
        if stale:
            if getattr(getattr(CURRENT, "call", None), "cancelled", False):
                raise Cancelled("The runtime cancelled the call.")
            self.reopen(generation)
            return self.call(message, again=False)
        if retry:                   # with the new token; with no helper, or none came, the 401 was the reply
            return self.call(message, again=False)
        self.start_legacy()
        self.call(message)


FETCH_TOOL = {"name": "WebFetch", "description": "Read text from a permitted HTTP or HTTPS page.",
              "inputSchema": {"type": "object", "properties": {"url": {"type": "string"},
                              "offset": {"type": "integer", "minimum": 0, "default": 0},
                              "max_chars": {"type": "integer", "minimum": 1, "maximum": PAGE_CHARS, "default": PAGE_CHARS}},
                              "required": ["url"], "additionalProperties": False}}


def web_call(proxy, msg):
    method = msg.get("method")
    if "id" not in msg:
        return
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "fleet_web", "version": "1"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [FETCH_TOOL]}
    elif method == "tools/call" and msg["params"].get("name") == FETCH_TOOL["name"]:
        try:
            args = msg["params"]["arguments"]
            start, limit = args.get("offset", 0), args.get("max_chars", PAGE_CHARS)
            if type(start) is not int or start < 0 or type(limit) is not int or not 1 <= limit <= PAGE_CHARS:
                write_rpc(rpc_error(msg, "Invalid offset or max_chars."))
                return
            status, _, text = proxy.fetch(args["url"])
            total = len(text)
            end = min(start + limit, total)
            text = text[start:end]
            if end < total:
                text += f"\n[Showing chars {start}..{end} of {total}; call again with offset={end} to read more]"
        except PermissionError:
            status, text = 403, "The page is outside the permitted hosts or addresses."
        except Exception as error:
            status, text = 502, failure_message(error)
        result = {"content": [{"type": "text", "text": f"HTTP {status}\n{text}"}], "isError": status >= 400}
    else:
        write_rpc(rpc_error(msg, "Unsupported MCP method or tool."))
        return
    write_rpc({"jsonrpc": "2.0", "id": msg["id"], "result": result})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    web = modes.add_parser("web-mcp")
    hosts = web.add_mutually_exclusive_group()
    hosts.add_argument("--allow-hosts", help="comma-separated ASCII host list")
    hosts.add_argument("--public-web", action="store_true", help="all public web hosts")
    modes.add_parser("mcp-stdio").add_argument("command", nargs=argparse.REMAINDER)
    remote = modes.add_parser("mcp-http")
    remote.add_argument("--url-env", required=True)
    remote.add_argument("--bearer-env")
    remote.add_argument("--public-only", action="store_true", help="only public addresses of a remote host")
    parser.add_argument("--bearer-file", help="a file whose JSON token the helper renews; before the mode")
    parser.add_argument("--renew-socket", help="the helper's socket, which takes an ask for a new token after a 401")
    parser.add_argument("--renew-for", nargs=3, metavar=("TASK", "GENERATION", "ATTEMPT"),
                        help="the task session whose token file it asks for, with --renew-socket")
    args = parser.parse_args()
    if args.mode == "mcp-stdio":
        if args.command[:1] == ["--"]:
            args.command = args.command[1:]
        if not args.command:
            parser.error("a stdio server command is required")
    blocking = os.get_blocking(1)
    os.set_blocking(1, False)
    RUNTIME_CLOSING.clear()
    try:
        return serve(args)
    finally:
        RUNTIME_CLOSING.set()
        OUTPUT.drain()
        os.set_blocking(1, blocking)


def serve(args):
    if args.mode == "mcp-stdio":
        return mcp_stdio(args.command, dict(os.environ))
    if args.mode == "mcp-http":
        renew = getattr(args, "renew_socket", None), getattr(args, "renew_for", None)
        session = RemoteMCP(os.environ[args.url_env], args.bearer_env, args.public_only,
                            getattr(args, "bearer_file", None), renew if all(renew) else None)
        consume, close = session.call, session.close
        # Replies to server requests and cancellations must pass even if
        # every call waits for them, including initialize.
        quick = lambda method: method in (None, "notifications/cancelled")
    else:
        proxy = ToolWebProxy(None if args.public_web else args.allow_hosts.split(",") if args.allow_hosts else [])
        consume, close = lambda msg: web_call(proxy, msg), proxy.close
        quick = lambda method: method != "tools/call"
    active, lock = {}, threading.Lock()     # (type, id) of each running call

    def deliver(message, call=None, after=None):
        CURRENT.call = call
        try:
            if after is not None:
                after.result()
            if call is None or not call.cancelled:
                consume(message)
        except Exception as error:
            if "id" in message and "method" in message:
                write_rpc(rpc_error(message, failure_message(error)))
            else:
                write_diagnostic(failure_message(error))
        finally:
            CURRENT.call = None
            if call is not None:
                with lock:
                    if active.get(call.key) is call:
                        del active[call.key]

    def cancel(message):
        params = message.get("params")
        ident = params.get("requestId") if isinstance(params, dict) else None
        with lock:
            call = active.get((type(ident), ident)) if type(ident) in (int, str) else None
        if call is not None:
            call.cancel()

    # A slow page or server call never holds the stdin reader. Its EOF
    # interrupts every network wait. A server can ask the client a question
    # on the open POST stream, so responses and cancellations have a line of their own.
    controls, jobs = Line(), {}
    handshake = None
    try:
        for line in lines(sys.stdin.buffer):
            if isinstance(line, OversizedFrame):
                write_rpc(line.error(), wait=False)
                continue
            try:
                message = json.loads(line.decode("utf-8"))
                if not isinstance(message, dict):
                    raise ValueError()
            except (ValueError, AttributeError, RecursionError):
                write_rpc(rpc_error(None, "Invalid MCP message."), wait=False)
                continue
            method = message.get("method")
            asks = "id" in message and method is not None
            if asks and not (type(message["id"]) in (int, str) and plain_id(message["id"])):
                write_rpc(rpc_error(message, "The MCP request id is not supported."), wait=False)
                continue
            if method == "notifications/cancelled":
                cancel(message)
            kind = "control" if quick(method) else "call" if asks else "note"
            for job in [job for job in jobs if job.done()]:
                del jobs[job]
            if sum(k == kind and not (call and call.cancelled) for k, call in jobs.values()) >= WORKERS:
                if asks:
                    write_rpc(rpc_error(message, "Too many pending calls."), wait=False)
                else:
                    write_diagnostic("Too many pending MCP messages.")
                continue
            call = None
            if kind == "call":
                call = Call((type(message["id"]), message["id"]))
                with lock:
                    active.setdefault(call.key, call)   # The first request owns its id.
            if kind == "control":
                future = controls.submit(deliver, message)
            else:
                future = spawn(deliver, message, call, handshake)
                if method in ("initialize", "notifications/initialized"):
                    handshake = future
            jobs[future] = (kind, call)
    finally:
        # A client can send a batch and close stdin before the last reply.
        # Give ready replies a short grace, then interrupt every network wait.
        concurrent.futures.wait(list(jobs), timeout=1)
        RUNTIME_CLOSING.set()
        close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError):
        sys.exit("The tool proxy could not complete the request.")
