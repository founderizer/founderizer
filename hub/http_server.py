# hub/http_server.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds Handler: its
# plumbing, its checks and its dispatch; rpc and the serving; main().

import argparse, cloud_hub, contextlib, copy, diagnostics, faulthandler, fcntl, functools, hashlib, io, json, os, re
import secrets, signal, socket, sqlite3
import sys, threading, time, urllib.error, urllib.parse, urllib.request, uuid


def owner_pack_route(parts):
    """The nine GET routes that accept mcp_pack=2 (Owner MCP Release B)."""
    return (parts in (["ui", "briefing"], ["ui", "tasks"], ["ui", "knowledge", "list"], ["ui", "resources"],
                      ["ui", "machines"], ["ui", "servers"], ["ui", "history"]) or
            len(parts) == 4 and (parts[:3] == ["ui", "mobile", "chat"] or
                                 parts[:2] == ["ui", "tasks"] and parts[3] == "events"))


class Handler(UiRoutes, UiTeamRoutes, HelperRoutes, BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "FleetPilotHub/0.1"
    timeout = 20            # seconds of silence in one read or write, a head's too, and before each request

    # A connection's values before setup sets them, for a stand-in setup of a test that does not call this one
    # (test_answer_write): not in CONNECTIONS.
    in_call, conn_state, late = False, "idle", False
    # Since when its client sent nothing (HubServer.conn_admitted): the connection's start, the end of its last answer,
    # or the last byte that came (heard); whether a byte of its next request came, until that request ends (asking);
    # and the place of a request that waits for news (waits_long), which handle_one_request gives back.
    quiet_since, asking, long_held = 0.0, False, None
    long_counted = False    # this request is a long wait for news, counted in LONG_WAITS_OPEN (switch_gap)
    came = (0.0, 0.0)       # when the request that this handler serves now came (setup, parse_request): see arrival
    stream_ended = False        # a newer stream of the same key ends this one (Handler.ui_stream, STREAMS_PER_KEY)
    # The owner device that ui_allowed took this request for, or None for the owner's computer: set at each call of it,
    # because one handler serves every request of a keep-alive connection, and a device until a call sets it.
    ui_device = ""

    def log_message(self, fmt, *args):
        pass

    def setup(self):
        """Each connection is in CONNECTIONS until it ends, with its state: `fresh` from the accept of the hub's own
        server (HubServer.process_request counts it then) until its first request begins, so that one that came just
        before a stop is answered whether or not its thread has read its request yet; `head` while the head of a
        request comes, and `busy` while it is answered; `idle` while a kept connection waits for its next request,
        which a stop ends (quiet_connections_end). Another server counts from the first line of a request
        (parse_request). The socket's time is Handler.timeout (socketserver's setup sets it), and its reads go through
        HeardIO, which notes each byte that comes (heard).

        The first step is the time of its first request (came): in a busy hub, this thread can read the first line of
        that request after the thread of a later connection read its own."""
        self.came = now(), time.monotonic()
        self.in_call, self.late, self.asking = False, False, False
        self.conn_state = "fresh" if getattr(self.server, "counts_connections", False) else "idle"
        self.quiet_since = time.monotonic()
        try:
            super().setup()
            self.rfile = io.BufferedReader(HeardIO(self.rfile.detach(), self.heard))
        except BaseException:           # socketserver calls finish() only after a setup that ended well
            self.fresh_ends()
            raise
        with CALLS:
            CONNECTIONS.add(self)
            self.late = CLOSING.is_set()
        if self.late:   # its thread came after the stop ended the silent ones (after_serving): no request begins now
            with contextlib.suppress(OSError):
                self.connection.shutdown(socket.SHUT_RDWR)

    def fresh_ends(self):
        fresh_end(getattr(self, "request", None))      # a socket that HubServer.process_request counted, or none

    def heard(self):
        """Bytes of its client came (HeardIO): it is quiet since now, and one that waited for a request has one that
        comes, a part of its line or of its head, which ends after a silent one (HubServer.conn_admitted)."""
        self.quiet_since, self.asking = time.monotonic(), True

    def finish(self):
        try:
            super().finish()
        finally:
            with CALLS:
                CONNECTIONS.discard(self)
            self.fresh_ends()           # a connection that ended before its first request
            if self.in_call:
                self.in_call = False
                calls_end()
            diagnostics.counted_rest()      # a connection's time after its last request

    def parse_request(self):
        """A request is open from its first line on, until handle_one_request ends: a stop of the hub waits for it
        (calls_drained). The wait of a kept connection for its next request is no request. A connection that the stop
        ended (late) begins no request: Linux gives the bytes that came before its shutdown to the next read, and a
        request that ran then could write and lose its answer at the exec (the reviewer's point of 16 November 2026).
        It gets no answer, and its client sends the request again on a new connection. The same for a connection that
        HubServer.conn_admitted ended while its head came: its state goes from `head` to `busy` under CALLS, so either
        that end came first and its request does not run, or the request runs and that end never takes it. And the same
        once the drain of a stop ended (CLOSING), which the step to `busy` reads under CALLS too: a head that still came
        then (the stop's last pass ends it, quiet_connections_end) runs nothing that the exec or the exit would cut. A
        request counts from its `head` on, in the same step, so a drain never reads none while a head comes.

        `came` is when this request came. The first request of a fresh connection came with that connection (setup): a
        helper opens one for each request and sends at once. Each next one comes now, with its first line. A request can
        wait for LOCK for many seconds after that, and what its sender says in it is from before the wait: a route that
        keeps such words with their time takes this one (window_list_write).

        A route that a cloud hub does not have gets its 404 here, before its method runs (cloud_route_absent)."""
        if self.conn_state != "fresh":
            self.came = now(), time.monotonic()
        with CALLS:
            late = self.late or CLOSING.is_set()
            if not late:
                self.conn_state, self.quiet_since = "head", time.monotonic()
                if not self.in_call:
                    calls_begin()       # before the fresh count ends, so that the two never read as none
                    self.in_call = True
        if late:
            self.close_connection = True
            return False
        self.fresh_ends()
        if not super().parse_request():
            return False
        with CALLS:
            late = self.late or CLOSING.is_set()
            if not late:
                self.conn_state = "busy"
        if late:
            self.close_connection = True
            return False
        return not self.cloud_route_absent() and self.long_wait_admitted()

    def waits_long(self):
        """True for a request whose route waits for news before it answers: GET /ui/stream always (until its client or
        the hub ends it, whatever its query says), GET /ui/wait (WAIT_MAX), /events/<agent>
        and /bridge/out (50 seconds at most) with a wait above 0, or with none named, and POST /hook/permission, which
        holds an ask HOOK_POLL seconds, or hook_wait. None of them reads its socket while it waits, so Handler.timeout
        never ends one."""
        parts, query = self.route()
        if self.command == "POST":
            return len(parts) == 4 and parts[:2] == ["hook", "permission"]
        if self.command not in ("GET", "HEAD") or not (
                parts in (["ui", "wait"], ["ui", "stream"], ["bridge", "out"])
                or len(parts) == 2 and parts[0] == "events"
                or len(parts) == 4 and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]) and parts[3] == "wait"):
            return False
        if parts == ["ui", "stream"]:
            return True                 # it reads no wait: a wait=0 or a word would take no place, with no end
        try:
            return float(query.get("wait") or 1) > 0
        except ValueError:
            return False                # its route refuses it at once

    def long_wait_admitted(self):
        """True when this request takes no place of a long wait, or got one (HubServer.long_slots); else False, with
        the answer 503 (busy_refused). A helper asks such a request again after a pause (fleet.ask_permission, Helper's
        poll)."""
        slots = getattr(self.server, "long_slots", None)
        if not self.waits_long():
            return True
        if slots is not None and not slots.acquire(blocking=False):
            return self.busy_refused("a long wait got 503: as many wait as the hub lets wait")
        self.long_held, self.long_counted = slots, True
        calls_waiting(1)
        return True

    def busy_refused(self, line):
        """The 503 of a request that finds each place of its kind taken, sent at once, and the end of its connection,
        because a POST's body is not read: after the answer, as a full hub's 503 ends (refused_end), so its client
        reads it with no reset. `line` goes to the hub's output (HubServer.said_full). False."""
        self.server.said_full(line)
        self.close_connection = True
        self.json(503, BUSY_SAID, {"Retry-After": "2", "Connection": "close"})
        refused_end(self.connection)
        return False

    def handle_one_request(self):
        """One request of a connection. While the hub stops (STOPPING), the connection ends after its answer, so that
        the client's next request goes on a new connection, which the new code takes. A connection waits
        Handler.timeout seconds for its first request and for each next one, and then ends."""
        kept = False
        try:
            super().handle_one_request()
            kept = not self.close_connection
        finally:
            if self.long_held is not None:
                self.long_held.release()
                self.long_held = None
            if self.long_counted:
                self.long_counted = False
                calls_waiting(-1)
            if self.in_call:
                self.in_call = False
                calls_end()
            self.conn_state, self.quiet_since = "idle", time.monotonic()
            if STOPPING.is_set():
                self.close_connection, kept = True, False
            self.asking = kept and self.next_request_came()     # until now as the request left it: True

    def next_request_came(self):
        """True when a byte of the next request on this kept connection came already: in rfile's buffer, which can
        read the end of a request and the start of the next one in one read of the socket (its next read of the
        socket then comes only when that buffer has no whole line), or in the socket, which this reads with no wait
        (and HeardIO hears it). So such a connection ends after a silent one (HubServer.conn_admitted)."""
        peek = getattr(self.rfile, "peek", None)
        if peek is None:
            return False
        kept = self.connection.gettimeout()
        try:
            self.connection.settimeout(0)       # a read of the socket gives None now, never a wait
            return bool(peek(1))
        except (OSError, ValueError):           # the client ended it, or a route closed its socket
            return False
        finally:
            with contextlib.suppress(OSError):
                self.connection.settimeout(kept)

    def send_response(self, code, message=None):
        """And while the hub stops, each answer says so: `Connection: close`, so that no client sends a next request
        on a connection that ends (send_header of http.server then ends it after the answer)."""
        super().send_response(code, message)
        if STOPPING.is_set() and not self.close_connection:
            self.send_header("Connection", "close")

    def send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.answered = True            # this request has its answer (gone)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.head_and_body_out(body if self.command != "HEAD" else b"")

    def head_and_body_out(self, body):
        """The end of the head and the body, to the socket in ONE write. Before, end_headers() wrote the head and then
        a second write sent the body. The head left alone in a small packet, and the kernel then held the last packet
        of the body that was not full until the client had acknowledged that small packet (Nagle's rule with
        Minshall's change, tcp_nagle_check in Linux: the hub set no TCP_NODELAY then). So each answer on a kept
        connection took one round trip more: the whole body of a small answer, and the last packet of a large one. From
        the owner's Mac, at a round trip of 56 ms, the body of a 409 of 50 bytes came 0.056 s after its head
        (10 November 2026).

        The bytes are the same as before. send_response() and send_header() put the head in the buffer of http.server,
        as always, and this adds the same blank line that end_headers() adds: none for a request of HTTP/0.9, which
        gets no head. sendmsg gives the kernel the head and the body as one write, with no copy of the body. When the
        kernel takes only a part, the next call sends the rest. HubServer's TCP_NODELAY also stops the wait, and with
        this one write a small answer still leaves in one packet, not in two. A body that is a file goes after its head
        in pieces (send_file).

        Each write waits Handler.timeout seconds at most for room in the socket, and the whole answer that time and one
        second for each SEND_RATE bytes: a client that reads nothing, or reads a few bytes now and then, holds no
        thread for long. So a write never waits past that end either: its socket's time is what is left until then.
        TimeoutError then, which ends the connection (do_GET, do_POST, handle_one_request), and also when a write ended
        after that end, the last one too: its thread can go on late, after the kernel took the bytes."""
        if self.request_version != "HTTP/0.9":
            self._headers_buffer.append(b"\r\n")
        parts = [memoryview(part) for part in (b"".join(getattr(self, "_headers_buffer", ())), body) if part]
        self._headers_buffer = []
        deadline = time.monotonic() + (self.timeout or 0) + sum(part.nbytes for part in parts) / SEND_RATE
        kept = self.connection.gettimeout()
        try:
            while parts:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("the client took the answer too slowly")
                self.connection.settimeout(min(self.timeout or left, left))
                sent = self.connection.sendmsg(parts)
                while parts and sent >= parts[0].nbytes:
                    sent -= parts.pop(0).nbytes
                if parts:
                    parts[0] = parts[0][sent:]
                if time.monotonic() > deadline:
                    raise TimeoutError("the client took the answer too slowly")
        finally:
            with contextlib.suppress(OSError):
                self.connection.settimeout(kept)

    def send_file(self, code, path, size, ctype, headers=None):
        """An answer whose body is the file at `path`, of `size` bytes, which the caller read: the head, then the file
        from the disk to the socket in pieces (socket.sendfile), never whole in the hub's memory (a copy of the fleet,
        ui_backup). A client that takes nothing for COPY_IDLE seconds, or that goes, ends the answer and its connection:
        the main handler's own time (Handler.timeout) is shorter, and the caller's files stay on the disk until it
        ends."""
        self.answered = True
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.head_and_body_out(b"")
        if self.command == "HEAD":
            return
        kept = self.connection.gettimeout()
        try:
            self.connection.settimeout(COPY_IDLE)
            with open(path, "rb") as f:
                sent = 0
                while sent < size:          # in pieces, so that each one moves the copy's mark (copy_moved)
                    went = self.connection.sendfile(f, sent, min(COPY_SEND_PIECE, size - sent))
                    if not went:
                        break
                    sent += went
                    copy_moved()
                if sent != size:
                    self.close_connection = True        # a cut answer, never one that reads as whole
        except OSError:
            self.close_connection = True                # the client went, or took nothing for COPY_IDLE seconds
        finally:
            with contextlib.suppress(OSError):
                self.connection.settimeout(kept)

    def json(self, code, obj, headers=None):
        """A JSON answer. A 200 of the owner API (/ui/...) with more than GZIP_MIN bytes goes gzip-compressed to a
        client whose Accept-Encoding names gzip: `Content-Encoding: gzip`, the length of the compressed bytes, and
        `Vary: Accept-Encoding`. The apps read the whole state every 3 seconds. On the first fleet that answer was
        1.4 MB with no compression: its transfer was half of each read, and it stalled for seconds when the owner's
        Mac was busy (10 November 2026). URLSession asks for gzip and decodes it by itself, so no app changes.

        Every other answer stays as it was, byte for byte:
        - an answer to a client that does not ask. urllib and http.client send `Accept-Encoding: identity` by
          themselves, so the helpers and owner_mcp.py read what they always read;
        - a small answer, an answer that is not 200, and a HEAD, which sends no body;
        - an answer that a route writes while it holds LOCK, because the work would hold every other caller of the
          hub. In the owner API those are refusals and short receipts. The frame of a task's screen was the one
          large answer of that kind; its route sends it after the lock now (ui_desktop), so it goes compressed;
        - every route outside the owner API. The Mac's vault helper reads /helper/vault with URLSession, which asks
          for gzip, and an agent's session calls /mcp with the HTTP client of its runtime (measured on 10 November
          2026: Claude Code 2.1.312 asks for `identity`, Codex 0.163 sends no Accept-Encoding). What those read
          must not change because the apps' reads did.
        An InParts answer (the state) is written in parts (json_text), the same text, so that other threads run while
        it is made."""
        # a StateText is the text of an answer of the state with changes=1, made already (state_answer)
        body = (obj if isinstance(obj, StateText) else json_text(obj) if isinstance(obj, InParts) else json.dumps(obj))
        body = body.encode()
        if code == 200 and self.command != "HEAD" and len(body) > GZIP_MIN and self.path.startswith("/ui/") \
                and not LOCK._is_owned() and accepts_gzip(self.headers.get_all("Accept-Encoding")):
            packed = gzip_body(body)
            if len(packed) < len(body):
                body, headers = packed, dict(headers or {}, **{"Content-Encoding": "gzip", "Vary": "Accept-Encoding"})
        self.send(code, body, headers=headers)

    def bearer(self):
        """The credential in the Authorization header (owner API 1.12): None without the header; "" for a header that
        is not a bearer token, so that a malformed credential is refused and never taken as absent."""
        value = self.headers.get("Authorization")
        if value is None:
            return None
        return value[7:].strip() if value[:7].lower() == "bearer " else ""

    def refuse(self, who, code, why):
        log("hub", f"REFUSED a call for {who} from {self.client_address[0]}: {code}")      # never the credential
        self.json(403, {"error": why, "auth": code})
        return False

    def port_refused(self):
        """The refusals of the hub's own port before any other check of a request: one that came through Tailscale
        Funnel (funnel_refused), and on a cloud hub an owner or device route (cloud_tcp_refused). True when refused."""
        return self.funnel_refused() or self.cloud_tcp_refused()

    def cloud_tcp_refused(self):
        """C-M4: on a cloud hub the hub's port is the private network's, for servers, helpers and agents. Each owner
        and device route (all of /ui/, and the owner's board and records) answers 403 here, whatever the source
        address says: 127.0.0.1, the hub's private address and each address of the fleet's range are nobody. The
        owner and the owner's devices reach the hub only through its gate, with their certificate, on the cloud
        socket (CloudUnixHandler, which this never refuses). The owner's and the devices' own checks refuse on this
        port as well (cloud_owner_refused), for any route outside these paths. True when it refused."""
        if getattr(self, "cloud_socket", False) or not cloud_mode():
            return False
        parts = self.route()[0]
        if parts[:1] != ["ui"] and parts not in ([], ["board"], ["board.txt"], ["records"]):
            return False
        return self.cloud_owner_refused()

    def cloud_owner_refused(self):
        """The refusal of an owner or device check on the hub's port of a cloud hub (cloud_tcp_refused): True."""
        self.close_connection = True
        self.json(403, {"error": CLOUD_TCP_REFUSED, "auth": "cloud_tcp"}, {"Connection": "close"})
        return True

    def cloud_route_absent(self):
        """The routes that know no caller, or know one by its address alone, are none of a cloud hub's, where no
        address alone is anybody (Cloud A1a): the door's (/door/: a cloud hub has no door, and a door sends no key)
        and the practice site's (/site/, /api/price, /outbox: they write for any caller). Each answers 404 there, to
        each method, once its head came (parse_request): before any other check, read or write. Its connection ends
        with that answer (refused_end), and the hub waits for no byte of a body that the head declared: that wait held
        a thread and its place, busy, up to BODY_MOST seconds for any caller. By the route's own parts, as get() and
        post() read them, and for this refusal alone in capitals and with an encoded "/" too. True when it answered."""
        if not cloud_mode():
            return False
        names = [name for name in "/".join(self.route()[0]).lower().split("/") if name]
        if names[:1] not in (["door"], ["site"], ["outbox"]) and names[:2] != ["api", "price"]:
            return False
        self.close_connection = True
        self.json(404, {"error": "not found"}, {"Connection": "close"})
        refused_end(self.connection)
        return True

    def funnel_refused(self):
        """Guard 6(a) of the connected apps (the build specification of the MCP address, section 1): a request that
        Tailscale Funnel brought from the Internet is never a request of this port, whatever its source address says,
        because tailscaled ends a Funnel connection on this machine. It carries Tailscale-Funnel-Request (that
        tailscaled adds it is not confirmed); every route refuses it with 403, auth funnel, before any other check.
        This header refusal is the guard of the hub's own port. Guard 6(b) (capp_funnel_ok) is another one: it keeps
        the connected apps' socket closed while Funnel publishes anything but the gate. True when it refused."""
        if self.headers.get("Tailscale-Funnel-Request") is None:
            return False
        shown = self.path.split("?", 1)[0][:HOST_SHOWN]
        with REFUSED_LOCK:          # once for each path, as a refused Host is (host_allowed): the caller writes it
            first = ("funnel", shown) not in REFUSED_HOSTS and len(REFUSED_HOSTS) < HOSTS_LOGGED
            if first:
                REFUSED_HOSTS.add(("funnel", shown))
        if first:
            log("hub", f"REFUSED a request that came through Tailscale Funnel: {self.command} {shown!r}")
        self.close_connection = True
        self.json(403, {"error": "this port does not take requests from the Internet", "auth": "funnel"},
                  {"Connection": "close"})
        return True

    def host_allowed(self):
        """Before any route (devops task 1.1): the one Host header names this hub (allowed_hosts). A missing Host, a
        name without the port, or any other value gets 421 with an empty body. Each refused (source, Host) pair is
        logged once, at most HOSTS_LOGGED of them until a restart, because the value comes from the caller."""
        given = self.headers.get_all("Host") or []
        if len(given) == 1 and given[0].strip().lower() in allowed_hosts(self.server.server_address):
            return True
        src, shown = self.client_address[0], (given[0] if given else "")[:HOST_SHOWN]
        with REFUSED_LOCK:
            first = (src, shown) not in REFUSED_HOSTS and len(REFUSED_HOSTS) < HOSTS_LOGGED
            if first:
                REFUSED_HOSTS.add((src, shown))
        if first:
            log("hub", f"REFUSED a request from {src} for the Host {shown!r}: 421, not a name of this hub")
        self.send(421, b"", headers={"Connection": "close"})       # the connection ends here (a POST's body: do_POST)
        return False

    def foreign(self):
        self.json(403, {"error": "foreign origin"})
        return False

    def site_allowed(self):
        """A browser says in Sec-Fetch-Site where a request comes from: the hub's own pages (same-origin) and an address
        that a person typed (none) pass. A request without it, which is every client that is not a browser, passes."""
        sites = self.headers.get_all("Sec-Fetch-Site") or []
        if len(sites) > 1:
            return self.foreign()
        return not sites or sites[0].strip().lower() in SAME_SITE or self.foreign()

    def origin_allowed(self):
        """Every POST and DELETE, before the body is read and before any route (devops task 1.1): an Origin is this hub's
        own, http:// and a Host that it answers, and never null; then site_allowed. A request with neither header,
        which is every client that is not a browser, passes. ui_allowed keeps its own stricter rule: no Origin."""
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1:
            return self.foreign()
        if origins:
            given = origins[0].strip().lower()
            if not given.startswith("http://") or given[7:] not in allowed_hosts(self.server.server_address):
                return self.foreign()
        return self.site_allowed()

    servers_socket = False      # True on the Cloud servers' own socket alone (CloudServersHandler)

    def calls_from(self, machine, unpinned=False):
        """The one answer to "which machine calls?": True when this request comes from `machine`. On the hub's port its
        address says so, as team.json gives it; on the Cloud servers' own socket the caller's certificate does
        (CloudServersHandler). unpinned: the caller's rule lets a hub that checks no address (address_checked) take a
        name whose machine has none."""
        want = address_of_machine(machine)
        return self.client_address[0] == want if want else unpinned and not address_checked()

    def not_from(self, who, moved=False):
        """The 403 for a call as `who` that comes from another machine (calls_from). moved: a machine that `who` left
        in its newest move reads that in the answer (moved_away), and its helper then ends itself. False."""
        want, src = address_of(who), self.client_address[0]
        log("hub", f"REFUSED a call from {src} that claimed to be {who}")
        self.json(403, {"error": f"{src} isn't the computer assigned to {who}. Check the addresses in your team settings." if want else
                                 f"Founderizer can't identify the computer for {who} because its address is "
                                 "missing. Check the addresses in your team settings.",
                        **({"auth": "moved"} if moved and want and moved_away(who, self.calls_from) else {})})
        return False

    def link_here(self, link):
        """True when this caller may use the one-time `link` of an agent. On the hub's port the link itself is the
        right, from any machine; on the Cloud servers' own socket its agent's server too (CloudServersHandler)."""
        return True

    def allowed(self, who, broker=False, address_only=False):
        """True when this call comes from `who`'s own machine with what owner API 1.12 asks. An agent with a key sends
        it on every route, also while it is alone on its address, except broker: a vault route that the machine's
        broker calls, which keeps the address rule while the agent is alone. An agent without a key, alone on its
        address, keeps the address rule. On a Founderizer Cloud hub's port neither keeps it: each agent call, the
        broker's too, sends the agent's key (cloud_key_required). A credential that is sent but does not match is refused, never taken as
        absent. A name whose machine has no address at all is refused on a hub that checks addresses
        (address_checked), because then the hub cannot tell this caller from any other. Otherwise answers 403 and
        returns False.

        **The owner is that computer's address and its key, both** (owner_key_allowed; owner feature owner_key): the
        key is asked here, inside this one function, so that no route asks for the owner's address alone, whether
        it names the owner in its code or takes the name from its path (GET /events/owner did, until the review of
        14 November 2026). address_only: for the one route that registers the key, which a computer calls before
        it has one (ui_owner_key), and for no other."""
        if who == "owner" and cloud_mode() and not getattr(self, "cloud_socket", False):
            return not self.cloud_owner_refused()       # C-M4: no address is the owner of a cloud hub
        if unplaced(who):
            return self.no_server(who)
        if not self.calls_from(machine_of(who), unpinned=True):
            return self.not_from(who, moved=True)
        if who == "owner":
            return True if address_only else self.owner_key_allowed()
        self.works_for(who)             # before the next line: a name that left since its route looked it up is held
        if who not in agents():         # by the lock too, and answers 404 here as below, never passes on to its route
            self.json(404, {"error": "unknown agent"})
            return False
        token, keyed, shared = self.bearer(), agent_key(who) is not None, shared_machine(who)
        # A rename holds the lock for its whole commit, so this call may have waited in agent_key while its name left.
        # It must not read `no_key`: its helper would delete the key file that the rename's job moves.
        if who not in agents():
            self.json(404, {"error": "unknown agent"})
            return False
        if token is not None:
            if key_matches(who, token):
                ok = self.broker_allowed(who) if broker else True
                return ok and self.helper_generation_ok()
            return self.refuse(who, "key_mismatch", f"this is not {who}'s agent key") if keyed else \
                self.refuse(who, "no_key", f"{who} has no registered agent key")
        if not shared and (broker or not keyed):
            if cloud_mode() and not getattr(self, "cloud_socket", False):      # Cloud A1a: no address alone is an agent
                return self.refuse(who, "cloud_key_required", f"this is a Founderizer Cloud hub: {who} must send its "
                                   f"agent key, because no address alone names an agent here")
            ok = self.broker_allowed(who) if broker else True
            return ok and self.helper_generation_ok()
        return self.refuse(who, "key_required", f"{who} shares its machine with other agents: send its agent key"
                           if shared else f"{who} has an agent key: send it")

    def generation_ok(self, data=None, *, bridge=False):
        """Enforce db_id generation fencing whenever X-Fleet-Db, ?db=, or body db/generation is supplied (AUD-08)."""
        generation = kv_get("db_id")
        vals = [hdr.strip() for hdr in (self.headers.get_all("X-Fleet-Db") or ())]
        qdb = self.route()[1].get("db")
        if qdb is not None:
            vals.append(qdb)
        if isinstance(data, dict):
            for k in ("db",) if bridge else ("db", "generation"):
                if k in data and data[k] is not None:
                    vals.append(data[k])
        for v in vals:
            if not isinstance(v, str) or v != generation:
                self.json(409, {"db": generation, "error": "hub generation changed"})
                return False
        return True

    def broker_allowed(self, who):
        """A vault broker's call for `who` (allowed with broker=True), once its identity passed: one OS user for each
        agent. A held agent (os_user_held) gets nothing from its vault, so a sibling that holds its key opens no login
        with it; only a withdrawal passes, whose answer names the login to take out. The broker names the OS user that
        its request came from (X-Fleet-Caller-User, read from the socket): on a Linux server that must be the agent's
        own user (its recorded user, else the one its server service reports, else fleet-<name>), or the service's
        user for an agent alone on its server that runs as it; any other user holds another agent's key. Any agent can
        write the line itself (the hub cannot tell the broker's call from the agent's), so a wrong line holds only the
        agent it names (os_user_kept, why "broker"), and a call with no line is refused once that agent's broker has
        sent one (CALLER_USER), while the agent's vault is the broker. On a machine with no server entry the line is
        only read, and a Mac's vault sends none."""
        withdrawal = self.path.split("?")[0].rstrip("/").endswith(f"/helper/vault/{who}") and \
            self.form().get("kind") == "withdraw"
        if os_user_held(who) and not withdrawal:
            return self.refuse(who, "os_user_shared", f"{shown_role(who)} {os_user_hold_reason(who)}, so "
                                                      f"the hub gives its vault nothing until it runs in a user "
                                                      f"account of its own")
        said = self.headers.get("X-Fleet-Caller-User")
        key = agent_os_user(TEAM, who)
        server = (TEAM.get("servers") or {}).get(key[0]) if key else None
        if said is None:
            # The line is the broker's: a helper that reads its own file vault calls these routes without it.
            if kv_get(CALLER_USER + who) and server and server.get("kind") == "linux" and \
                    TEAM["agents"][who].get("vault") == "broker":
                return self.refuse(who, "os_user", f"the vault broker of {key[0]} names the user account of each call "
                                                   f"for {shown_role(who)}, and this call names none")
            return True
        if not server or server.get("kind") != "linux":
            return True
        if not kv_get(CALLER_USER + who):
            kv_set(CALLER_USER + who, "1")
        status = row_data("server_status", "server", key[0])
        reported = ((status.get("agents") or {}).get(who) or {}).get("user") \
            if isinstance(status.get("agents"), dict) else None
        own = (TEAM["agents"][who].get("user") or reported or key[1])
        alone = server_agents(key[0]) == [who]
        if said == own or (said == server.get("user") and alone):
            return True
        with transaction():
            kept = os_user_kept()
            if not any(g["agents"] == [who] and g.get("why") == "broker" for g in kept):
                os_user_keep(kept + [{"machine": key[0], "agents": [who], "why": "broker"}])
        os_user_refresh()
        log("hub", f"REFUSED a vault call for {who} that came from the user {said}, not its own; {who} is held")
        return self.refuse(who, "os_user", f"this call for {shown_role(who)} came from another user account than its "
                                           f"own, so its vault gives nothing")

    def works_for(self, agent):
        """From here on this request works for one agent of the fleet: its own helper or one of its sessions calls.
        If the owner deletes or renames that agent while the request runs, the request takes the hub's lock no more
        (TeamLock), so it writes nothing for a name that is gone, and it ends with 404 (gone). Only inside a request
        (do_GET, do_POST), which ends it: a thread serves the next request of its connection too."""
        if getattr(self, "serving", False):
            CALL.agent = agent

    def gone(self):
        """True, with the answer 404 sent, when the agent that this request works for left the fleet while it ran:
        whatever stopped the request then, the lock's refusal or a read of the team that found no such name, is no
        error of the hub's. It is the answer that every call of a name that no agent has gets."""
        agent, CALL.agent = getattr(CALL, "agent", None), None
        if agent is None or agent in agents():
            return False
        if getattr(self, "answered", False):
            self.close_connection = True    # its answer went out before the agent left: no second one follows it
        else:
            self.json(404, {"error": "unknown agent"})
        return True

    def session_allowed(self, agent, context):
        """An MCP call (owner API 1.12): from the agent's machine, with a session credential whose binding matches this
        route. A call without a credential is refused (owner API 1.336), also while the agent is alone on its address
        and has no key yet: the address alone names no session, so any user of that machine could act as its owner
        chat, a conversation, one of its tasks or its standing session (the access review of 10 November 2026; the
        security read of 22 November 2026, claim 2). The one exception is a hub that pins no address at all and an
        agent with no key: such a hub takes every name as it is given on every route (address_checked), so the refusal
        would hold nothing there. Only the throwaway hubs of selftest.py and some fixtures are in that state, never a
        fleet (validate_team gives each machine an address). A new agent's first session gets its credential this
        way: its helper registers its key by the address alone (helper_key), asks for the credential with that key
        (helper_session), and only then starts the session (Helper.enroll before Helper.manage). A window that started
        without a credential is refused, and its helper closes the standing session and the owner chat among them when
        it has the key, so that each starts again with one (Helper.close_keyless). A credential that is sent but does
        not match is refused, never taken as absent. An agent whose machine has no address is refused on a hub that
        checks addresses (address_checked)."""
        if unplaced(agent):
            return self.no_server(agent)
        if not self.calls_from(machine_of(agent), unpinned=True):
            return self.not_from(agent)
        token, self.credential = self.bearer(), None
        if token is None:
            if not address_checked() and agent_key(agent) is None and not self.servers_socket:
                return True             # a hub that tells nobody apart by address (selftest.py), never a fleet
            shared = shared_machine(agent)
            return self.refuse(agent, "credential_required",
                               f"{agent} shares its machine with other agents: this session needs its credential and "
                               f"must start again" if shared else
                               f"{agent} has an agent key: this session needs its credential and must start again"
                               if agent_key(agent) is not None else keyless_words(agent))
        row = q1("SELECT * FROM session_credentials WHERE sha256=?", (hashlib.sha256(token.encode()).hexdigest(),)) \
            if token else None
        # a credential from before a rollback, of a wake of the newer release or of work that came from one, is as an
        # invalid one, also while the start could not cancel its task (space_wakes_cancel)
        if row and row["revoked"] is None and row["agent"] == agent and binding_matches(row, context) and not (
                row["kind"] == "task" and space_wake_held(q1("SELECT * FROM tasks WHERE id=?", (row["task"],)))):
            self.credential = row["sha256"]     # the session that calls (chat_listed)
            if os_user_held(agent):         # one OS user for each agent: a sibling could hold this credential
                return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                            f"so the hub gives it no credential until it runs in a "
                                                            f"user account of its own")
            return True
        return self.refuse(agent, "credential_invalid", "this session's credential is not valid for this route; the "
                                                        "session must start again")

    def no_server(self, agent):
        """403 for every call as an agent that has no server yet (owner feature manager_server). Its entry names the
        hub's own machine until the owner gives it one, and no process of that machine may answer as an agent: the
        central vault holds every key there. False, as the gates that ask it return."""
        log("hub", f"REFUSED a call from {self.client_address[0]} as {agent}, which has no server yet")
        self.json(403, {"error": f"{shown_role(agent)} has no server yet. Give it one in its setup in the app."})
        return False

    cloud_socket = False

    def request_device(self):
        """Return the enrolled companion device name for this request (None for the owner's computer).

        On the cloud Unix socket, uses the device authenticated by the mTLS certificate (`self.ui_device`) rather
        than `client_address[0]` so every device-aware route (push, recovery, need talk/later, draws, hand) gets
        the exact same identity isolation as on TCP.
        """
        if getattr(self, "cloud_socket", False):
            return getattr(self, "ui_device", None)
        return owner_device_at(self.client_address[0])

    def source_bucket(self):
        """Per-caller rate/refusal bucket key: cert digest prefix on the cloud socket, else caller IP."""
        if getattr(self, "cloud_socket", False):
            cert = getattr(self, "_cloud_cert", None)
            if cert is not None:
                return f"cloud:{cert['tbs_sha256'][:16]}"
        return self.client_address[0]

    def _cloud_cert_lookup(self):
        """Cloud Unix socket only: verify X-Cloud-* headers against active SQLite `cloud_device_certs` and team.json."""
        cached = getattr(self, "_cloud_cert", None)
        if cached is not None:
            return cached
        try:
            hdrs = cloud_hub.parse_cloud_headers(self.headers)
        except ValueError as e:
            self.json(403, {"error": str(e), "auth": "cloud_cert_invalid"})
            return None
        row = q1(
            "SELECT tbs_sha256, device, role, cn, not_after, revoked_at FROM cloud_device_certs WHERE tbs_sha256=?",
            (hdrs["tbs_sha256"],),
        )
        if row is None or row["cn"] != hdrs["cn"]:
            self.json(403, {"error": "unknown cloud device certificate", "auth": "cloud_cert_unknown"})
            return None
        if row["revoked_at"] is not None:
            self.json(403, {"error": "this cloud device certificate has been revoked", "auth": "cloud_cert_revoked"})
            return None
        if float(row["not_after"]) <= now():
            self.json(403, {"error": "this cloud device certificate has expired", "auth": "cloud_cert_expired"})
            return None
        if row["role"] not in ("owner", "device"):
            self.json(403, {"error": "invalid cloud certificate role", "auth": "cloud_cert_invalid"})
            return None
        # M1: a companion device that left team.json (git edit, reload, restore, devices_off_machines) loses cloud access immediately.
        if row["role"] == "device" and row["device"] not in owner_devices():
            self.json(403, {"error": "this device is no longer in this fleet", "auth": "cloud_cert_removed"})
            return None
        cert = dict(row, source=hdrs["source"])
        self._cloud_cert = cert
        self.ui_device = cert["device"] if cert["role"] == "device" else None
        return cert

    def cloud_owner_allowed(self):
        """Cloud Unix socket owner-only gate: requires active role='owner' cert AND valid owner bearer key."""
        if self.headers.get_all("Origin") or self.headers.get_all("Sec-Fetch-Site"):
            self.json(403, {"error": "browser requests are not accepted"})
            return False
        cert = self._cloud_cert_lookup()
        if cert is None:
            return False
        if cert["role"] != "owner":
            return self.contact(cert["device"], "device_not_allowed", "this route is on the owner's Mac, not on a device")
        if owner_key() is None:
            return self.refuse("owner", "owner_key_required",
                               "cloud access requires an enrolled owner key alongside the device certificate")
        self.ui_device = None
        return self.owner_key_allowed()

    def ui_allowed(self):
        if getattr(self, "cloud_socket", False):
            if self.headers.get_all("Origin") or self.headers.get_all("Sec-Fetch-Site"):
                self.json(403, {"error": "Open Founderizer to do this. This action isn’t available in a web browser."})
                return False
            cert = self._cloud_cert_lookup()
            if cert is None:
                return False
            if cert["role"] == "device":
                self.ui_device = cert["device"]
                return self.device_allowed(cert["device"])
            if owner_key() is None:
                return self.refuse("owner", "owner_key_required",
                                   "cloud access requires an enrolled owner key alongside the device certificate")
            self.ui_device = None
            if not self.owner_key_allowed():
                return False
            if self.headers.get(PRESENCE_HEADER) == "1":       # only role=='owner' cert + valid owner bearer key
                owner_seen_present("cloud:" + cert["tbs_sha256"][:16])
            if control_sign_socket():
                mac_ua = QR_OLD_APP.match(self.headers.get("User-Agent", ""))
                if mac_ua:
                    record_mac_build_taken(int(mac_ua.group(1)))
            return True
        if cloud_mode():                # C-M4: neither the owner nor a device on a cloud hub's port
            return not self.cloud_owner_refused()
        # The native app uses the existing owner machine identity. Fail closed if unset.
        if not address_of("owner"):
            self.json(503, {"error": "The owner’s connection address hasn’t been set up yet."})
            return False
        if self.headers.get_all("Origin"):
            self.json(403, {"error": "Open Founderizer to do this. This action isn’t available in a web browser."})
            return False
        device = owner_device_at(self.client_address[0])         # the owner's phone (MOBILE-APP.md)
        self.ui_device = device     # the one lookup that decides it, for a route that answers a device less
        if device is not None:
            return self.device_allowed(device)
        if not self.owner_allowed():
            return False
        if self.headers.get(PRESENCE_HEADER) == "1":       # only here: the owner's Mac, after its check
            owner_seen_present(self.client_address[0])
        if control_sign_socket():
            mac_ua = QR_OLD_APP.match(self.headers.get("User-Agent", ""))
            if mac_ua:
                record_mac_build_taken(int(mac_ua.group(1)))
        return True

    def draws_app(self):
        """The app of this request as app_draws names it, after ui_allowed said yes: DRAWS_COMPUTER for the owner's
        computer, device/<name> for the enrolled device that ui_allowed found (ui_device). What a read gives of agent
        artifacts follows that app's own word (pages_for)."""
        return DRAWS_COMPUTER if self.ui_device is None else device_app(self.ui_device)

    def draws_heard(self):
        """On GET /ui/state and GET /ui/mobile, after ui_allowed said yes: what this read says of what its app draws
        (draws_heard, owner API 1.285). The app is the one of the address that ui_allowed checked, and the key is the
        one that the read came with, which ui_allowed checked too. Both routes count for both kinds of app: the Mac
        app reads GET /ui/state, a phone GET /ui/mobile, and the PC app GET /ui/mobile alone, also as the owner's
        computer. A read of the owner tools on a device says nothing of its app, whose key they share: by its
        session or label (request_hand), or, as their reads send neither, by its User-Agent (OWNER_TOOL_AGENTS)."""
        device = self.request_device()
        label, session = ((self.headers.get(h) or "").strip() for h in ("X-Fleet-Client", "X-Fleet-Session"))
        if device is not None and (request_hand(label, device, session=session) == "tool" or not label
                                   and self.headers.get("User-Agent", "").startswith(OWNER_TOOL_AGENTS)):
            return
        token = self.bearer()
        draws_heard(DRAWS_COMPUTER if device is None else device_app(device),
                    hashlib.sha256(token.encode()).hexdigest() if token else "", self.headers.get(DRAWS_HEADER),
                    front=device is None and self.headers.get(PRESENCE_HEADER) == "1")

    def owner_allowed(self):
        """The owner's own computer: its address and its key, both (allowed). The name that the owner's routes outside
        ui_allowed ask by: the board, the records, the leak check and the older writes beside them."""
        if getattr(self, "cloud_socket", False):
            return self.cloud_owner_allowed()
        return self.allowed("owner")

    def owner_key_allowed(self):
        """The key half of the owner's rule (owner feature owner_key), after allowed() checked the address: the key
        that the owner's computer registered. A VM or a container on that computer has the address and not the key.
        A key that is sent and does not match is refused, never taken as absent. A hub whose owner's computer
        registered no key yet (a fleet from before the key) keeps the address rule and refuses a bearer token, as
        every hub did before, so a client reads from `key_not_expected` that it must send none. Answers 403 and
        returns False otherwise."""
        held, token = owner_key(), self.bearer()
        if held is None:
            if token is not None:
                return self.refuse_counted("owner", "key_not_expected",
                                           "the owner's Mac is known by its address; send no bearer token")
            return True
        if token is None:
            return self.refuse_counted(
                "owner", "owner_key_required",
                "this call came from the owner's computer without that computer's key. A program that started before "
                "the key was made must start again. A program in a VM or a container on that computer is not the "
                "owner. A computer that lost its key gets a new one with " + owner_key_again())
        if not owner_key_matches(token):
            return self.refuse_counted(
                "owner", "owner_key_mismatch",
                "this is not the key of the owner's computer. " + (
                    "A computer that lost its key gets a new one with " + owner_key_again() if cloud_mode() else
                    "Open Founderizer on that computer: it registers its key again by itself. Or make a second claim "
                    "on the hub's server: sh hub.sh --reclaim"))
        return True

    def refuse_counted(self, who, code, why):
        """refuse(), for a refusal that a caller can bring about as often as it likes with the owner's address alone:
        no key, a wrong key, a key for a hub that expects none, a wrong one-time value. A program from before the key
        that is left open asks every few seconds, and so does a guest that tries. The log gets a row for the first
        such call of an address, then for each tenth up to the hundredth, then for each hundredth, with the count:
        never one for each call, and never a long silence."""
        bucket = self.source_bucket()
        with REFUSED_LOCK:
            count = OWNER_REFUSALS[(code, bucket)] = OWNER_REFUSALS.get((code, bucket), 0) + 1
        if count == 1:
            return self.refuse(who, code, why)
        if count % 100 == 0 or (count < 100 and count % 10 == 0):
            log("hub", f"REFUSED {count} calls for {who} from {bucket} since this hub started: {code}")
        self.json(403, {"error": why, "auth": code})
        return False

    def device_allowed(self, device):
        """An enrolled owner device (MOBILE-APP.md): its own address and its own key, both. A key that is sent and
        does not match is refused, never taken as absent, and a device whose key the owner removed is refused.
        Every request records the contact, also a refused one: otherwise a phone that reaches the hub and a phone
        that never arrives look the same on the devices page."""
        if cloud_mode() and not getattr(self, "cloud_socket", False):
            return not self.cloud_owner_refused()       # C-M4: a device of a cloud hub is its certificate
        token = self.bearer()
        if not owner_device_key(device):
            return self.contact(device, "device_not_enrolled", f"{device} has no key: enroll it from the owner's Mac")
        if token is None:
            return self.contact(device, "device_key_required", f"{device} must send its device key")
        if not device_key_matches(device, token):
            return self.contact(device, "device_key_mismatch", f"this is not {device}'s device key")
        if not device_may(self.path, self.command):
            return self.contact(device, "device_not_allowed", "this route is on the owner's Mac, not on a device")
        with area("quiet"):
            q("UPDATE owner_devices SET last_seen=? WHERE device=?", (now(), device))
        device_contact(device, None)
        return True

    def contact(self, device, code, why):
        """A refused request of a device: record that it arrived, then refuse it with its own words."""
        device_contact(device, code)
        return self.refuse(device, code, why)

    @staticmethod
    def mcp_writable():
        """(the saved MCP file, True when what it held went with its key), or the Refusal when a Connect could not keep
        its connection there: a write would lose the other servers of a file that the hub cannot read."""
        saved, bad = mcp_saved()
        lost = mcp_lost(bad)
        if bad and not lost:
            raise Refusal(409, bad)
        unready = google_key_ready()
        if unready:
            raise google_file_refusal(unready)
        return saved, lost

    @staticmethod
    def mcp_connects(name, url=None):
        """The server of team.json that a Connect signs in to. A Refusal when the owner changed it since: its sign-in,
        or its address (`url`, the one that the Connect started with: its code is for that server)."""
        entry = (TEAM.get("mcp") or {}).get(name)
        if not isinstance(entry, dict) or entry.get("auth") != "oauth":
            raise Refusal(409, f"the MCP server {name} is not an oauth server any more")
        if url is not None and entry.get("url") != url:
            raise Refusal(409, f"the address of the MCP server {name} changed after this Connect started. "
                               f"Start Connect again.")
        return entry

    def request_session(self):
        """X-Fleet-Session of an owner request: the AI session that sends it, as its program names it (the owner tools
        send claude-code/<session id>), which the hub keeps with the request (request_hand). None when the request names
        none; False after a 400 for a value that is no such name."""
        raw = (self.headers.get("X-Fleet-Session") or "").strip()
        if not raw:
            return None
        if not OWNER_SESSION.fullmatch(raw):
            self.json(400, {"error": "X-Fleet-Session is 1 to 128 letters, digits and . _ : / -"})
            return False
        return raw

    def _bridge_json_parsed(self):
        """Parse and cache JSON body once per bridge request so multi-MB payloads are not double-parsed."""
        cached = getattr(self, "_bridge_json", self._UNSET)
        if cached is not self._UNSET:
            return cached
        try:
            data = json.loads(self.body() or b"{}")
        except ValueError:
            data = None
        self._bridge_json = data
        return data

    @staticmethod
    def only(data, fields):
        extra = sorted(set(data) - {"request_id", "db", *fields})
        if extra:
            raise ValueError(f"unknown field {extra[0]}")

    def body(self):
        return self._raw

    def body_parts(self, n, most):
        """The parts of the `n` bytes of this request's body as they come, until its client ends it: each read waits
        BODY_IDLE seconds at most, and all of them `most` seconds, else TimeoutError. The caller puts the socket's time
        back."""
        ends = time.monotonic() + most
        while n:
            wait = min(BODY_IDLE, ends - time.monotonic())
            if wait <= 0:
                raise TimeoutError("the body did not come whole in its time")
            self.connection.settimeout(wait)
            part = self.rfile.read1(min(n, 65536))     # what came, and never a wait for more
            if not part:
                return
            n -= len(part)
            yield part

    def body_within(self, n, most):
        """The `n` bytes of this request's body, or fewer when its client ended it (body_parts). Its parts go into one
        buffer as they come, which becomes the body with no copy: a file's 50 MiB are never in memory twice, as a join
        of the parts held them at its end."""
        kept = io.BytesIO()
        for part in self.body_parts(n, most):
            kept.write(part)
        return kept.getvalue()

    def refused_body_drop(self, n):
        """After an answer that refused this POST before its body (do_POST): its `n` bytes, read and dropped in an
        ordinary body's time, so that its client reads that answer and no reset, which a close with bytes unread sends
        (RFC 9112, 9.6), and a kept connection goes on to its next request. One whose body does not come whole in that
        time ends."""
        kept, got = self.connection.gettimeout(), 0
        try:
            for part in self.body_parts(n, BODY_MOST):
                got += len(part)
        except TimeoutError:
            pass
        finally:
            with contextlib.suppress(OSError):
                self.connection.settimeout(kept)
        if got != n:
            self.close_connection = True

    def file_route(self):
        """True for a POST whose body is a file's bytes, by the route's own parts, as post() reads them: an
        attachment of the owner's, a file of a chat app's message, one of an agent's Google or attach_file line, and
        the files of a task's outputs. Such a body is larger than a call's, so it comes at a rate of its own, and its
        sender's credential is checked before it (do_POST). A frame of a task's screen (1.5 MB at most) is a call's
        body, as a skill of 4 MiB is."""
        parts = self.route()[0]
        return parts in (["ui", "attachments"], ["bridge", "files"]) or \
            len(parts) == 3 and parts[:2] in (["google", "file"], ["attachment", "file"],
                                              ["helper", "outputs"], ["helper", "pages"])

    def file_sender_allowed(self):
        """Before a file's bytes come (do_POST): the check of its route that its head carries, the credential or the
        one-time line, so that a caller that the route refuses gets that refusal now, and takes no place of the
        uploads and no time of a file's body. The route checks it again after the body, and that check decides. An
        artifact's files also need artifacts open and a write_page of their agent that waits for them (R11). Else
        False, with the route's own answer sent."""
        parts = self.route()[0]
        if parts == ["ui", "attachments"]:
            return self.ui_allowed()
        if parts == ["bridge", "files"]:
            return self.bridge_allowed()
        if parts[:2] in (["helper", "outputs"], ["helper", "pages"]):
            if parts[2] not in agents():
                self.json(404, {"error": "unknown agent"})
            elif not self.allowed(parts[2]):
                return False
            elif parts[1] != "pages":
                return True
            # R11: an artifact's files (up to PAGE_BODY_MAX) come only while artifacts are open and a write_page of
            # this agent waits for them, so that no other upload takes a place of the uploads or a body's time
            elif not pages_open():
                self.json(409, {"error": PAGES_CLOSED_WORDS})
            elif not page_files_waiting(parts[2]):
                self.json(409, {"error": "no write_page of yours waits for its files now: call write_page"})
            else:
                return True
        elif parts[:2] == ["google", "file"] and not (google_upload_open(parts[2]) and
                                                      self.link_here(GOOGLE["links"].get(parts[2]))):
            self.send(404, "This link is not valid: it was used, it ended, or its task ended.\n",
                      "text/plain; charset=utf-8")
        elif parts[:2] == ["attachment", "file"] and not (chat_upload_open(parts[2]) and     # CHAT-APPS.md 20
                                                          self.link_here(CHAT_FILE_UPLOADS.get(parts[2]))):
            self.send(404, "This upload line is not valid: it was used, or it ended. Call attach_file for a new "
                           "one.\n", "text/plain; charset=utf-8")
        else:
            return True
        return False

    _UNSET = object()

    def _reset_request_cache(self):
        self._raw = None
        self._form_cache = self._UNSET
        self._bridge_json = self._UNSET

    def form(self):
        cached = getattr(self, "_form_cache", self._UNSET)
        if cached is not self._UNSET:
            return cached
        raw = self.body()
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "json" in ctype:
            try:
                data = json.loads(raw or b"{}")
                out = data if isinstance(data, dict) else {}
            except ValueError:
                out = {}
        else:
            out = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8", "replace")).items()}
        self._form_cache = out
        return out

    def route(self):
        try:
            u = urllib.parse.urlsplit(self.path)
        except ValueError:          # "http://[x/": the caller's mistake, and no fault of the hub
            return ["\x00"], {}      # a path that no route takes, so each method ends at its 404 ([] is GET's board)
        parts = [urllib.parse.unquote(x) for x in u.path.split("/") if x]
        query = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
        return parts, query

    def do_HEAD(self):
        self.do_GET()

    @diagnostics.counted_route()
    def do_DELETE(self):
        self._reset_request_cache()
        try:
            if self.body_sent():
                self.close_connection = True
                return self.json(400, {"error": "a GET, HEAD or DELETE takes no body"})
            if self.port_refused() or not self.host_allowed() or not self.origin_allowed():
                return
            parts, _ = self.route()
            if parts[:1] == ["mcp"]:
                return self.send(200, b"{}")
            self.send(405, b"{}")
        finally:
            self._reset_request_cache()

    @diagnostics.counted_route()
    def do_GET(self):
        self._reset_request_cache()
        try:
            self.serving, self.answered = True, False
            if self.body_sent():
                self.close_connection = True
                return self.json(400, {"error": "a GET, HEAD or DELETE takes no body"})
            if self.port_refused() or not self.host_allowed():
                return
            parts, query = self.route()
            if get_writes(parts) and not self.site_allowed():
                return
            if "mcp_pack" in query and parts[:1] == ["ui"] and not owner_pack_route(parts):
                if self.ui_allowed():
                    return self.json(400, {"error": "This read does not accept mcp_pack."})
                return
            self.get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            if getattr(self, "answered", False) and isinstance(e, (ConnectionError, TimeoutError)):
                self.close_connection = True    # the client stopped reading its answer: no fault of the hub's
            elif not self.gone():
                print_fault()
                self.json(500, {"error": "Founderizer error"})
        finally:
            self._reset_request_cache()
            self.serving, CALL.agent = False, None

    @diagnostics.counted_route()
    def do_POST(self):
        self._reset_request_cache()
        try:
            self.serving, self.answered = True, False
            # read the whole request first: a refusal must not leave half a request on a kept-alive connection
            if self.headers.get_all("Transfer-Encoding"):   # a body with no length: the hub reads Content-Length bytes,
                self.close_connection = True                 # and the chunks would stay as the next request
                return self.json(411, {"error": "a request body needs its Content-Length"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0:           # no length to read by: the caller's mistake, and not a fault of the hub
                self.close_connection = True
                return self.json(400, {"error": "Content-Length must be a whole number"})
            # A copy of the fleet coming back: its body goes to a file in pieces after the route's own checks, and is
            # never read here (ui_restore). By the route's own parts, as post() reads them.
            if self.route()[0] == ["ui", "restore"]:
                self._raw, self.close_connection = None, True      # until ui_restore has read the whole body
                if not self.port_refused() and self.host_allowed() and self.origin_allowed():
                    self.post()
                return
            # R15: a blob's bytes, read in pieces after the caller's checks (blobs_in), as a PUT is
            if self.route()[0][:2] in (["helper", "blobs"], ["ui", "blobs"]):
                self._raw, self.close_connection = None, True
                if not self.port_refused() and self.host_allowed() and self.origin_allowed():
                    self.blobs_in(self.route()[0])
                return
            if n > max(GOOGLE_UPLOAD_MAX, OUTPUTS_BODY_MAX, ATTACH_MAX):     # more than any route takes
                self.close_connection = True
                return self.json(413, {"error": f"a body is at most "
                                                f"{max(GOOGLE_UPLOAD_MAX, OUTPUTS_BODY_MAX, ATTACH_MAX) // MIB} MiB"})
            # by the route's own parts, as code() reads them: "/%63ode/..." is this route too
            if self.route()[0][:1] == ["code"] and not 0 <= n <= CODE_BODY_MAX:
                self.close_connection = True
                return self.send(413, "A fetch's request is at most 1 MiB.\n", "text/plain; charset=utf-8")
            if self.path.startswith("/helper/desktop/") and not 0 <= n <= 1500000:
                self.close_connection = True
                return self.json(413, {"error": "desktop frame is too large"})
            if self.path.startswith("/helper/outputs/") and not 0 <= n <= OUTPUTS_BODY_MAX:
                self.close_connection = True
                return self.json(413, {"error": f"one delivery's files are at most {OUTPUTS_TOTAL_MAX // MIB} MiB"})
            if self.path.startswith("/helper/pages/") and not 0 <= n <= PAGE_BODY_MAX:
                self.close_connection = True
                return self.json(413, {"error": f"an artifact version is at most {PAGE_TOTAL_MAX // MIB} MiB"})
            upload = self.route()[0] == ["bridge", "files"]         # CHAT-APPS.md 8.1: a file's bytes
            if self.path.startswith("/bridge/") and not upload and not 0 <= n <= MIB:
                self.close_connection = True
                return self.json(413, {"db": kv_get("db_id"), "error": "a bridge body is at most 1 MiB"})
            if upload and not 0 <= n <= ATTACH_MAX:
                self.close_connection = True
                return self.json(413, {"db": kv_get("db_id"), "error": f"a file is at most {ATTACH_MAX // MIB} MiB"})
            if self.path.startswith("/ui/attachments") and not 0 <= n <= ATTACH_MAX:
                self.close_connection = True
                return self.json(413, {"error": f"Each attachment can be up to {ATTACH_MAX // (1024 * 1024)} MiB."})
            if self.path.startswith("/google/file/") and not 0 <= n <= GOOGLE_UPLOAD_MAX:
                self.close_connection = True
                return self.send(413, "The file is larger than 50 MiB. It was not uploaded.\n", "text/plain; charset=utf-8")
            if self.path.startswith("/attachment/file/") and not 0 <= n <= CHAT_FILE_MAX:     # CHAT-APPS.md 20
                self.close_connection = True
                return self.send(413, f"Not taken: a file is at most {CHAT_FILE_MAX >> 20} MB.\n",
                                 "text/plain; charset=utf-8")
            # The checks of the head go before the body: a request that this port does not answer (Funnel, a Host of
            # another name, a browser of another site), and a file whose route refuses its sender, take no body's
            # time, and no place of the uploads. Its body is then read and dropped in an ordinary body's time, so
            # that its client reads the refusal and no reset (refused_body_drop). The route never runs.
            file = self.file_route()
            try:
                if self.port_refused() or not self.host_allowed() or not self.origin_allowed() or \
                        file and not self.file_sender_allowed():
                    return self.refused_body_drop(n)
                # A file's bytes come UPLOAD_MOST at a time (HubServer.upload_slots): one more gets 503 at once.
                # Before, a client that sent a file's body a byte now and then held its place, busy, for as long as it
                # went on, and no new connection ends a busy one (HubServer.conn_admitted): a few hundred such clients
                # took each place, and each new call got 503, /ui/health and the agents' MCP calls too.
                held = getattr(self.server, "upload_slots", None) if file and n else None
                if held is not None and not held.acquire(blocking=False):
                    return self.busy_refused("an upload got 503: as many files come as the hub lets come")
                # the body only, under a time of silence of its own, longer than Handler.timeout: a client that stops
                # mid-body ends its read, and with it the thread and the bytes that it held. A body that is no file's
                # bytes (a JSON call of an app, a helper or an MCP client) also comes whole within BODY_MOST seconds,
                # and a file's within that time and one second more for each UPLOAD_RATE bytes (a 25 MiB attachment:
                # 29 minutes).
                kept = self.connection.gettimeout()
                try:
                    self._raw = self.body_within(n, BODY_MOST + (n // UPLOAD_RATE if file else 0)) if n else b""
                except TimeoutError:        # the client sent nothing for BODY_IDLE seconds, or too little in its time
                    self._raw = None
                finally:
                    if held is not None:
                        held.release()
                    with contextlib.suppress(OSError):
                        self.connection.settimeout(kept)
            except BaseException:
                # A fault before the body was read whole (a head check's write of its log, of a device's or the
                # bridge's last contact, on a full disk or a locked database): the rest of the body is still in the
                # socket, so the connection ends after the 500, and no byte of the body is read as a next request
                # (the second reader's finding 2 of round 5, 1 December 2026).
                self.close_connection = True
                raise
            if self._raw is None or len(self._raw) != n:
                # a body that ended before its Content-Length (a phone that lost its network, a cancel, an app put
                # in the background): nothing of it is kept, so the client's Try again with the same request id goes
                # through, where a cut file was kept and its retry refused for good (command_reused_file; the reader
                # of Chat and files' iPhone fix, 26 November 2026), as the connected apps' read already does
                self.close_connection = True
                return
            self.post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            if getattr(self, "answered", False) and isinstance(e, (ConnectionError, TimeoutError)):
                self.close_connection = True    # the client stopped reading its answer: no fault of the hub's
            elif not self.gone():
                print_fault()
                self.json(500, {"error": "Founderizer error"}, {"Connection": "close"} if self.close_connection else None)
        finally:
            self._reset_request_cache()
            self.serving, CALL.agent = False, None

    @diagnostics.counted_route()
    def do_PUT(self):
        """PUT /helper/blobs/<agent>/<sha256> and PUT /ui/blobs/<sha256> (R15): one blob's bytes, read in pieces
        (blobs_in). Every other path answers 405 with no byte of its body read."""
        self._reset_request_cache()
        try:
            self.serving, self.answered = True, False
            self.close_connection = True        # until blobs_in has read the whole body
            if self.headers.get_all("Transfer-Encoding"):
                return self.json(411, {"error": "a request body needs its Content-Length"})
            parts = self.route()[0]
            if parts[:2] not in (["helper", "blobs"], ["ui", "blobs"]):
                return self.json(405, {"error": "this path takes no PUT"})
            if not self.port_refused() and self.host_allowed() and self.origin_allowed():
                self.blobs_in(parts)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            if getattr(self, "answered", False) and isinstance(e, (ConnectionError, TimeoutError)):
                self.close_connection = True
            elif not self.gone():
                print_fault()
                self.json(500, {"error": "Founderizer error"})
        finally:
            self._reset_request_cache()
            self.serving, CALL.agent = False, None

    # ---- GET
    def get(self):
        parts, query = self.route()
        if len(parts) == 4 and parts[:2] == ["helper", "blobs"]:         # R15: a blob of the hub's store
            return self.helper_blob(parts[2], parts[3])
        if len(parts) == 3 and parts[:2] == ["helper", "knowledge"]:     # R15: the owner's files of a closed start
            return self.helper_knowledge(parts[2])
        if len(parts) == 4 and parts[:2] == ["helper", "outputs"]:       # R15: a task's files (fetch-output)
            return self.helper_task_files(parts[2], parts[3])
        if len(parts) == 3 and parts[:2] == ["ui", "blobs"]:             # R15: a blob of the hub's store
            return self.ui_blob(parts[2], query)
        if len(parts) == 3 and parts[:2] == ["worker", "install"]:
            agent = parts[2]
            if agent not in agents() or not address_of(agent):
                return self.json(403, {"error": "worker is not registered"})
            if not self.allowed(agent):
                return
            active = q("SELECT id FROM tasks WHERE owner=? AND state NOT IN ('completed','failed','rejected','canceled')", (agent,))
            return self.json(200, {"active_tasks": [t["id"] for t in active]})
        if len(parts) == 4 and parts[:2] == ["ui", "tasks"] and parts[3] == "desktop" and parts[2].isdigit():
            return self.ui_desktop(parts[2], query)
        if len(parts) == 4 and parts[:2] == ["helper", "desktop"]:
            return self.helper_desktop(parts[2], parts[3], query)
        if len(parts) == 4 and parts[:2] == ["helper", "login"]:        # owner feature machine_signin
            return self.machine_login(parts[2], parts[3], post=False)
        if parts == ["ui", "stream"]:
            return self.ui_stream(query)
        if parts == ["ui", "state"]:
            return self.ui_state()
        if parts == ["ui", "tasks"]:
            return self.ui_tasks(query)
        if parts == ["ui", "tasks", "older"]:           # owner API 1.254
            return self.ui_tasks_older(query)
        if parts == ["ui", "repo-work"]:                # Local Work Bridge (api/changes/local_work_bridge.md)
            return self.ui_repo_work(query)
        if parts == ["ui", "older"]:                    # owner API 1.258
            return self.ui_older(query)
        if parts == ["ui", "wait"]:                     # owner feature live_changes
            return self.ui_wait(query)
        if parts == ["ui", "pages"]:                    # owner feature pages (dormant while not pages_open())
            return self.ui_pages_list(query)
        if len(parts) == 3 and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]):
            return self.ui_page_get(parts[2], query)
        for page_len in range(5, 5 + PAGE_DEPTH):
            if len(parts) == page_len and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]) and parts[3] == "files":
                return self.ui_page_file(parts[2], "/".join(parts[4:]), query)
        if len(parts) == 4 and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]) and parts[3] == "rows":
            return self.ui_page_rows_get(parts[2], query)
        if len(parts) == 4 and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]) and parts[3] == "wait":
            return self.ui_page_wait(parts[2], query)
        if len(parts) == 3 and parts[:2] == ["ui", "attachments"]:
            return self.ui_attachment_file(parts[2], query)
        if len(parts) == 3 and parts[:2] == ["attachment", "file"]:
            return self.attachment_file(parts[2])
        if parts == ["ui", "mobile"]:
            return self.ui_mobile(query)
        if len(parts) == 4 and parts[:3] == ["ui", "mobile", "chat"]:
            return self.ui_mobile_chat(parts[3], query)
        if len(parts) == 4 and parts[:3] == ["ui", "mobile", "task"]:
            if phone_task_paged(query):  # validate the original digits and range before conversion
                return self.ui_mobile_task(parts[3], query)
            if parts[3].isdigit():
                return self.ui_mobile_task(int(parts[3]), query)
        if parts == ["ui", "mobile", "ended"]:
            return self.ui_mobile_ended(query)
        if len(parts) == 4 and parts[:3] == ["ui", "mobile", "asks"]:  # owner feature ask_follow_ups: an ask's card
            return self.ui_ask(parts[3], query)
        if len(parts) == 4 and parts[:3] == ["ui", "mobile", "requests"]:     # phone_answer_receipts: did it arrive
            return self.ui_mobile_request(parts[3], query)
        if parts == ["ui", "owner", "devices"]:
            return self.ui_owner_devices(query)
        if parts == ["ui", "connect"]:                 # the connected apps (the MCP address build spec, section 3)
            return self.ui_connect(query)
        if len(parts) == 5 and parts[:3] == ["ui", "owner", "devices"] and parts[4] == "recovery":   # plan V12
            return self.ui_owner_device_recovery_read(parts[3], query)
        if parts == ["bridge", "config"]:
            return self.bridge_config()
        if parts == ["bridge", "out"]:
            return self.bridge_out(query)
        if len(parts) == 3 and parts[:2] == ["bridge", "files"]:     # CHAT-APPS.md 20
            return self.bridge_file(parts[2], query)
        if parts == ["ui", "chat-apps"]:
            return self.ui_chat_apps(query)
        if len(parts) == 4 and parts[:2] == ["ui", "chat-apps"] and parts[3] == "link":
            return self.ui_chat_link_state(parts[2], query)
        if parts == ["ui", "conversations"]:
            return self.ui_conversations(query)
        if len(parts) == 3 and parts[:2] == ["ui", "conversations"] and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_conversation(int(parts[2]), query)
        if parts == ["ui", "people"]:
            return self.ui_people(query)
        if parts == ["ui", "roles"]:
            return self.ui_roles(query)
        if parts == ["ui", "settings"]:
            return self.ui_settings(query)
        if parts == ["ui", "company"]:                      # feature company (Founderizer for Teams)
            return self.ui_company_view(query)
        if parts == ["ui", "company", "layout"]:            # feature company_layout (Living Company canvas)
            return self.ui_company_layout_view(query)
        if len(parts) == 3 and parts[:2] == ["google", "file"]:
            return self.google_file(parts[2])
        if parts == ["ui", "agent-messages"]:
            return self.ui_agent_messages(query)
        if parts == ["ui", "machines"]:
            return self.ui_machines(query)
        if parts == ["ui", "servers"]:
            return self.ui_servers(query)
        if parts == ["ui", "servers", "made"]:       # feature server_made (F17's SP1)
            return self.ui_servers_made_read(query)
        if len(parts) == 5 and parts[:3] == ["ui", "team", "agents"] and parts[4] == "move" and AGENT_NAME.fullmatch(parts[3]):
            return self.ui_agent_move_targets(parts[3], query)      # F1 P7 of the owner's feedback
        if len(parts) == 4 and parts[:3] == ["ui", "team", "agents"] and AGENT_NAME.fullmatch(parts[3]):
            return self.ui_team_agent_read(parts[3], query)         # SPEC-V34 3.A4.1, the page team_agent
        if parts == ["join"]:
            return self.join_script()
        if len(parts) >= 2 and parts[0] == "code":         # owner feature code_over_hub_port
            return self.code(parts, query)
        if len(parts) == 2 and parts[0] == "mac-setup":
            return self.mac_setup_page(parts[1])
        if len(parts) == 3 and parts[0] == "server" and parts[2] == "needs":
            return self.server_needs(parts[1])
        if len(parts) == 3 and parts[0] == "server" and parts[2] == "jobs":
            return self.server_jobs(parts[1])
        if parts == ["door", "sealed"]:              # DevOps plan C4: the door fetches its copies
            return self.door_route(lambda: door_sealed(self.client_address[0]))
        if parts == ["door", "release"]:             # DevOps plan 13.2: the door takes the hub's release by itself
            return self.door_route(lambda: door_release(self.client_address[0], self.headers.get("X-Fleet-Door-Runs"),
                                                        self.headers.get("X-Fleet-Door-Keys"),
                                                        self.headers.get("X-Fleet-Door-Host")))
        if parts == ["door", "peer-policy"]:
            return self.door_route(lambda: door_peer_policy(self.client_address[0]))
        if parts == ["door", "approvals"]:           # DevOps plan 5.4: the owner's signed yeses to door calls
            return self.door_route(lambda: door_approvals(self.client_address[0]))
        if parts == ["ui", "profiles"]:
            return self.ui_profiles(query)
        if parts == ["ui", "knowledge"]:
            return self.ui_knowledge(query)
        if parts == ["ui", "knowledge", "list"]:
            return self.ui_knowledge_list(query)
        if parts == ["ui", "health"]:
            return self.ui_health(query)
        if parts == ["ui", "diagnostics"]:
            return self.ui_diagnostics(query)
        if parts == ["ui", "error-reports"]:                # owner feature error_reports
            return self.ui_error_reports(query)
        if parts == ["ui", "team"]:
            return self.ui_team(query)
        if len(parts) == 3 and parts[:2] == ["ui", "chat-stops"] and parts[2]:
            return self.ui_chat_stop_outcome(parts[2], query)
        if parts == ["ui", "team", "lines"]:            # SPEC-V34 3.A4.1, the page team_lines
            return self.ui_team_lines_read(query)
        if parts == ["ui", "briefing"]:                 # SPEC-V34 3.A3.1, compact fleet_overview
            return self.ui_briefing(query)
        if len(parts) == 3 and parts[:2] == ["ui", "commands"]:     # SPEC-V34 3.A2.2, the page command
            return self.ui_command_read(parts[2], query)
        if parts == ["ui", "needs"]:
            return ui_needs_read(self, query)
        if len(parts) == 3 and parts[:2] == ["ui", "needs"]:
            return ui_needs_read(self, query, parts[2])
        if parts == ["ui", "capacity"]:
            return self.ui_capacity(query)
        if parts == ["ui", "secrets", "salts"]:
            return self.ui_secret_salts(query)
        if parts == ["ui", "secrets", "same"]:
            return self.ui_secret_same(query)
        if parts == ["ui", "vault"]:
            return self.ui_vault(query)
        if parts == ["ui", "vault", "kept"]:          # design B1 (backlog 25): the secrets that a restore kept
            return self.ui_vault_kept(query)
        if parts == ["ui", "door"]:                  # DevOps plan 13, items 1 and 3: the app keeps the door
            return self.ui_door(query)
        if parts == ["ui", "backup"]:
            return self.ui_backup(query)
        if len(parts) == 3 and parts[:2] == ["ui", "goals"] and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_goal(int(parts[2]), query)
        if parts == ["ui", "resources"]:
            return self.ui_resources(query)
        if parts == ["ui", "hosts"]:                # owner feature hosts
            return self.ui_hosts(query)
        if parts == ["ui", "homes"]:                # owner feature homes
            return self.ui_homes(query)
        if parts == ["ui", "github", "repos"]:      # owner feature repo_picker
            return self.ui_github_repos(query)
        if len(parts) == 3 and parts[:2] == ["ui", "notes"] and AGENT_NAME.match(parts[2]):
            return self.ui_notes(parts[2], query)
        if len(parts) == 3 and parts[:2] == ["ui", "memory"] and AGENT_NAME.match(parts[2]):
            return self.ui_memory(parts[2], query)
        if parts == ["ui", "skills"]:               # design v4 D7
            return self.ui_skills(query)
        if parts == ["ui", "profile-orders"]:       # F15 piece 2 (owner API 1.318)
            return self.ui_profile_orders(query)
        if parts == ["ui", "cloud", "certs"]:       # Track B · B1: Founderizer Cloud mTLS certificates
            return self.ui_cloud_certs(query)
        if parts == ["ui", "history"]:              # AUTONOMY.md P6
            return self.ui_history(query)
        if parts == ["ui", "company", "templates"]:     # owner feature company_assistant
            return self.ui_company_templates(query)
        if parts == ["ui", "costs"]:                # AUTONOMY.md P8
            return self.ui_costs(query)
        if parts == ["ui", "responsibilities"]:
            return self.ui_responsibilities(query)
        if len(parts) == 3 and parts[:2] == ["ui", "responsibilities"] and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_responsibility(parts[2], query)
        if parts == ["ui", "standing"]:            # AUTONOMY.md P3
            return self.ui_standing(query)
        if parts == ["ui", "backlog"]:             # the backlog pack, read only (api/changes/backlog.md)
            return ui_backlog(self, query)
        if parts == ["ui", "kpis"]:                # lanes/agent-kpis.md, owner API 1.275
            return self.ui_kpis(query)
        if parts == ["ui", "triggers"]:
            return self.ui_triggers(query)
        if parts == ["ui", "checks"]:
            return self.ui_checks(query)
        if parts == ["ui", "releases"]:             # owner features releases and entitlement
            return self.ui_releases(query)
        if len(parts) == 3 and parts[:2] == ["ui", "triggers"] and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_trigger(int(parts[2]), query)
        if len(parts) == 4 and parts[:2] == ["ui", "tasks"] and parts[3] in ("artifacts", "artifact"):
            return self.ui_artifacts(parts[2], query, binary=parts[3] == "artifact")
        if len(parts) == 4 and parts[:2] == ["ui", "tasks"] and parts[3] == "events":
            return self.ui_events(parts[2], query)
        if not parts or parts == ["board"]:          # the owner's machine only, his words of 2 November 2026
            if not self.owner_allowed():
                return
            return self.send(200, board_html(), "text/html; charset=utf-8")
        if parts == ["board.txt"]:
            if not self.owner_allowed():
                return
            return self.send(200, overview_text(OWNER_VIEW) + "\n", "text/plain; charset=utf-8")
        if parts == ["health"]:
            # it knows no caller: a cloud hub names no agent to an address, nor to a certificate at its gate
            return self.json(200, {"ok": True} if cloud_mode() else {"ok": True, "agents": list(agents())})
        if parts[:1] == ["mcp"]:
            return self.send(405, b"", headers={"Allow": "POST, DELETE"})
        if parts[:1] == ["events"] and len(parts) == 2:
            return self.events(parts[1], query)
        if parts == ["records"]:
            if not self.owner_allowed():
                return
            tables = ("tasks", "notes", "attempts", "questions", "prompts", "needs", "events", "hits", "outbox", "log", "calls", "cases", "evidence", "agents", "holds", "outcomes", "agent_limits")
            with LOCK:
                result = {table: [dict(r) for r in q(f"SELECT * FROM {table}")] for table in tables}
                result.update(db=kv_get("db_id"), time=now(), manager_flag=kv_get("mgr_flag"), team=TEAM)
            return self.json(200, result)
        if parts == ["site", "blue"] or parts == ["site", "orange"]:
            self.hit("/" + "/".join(parts))
            colour = parts[-1]
            return self.send(200, site_page(f"Fleet {colour} page", f"<div style='background:{colour};padding:80px'>"
                f"<h2>{colour.upper()} — independent browser task</h2></div>"), "text/html; charset=utf-8")
        if parts == ["outbox"]:
            key = query.get("key", "")
            rows = q("SELECT text, ts FROM outbox WHERE key=? ORDER BY id", (key,))
            return self.json(200, {"key": key, "count": len(rows), "items": [r["text"] for r in rows]})
        if parts[:1] == ["keys"] and len(parts) == 2:
            key = handover_key(parts[1])
            if not key:
                return self.json(404, {"error": f"no key registered for {parts[1]}"})
            return self.json(200, {"agent": parts[1], "pubkey": key})
        if parts[:1] == ["sealed"] and len(parts) == 2:
            # Who is asking, before one word of the handover is read out. These checks were in the other order:
            # the row was read first, a missing one answered 404 and another agent's handover 403, and only then
            # was the caller asked for its key. So any caller that reached the hub on the private network, with no
            # key at all, could walk the ids and tell "that one is not mine" from "that one does not exist" -- and
            # each probe wrote a REFUSED line naming the real recipient into the hub's log. This is the one route
            # that moves a credential from one agent to another, so identity comes first and the record second.
            who = query.get("agent") or "?"
            if not self.allowed(who, broker=True):
                return
            if who not in agents():
                return self.json(403, {"error": "name the agent that opens this handover"})
            if agents()[who].get("vault") == "none":
                return self.json(403, {"error": "this agent has no credential access"})
            sid = int(re.sub(r"\D", "", parts[1]) or 0)
            row = q1("SELECT * FROM sealed WHERE id=?", (sid,))
            if not row:
                return self.json(404, {"error": "no such sealed handover"})
            if who != row["recipient"]:
                log("hub", f"REFUSED {who}: sealed handover S-{sid} is for {row['recipient']}")
                return self.json(403, {"error": f"S-{sid} is not for you"})
            if row["expired"] or row["ciphertext"] is None:
                return self.json(410, {"error": f"S-{sid} has expired: a handover lasts for one task only"})
            task = int(re.sub(r"\D", "", query.get("task") or "") or 0) or None
            if not task:
                # A handover lasts for one task: the task that first opens it (RULES.md "Logins"), and that is
                # held by binding the copy to the task named here. A request that named none was answered with the
                # locked copy all the same and bound nothing, so the recipient could open the same handover from
                # every later task of that day by leaving the task out — and `expire_handovers` had no task whose
                # end would throw it away either. The task is what makes the rule a rule, so it is required.
                log("hub", f"REFUSED {who}: sealed handover S-{sid} opened without a task")
                return self.json(400, {"error": f"name the task that opens S-{sid}: a handover lasts for one task"})
            if row["bound_task"] and task != row["bound_task"]:      # `task` is required above, so never 0 here
                log("hub", f"REFUSED {who}: sealed handover S-{sid} belongs to {tref(row['bound_task'])}")
                return self.json(403, {"error": f"S-{sid} belongs to {tref(row['bound_task'])}"})
            if not row["bound_task"]:
                q("UPDATE sealed SET bound_task=? WHERE id=?", (task, sid))       # used for that task, then thrown away
            q("UPDATE sealed SET fetched=fetched+1 WHERE id=?", (sid,))
            log(row["recipient"], f"opened sealed handover S-{sid}")
            return self.json(200, {"id": sid, "ciphertext": row["ciphertext"], "label": row["label"],
                                   "job": row["job"], "source": row["login"]})
        if parts == ["leakcheck"]:
            # The owner only, as the records: the scan reads every table, and its answer names the rows that hold a
            # login. It answered each caller that reached the port, so an agent's shell could start it at will.
            if not self.owner_allowed():
                return
            return self.json(200, {"hits": leak_scan()})
        if parts == ["site", "login"]:
            return self.send(200, site_page("Pilot site: sign in", LOGIN_FORM), "text/html; charset=utf-8")
        if parts == ["site", "account"]:
            cookie = self.headers.get("Cookie") or ""
            if f"pilot={kv_get('site_session')}" in cookie and kv_get("site_session"):
                body = (f"<p>You are signed in as <b id='user'>{esc(kv_get('site_user'))}</b>.</p>"
                        f"<p>The phrase is: <b id='phrase'>{esc(kv_get('site_phrase'))}</b></p>"
                        f"<p><a href='/site/logout'>Sign out</a></p>")
                return self.send(200, site_page("Pilot site: account", body), "text/html; charset=utf-8")
            return self.send(303, b"", headers={"Location": "/site/login"})
        if parts == ["site", "logout"]:
            kv_set("site_session", None)
            kv_set("site_user", None)
            return self.send(303, b"", headers={"Location": "/site/login"})
        if parts == ["site", "mfa"]:
            # The practice page with an authenticator step: the page for the state of this browser's visit.
            with LOCK:
                page = mfa_page(mfa_state(self.headers.get("Cookie")))
            return self.send(200, page, "text/html; charset=utf-8", {"Cache-Control": "no-store"})
        if parts == ["site", "mfa", "expire"]:
            # The explicit expiry of the test session. The browser keeps its cookie, and the site refuses it from now
            # on, as a real site does with an expired session. No caller check, as /site/logout has none.
            with LOCK:
                if kv_get("site_mfa_token") and kv_get("site_mfa_state") != "expired":
                    kv_set("site_mfa_state", "expired")
                    log("site", f"the authenticator practice page ended the session of {kv_get('site_mfa_user')} "
                                f"(test expiry)")
            return self.send(303, b"", headers={"Location": "/site/mfa"})
        if parts == ["site", "key"]:
            # The practice page for save_key: one field with a key that is new each time. The hub keeps only the
            # fingerprint of the key that it showed last (practice_key), and the page is sent as it is.
            body = ("<p>Your API key: <input id='key' type='password' readonly autocomplete='off' "
                    f"value='{esc(practice_key())}'></p><p>This page shows a new key each time that it opens.</p>")
            log("site", "the practice site showed a new key")
            return self.send(200, site_page("Pilot site: key", body), "text/html; charset=utf-8", {"Cache-Control": "no-store"})
        if parts == ["site", "check"]:
            # build plan 04, S6: the practice page of a step that a person does, for a take-over: a code that the page
            # draws on a canvas, new at each visit; the hub keeps only its fingerprint
            with LOCK:
                page = check_page()
            return self.send(200, page, "text/html; charset=utf-8", {"Cache-Control": "no-store"})
        if parts == ["site", "price"]:
            self.hit("/site/price (web page)")
            body = "<p>Pilot Widget</p><p>Price today: <b id='price'>42 credits</b></p><p>Stock: <b id='stock'>17 left</b></p>"
            return self.send(200, site_page("Pilot shop", body), "text/html; charset=utf-8")
        if parts == ["api", "price"]:
            self.hit("/api/price (API)")
            return self.json(200, {"product": "Pilot Widget", "price_credits": 42, "note": "stock is not in the API"})
        self.json(404, {"error": "not found"})

    def hit(self, path):
        ua = self.headers.get("User-Agent") or "unknown"
        if "Mozilla" in ua and "Chrome/" in ua:
            kind = "Chrome"
        elif "Mozilla" in ua:
            kind = "another browser"
        else:
            kind = ua.split("/")[0][:30]
        ins("INSERT INTO hits(path,ua,ts) VALUES(?,?,?)", (path, kind, now()))

    def events(self, agent, query):
        if agent != "owner" and agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        after = int(query.get("after") or 0)
        wait = max(0, min(int(query.get("wait") or 25), 50))
        touch(agent)
        if "checks" in query and CHECK_RUNS in helper_features(agent):
            # plan C12: the check runs that the helper holds; one it acked and no longer holds, with no result, is lost
            with LOCK:
                lost_checks(agent, {int(x) for x in str(query["checks"]).split(",") if x.isdigit()}, now())
        if "jobs" in query and JOB_RUNS in helper_features(agent):
            # plan C7: the jobs that the helper holds; one it acked and no longer holds, with no report, is lost
            with LOCK:
                lost_jobs(agent, {int(x) for x in str(query["jobs"]).split(",") if x.isdigit()})
        if "alive_unknown" in query:        # plan C6: tmux did not answer, so the hub reads no list until the next one
            with area("quiet"):
                q("UPDATE agents SET alive_ts=NULL WHERE name=?", (agent,))
        if "alive" in query:
            # The window list counts only when it changes; its time is quiet (live_changes). The manager's banner
            # follows a change of its windows at once, not at the next tick. Its time is the one at which this poll
            # came: the steps above can wait for LOCK, and a window that opened meanwhile is not in the list.
            moved = window_list_write(agent, query["alive"], self.came)
            if moved and agent == manager_name():
                manager_flag_update(arrival(self.came))     # and by that time its helper is online (helper_presence)
        newest = q1("SELECT COALESCE(MAX(id),0) m FROM events")["m"]
        if after < 0:
            # The helper asks this before it starts the standing session, for the DB generation its credential and
            # its conversation record are bound to. The resume brief rides with it, so the first prompt of that
            # session says where the fleet stood instead of starting cold with see_team. An owner chat that starts
            # without its conversation asks the same question (fleet.chat_recap), and chat_recap rides with it for
            # the same reason: the chat's record is per runtime, so the first chat after a switch has none.
            # plan P9.2: the parts of the rules that a standing session reads, for a helper that starts it with them
            return self.json(200, {"events": [], "last": newest, "db": kv_get("db_id"),
                                   "resume": manager_resume_text("stable_standing" not in helper_features(agent))
                                   if role_of(agent) == "manager" else None,
                                   "chat_recap": chat_recap_text(agent)
                                   if role_of(agent) in ("worker", "lead") else None,
                                   "rules": rules_parts(agent),
                                   # P4: the standing manager session and the owner chat start from this answer
                                   **(open_heads(agent) if agent in agents() else {})})
        if query.get("delivery") == "1" and agent != "owner":
            chat_held_poll(agent, query.get("chat_held") == "1")    # its owner chat waits for a new message
            deadline, told = now() + wait, None
            # The tool list that a new owner chat of this agent gets now: its helper starts a chat that started with
            # another one again, between two turns, on the same conversation (Helper.restart_chat_for_tools). And its
            # names, which an ACP chat's hook lets go (fleet.chat_hook_tools; the validator's read of Grok's round 5,
            # SHOULD 1)
            try:
                chat_contract, chat_names = tool_contract(agent, (kv_get("db_id"), "owner-chat", "1"), names=True) \
                    if role_of(agent) in ("worker", "lead") else (None, None)
            except KeyError:
                if agent in agents():
                    raise               # an error of the hub's own
                return self.json(404, {"error": "unknown agent"})       # it left while its tool list was read
            # Read once for this call, and not at each round: its machine's word changes at a report, minutes apart, and
            # a sign-in that lands during the wait reaches the next call.
            signed_out = runtime_signed_out(agent)
            paused = False      # a renewal of its sign-in keeps its sessions still: read at each round, as it is short
            waits = {}          # task id: its refused session waits for the machine's word or its fresh start
            # (task id, attempt): whether the start of that attempt left the hub (attempt_began). Nothing takes a start
            # back, so a yes stays for this call; a no lasts one round, as another request can hand that start out
            began = {}
            # plan P0: the tasks whose window T-<id> the helper started and typed no line into yet, by its own word
            # (fleet.Helper.first_lines), which it sent after it handled every answer that the hub marked before
            # `polled_at`; the line of this poll's answer comes after that word (first_line_waits)
            first = {int(w[2:]) for w in str(query.get("first") or "").split(",")
                     if re.fullmatch(r"T-[1-9][0-9]{0,17}", w)}
            # R17: the events of the helper's last answer, sent while a worker of it handles an event's work. The
            # answer is held, as one with no event is, until an event comes that is not among them: else each poll
            # came back at once with the event in work, several times a second (fleet.Helper.pause)
            seen = {int(i) for i in str(query.get("seen") or "").split(",")[:500] if re.fullmatch(r"[1-9][0-9]{0,17}", i)}
            polled_at = now()
            checks_steering = STEERING_FEATURE in helper_features(agent)    # P4: this helper checks the map
            held_starts = set()     # the tasks whose start a round of this call held for its map
            answers = set()     # B5's way up: the answer tasks of the round's events, also the manager's

            def tasked(r):
                """True for an event whose session is a task's window: each task event of a worker or a lead, and the
                manager's of an answer task alone, whose other messages are its standing session's."""
                return worker or r["task"] in answers

            def sign_in_holds(r, t, conf):
                """True when the sign-in holds this event (needs_sign_in, renewal_waits): a session of the runtime that
                is signed out, or of a task whose session waits for its sign-in or its fresh start after it."""
                no_session = signed_out or paused
                if r["kind"] in ("task", "say") and t is not None and is_conversation_task(t):
                    # its conversation's own session reads it (event_window), on that conversation's runtime
                    return no_session and runtime_of(t["source_conversation"]) == conf.get("runtime")
                if r["kind"] in ("task", "say") and t is not None and tasked(r):
                    if no_session and own_runtime_task(conf, t["needs"]):
                        return True
                    if t["id"] not in waits:        # one read of its mark when its session was never refused
                        waits[t["id"]] = refusal_waits(t)
                    return waits[t["id"]]   # also once signed in: a line to the old session would race its fresh start
                if not no_session:
                    return False
                if r["kind"] == "chat":
                    return True         # the owner chat runs the agent's own runtime (owner_chat)
                if r["kind"] == "conversation":
                    return runtime_of(json.loads(r["extra"] or "{}").get("conversation")) == conf.get("runtime")
                return r["kind"] in ("task", "say") and (t is None or own_runtime_task(conf, t["needs"]))

            runtimes = {}       # conversation id: its runtime (conversation_runtime), read once in a round

            def runtime_of(cid):
                if not isinstance(cid, (int, str)):
                    return conversation_runtime(agent, cid)
                if cid not in runtimes:
                    runtimes[cid] = conversation_runtime(agent, cid)
                return runtimes[cid]

            # R12: a round runs again at once when a row of this agent's own changes (WaitTopics), and at most once each
            # DELIVERY_GATHER (HELD_GATHER while a hold keeps an event that only such a change lets out) when any other
            # state of the hub's does (EVERY_AGENT, which changed() moves); by the clock alone only for what only the
            # clock moves: a quiet message's wake_after, and a release's hold of the starts
            own = "agent:" + agent
            while True:
                round_at = time.monotonic()
                mine, since = TOPICS.seq(own), TOPICS.seq(own, EVERY_AGENT)     # before the round's reads
                # The owner can delete or rename this agent while its helper's call waits here, or waits for the lock
                # that the change holds: its name is unknown then, as at the start of a call. It was a KeyError and a
                # 500 with a traceback (the first fleet, 11 times in 30 days, at each agent that left). The name is
                # looked up at the start of each round, and once more after the last one: a change can land inside a
                # round's own reads, which wait for that lock.
                conf = agents().get(agent)
                if conf is None:
                    return self.json(404, {"error": "unknown agent"})
                worker = conf.get("role") in ("worker", "lead")
                rows, tasks_of, answers = delivery_rows(agent, worker)
                rows = space_wake_events_left(rows)     # after a rollback: none of a wake whose cancel failed
                runtimes.clear()
                # plan C5: a conversation's event stays until its session read the message, for a helper that
                # waits for that read (conversation_reads); an older one takes it at its ack, as before
                reads = "conversation_reads" in helper_features(agent)
                keep, waiting = [], set()      # waiting: own tasks whose new attempt's start waits in the hub
                began = {k: left for k, left in began.items() if left}
                gone = set()        # own tasks whose started window the helper's list of this poll does not have
                limited = active_limit(agent)          # the manager's own limit holds its signals too
                paused = renewal_waits(agent)
                # the hold of its screen route holds only its screen tasks' events (needs_limit)
                screen_limited = active_limit(agent, "screen")
                waits_alone = {r["task"] for r in q("SELECT task FROM agent_limits WHERE +agent=? AND ended IS NULL AND "
                                                    "route='task'", (agent,))}      # own_limit: that task's events only
                shared = os_user_held(agent)           # one OS user for each agent: no session of it starts
                held = manager_held(agent)             # owner feature runtime_switch: until its new session runs
                pending = (worker or answers) and settings_pending(agent)   # owner API 1.9: wait for the new settings
                updating = release_holds_sessions()     # owner feature releases: an update run holds every new session
                holding = release_holds_starts()    # plan P0: so does a release that waits for the running turns
                once = START_ONCE in helper_features(agent)     # plan C6: a start that it took, it never makes again
                # owner feature runtime_switch: an open chat window runs the old runtime, so a chat waits for the new one
                chat_open = "owner-chat" in (query.get("alive") or "").split(",") and not (pending and runtime_pending(agent))
                untaken = {}        # task id: the time up to which its window took neither line (line_untaken)
                due = deadline      # the first moment at which only the clock can let one of these rows out
                # A row that one of the holds below keeps goes on through the checks after it: `freed` says that the end
                # of its holds would let one out. That end writes no event of this agent, so the next round comes soon.
                freed = False
                licence_held = licence_held_signals(rows)      # their person has no licence now (below)
                for r in rows:
                    t = tasks_of.get(r["task"]) if r["task"] else None
                    extra = event_extra(r)
                    stays = False
                    if r["kind"] in DELIVERY_ID_KEYS and not delivery_due(r, extra, r["delivery_match"]):
                        continue        # its row is over, as the snapshot reads it, and again at the handoff
                    # LIMIT_SAY passes: the hub's own word about this limit is what tells the session why it is
                    # about to go quiet, and held until the reset it arrives stale and says nothing.
                    if shared and r["kind"] in OS_USER_HELD_EVENTS:
                        stays = True    # it shares its OS user with another agent: the event waits in the hub
                    if (limited or r["task"] in waits_alone or screen_limited and t and t["owner"] == agent and
                            needs_route(agent, t["needs"], held=True) == "screen") and \
                            r["kind"] in ("task", "say", "chat") and not extra.get("limit"):
                        stays = True    # held until the usage limit resets; the read receipt stays open
                    if not stays and sign_in_holds(r, t, conf):     # its answer is kept for this whole call (waits)
                        # A session of it would end each turn at "Not logged in": the event waits for the sign-in. A
                        # screen task can run another runtime (own_runtime_task), and so can a closed conversation
                        # (conversation_runtime).
                        stays = True
                    if r["kind"] == "conversation" and (limited or pending or updating):
                        stays = True    # no window now: the message waits in the hub until this agent can answer
                    if r["kind"] == "conversation" and waits_alone and \
                            (conversation_task(extra["conversation"]) or {"id": None})["id"] in waits_alone:
                        stays = True    # so does each message of a conversation whose task waits alone: told in that
                                        # hold, its window meets the limit again, and then takes no line after the hold
                    if r["id"] in licence_held:
                        stays = True    # no licence for its person: an open window would begin a turn that reads
                                        # only STOP; it waits in the hub until a licence lets them through
                    if r["kind"] == "conversation" and (r["read_at"] is not None if reads else
                                                        r["helper_ack"] is not None):
                        continue
                    if held and r["kind"] in ("say", "task"):
                        stays = True    # held until the manager's new session runs; the read receipt stays open
                    if r["kind"] == "say" and r["delivery_takeover"]:
                        continue        # build plan 04, S6: his answer waits until the sharing of the screen stopped
                                        # (takeover_held, in the snapshot: its stop is written with the answer)
                    if r["kind"] == "say" and quiet_waits(r["created"], extra, now()):
                        if isinstance(extra.get("wake_after"), (int, float)):
                            due = min(due, r["created"] + extra["wake_after"])     # it comes then, still unread
                        continue        # a quiet message comes with the agent's next read; nothing is typed for it
                    if r["kind"] in ("task", "say") and t and t["delivery_hold"]:
                        continue        # nothing is typed into a held session (active_hold)

                    if tasked(r) and r["kind"] in ("task", "say") and t and t["owner"] == agent and \
                            t["state"] not in TERMINAL and not is_conversation_task(t) and \
                            (tref(t["id"]) in (query.get("alive") or "").split(",") or
                             "alive_unknown" in query and r["kind"] == "say"):
                        if t["id"] not in untaken:
                            untaken[t["id"]] = line_untaken(t)
                        if told_from(r["created"], extra) <= untaken[t["id"]]:
                            continue    # its window took neither line of these: a new helper or the end of a release
                                        # run types them no third time (line_untaken). Only while its window stands,
                                        # or, for a message, while tmux did not say: a start whose window is gone comes,
                                        # as before
                    if pending and ((r["kind"] == "task" and not (once and r["helper_ack"])) or
                                    (r["kind"] == "chat" and not chat_open)):
                        stays = True    # a new session waits until the helper has loaded the agent's new settings,
                                        # which it does at its update. A start whose session its helper started
                                        # already passes, as it passes the wait before a release (below): held, a
                                        # Claude session stood at an empty prompt, its empty turn state counted as a
                                        # running turn, and the helper's update waited for that turn (19 November
                                        # 2026: an agent started no task for three hours, and no release landed)
                    if r["kind"] == "task" and (updating or holding and not (t and t["duty_case"]) and
                                                not (once and r["helper_ack"])):
                        stays = True    # the hub restarts at the end of an update run, which would drop this session;
                                        # a duty's case passes the wait before it (DevOps plan V1), not the run. So
                                        # does a start whose session its helper started already: it starts nothing new,
                                        # and a Claude task session, which starts idle, waits for it to get its first
                                        # line. Held, that session stood at an empty prompt for the whole wait, which
                                        # counts as its first turn (running_turns), so the release waited for it
                                        # (19 November 2026, 15 minutes)
                    if updating and tasked(r) and r["kind"] == "say" and t:
                        stays = True    # plan P0: a line would begin a turn of a session that waits between turns
                    if tasked(r) and r["kind"] == "say" and t and t["owner"] == agent and \
                            t["state"] not in TERMINAL and not is_conversation_task(t):
                        if (t["id"], t["attempt"]) not in began:    # a yes is read once in this call, a no in each round
                            began[(t["id"], t["attempt"])] = attempt_began(t)
                        if not began[(t["id"], t["attempt"])]:
                            waiting.add(t["id"])        # its new attempt's start waits in the hub (below)
                        elif "alive" in query and tref(t["id"]) not in query["alive"].split(","):
                            gone.add(t["id"])           # its helper's list has no window of it (below)
                    if r["kind"] == "chat_stop" and not chat_stop_due(agent, r["id"], extra, now()):
                        continue        # owner feature chat_stop: no late interrupt (chat_stop_due)
                    if r["kind"] == "page_files" and not page_files_due(agent, r["id"], extra, now()):
                        continue        # a write_page that waits for no file now (page_files_due)
                    if r["kind"] == "chat" and any(extra.get(k) is not None for k in CHAT_STOPPED):
                        continue        # owner feature chat_stop: a stopped message, and the hub's line about it,
                                        # which the chat's next read gives (CHAT_OPEN)
                    if r["kind"] == "chat" and (r["read_at"] is not None
                                                if any(extra.get(k) for k in CHAT_FLAGS) else r["delivery_match"]):
                        continue        # an owner chat comes until its reply; an agent's message, his answer to
                                        # a secret request of the chat (owner_message_rows), and the result of a task
                                        # that the chat opened (chat_result), until it is read
                    if r["kind"] == "task" and (not t or t["state"] in TERMINAL or extra.get("attempt",1) != t["attempt"]):
                        continue
                    if r["kind"] == "say" and tasked(r) and (not t or t["state"] in TERMINAL):
                        continue        # a worker reads only in a task session: none for this message any more
                    if r["kind"] == "say" and extra.get("steer") and t and extra.get("attempt", 1) != t["attempt"]:
                        # A steer is bound to its attempt (1.4) and read_messages never gives it to a later one. It
                        # stayed pending all the same, so the helper told the new session of it again and again, up
                        # to every 15 minutes for the life of the task, and each time a model turn read nothing.
                        continue
                    if r["kind"] == "mcp_program" and not mcp_probe_waiting(extra.get("probe")):
                        continue        # owner feature mcp_program: the owner's check gave up, so this asks nobody
                    if r["kind"] == "outputs" and not outputs_waiting(extra.get("outputs"), agent):
                        continue        # helper feature task_outputs: no send waits for these files any more
                    # owner feature central_vault: a delivery or a withdrawal that ended carries nothing
                    # (deposit_waiting and withdrawal_waiting, in DELIVERY_MATCH)
                    if r["kind"] == "place":
                        continue        # Targets left the hub (24 October 2026): a placement from before asks nobody
                    if stays:           # a line that waits for its task's start is not let out by the end of a hold
                        freed = freed or not (r["kind"] == "say" and r["task"] in waiting | gone)
                        continue
                    keep.append(r)
                # A worker's message for its own task whose new attempt's start waits in the hub goes in the answer that
                # hands that start out, or after it, never before: only that attempt's session reads it (fence), and a
                # line in the window of the attempt before would begin a turn there, with a cold cache, that reads only
                # STOP (on 19 November 2026 old sessions ran such turns while a release held the starts).
                starts = {r["task"] for r in keep if r["kind"] == "task"}
                # A message for a task whose window is gone waits in the hub as well, until the task's next start
                # (liveness: a restart, the message's own new session, or the reminder of a parked task) hands it out
                # with that start: a line reaches no session there. Handed out, it made its helper try the window that
                # was gone at every poll, and the poll came back at once each time: a parked task's session was lost
                # when its machine started again, the hub's news of 27 standing items, which wakes no parked task
                # (message_waits), came for it, and its helper wrote "inbox signal gone" every 2 s for 30 hours
                # (20 and 21 November 2026). A start counts here only in the answer that hands it out first: one that
                # its helper took already starts no window again (START_ONCE), and one that went out before and has no
                # window failed or waits for its next try (Helper.handle_events), so its messages wait with it.
                fresh = {r["task"] for r in keep if r["kind"] == "task" and r["handed"] is None and
                         not (once and r["helper_ack"])}
                rows = [r for r in keep if not (r["kind"] == "say" and (r["task"] in waiting - starts or
                                                                        r["task"] in gone - fresh))]
                # The design "Only the hub's own commits steer a machine" (P4), fail closed: a task's start whose heads
                # the hub cannot read now waits in the hub, as the other holds of this round: so the long poll waits
                # to its deadline, or to the round that can read them, and never comes back at once with nothing
                # (start_heads tries a read that failed again only after HEADS_RETRY seconds).
                # The read runs here, before LOCK (it fills STEERING_READ), for each helper; only one that checks
                # the map (STEERING_FEATURE) waits for it: an older helper ignores the two fields.
                starting = {r["task"] for r in rows if r["kind"] == "task"}
                if starting and not start_heads(agent) and checks_steering:
                    rows = [r for r in rows if not (r["task"] in starting and (
                        r["kind"] == "task" or r["kind"] == "say" and r["task"] in waiting))]
                    held_starts.update(starting)
                    freed = True        # a new commit of the configuration can let them out sooner than `due` below
                    steering_held(agent, True)
                    # no row's commit wakes this wait when git can read the heads again (R12): the next round comes
                    # when start_heads tries the read again, so the start goes out in this same poll; at the failed
                    # read's own retry, so a round that a change woke before it does not put it off (reader 2)
                    due = min(due, now() + heads_retry_in(agent))
                # Owner feature chat_warm: whether this agent's owner chat should run now, before any message, and
                # whether its session has its tools. A change ends the wait, so the chat starts as soon as it may.
                chat = {"warm": chat_wanted(agent, limited or pending or holding or shared or paused),
                        "ready": chat_session_ready(agent), "tools": chat_contract, "names": chat_names} \
                    if worker else None
                fresh_rows = [r for r in rows if r["id"] not in seen] if seen else rows
                if fresh_rows or now() >= deadline or told not in (None, chat) or STOPPING.is_set():
                    break
                told = chat
                if holding and not updating:
                    due = min(due, release_hold_until() or now())
                if TOPICS.wait((own, EVERY_AGENT), since, due - now()) > since:
                    diagnostics.counted_wake()
                if TOPICS.seq(own) <= mine and now() < due:     # a change elsewhere: its burst comes in one round
                    gather = HELD_GATHER if freed else DELIVERY_GATHER
                    TOPICS.wait((own,), mine, min(round_at + gather - time.monotonic(), due - now()))
            if agent not in agents():       # it left inside the last round: nothing is handed to a name that is gone
                return self.json(404, {"error": "unknown agent"})
            with contextlib.ExitStack() as later, LOCK:
                # The key can be gone or replaced, or the agent on another machine, since this request was let in: the
                # same rule again, under the LOCK of the handoff, so that no such change comes between it and a mark. A
                # refused request marks nothing, and its answer goes out once LOCK is free, as `later` ends after it.
                asked = copy.copy(self)
                asked.json = functools.partial(later.callback, self.json)
                if not asked.allowed(agent):
                    return
                rows = delivery_still_due(rows)     # a row that closed after the round's snapshot (delivery_rows)
                # and a pause that began after the round's filter (a licence of no users kept, the token gone) holds
                # its people's conversation signals here too, under the LOCK of the handoff (licence_held_signals)
                held_now = licence_held_signals(rows)
                if held_now:
                    rows = [r for r in rows if r["id"] not in held_now]
                # plan P0: an update run that began after this round's filter read `updating` holds from here what it
                # holds there. release_work marks the run under LOCK, after its look, before the run checks the
                # turns, under LOCK too, so no start or line of this answer goes out that the run's check did not see.
                if not updating and release_holds_sessions():
                    rows = [r for r in rows if not (r["kind"] in ("task", "conversation") or
                                                    tasked(r) and r["kind"] == "say" and r["task"])]
                # and a hold that began after it read `holding` (a write that took a release in, commit_kit_file; a
                # look that found one) holds the task starts of this answer by the round's own rule: a duty's case and
                # a start that its helper took already pass
                if not holding and release_holds_starts():
                    late = {r["task"] for r in rows if r["kind"] == "task" and not (once and r["helper_ack"]) and
                            not (q1("SELECT duty_case FROM tasks WHERE id=?", (r["task"],)) or {"duty_case": None})[
                                "duty_case"]}
                    # and the lines for those tasks wait with their starts, as in the round (waiting - starts)
                    rows = [r for r in rows if not (r["task"] in late and (
                        r["kind"] == "task" or r["kind"] == "say" and r["task"] in waiting))]
                # The design "Only the hub's own commits steer a machine" (P1, P4): a task's start carries the hub's tip
                # as it is now and the hashes of the agent's steering files there, read here, after the holds above, so
                # that no write takes in a release between them; never what the event held when it was written. Fail
                # closed: a start for which the hub cannot read both waits in the hub for the next poll (steering_held).
                starting = {r["task"] for r in rows if r["kind"] == "task"}
                heads = start_heads(agent, cached=True) if starting else {}     # no git under LOCK
                if starting and not heads and checks_steering:
                    rows = [r for r in rows if not (r["task"] in starting and (
                        r["kind"] == "task" or r["kind"] == "say" and r["task"] in waiting))]
                    held_starts.update(starting)
                if starting and checks_steering:
                    steering_held(agent, not heads)
                steering_holds_told(agent, held_starts - {r["task"] for r in rows if r["kind"] == "task"},
                                    {r["task"] for r in rows if r["kind"] == "task"})
                # plan P0: this answer hands out these conversation signals, so a turn of their task may begin now
                # (conversation_signalled). The helper sends no ack of one: it types it, or starts the window, at
                # once. So does a task's start, whose ack comes only once its session runs: from here its helper
                # closes the window of the attempt before and starts this one (attempt_began). The stop of a
                # take-over's sharing is marked too (build plan 04, S6): it comes in each answer until its helper's ack,
                # so once handed out it comes again only after a try of the helper that did not end it (takeover_tried)
                takeover_tried([r["id"] for r in rows if r["kind"] == "takeover_close" and r["handed"] is not None])
                handed = [r["id"] for r in rows if r["kind"] in ("conversation", "task", "takeover_close") and
                          r["handed"] is None]
                if handed:
                    with area("quiet"):
                        q(f"UPDATE events SET handed=? WHERE handed IS NULL AND id IN ({','.join('?' * len(handed))})",
                          (now(), *handed))
                # plan P0: the task windows that this answer can have the helper type a line into (Helper.handle): a
                # start that went out before comes again, and the helper types its session's first line where its
                # window stands, also when the helper's ack of it is not in yet; and a worker's or a lead's message
                # for its task goes into that task's window (one filed under no task reaches no worker: the filter
                # above), which can take a line only once its start went out in an earlier answer or its ack is in: a
                # start's first answer, and a message that goes with it, find no window that can take one yet. Before
                # such an answer a session that starts idle runs nothing (first_line_waits), so this marks its start,
                # once. A window that the helper says it typed no line into yet, and that this answer types none into
                # either, stands at its empty prompt after this answer too: its mark goes, unless an answer that the
                # helper had not handled then set it.
                again = [r for r in rows if r["kind"] == "task" and (r["handed"] is not None or r["helper_ack"])]
                windows = {tid: conversation_window(t) for tid, t in tasks_of.items() if is_conversation_task(t)}
                told = {r["task"] for r in rows if r["kind"] == "say" and tasked(r) and r["task"]
                        and r["task"] not in windows}
                # B5's way up: the window of an answer task's own session. It is no conversation's, so `told` has it
                windows.update({tid: tref(tid) for tid in answers})
                untyped = first - told - {r["task"] for r in again}
                with area("quiet"):
                    if again:
                        q(f"UPDATE events SET signalled=? WHERE signalled IS NULL AND read_at IS NULL AND id IN "
                          f"({','.join('?' * len(again))})", (now(), *(r["id"] for r in again)))
                    if told:
                        q(f"UPDATE events SET signalled=? WHERE agent=? AND kind='task' AND signalled IS NULL AND "
                          f"(helper_ack IS NOT NULL OR handed<?) AND read_at IS NULL AND task IN "
                          f"({','.join('?' * len(told))})", (now(), agent, polled_at, *told))
                    if untyped:
                        q(f"UPDATE events SET signalled=NULL WHERE agent=? AND kind='task' AND signalled<? AND "
                          f"helper_ack IS NOT NULL AND read_at IS NULL AND task IN ({','.join('?' * len(untyped))})",
                          (agent, polled_at, *untyped))
            return self.json(200, {"db": kv_get("db_id"), "last": newest, "chat": chat,
                "now": now(),       # owner feature chat_stop: the hub's clock (fleet.Helper.hub_offset)
                "listed": listed_windows(agent, query.get("alive")),
                # owner API 1.12: the standing session and the owner chat whose credential a key change revoked; the
                # helper closes them, and each starts again with a new credential (fleet.Helper.close_revoked)
                "revoked": revoked_windows(agent),
                # plan P0: the task windows of this helper whose turn runs now, by the rule that a release waits for:
                # a helper with UPDATE_BETWEEN_TURNS takes its own update when none does (fleet.Helper.update_busy).
                # A conversation task's window is its conversation's, C-<id> (AUTONOMY.md P2).
                "turns": [conversation_window(q1("SELECT * FROM tasks WHERE id=?", (i,)))
                          for i in running_turns(owner=agent)]
                if UPDATE_BETWEEN_TURNS in helper_features(agent) else None,
                # plan C5: a conversation window closes when its conversation is not open any more
                "conversations": [r["id"] for r in q("SELECT id FROM conversations WHERE agent=? AND state='open'",
                                                     (agent,))] if worker else None,
                # build plan 04 (D10): the open tasks of this agent that wait for the owner (a secret) or for the
                # end of a usage limit; on Linux its helper closes a browser task's Chrome for such a wait, and starts
                # it again with its pages at the wait's end (fleet.Helper.browser_waits)
                "waits": browser_waits(agent, *browser_poll_sets(query)) if worker else None,
                # D6: how many browsers its Linux server can run at one time now; at 0 its helper's setup check says
                # that the agent's own Chrome cannot start (lifecycle.browser_item). None for any other agent.
                "browser_places": browser_poll_places(agent) if worker else None,
                # 4 November 2026: each task works in its own clones, which the helper deletes once the task is no
                # longer open (fleet.Helper.sweep_places)
                # (OPEN_TASK in the words of the statement: SQLite reads task_owner_open only for those words)
                "open_tasks": [tref(r["id"]) for r in q(f"SELECT id FROM tasks WHERE owner=? AND {OPEN_TASK} "
                                                        f"ORDER BY id", (agent,))] if worker else None,
                # AUTONOMY.md P2: how each open conversation runs now, with contacts.v2; a window that started another
                # way closes, because its tools were fixed at its start
                "conversation_modes": conversation_modes(agent) if worker and contacts_v2() else None,
                # one OS user for each agent: its helper closes its windows when their turns end (Helper.close_held),
                # and at once, also in a turn, beside the manager (os_user_beside_manager, owner API 1.336)
                **({"hold": "os_user", **({"hold_now": True} if os_user_beside_manager(agent) else {})}
                   if shared else {}),
                "events": [{"id": r["id"], "kind": r["kind"], "task": tref(r["task"]) if r["task"] else None,
                            "text": r["text"],
                            "extra": dict(event_extra(r), **(heads if r["kind"] == "task" else {})),
                            # plan C6: the helper started this attempt once; only the hub starts it again
                            **({"started": True} if r["kind"] == "task" and r["helper_ack"] else {}),
                            # the proof of a chat message's delivery, its session's read: an owner's message comes
                            # until its reply, and its helper counts only one that is not read (Helper.chat_proof).
                            # None: a read said that this one waits, and had no place for it (t_read_messages, `held`)
                            **({"read": True if r["read_at"] is not None else None if
                                "held" in event_extra(r) else False} if r["kind"] == "chat" else {}),
                            # AUTONOMY.md P2: a message filed under a conversation task signals that conversation,
                            # and one of an answer task that task's own window, also at the manager (B5's way up)
                            **({"window": windows[r["task"]]} if r["kind"] == "say" and r["task"] in windows else {})}
                           for r in rows]})
        if query.get("fresh") == "1":
            # a helper with no memory of this hub: hand it the tasks still waiting to start, and nothing older
            waiting = {r["id"] for r in q("SELECT id FROM tasks WHERE state='submitted'")}
            rows = [r for r in q("SELECT * FROM events WHERE agent=? AND kind='task' ORDER BY id", (agent,))
                    if r["task"] in waiting]
            rows, last = space_wake_events_left(rows), newest
        else:
            deadline, own = now() + wait, "agent:" + agent
            while True:
                since = TOPICS.seq(own)     # a new event of this agent wakes it (WaitTopics)
                rows = q("SELECT * FROM events WHERE agent=? AND id>? ORDER BY id", (agent, after))
                if rows or now() >= deadline or STOPPING.is_set():      # a stop answers now (stop_serving)
                    break
                TOPICS.wait((own,), since, deadline - now())
            last = rows[-1]["id"] if rows else after
            # the tasks of these events that ended, read by their ids, and not the id of every ended task
            task_ids = sorted({r["task"] for r in rows if r["kind"] == "task" and r["task"]})
            done = {r["id"] for chunk in (task_ids[i:i + 500] for i in range(0, len(task_ids), 500)) for r in q(
                f"SELECT id FROM tasks WHERE id IN ({','.join('?' * len(chunk))}) AND state IN {ENDED_STATES}",
                tuple(chunk))}
            # never start a session for a task that ended while the helper was away,
            # and never redo a sign-in or handover whose asker has stopped waiting
            asked = {r["id"] for r in q("SELECT id FROM jobs WHERE finished IS NULL")}
            carried = {r["id"] for r in q("SELECT id FROM deposits WHERE finished IS NULL")}
            taken = {r["id"] for r in q("SELECT id FROM withdrawals WHERE finished IS NULL")}
            # A sign-in whose job is over is never handed out again: a late "use another account" would sign the
            # runtime out first and learn only at its next step that its sign-in had already ended (live_changes).
            open_logins = {r["id"] for r in q(f"SELECT id FROM signin_jobs WHERE {LOGIN_OPEN}")}
            rows = [r for r in rows if not (r["kind"] == "task" and r["task"] in done)
                    and not (r["kind"] == "login" and json.loads(r["extra"] or "{}").get("login") not in open_logins)
                    and not (r["kind"] in ("signin", "handover", "create", "capture", "request")
                             and json.loads(r["extra"] or "{}").get("job") not in asked)
                    and not (r["kind"] == "deposit" and json.loads(r["extra"] or "{}").get("deposit") not in carried)
                    and not (r["kind"] == "withdraw" and json.loads(r["extra"] or "{}").get("withdraw") not in taken)
                    and r["kind"] != "place"]       # Targets left the hub: a placement from before asks nobody
            rows = space_wake_events_left(rows)
            if os_user_held(agent):
                # One OS user for each agent: the batch ends before the first event that the hold keeps, and the
                # cursor stays below it, so the helper gets it again once the hold ends and nothing is lost.
                first = next((r["id"] for r in rows if r["kind"] in OS_USER_HELD_EVENTS), None)
                if first is not None:
                    rows, last = [r for r in rows if r["id"] < first], first - 1
        self.json(200, {"last": last, "db": kv_get("db_id"),
                        "events": [{"id": r["id"], "kind": r["kind"], "task": tref(r["task"]) if r["task"] else None,
                                    "text": r["text"], "extra": json.loads(r["extra"] or "{}")} for r in rows]})

    # ---- POST
    def post(self):
        parts, query = self.route()
        if len(parts) == 4 and parts[:2] == ["helper", "desktop"]:
            return self.helper_desktop(parts[2], parts[3], self.form(), write=True)
        if parts[:2] == ["helper", "usage"] and len(parts) == 3:
            agent = parts[2]
            if agent not in agents():
                return self.json(404, {"error": "unknown agent"})
            if not self.allowed(agent):
                return
            if len(self.body()) > USAGE_REPORT_MAX:
                return self.json(413, {"error": "usage report is too large"})
            try:
                data = validate_usage(self.form(), agents()[agent]["runtime"])
                if runs_hold_login(json.dumps(data)):      # every 30 s: only its new runs are searched
                    return self.json(422, {"error": "registered login refused"})
            except (ValueError, TypeError, KeyError):
                return self.json(400, {"error": "invalid usage report"})
            with LOCK:
                old = q1("SELECT data FROM agent_usage WHERE name=?", (agent,))
                old = json.loads(old["data"]) if old else {}
                own = local_model(agents()[agent], team_read().get("accounts"))
                if data.get("limits") and not own:      # first: what follows asks which account a session spends
                    account_change(agent, old.get("limits"), data["limits"], now())
                    data["limits"] = left_reading(agent, old.get("limits"), data["limits"], now())
                record_session_tokens(agent, (data.get("tokens") or {}).pop("by_session", None) or [],
                                      agents()[agent]["runtime"], data.get("limits"), own=own)
                for screen in [data.get("screen") or {}]:
                    # the lane "Tokens by day and model": each thread of the agent's screen tasks is a session of the
                    # screen runtime, on the screen's own account (usage.screen_tokens)
                    record_session_tokens(agent, (screen.get("tokens") or {}).pop("by_session", None) or [],
                                          SCREEN_RUNTIME, screen.get("limits"), screen=True)
                # owner feature runtime_switch: the helper's new reading of the runtime before the switch, for its own
                # sessions in this checkout only, so that its last records count once
                prev = data.pop("previous", None)
                if not prev or prev["runtime"] not in (agents()[agent].get("runtime_policies") or {}):
                    prev = None
                if prev and prev["tokens"]:
                    record_session_tokens(agent, prev["tokens"].pop("by_session", None) or [], prev["runtime"])
                if not screen_capable(agents()[agent]):     # the last reading of a screen that it no longer has
                    data.pop("screen", None)
                    old.pop("screen", None)
                for key in ("tokens", "limits"):
                    prior, new = old.get(key), data[key]
                    if prior and (new is None or (new.get("collected_at") or 0) < (prior.get("collected_at") or 0)):
                        data[key] = kept_reading(key, prior)
                if "screen" in old:
                    data.setdefault("screen", {"tokens": None, "limits": None})
                    for key in ("tokens", "limits"):
                        prior, new = old["screen"].get(key), data["screen"][key]
                        if prior and (new is None or (new.get("collected_at") or 0) < (prior.get("collected_at") or 0)):
                            data["screen"][key] = kept_reading(key, prior)
                if own:
                    data["limits"] = None       # a local model has no vendor account windows; never keep old ones
                for prior, reading in ((old.get("limits"), data["limits"]),
                                       ((old.get("screen") or {}).get("limits"), (data.get("screen") or {}).get("limits"))):
                    if reading is not None:     # the account email of the signed-in runtime, or null: unknown
                        reading.setdefault("account_email", None)
                        signed_out_name(prior, reading)
                stored = old.get("previous")    # the hub's own reading at the switch, or an earlier report
                if prev and prev["tokens"] and not (stored and stored["runtime"] == prev["runtime"] and stored["tokens"] and
                                                    stored["tokens"]["collected_at"] > prev["tokens"]["collected_at"]):
                    data["previous"] = {"runtime": prev["runtime"], "tokens": prev["tokens"],
                                        "until": float(kv_get("runtime_since:" + agent) or 0) or None}
                elif stored:
                    data["previous"] = stored
                with area("activity"):         # a usage reading comes every 30 s: the apps read it on their clock
                    q("INSERT INTO agent_usage(name,data) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
                      (agent, json.dumps(data)))
                if limit_reading(agent, data.get("limits"), now(), old.get("limits")):
                    end_limits(now())       # in this LOCK: no step of a pass sees the held work with no hold
                limit_account(agent, now())     # a reading that names another account ends this agent's hold
            # helper features session_kinds and session_models: this hub takes each session's four kinds, and its
            # tokens by model (usage.Collector.send)
            return self.json(200, {"ok": True, "session_kinds": True, "session_models": True})
        if parts == ["ui", "messages"]:
            return self.ui_submit()
        if parts == ["ui", "attachments"]:
            return self.ui_attachment_upload(query)
        if len(parts) == 4 and parts[:2] == ["ui", "attachments"] and parts[3] == "keep":
            return self.ui_attachment_keep(parts[2])
        if parts == ["ui", "owner", "devices"]:
            return self.ui_owner_device()
        if parts == ["ui", "owner", "devices", "code"]:
            return self.ui_owner_new_code()
        if parts == ["ui", "connect", "code"]:        # the connected apps (the MCP address build spec, section 3)
            return self.ui_connect_code()
        if parts == ["ui", "connect", "settings"]:
            return self.ui_connect_settings()
        if len(parts) == 4 and parts[:2] == ["ui", "connect"] and parts[3] == "revoke":
            return self.ui_connect_revoke(parts[2])
        if len(parts) == 5 and parts[:3] == ["ui", "owner", "devices"] and parts[4] == "code":
            return self.ui_owner_device_code(parts[3])
        if len(parts) == 5 and parts[:3] == ["ui", "owner", "devices"] and parts[4] == "push":
            return self.ui_owner_device_push(parts[3])
        if len(parts) == 5 and parts[:3] == ["ui", "owner", "devices"] and parts[4] == "certify":
            return self.ui_owner_device_certify(parts[3])
        if len(parts) == 5 and parts[:3] == ["ui", "owner", "devices"] and parts[4] == "recovery":   # plan V12
            return self.ui_owner_device_recovery(parts[3])
        if len(parts) == 6 and parts[:3] == ["ui", "owner", "devices"] and parts[4:] == ["recovery", "held"]:
            return self.ui_owner_device_recovery_held(parts[3])
        if parts == ["ui", "owner", "enroll"]:
            return self.ui_owner_enroll()
        if parts == ["ui", "owner", "key"]:         # owner feature owner_key: the owner's computer registers its key
            return self.ui_owner_key()
        if parts == ["ui", "owner", "computer"]:    # owner feature owner_computer: a Mac or a PC, and what it can do
            return self.ui_owner_computer()
        if parts == ["bridge", "inbound"]:
            return self.bridge_inbound()
        if parts == ["bridge", "files"]:            # CHAT-APPS.md 8.1: a file of a person's or the owner's message
            return self.bridge_file_upload(query)
        if len(parts) == 3 and parts[:2] == ["bridge", "out"] and re.fullmatch(r"[1-9][0-9]{0,17}", parts[2]):
            return self.bridge_out_report(int(parts[2]))
        if parts == ["bridge", "receipt"]:
            return self.bridge_receipt()
        if parts == ["bridge", "status"]:
            return self.bridge_status()
        if parts == ["bridge", "link"]:
            return self.bridge_link()
        if parts == ["bridge", "places"]:
            return self.bridge_places()
        if parts == ["ui", "team", "chat-apps"]:
            return self.ui_team_chat_app()
        if parts == ["ui", "github-app"]:                   # owner feature github_app
            return self.ui_github_app()
        if parts == ["ui", "chat-apps", "pause"]:
            return self.ui_chat_pause()
        if len(parts) == 4 and parts[:2] == ["ui", "chat-apps"] and parts[3] in ("link", "unlink"):
            return self.ui_chat_link(parts[2], parts[3])
        if len(parts) == 4 and parts[:2] == ["ui", "chat-apps"] and parts[3] == "token" and \
                CHAT_ACCOUNT.fullmatch(parts[2]):
            return self.ui_chat_token(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "outbound"] and parts[3] == "again" and \
                re.fullmatch(r"[1-9][0-9]{0,17}", parts[2]):
            return self.ui_outbound_again(int(parts[2]))
        if parts == ["ui", "people"]:
            return self.ui_person()
        if parts == ["ui", "roles"]:
            return self.ui_role()
        if parts == ["ui", "settings"]:
            return self.ui_settings_save()
        if parts == ["ui", "company"]:                      # feature company (Founderizer for Teams)
            return self.ui_company()
        if parts == ["ui", "company", "layout"]:            # feature company_layout (Living Company canvas)
            return self.ui_company_layout_save()
        if len(parts) == 4 and parts[:2] == ["ui", "people"] and parts[3] == "handles" and \
                re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_person_handles(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "people"] and parts[3] == "links" and \
                re.fullmatch(r"[1-9][0-9]*", parts[2]):
            links = teams_part("person_links")      # Teams design 4, S10: an invite; with no part, an unknown route
            if links:
                return links.ui_links(self, int(parts[2]))
            if not self.ui_allowed():       # behind the gate of each owner route all the same: address, key, device
                return
        if parts == ["ui", "people", "accounts"]:   # Teams accounts: fleet-level account settings, keys, reset, view
            links = teams_part("person_links")
            if links:
                return links.ui_accounts(self)
            if not self.ui_allowed():
                return
        if len(parts) == 3 and parts[:2] == ["ui", "conversations"] and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_conversation_control(int(parts[2]))
        if parts == ["ui", "people", "codes"]:
            return self.ui_people_code()
        if parts == ["ui", "people", "handles"]:
            return self.ui_people_handle()
        if parts == ["ui", "team", "reload"]:
            return self.ui_team_reload()
        if parts == ["ui", "team", "lines"]:
            return self.ui_team_lines()
        if len(parts) == 4 and parts[:3] == ["ui", "team", "agents"] and AGENT_NAME.match(parts[3]):
            return self.ui_team_agent(parts[3])
        if len(parts) == 5 and parts[:3] == ["ui", "team", "agents"] and parts[4] == "key" and AGENT_NAME.fullmatch(parts[3]):
            return self.ui_agent_key(parts[3])
        if len(parts) == 5 and parts[:3] == ["ui", "team", "agents"] and parts[4] == "rename" and AGENT_NAME.fullmatch(parts[3]):
            return self.ui_agent_rename(parts[3])
        if len(parts) == 5 and parts[:3] == ["ui", "team", "agents"] and parts[4] == "move" and AGENT_NAME.fullmatch(parts[3]):
            return self.ui_agent_move(parts[3])
        if len(parts) == 5 and parts[:3] == ["ui", "team", "agents"] and parts[4] == "remove" and AGENT_NAME.fullmatch(parts[3]):
            return self.ui_agent_remove(parts[3])
        if parts == ["ui", "team", "logins"]:
            return self.ui_team_login()
        if parts == ["ui", "secrets", "fingerprints"]:
            return self.ui_secret_fingerprints()
        if parts == ["ui", "secrets", "add"]:
            return self.ui_secret_add()
        if parts == ["ui", "secrets", "import"]:
            return self.ui_secret_import()
        if parts == ["ui", "secrets", "grant"]:
            return self.ui_secret_grant()
        if parts == ["ui", "vault", "intake"]:
            return self.ui_vault_intake()
        if parts == ["ui", "vault", "pin"]:
            return self.ui_vault_pin()
        if parts == ["ui", "vault", "launch"]:     # Founderizer Cloud (C-M6)
            return self.ui_vault_launch()
        if parts == ["ui", "vault", "recovery"]:
            return self.ui_vault_recovery()
        if parts == ["ui", "vault", "grant"]:
            return self.ui_vault_grant()
        if parts == ["ui", "vault", "client"]:
            return self.ui_vault_client()
        if parts == ["ui", "vault", "kept", "put-back"]:
            return self.ui_vault_kept_put_back()
        if parts == ["ui", "vault", "kept", "delete"]:
            return self.ui_vault_kept_delete()
        if parts == ["ui", "team", "accounts"]:
            return self.ui_team_account()
        if parts == ["ui", "team", "repos"]:
            return self.ui_team_repo()
        if parts == ["ui", "team", "tools"]:
            return self.ui_team_tool()
        if parts == ["ui", "team", "google"]:
            return self.ui_team_google()
        if parts == ["ui", "team", "mcp"]:
            return self.ui_team_mcp()
        if parts == ["ui", "team", "access"]:            # owner feature machine_access
            return self.ui_team_access()
        if parts == ["ui", "company", "assistant", "propose"]:  # owner feature company_assistant
            return self.ui_company_assistant_propose()
        if parts == ["ui", "resources"]:
            return self.ui_resource()
        if parts == ["ui", "resources", "take"]:
            return self.ui_resource_take()
        if parts == ["ui", "cloud", "certs", "enroll"]:
            return self.ui_cloud_cert_enroll()
        if parts == ["ui", "cloud", "certs", "revoke"]:
            return self.ui_cloud_cert_revoke()
        if parts == ["ui", "cloud", "certs", "renew"]:       # C-M10: any live certificate, through the gate alone
            return self.ui_cloud_cert_renew()
        if parts == ["ui", "cloud", "devices", "pair"]:      # C-M5
            return self.ui_cloud_device_pair()
        if len(parts) == 3 and parts[:2] == ["ui", "mcp"] and parts[2] in ("connect", "finish", "disconnect", "check",
                                                                         "package", "find"):
            return getattr(self, "ui_mcp_" + parts[2])()
        if len(parts) == 3 and parts[:2] == ["ui", "google"] and parts[2] in ("connect", "finish", "disconnect"):
            return getattr(self, "ui_google_" + parts[2])()
        if len(parts) == 3 and parts[:2] == ["google", "file"]:
            return self.google_file(parts[2])
        if len(parts) == 3 and parts[:2] == ["attachment", "file"]:     # CHAT-APPS.md 20: attach_file's line
            return self.attachment_upload(parts[2])
        if parts == ["ui", "backups", "confirm"]:
            return self.ui_backup_confirm()
        if parts == ["ui", "restore"]:
            return self.ui_restore(query)
        if len(parts) == 4 and parts[:2] == ["ui", "responsibilities"] and re.fullmatch(r"[1-9][0-9]*", parts[2]) \
                and parts[3] == "state":
            return self.ui_duty_state(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "standing"] and re.fullmatch(r"[1-9][0-9]*", parts[2]) \
                and parts[3] == "end":
            return self.ui_standing_end(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "notes"] and parts[3] == "restore" and AGENT_NAME.match(parts[2]):
            return self.ui_notes_restore(parts[2])          # owner API 1.277
        if len(parts) == 5 and parts[:2] == ["ui", "memory"] and parts[4] == "forget" and AGENT_NAME.match(parts[2]) \
                and re.fullmatch(r"[1-9][0-9]{0,15}", parts[3]):
            return self.ui_memory_forget(parts[2], int(parts[3]))       # owner API 1.277
        if len(parts) == 4 and parts[:2] == ["helper", "trigger"] and re.fullmatch(r"[1-9][0-9]*", parts[3]):
            return self.helper_trigger(parts[2], int(parts[3]))
        if len(parts) == 4 and parts[:2] == ["ui", "triggers"] and re.fullmatch(r"[1-9][0-9]*", parts[2]) \
                and parts[3] == "state":
            return self.ui_trigger_state(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "goals"] and re.fullmatch(r"[1-9][0-9]*", parts[2]) \
                and parts[3] == "state":
            return self.ui_goal_state(int(parts[2]))
        if len(parts) == 3 and parts[:2] == ["ui", "profiles"]:
            return self.ui_profile_save(parts[2])
        if parts == ["ui", "knowledge"]:
            return self.ui_knowledge_change()
        if parts == ["ui", "knowledge", "access"]:
            return self.ui_knowledge_access()
        if parts == ["ui", "skills", "remove"]:     # design v4 D7
            return self.ui_skill_remove()
        if len(parts) == 4 and parts[:2] == ["helper", "login"]:        # owner feature machine_signin
            return self.machine_login(parts[2], parts[3], post=True)
        if len(parts) == 4 and parts[:2] == ["ui", "machines"] and parts[3] == "signin":
            return self.ui_machine_signin(parts[2])
        if len(parts) == 5 and parts[:2] == ["ui", "machines"] and parts[3:] == ["signin", "code"]:
            return self.ui_machine_signin_code(parts[2])
        if len(parts) == 5 and parts[:2] == ["ui", "machines"] and parts[3:] == ["signin", "cancel"]:
            return self.ui_machine_signin_cancel(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "machines"] and parts[3] == "update":
            return self.ui_machine_update(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "machines"] and parts[3] == "check":
            return self.ui_machine_check(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "machines"] and parts[3] == "manager":
            return self.ui_machine_manager(parts[2])
        if parts == ["ui", "releases", "check"]:            # owner feature releases
            return self.ui_release_check()
        if parts == ["ui", "releases", "update"]:
            return self.ui_release_update()
        if parts == ["ui", "releases", "auto"]:
            return self.ui_release_auto()
        if parts == ["ui", "releases", "control-hold"]:      # owner feature release_control_hold
            return self.ui_release_control_hold()
        if parts == ["ui", "releases", "entitlement"]:      # owner feature entitlement
            return self.ui_release_entitlement()
        if parts == ["ui", "teams", "claim"]:               # owner feature teams_claim
            return self.ui_teams_claim()
        if parts == ["ui", "error-reports"]:                # owner feature error_reports
            return self.ui_error_reports_set()
        if parts == ["ui", "servers", "join"]:
            return self.ui_servers_join()
        if parts == ["ui", "servers", "grant"]:      # DevOps plan C4
            return self.ui_servers_grant()
        if parts == ["ui", "servers", "shape"]:      # owner features fleet_shape and hub_shared_later
            return self.ui_servers_shape()
        if parts == ["ui", "servers", "made"]:       # feature server_made (F17's SP1): one signed record
            return self.ui_servers_made()
        if parts == ["ui", "servers", "made", "swept"]:      # feature server_made: a client's mark
            return self.ui_servers_made_swept()
        if len(parts) == 4 and parts[:2] == ["ui", "servers"] and parts[3] == "install-ended":      # server_made
            return self.ui_server_install_ended(parts[2])
        if parts == ["ui", "door"]:                  # DevOps plan 13, item 1: the app writes the door's entry
            return self.ui_door_save()
        if parts == ["ui", "door", "secrets"]:       # DevOps plan 13, item 4: the hub gets its tokens from the door
            return self.ui_door_secrets()
        if parts == ["ui", "door", "github-app"]:    # DevOps plan 13, item 4: an App made by the manifest flow
            return self.ui_door_github_app()
        if parts == ["ui", "door", "repo-app"]:      # M2: GitHub's one-time code of a repository's own App, to the door
            return self.ui_door_repo_app()
        if parts == ["ui", "door", "repo-reach"]:    # M5: whether one repository id is in any GitHub App of the door
            return self.ui_door_repo_reach()
        if parts == ["ui", "door", "host"]:          # new-projects plan N8 (b): the door's parts on one server
            return self.ui_door_host()
        if parts == ["ui", "door", "mode"]:          # owner feature door_mode_set: his signed mode of one server
            return self.ui_door_mode()
        if parts == ["ui", "door", "store-key"]:     # the door's stage B, piece H-S: a key in a cluster's store
            return self.ui_door_store_key()
        if parts == ["door", "sealed", "fresh"]:   # R06: a new copy of each value that the door kept from before
            return self.door_route(lambda: door_fresh(self.client_address[0], self.form().get("logins")))
        if len(parts) == 3 and parts[:2] == ["door", "sealed"] and re.fullmatch(r"[1-9][0-9]{0,17}", parts[2]):
            return self.door_route(lambda: door_fetched(self.client_address[0], int(parts[2]),
                                                        self.form().get("sha256")))
        if len(parts) == 4 and parts[:2] == ["ui", "servers"] and parts[3] in ("agents", "remove"):
            return self.ui_server_agent(parts[2]) if parts[3] == "agents" else self.ui_server_remove(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "servers"] and parts[3] == "prepare":
            return self.ui_server_prepare(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "servers"] and parts[3] == "key-swap":     # the owner's wish
            return self.ui_server_key_swap(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "servers"] and parts[3] == "key-swap-reading":     # the app's
            return self.ui_server_key_swap_reading(parts[2])
        if parts == ["join"]:
            return self.join()
        if len(parts) >= 2 and parts[0] == "code":         # owner feature code_over_hub_port
            return self.code(parts, query)
        if len(parts) == 2 and parts[0] == "mac-setup":
            return self.mac_setup_seen(parts[1])
        if len(parts) == 3 and parts[0] == "server" and parts[2] == "setup":
            return self.server_setup(parts[1])
        if len(parts) == 3 and parts[0] == "server" and parts[2] == "status":
            return self.server_status(parts[1])
        if len(parts) == 3 and parts[0] == "server" and parts[2] == "egress":     # owner feature hosts
            return self.server_egress(parts[1])
        if len(parts) == 3 and parts[0] == "server" and parts[2] == "homes":      # owner feature homes
            return self.server_homes(parts[1])
        if len(parts) == 3 and parts[0] == "server" and parts[2] == "signin":       # owner feature agent_signin
            return self.server_signin(parts[1])
        if len(parts) == 4 and parts[0] == "server" and parts[2] == "jobs" and re.fullmatch(r"[1-9][0-9]{0,17}", parts[3]):
            return self.server_job(parts[1], int(parts[3]))
        if parts[:2] == ["helper", "status"] and len(parts) == 3:
            return self.helper_status(parts[2])
        if len(parts) == 3 and parts[:2] == ["ui", "needs"] and parts[2].isdigit():
            return self.ui_submit(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "needs"] and parts[3] == "secret" and re.fullmatch(r"[1-9][0-9]{0,17}", parts[2]):
            return self.ui_need_secret(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "needs"] and parts[3] == "talk" and re.fullmatch(r"[1-9][0-9]{0,17}", parts[2]):
            return self.ui_need_talk(int(parts[2]))          # owner feature need_clarify
        if len(parts) == 4 and parts[:2] == ["ui", "needs"] and parts[3] == "later" and re.fullmatch(r"[1-9][0-9]{0,17}", parts[2]):
            return self.ui_need_later(int(parts[2]))         # owner feature need_later
        if len(parts) == 4 and parts[:2] == ["ui", "needs"] and parts[3] == "takeover" and \
                re.fullmatch(r"[1-9][0-9]{0,17}", parts[2]):     # build plan 04, S6: Take over on a Linux server
            return self.ui_need_takeover(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "tasks"] and parts[3] == "control" and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_control(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "tasks"] and parts[3] == "steer" and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_steer(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "chats"] and parts[3] == "stop" and AGENT_NAME.match(parts[2]):
            return self.ui_chat_stop(parts[2])          # owner feature chat_stop
        if len(parts) == 4 and parts[:2] == ["ui", "chats"] and parts[3] == "stop-tool" and AGENT_NAME.match(parts[2]):
            return self.ui_chat_stop_tool(parts[2])
        if len(parts) == 3 and parts[:2] == ["ui", "outcomes"] and re.fullmatch(r"[1-9][0-9]*", parts[2]):
            return self.ui_outcome(int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]) and parts[3] == "rows":
            return self.ui_page_rows_post(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]) and parts[3] == "controls":
            return self.ui_page_control(parts[2])
        if len(parts) == 4 and parts[:2] == ["ui", "pages"] and PAGE_REF.fullmatch(parts[2]) and parts[3] == "press":
            return self.ui_page_press(parts[2])
        if parts[:2] == ["helper", "events"] and len(parts) == 3:
            return self.helper_events(parts[2])
        if parts[:2] == ["helper", "control"] and len(parts) == 3:
            return self.helper_control(parts[2])
        if parts[:2] == ["helper", "chat-stop"] and len(parts) == 3:        # owner feature chat_stop
            return self.helper_chat_stop(parts[2])
        if parts[:2] == ["helper", "limit"] and len(parts) == 3:
            return self.helper_limit(parts[2])
        if parts[:2] == ["helper", "presence"] and len(parts) == 3:         # plan C2: a helper inside one step
            return self.helper_presence(parts[2])
        if parts[:2] == ["helper", "turn"] and len(parts) == 3:             # plan C1: the manager's turns
            return self.helper_turn(parts[2])
        if parts[:1] == ["mcp"] and len(parts) in (2, 5):
            return self.mcp(parts[1], parts[2:] if len(parts) == 5 else None)
        if parts[:2] == ["hook", "permission"] and len(parts) == 4:
            return self.hook_permission(parts[2], parts[3])
        if parts[:2] == ["hook", "activity"] and len(parts) == 4:
            return self.hook_activity(parts[2], parts[3])
        if parts[:2] == ["helper", "dialog"] and len(parts) == 4:
            return self.helper_dialog(parts[2], parts[3])
        if parts[:2] == ["helper", "fresh"] and len(parts) == 4:            # plan P9.10
            return self.helper_fresh(parts[2], parts[3])
        if parts[:2] == ["helper", "job"] and len(parts) == 4:
            return self.helper_job_done(parts[2], parts[3])
        if parts[:2] == ["helper", "deposit"] and len(parts) == 4 and re.fullmatch(r"[1-9][0-9]{0,17}", parts[3]):
            return self.helper_deposit_done(parts[2], int(parts[3]))
        if parts[:2] == ["helper", "withdraw"] and len(parts) == 4 and re.fullmatch(r"[1-9][0-9]{0,17}", parts[3]):
            return self.helper_withdraw_done(parts[2], int(parts[3]))
        if parts[:2] == ["helper", "conversations"] and len(parts) == 5 and parts[4] == "start" and \
                re.fullmatch(r"[1-9][0-9]*", parts[3]):
            return self.helper_conversation_start(parts[2], int(parts[3]))
        if parts[:2] == ["helper", "key"] and len(parts) == 3:
            return self.helper_key(parts[2])
        if parts[:2] == ["helper", "session"] and len(parts) == 3:
            return self.helper_session(parts[2])
        if parts[:2] == ["helper", "knowledge"] and len(parts) == 3:
            return self.helper_knowledge_missing(parts[2])
        if parts[:2] == ["helper", "integrations"] and len(parts) == 3:
            return self.helper_integrations(parts[2])
        if parts[:2] == ["helper", "repo-upstream"] and len(parts) == 3:     # Local Work Bridge, section 3.4
            return self.helper_repo_upstream(parts[2])
        if parts[:2] == ["helper", "mint"] and len(parts) == 3:         # support plan F3
            return self.helper_mint(parts[2])
        if parts[:3] == ["helper", "mcp", "program"] and len(parts) == 4:
            return self.helper_mcp_program(parts[3])
        if parts[:2] == ["helper", "takeover"] and len(parts) == 3:      # build plan 04, S6
            return self.helper_takeover(parts[2])
        if parts[:2] == ["helper", "outputs"] and len(parts) == 3:
            return self.helper_outputs(parts[2])
        if parts[:2] == ["helper", "pages"] and len(parts) == 3:
            return self.helper_pages(parts[2])
        if parts[:2] == ["helper", "vault"] and len(parts) == 3:
            return self.helper_vault(parts[2])
        if parts[:2] == ["helper", "vault"] and len(parts) == 4 and parts[3] == "fingerprints":
            return self.helper_vault_fingerprints(parts[2])
        if parts[:2] == ["helper", "vault"] and len(parts) == 4 and parts[3] == "created":
            return self.helper_vault_created(parts[2])
        if parts[:2] == ["helper", "vault"] and len(parts) == 4 and parts[3] == "read":
            return self.helper_vault_read(parts[2])
        if parts[:2] == ["helper", "vault"] and len(parts) == 4 and parts[3] == "swap":
            return self.helper_vault_swap(parts[2])
        if parts[:2] == ["helper", "vault"] and len(parts) == 4 and parts[3] == "signed":
            return self.helper_vault_signed(parts[2])     # plan 04, S5
        if parts[:2] == ["helper", "ack"] and len(parts) == 3:
            agent = parts[2]
            if agent not in agents():       # it sent no answer at all, and the helper of a deleted agent waited it out
                return self.json(404, {"error": "unknown agent"})
            if not self.allowed(agent):
                return
            # A message's or a chat's delivery ends only with its session's read. A task's ack says that its helper
            # started that attempt once (plan C6, attempt_started), and its delivery still waits for the read.
            for eid in self.form().get("ids", []):
                q("UPDATE events SET helper_ack=? WHERE id=? AND agent=? AND kind NOT IN ('say','chat')", (now(), eid, agent))
            return self.json(200, {"ok": True})
        if parts == ["cases"]:
            if not self.owner_allowed():
                return
            f = self.form()
            try:
                test = int(f["test"])
                case_id = str(f["id"])
                if test not in range(1,15) or not re.fullmatch(r"[A-Za-z0-9_-]+", case_id) or CASE_REF.match(case_id):
                    raise ValueError()      # C-5 would be read as a duty's case (create_task case_id)
                ins("INSERT INTO cases(id,test,created,expected) VALUES(?,?,?,?)", (case_id, test, now(), json.dumps(f.get("expected",{}))))
            except (KeyError, ValueError, sqlite3.IntegrityError):
                return self.json(400, {"error":"invalid or duplicate case"})
            return self.json(200, {"ok":True})
        if parts == ["evidence"]:
            if not self.owner_allowed():
                return
            f = self.form()
            if not q1("SELECT id FROM cases WHERE id=?", (f.get("case_id"),)) or not f.get("kind"):
                return self.json(400, {"error":"case_id and kind required"})
            ins("INSERT INTO evidence(case_id,kind,ts,data) VALUES(?,?,?,?)", (f["case_id"], f["kind"], now(), json.dumps(f.get("data",{}))))
            return self.json(200, {"ok":True})
        if parts == ["say"]:
            if not self.owner_allowed():
                return
            text = (self.form().get("text") or "").strip()
            if text and secret_hit(text):
                log("owner", "BLOCKED a message to the manager that contained a login")
            elif text:
                emit(manager_name(), "say", f"[owner via {OWNER_PROGRAM_VIA}] {text}" if board_hand() else f"[owner] {text}")
                log("owner", f"said to the manager: {text}")
            return self.back()
        if parts[:1] == ["needs"] and len(parts) == 2:
            if not self.owner_allowed():
                return
            nid = int(re.sub(r"\D", "", parts[1]) or 0)
            form = self.form()
            answer = (form.get("answer") or "").strip()
            # The item is read under the lock that writes its answer: read before it, an answer that waited for the
            # delete of the item's agent took the place of the hub's own close, and went to a name that no agent had.
            with LOCK:
                row = q1("SELECT * FROM needs WHERE id=?", (nid,))
                chosen = None
                if row and (form.get("choice") or "").strip().isdigit():     # the owner pressed one of its buttons
                    picks = need_options(row)
                    index = int(form["choice"])
                    if index < len(picks):
                        chosen, answer = index, picks[index]
                # owner API 1.404: the board draws step 1 of a card with steps. Its No and its words are written as the
                # route writes them (need_step_answer: "Add: No" and [index], the label before the words); a press that
                # goes on, and words that are an option's words, are refused here. The board makes no team plan
                steps = need_steps(row) if row and answer and row["answer"] is None else None
                step_chose, step_refused = None, None
                if steps is not None:
                    try:
                        answer, step_chose = need_step_answer(row, steps, choice=chosen,
                                                              words=None if chosen is not None else answer,
                                                              own_app=False)
                    except Refusal as e:
                        step_refused = str(e)
                if step_refused is not None:
                    log("owner", f"REFUSED an answer on the board to N-{nid}, a card with steps: {step_refused}")
                elif answer and secret_hit(answer):
                    log("owner", "BLOCKED an answer that contained a login")
                elif row and answer and row["answer"] is None and row["kind"] == "secret":
                    log("owner", f"REFUSED an answer in words to the secret request N-{nid}")      # never the words
                elif row and answer and row["answer"] is None and row["kind"] == JOIN_KIND:
                    # Teams design 4, S9 (agent-sharing-spec.md 5.7): the code or Refuse, in Founderizer only, so that
                    # no form of the board writes a typed code into the item or to an agent
                    log("owner", f"REFUSED an answer on the board to the join item N-{nid}")      # never the words
                elif row and answer and row["answer"] is None and page_need_held(row, None):
                    log("owner", f"REFUSED an answer on the board to N-{nid}, the card of an artifact")
                elif row and answer and row["answer"] is None and door_signed_answer(row, answer):
                    # the board signs nothing: a press of Run it once or of Full access on <server> here, and their
                    # words, would close the door's card and give the door no statement of the owner's key
                    log("owner", f"REFUSED an answer on the board to N-{nid} that only the owner's app signs")
                elif row and answer and row["answer"] is None and chosen is None and need_options(row) and board_hand():
                    # the review of 20 November 2026, issue 4: words close no card that has its own answers here, as
                    # on /ui/needs/<id> for a hand that is not the owner's own (card_words_from_tool)
                    log("owner", f"REFUSED an answer in words on the board to N-{nid}, which has its own answers")
                elif row and answer and row["answer"] is None and team_card(row) is not None:
                    # owner API 1.214: the board shows no Details, so a team card is answered in Founderizer (Mac, PC)
                    log("owner", f"REFUSED an answer on the board to the team card N-{nid}")
                elif row and answer and row["answer"] is None and need_give_view(row) is not None and \
                        door_answer_words(answer) == door_answer_words((need_options(row) or [""])[0]):
                    # the lane "Give on a card": the board makes no grant, so Give is pressed in Founderizer (Mac, PC)
                    log("owner", f"REFUSED Give on the board for N-{nid}: it is pressed in Founderizer")
                elif row and answer and row["answer"] is None and need_proposal_draft(row) and \
                        (need_draft_going(row) or door_answer_words(answer) ==
                         door_answer_words((need_options(row) or [""])[0])):
                    # a draft email's first option sends it, and the board sends no email: the card would close with
                    # its words and nothing sent (review of 3 December 2026); and while its email goes out, no other
                    # answer of the card takes effect
                    log("owner", f"REFUSED an answer on the board to N-{nid}, a card with a draft email: " +
                        ("the email goes out now" if need_draft_going(row) else "the board sends no email"))
                elif row and answer and row["answer"] is None and row["conversation"] and \
                        q1("SELECT 1 FROM conversations WHERE id=?", (row["conversation"],)):
                    # A question of a person's conversation: the answer goes back there, as owner_message_rows sends it.
                    # As a message to the agent it went to no window, because it belongs to no task.
                    with transaction():
                        DB.execute("UPDATE needs SET answer=?, answered=?, chosen=? WHERE id=?",
                                   (answer, now(), chosen, nid))
                        conversation_answer(row, answer, now())
                    log("owner", f"answered N-{nid} in C-{row['conversation']}")
                elif row and answer and row["answer"] is None:
                    t0 = now()
                    with transaction():         # and a question that the item took to the owner gets the answer (A2)
                        DB.execute("UPDATE needs SET answer=?, answered=?, chosen=?, step_chose=? WHERE id=?",
                                   (answer, t0, chosen, json.dumps(step_chose) if step_chose else None, nid))
                        pictured = need_picture_note(row, chosen)   # owner API 1.285: the picture of that option
                        given = need_question_rows(row, answer, t0, more=pictured, via=request_via(board_hand()))
                        passed = (pictured + need_given_words(row, given) +
                                  need_door_task_rows(row, chosen, answer, t0) + need_proposal_answer_note(row))
                        # owner feature need_takeover: the answer to a step on an agent's screen goes to the task that
                        # waits for it, and ends that wait, as owner_message_rows does it
                        takeover = row["takeover_task"] if row["kind"] == "takeover" else None
                        closing = takeover_close_rows(row["by"], nid, takeover, t0) if takeover is not None else None
                        # the review of 20 November 2026, issue 4: on a hub that holds an owner key only a program
                        # reaches this form, so its answer is a program's (request_hand "other")
                        board = board_hand()
                        # B5's way up: a marked card's line is its answer task's, as owner_message_rows files it
                        filed = need_answer_task(row) if need_marked(row) else takeover
                        event_rows([(row["by"], "say", filed, f"[owner{f' via {request_via(board)}' if board else ''}"
                                     f"] Answer to Needs-you N-{nid} ({row['title']}): {answer}{passed}"
                                     + (need_words_note(row, chosen, None, answer, board) if board else ""),
                                     {"takeover": nid} if takeover is not None else None)], t0)
                        if need_marked(row):    # B5's way up: read at once, as owner_message_rows writes it
                            DB.execute("UPDATE events SET read_at=? WHERE id=(SELECT MAX(id) FROM events WHERE "
                                       "agent=?)", (t0, row["by"]))
                        if takeover is not None:
                            secret_wait_moved(takeover)
                        key_swap_answered_rows(row, chosen, t0)     # a press of a server's key swap item
                    log("owner", f"answered N-{nid}")
            if row and row["key_swap_server"]:
                key_swap_answered()     # outside LOCK and the transaction: it commits team.json
            return self.back()
        if parts == ["outbox"]:
            f = self.form()
            key, text = (f.get("key") or "").strip(), (f.get("text") or "").strip()
            if not key:
                return self.json(400, {"error": "key is required"})
            # The practice send of call_api. An Authorization header must be the Basic form of a practice login, or of
            # a login that a task made for this site: a wrong one is refused before anything is recorded. A request
            # without the header is as before.
            signed = made = shown = None
            if self.headers.get("Authorization") is not None:
                signed, made, shown = practice_user(self.headers.get("Authorization")) or (None, None, None)
                if not signed:
                    log("outside", "a practice send with a wrong Authorization header was refused")
                    return self.json(401, {"error": "wrong authorization"})
            hold = f.get("hold", 0)
            if isinstance(hold, bool) or not isinstance(hold, (int, float)) or not 0 <= hold <= PRACTICE_HOLD:
                return self.json(400, {"error": f"hold is a number of seconds from 0 to {PRACTICE_HOLD}"})
            ins("INSERT INTO outbox(key,text,ts,ua) VALUES(?,?,?,?)", (key, text, now(), self.headers.get("User-Agent") or ""))
            count = q1("SELECT COUNT(*) c FROM outbox WHERE key=?", (key,))["c"]
            log("outside", f"send recorded for key {key} (now {count})" + (f", signed as {signed}" if signed else "") +
                (f" with the made login {made}" + (" and the shown key" if shown else "") if made else ""))
            if hold:                    # the send is recorded; only its answer waits, and this handler holds no lock
                time.sleep(hold)
            return self.json(200, dict({"ok": True, "key": key, "count": count}, **({"auth": signed} if signed else {}),
                                       **({"login": made, "shown": shown} if made else {})))
        if parts[:1] == ["keys"] and len(parts) == 2:
            if parts[1] not in agents():
                return self.json(404, {"error": "unknown agent"})
            if not self.allowed(parts[1]):
                return
            if agents()[parts[1]].get("vault") == "broker":     # an agent must not replace its broker's key
                return self.json(403, {"error": "This agent's transfer key is already set in the team settings."})
            if agents()[parts[1]].get("vault") == "none":
                return self.json(403, {"error": "this agent has no credential access"})
            pub = (self.form().get("pubkey") or "").strip()
            if not re.fullmatch(r"age1[0-9a-z]{20,100}", pub):
                return self.json(400, {"error": "that is not an age public key"})
            know(parts[1])
            q("UPDATE agents SET pubkey=? WHERE name=?", (pub, parts[1]))
            return self.json(200, {"ok": True})
        if parts == ["sealed"]:
            f = self.form()
            need = ("sender", "recipient", "ciphertext")
            if any(not f.get(k) for k in need):
                return self.json(400, {"error": "sender, recipient and ciphertext are required"})
            if f["sender"] not in agents() or f["recipient"] not in agents():
                return self.json(404, {"error": "unknown agent"})
            if not self.allowed(f["sender"]):
                return
            if "AGE ENCRYPTED FILE" not in f["ciphertext"]:
                return self.json(400, {"error": "ciphertext must be an armored age file"})
            jid = f.get("job")              # owner API 1.10: the exact open handover job that made this copy
            jid = int(jid) if isinstance(jid, str) and jid.isdigit() else jid
            if isinstance(jid, bool) or not isinstance(jid, int):
                return self.json(400, {"error": "job is required: the handover job that made this copy"})
            with LOCK:
                if f["recipient"] not in agents():      # a delete or a rename took the name while this call waited
                    return self.json(404, {"error": "unknown agent"})
                job = q1("SELECT * FROM jobs WHERE id=?", (jid,))
                if not job or job["agent"] != f["sender"] or job["kind"] != "handover" or job["target"] != f["recipient"]:
                    return self.json(404, {"error": f"no handover job {jid} of {f['sender']} for {f['recipient']}"})
                t = q1("SELECT * FROM tasks WHERE id=?", (job["task"],))
                if job["finished"] or not t or t["owner"] != f["sender"] or t["state"] in TERMINAL:
                    return self.json(409, {"error": "this handover job or its task has ended"})
                if active_hold(t["id"]):
                    return self.json(409, {"error": "the task of this handover job is paused or stopped"})
                refused = login_refusal(f["sender"], t, job["login"] or "", "handover", job["target"] or "", confirm=True)
                if refused:
                    return self.json(409, {"error": refused})
                if q1("SELECT id FROM sealed WHERE job=?", (jid,)):
                    return self.json(409, {"error": f"handover job {jid} already made its copy"})
                source = job["login"].lower()
                if source.startswith("sealed:"):            # a copy of a copy keeps the first source login
                    first = q1("SELECT login FROM sealed WHERE id=?", (int(source.split(":", 1)[1]),))
                    source = first["login"] if first else None
                sid = ins("INSERT INTO sealed(sender,recipient,task,label,ciphertext,created,login,job) "
                          "VALUES(?,?,?,?,?,?,?,?)", (f["sender"], f["recipient"], tref(t["id"]), f.get("label") or "",
                                                      f["ciphertext"], now(), source, jid))
            log(f["sender"], f"sealed handover S-{sid} \"{f.get('label') or ''}\" for {f['recipient']}")
            return self.json(200, {"ok": True, "id": sid, "ref": f"sealed:{sid}"})
        if parts == ["secrets"]:
            if not self.owner_allowed():        # only you say which logins the hub must watch for
                return
            f = self.form()
            if not f.get("label") or not f.get("salt") or not re.fullmatch(r"[0-9a-f]{64}", f.get("hash") or ""):
                return self.json(400, {"error": "label, salt and a sha256 hash are required"})
            try:
                length = int(f.get("len") or 0)
            except (TypeError, ValueError):
                length = 0
            with login_change("saved"):
                q("DELETE FROM secrets WHERE label=?", (f["label"],))
                ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
                    (f["label"], f["salt"], f["hash"], length if length >= 8 else None, f.get("username") or ""))
            log("owner", f"registered the fingerprint of login \"{f['label']}\"")
            return self.json(200, {"ok": True})
        if parts == ["site", "login"]:
            f = self.form()
            user = (f.get("username") or "").strip()
            signed = practice_login(user, f.get("password") or "")
            if signed:
                session = secrets.token_hex(16)
                kv_set("site_session", session)
                kv_set("site_user", user)
                log("site", f"a sign-in to the practice site succeeded as {user}" +
                    (f" with the made login {signed[1]}" if signed[1] else ""))
                return self.send(303, b"", headers={"Location": "/site/account",
                                                    "Set-Cookie": f"pilot={session}; Path=/; HttpOnly"})
            log("site", "a sign-in to the practice site FAILED")
            return self.send(200, site_page("Pilot site: sign in", "<p style='color:#b00'>Wrong login.</p>" + LOGIN_FORM),
                             "text/html; charset=utf-8")
        if parts == ["site", "check"]:      # build plan 04, S6: the practice page's code, typed by a person
            with LOCK:
                page = check_step(self.form())
            return self.send(200, page, "text/html; charset=utf-8", {"Cache-Control": "no-store"})
        if parts == ["site", "mfa"]:
            page, token = mfa_step(self.headers.get("Cookie"), self.form())
            if page:
                return self.send(200, page, "text/html; charset=utf-8", {"Cache-Control": "no-store"})
            return self.send(303, b"", headers=dict({"Location": "/site/mfa"}, **(
                {"Set-Cookie": f"pilot_mfa={token}; Path=/site/mfa; HttpOnly"} if token else {})))
        self.json(404, {"error": "not found"})

    def back(self):
        if "json" in (self.headers.get("Accept") or ""):
            return self.json(200, {"ok": True})
        self.send(303, b"", headers={"Location": "/board"})

    def mcp(self, agent, context=None):
        if agent not in agents():
            return self.json(404, {"error": f"unknown agent '{agent}'"})
        self.works_for(agent)
        if not self.session_allowed(agent, context):
            return
        try:
            msg = json.loads(self.body() or b"null")
        except ValueError:
            return self.json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        know(agent)
        batch = msg if isinstance(msg, list) else [msg]
        out, headers = [], {}
        for m in batch:
            if isinstance(m, dict) and "method" in m and "id" in m:
                out.append(rpc(agent, m, headers, context, self.credential))
        if not out:
            return self.send(202, b"")
        self.json(200, out if isinstance(msg, list) else out[0], headers)


class CloudUnixHandler(Handler):
    """Hub request handler for the dedicated Founderizer Cloud Unix domain socket (Track B · B1).

    Only reachable by the `cloud_gate.py` process over a restricted Unix socket (`0o600` default, optional OS peer
    UID check). Enforces defense-in-depth route allowlisting (`/health` + `/ui/*`), exact `Host:` matching against
    the configured cloud hostname, strict browser-header refusal, pre-dispatch certificate verification on every
    `/ui/*` path (so unauthenticated `/ui/*` routes never answer an unknown/revoked/removed cert), and per-device
    mTLS certificate + bearer token authorization (never weakening the hub's normal TCP `Handler`).
    """
    cloud_socket = True

    def setup(self):
        super().setup()
        # Unix stream sockets have no TCP IP; pin a non-IP sentinel so no address_of() rule ever matches.
        self.client_address = ("cloud-unix", 0)

    def address_string(self):
        if hasattr(self, "headers") and self.headers:
            return cloud_hub.sanitize_source_ip(self.headers.get("X-Cloud-Source")) or "cloud-unix"
        return "cloud-unix"

    def host_allowed(self):
        allowed = getattr(self.server, "cloud_hosts", frozenset())
        given = self.headers.get_all("Host") or []
        if len(given) == 1 and given[0].strip().lower() in allowed:
            return True
        self.send(421, b"", headers={"Connection": "close"})
        return False

    def origin_allowed(self):
        if self.headers.get_all("Origin") or self.headers.get_all("Sec-Fetch-Site"):
            self.json(403, {"error": "browser requests are not accepted on the cloud socket"})
            return False
        return True

    def _cloud_gate_route(self):
        try:
            self._cloud_cert = None
            self.ui_device = None
            # S2: verify OS peer UID when configured on the cloud Unix socket server.
            expected_uid = getattr(self.server, "cloud_gate_uid", None)
            if expected_uid is not None:
                actual_uid = cloud_hub.peer_uid(self.connection)
                if actual_uid != expected_uid:
                    self.close_connection = True
                    self.json(403, {"error": "unauthorized local peer on cloud socket", "auth": "cloud_peer_uid"},
                              headers={"Connection": "close"})
                    return False
            if not cloud_hub.cloud_route_allowed(self.command, self.path):
                self.close_connection = True
                self.json(404, {"error": "not found"}, headers={"Connection": "close"})
                return False
            if not self.host_allowed() or not self.origin_allowed():
                self.close_connection = True
                return False
            # S6: every /ui/* route on the cloud socket MUST present an active, non-revoked, non-removed device cert
            # BEFORE route dispatch (so open routes like /ui/owner/enroll never answer unknown/revoked callers).
            if self.path.split("?", 1)[0] != cloud_hub.HEALTH_PATH:
                if self._cloud_cert_lookup() is None:
                    self.close_connection = True
                    return False
            return True
        except Exception:
            print_fault("cloud_gate_route")
            self.close_connection = True
            with contextlib.suppress(OSError):
                self.json(500, {"error": "internal server error"}, headers={"Connection": "close"})
            return False

    def do_GET(self):
        if self._cloud_gate_route():
            super().do_GET()

    def do_HEAD(self):
        if self._cloud_gate_route():
            super().do_HEAD()

    def do_POST(self):
        if self._cloud_gate_route():
            super().do_POST()
        else:
            self.cloud_refused_body()

    def do_PUT(self):
        if self._cloud_gate_route():
            super().do_PUT()
        else:
            self.cloud_refused_body()

    def do_DELETE(self):
        if self._cloud_gate_route():
            super().do_DELETE()

    def cloud_refused_body(self):
        """After a refusal before the route (_cloud_gate_route: an unknown, revoked or removed certificate, a route or
        a Host of no cloud request): the body's bytes, read and dropped (refused_body_drop), as the hub's port does
        for its refusals before a body. A close with bytes unread resets the connection, and the gate then gives the
        device a 502 or nothing in place of its 403, so a revoked phone could not tell that it was revoked."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except (ValueError, AttributeError):
            return
        most = max(GOOGLE_UPLOAD_MAX, OUTPUTS_BODY_MAX, ATTACH_MAX)        # do_POST's own bound of a body
        if 0 < n <= most and not self.headers.get_all("Transfer-Encoding"):
            with contextlib.suppress(OSError):
                self.refused_body_drop(n)


# ---------------------------------------------------------------- the Cloud servers' own socket (T-18135)

# Every request that the servers' own socket takes, and no other: the methods, the path, and the one query of a route
# that takes just one. It is the hub's copy of cloud_worker_routes.json: each program on the servers' way to the hub
# holds a copy of its own, and test_private_cloud_servers.py compares this one with that file, row by row.
CLOUD_WORKER_WORDS = {
    "agent": r"(?P<agent>[a-z][a-z0-9-]{1,30})",
    "server": r"(?P<server>[a-z][a-z0-9-]{1,30})",
    "token": r"(?P<token>[A-Za-z0-9_-]{16,128})",
    "repo": r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}",
    "id": r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
    "number": r"[1-9][0-9]{0,17}",
    "sha256": r"[0-9a-f]{64}",
}
CLOUD_WORKER_ROUTES = (
    ("GET", "/health"), ("GET", "/events/{agent}"), ("POST", "/helper/status/{agent}"),
    ("POST", "/helper/session/{agent}"), ("POST", "/helper/events/{agent}"), ("POST", "/helper/ack/{agent}"),
    ("POST", "/helper/control/{agent}"), ("POST", "/helper/chat-stop/{agent}"), ("POST", "/helper/limit/{agent}"),
    ("POST", "/helper/presence/{agent}"), ("POST", "/helper/turn/{agent}"), ("POST", "/helper/usage/{agent}"),
    ("POST", "/helper/takeover/{agent}"), ("POST", "/helper/mint/{agent}"), ("POST", "/helper/repo-upstream/{agent}"),
    ("POST", "/helper/integrations/{agent}"), ("POST", "/helper/mcp/program/{agent}"),
    ("POST", "/helper/dialog/{agent}/{id}"), ("POST", "/helper/fresh/{agent}/{id}"),
    ("POST", "/helper/job/{agent}/{id}"), ("POST", "/helper/trigger/{agent}/{number}"),
    ("POST", "/helper/deposit/{agent}/{number}"), ("POST", "/helper/withdraw/{agent}/{number}"),
    ("POST", "/helper/conversations/{agent}/{number}/start"), ("GET POST", "/helper/desktop/{agent}/{id}"),
    ("GET POST", "/helper/login/{agent}/{id}"), ("GET POST", "/helper/knowledge/{agent}"),
    ("PUT", "/helper/blobs/{agent}/{sha256}"), ("GET", "/helper/blobs/{agent}/{sha256}"),
    ("POST", "/helper/outputs/{agent}"), ("GET", "/helper/outputs/{agent}/T-{number}"),
    ("POST", "/helper/pages/{agent}"), ("POST", "/helper/vault/{agent}(?:/(?:fingerprints|created|read|signed))?"),
    ("POST", "/helper/vault/{agent}/swap"), ("GET POST DELETE", "/mcp/{agent}(?:/{id}/{id}/{id})?"),
    ("POST", "/hook/permission/{agent}/{id}"), ("POST", "/hook/activity/{agent}/{id}"), ("GET", "/sealed/{id}"),
    ("POST", "/sealed"), ("GET", "/attachment/file/{token}"), ("POST", "/attachment/file/{token}"),
    ("GET", "/google/file/{token}"), ("POST", "/google/file/{token}"), ("POST", "/server/{server}/status"),
    ("GET", "/server/{server}/jobs"), ("POST", "/server/{server}/jobs/{number}"), ("POST", "/server/{server}/signin"),
    ("POST", "/server/{server}/egress"), ("POST", "/server/{server}/homes"),
    ("GET", "/code/{repo}/info/refs", "service=git-upload-pack"), ("POST", "/code/{repo}/git-upload-pack"),
)
CLOUD_WORKER_PATHS = [(row[0].split(), re.compile(row[1].format(**CLOUD_WORKER_WORDS), re.ASCII), row[2:])
                      for row in CLOUD_WORKER_ROUTES]
CLOUD_NO_AGENTS = ("join", "owner")     # names that are no agent there, in a path and in X-Fleet-Caller


def cloud_worker_route(method, target):
    """(status, methods) of a request on the servers' own socket, from its raw request line: 200 for one that is in
    CLOUD_WORKER_ROUTES, 405 for another method of a path that is there, with the methods that the path takes, else
    404. The path is compared whole and before any decoding, so one with `%`, `//`, `..` or a `/` at its end is none."""
    path, _, query = target.partition("?")
    takes = []
    for methods, pattern, asked in CLOUD_WORKER_PATHS:
        found = pattern.fullmatch(path)
        if found and found.groupdict().get("agent") not in CLOUD_NO_AGENTS and (not asked or query == asked[0]):
            takes += methods
    return 200 if method in takes else 405 if takes else 404, takes


def cloud_worker_headers(headers):
    """(digest, name) of the server's certificate in the five headers of the servers' gate, or None when they are not
    exactly those five, each there once and in its form. Another X-Cloud-* is a refusal too, and no value is corrected
    first: a digest in upper case is none. Never cloud_hub.parse_cloud_headers, the owner's reader, which takes both.
    The source address is read for its form only: it is no identity."""
    given = {}
    for name, value in headers.items():
        if name.lower().startswith("x-cloud-"):
            given.setdefault(name.lower(), []).append(value)
    version, ca, digest, cn, source = (given.pop(name, []) for name in (
        "x-cloud-gate-version", "x-cloud-ca", "x-cloud-device-tbs-sha256", "x-cloud-device-cn", "x-cloud-source"))
    if given or version != ["2"] or ca != ["worker"] or not len(digest) == len(cn) == len(source) == 1:
        return None
    if not cloud_hub.HEX64.fullmatch(digest[0]) or not cloud_hub.WORKER_ID.fullmatch(cn[0]) or \
            cloud_hub.sanitize_source_ip(source[0]) != source[0]:
        return None
    return digest[0], cn[0]


class CloudServersServer(HubServer):
    """The server of the Cloud servers' own socket (cloud_servers_start opens it; `conf`: cloud_servers_config's). Its
    long waits and its uploads take the places of `port`, the server of the hub's port, so that both together stay in
    the hub's limits. Its connections have places of their own, so that idle ones on the port keep no server out."""
    address_family = socket.AF_UNIX

    def __init__(self, path, conf, port=None):
        super().__init__(path, CloudServersHandler, bind_and_activate=False)
        self.socket.close()             # in its place comes the socket that cloud_hub makes, with its checks of the path
        self.socket = cloud_hub.create_cloud_socket(path, CloudServersHandler, mode=conf["socket_mode"],
                                                    allow_uid=conf["gate_uid"]).socket
        self.socket.listen(self.request_queue_size)
        self.server_name, self.server_port = "cloud-servers", 0
        self.cloud_hosts, self.cloud_gate_uid = conf["hosts"], conf["gate_uid"]
        self.long_slots = getattr(port, "long_slots", self.long_slots)
        self.upload_slots = getattr(port, "upload_slots", self.upload_slots)

    def service_actions(self):
        """And the loop ends once the owner's socket ended (CLOUD_SOCKET_ACTIVE): a hub that stops, and lets its calls
        end first (after_serving), takes no new connection here either."""
        super().service_actions()
        if not CLOUD_SOCKET_ACTIVE:
            self._BaseServer__shutdown_request = True


class CloudServersHandler(Handler):
    """The hub's request handler on the Cloud servers' own socket. Only the servers' gate calls it (its OS user), and
    it says with each request which server's certificate the request came with. Before any route, whatever the method,
    cloud_worker_admitted asks for the gate's user, a route of CLOUD_WORKER_ROUTES, the Host and no browser, the
    certificate's headers and the certificate's row. Then the route runs as on the port, with its own checks, in which
    calls_from compares the certificate's server and never an address. It is no `cloud_socket`: that flag is the
    owner's socket's, whose rules (a device, no agent key) are none of a server's."""
    servers_socket = True
    server_cert = None          # (digest, name) of this request's certificate, once it was good
    host_allowed, origin_allowed = CloudUnixHandler.host_allowed, CloudUnixHandler.origin_allowed
    cloud_refused_body = CloudUnixHandler.cloud_refused_body

    def setup(self):
        super().setup()
        self.client_address = ("cloud-servers", 0)      # a word and no address, so no rule of an address ever matches

    def long_wait_admitted(self):
        """The end of parse_request, so no request of any method comes past it: first the checks before the route
        (cloud_worker_admitted), then the port's own. A refusal ends the connection, with the body read and dropped,
        so that the gate reads the answer and no reset."""
        self.server_cert, self.client_address = None, ("cloud-servers", 0)
        try:
            if self.cloud_worker_admitted():
                return super().long_wait_admitted()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            print_fault()
            with contextlib.suppress(OSError):
                self.json(500, {"error": "Founderizer error"}, {"Connection": "close"})
        self.close_connection = True
        self.cloud_refused_body()
        return False

    def cloud_worker_admitted(self):
        """The checks before a route, in this order, or False with the answer sent."""
        if cloud_hub.peer_uid(self.connection) != self.server.cloud_gate_uid:
            self.json(403, {"error": "only the servers' gate may call here", "auth": "cloud_peer_uid"},
                      {"Connection": "close"})
            return False
        status, takes = cloud_worker_route(self.command, self.requestline.split()[1])
        if status != 200:
            self.json(status, {"error": "not found" if status == 404 else "this path does not take this method"},
                      {"Connection": "close", **({"Allow": ", ".join(takes)} if takes else {})})
            return False
        if not self.host_allowed() or not self.origin_allowed():
            return False
        cert = cloud_worker_headers(self.headers)
        server, why = cloud_server_of(*cert) if cert else (None, "invalid")
        if why:
            return self.cert_refused(why, cert)
        self.server_cert, self.client_address = cert, (f"server {server}", 0)
        return True

    def cert_server(self):
        """(server, None) of this request's certificate, or (None, why), read again at each question: a certificate
        can end while a call waits (GET /events)."""
        return cloud_server_of(*self.server_cert) if self.server_cert else (None, "invalid")

    def calls_from(self, machine, unpinned=False):
        """The certificate's server is `machine`. A machine with no address (`unpinned`) opens nothing here."""
        return bool(machine) and self.cert_server()[0] == machine

    def not_from(self, who, moved=False):
        """The refusal of a call for `who` from another server: `moved` where the port says so, else cloud_placement,
        in words that do not say where that agent is. When the certificate ended while the call waited, the refusal is
        the certificate's."""
        why = self.cert_server()[1]
        if why:
            return self.cert_refused(why, self.server_cert)
        log("hub", f"REFUSED a call from {self.client_address[0]} that claimed to be {who}")
        self.json(403, {"error": f"This server isn't the one assigned to {who}. Check the servers in your team settings.",
                        "auth": "moved" if moved and moved_away(who, self.calls_from) else "cloud_placement"})
        return False

    def link_here(self, link):
        """True when the agent that the one-time `link` was made for runs on the certificate's server."""
        return link is not None and not unplaced(link["agent"]) and self.calls_from(machine_of(link["agent"]))

    def cert_refused(self, why, cert):
        """The 403 for a certificate that is no server's now, with the header that tells the gate so, which no other
        answer has. One line in the log for each certificate and reason, HOSTS_LOGGED of them until a restart. False."""
        shown = cert[0][:16] if cert else ""
        with REFUSED_LOCK:
            first = ("cloud-cert", shown, why) not in REFUSED_HOSTS and len(REFUSED_HOSTS) < HOSTS_LOGGED
            if first:
                REFUSED_HOSTS.add(("cloud-cert", shown, why))
        if first:
            log("hub", f"REFUSED a Cloud server's certificate ({why}): {shown or 'its headers are not in their form'}")
        self.json(403, {"error": f"this server's certificate is not valid here: {why}", "auth": f"cloud_cert_{why}"},
                  {"X-Cloud-Cert-Refused": why, "Connection": "close"})
        return False


def key_by_server(agent):
    """True for an agent whose machine's own server service registers its key, at an install (INSTALL_KEY): its helper
    may not register one (helper_key), so only that service or the owner gives it one."""
    machine = (agents().get(agent) or {}).get("machine")
    return bool(machine) and INSTALL_KEY in server_features(machine)


def keyless_words(agent):
    """Why an MCP call of an agent with no key is refused (owner API 1.336), in words that are true for its machine."""
    if key_by_server(agent):
        machine = agents()[agent]["machine"]
        return (f"{agent} has no agent key: the server service of {machine} registers its key, at an install, or the "
                f"owner does; until then no session of it runs")
    return (f"{agent} has no agent key yet: its helper registers one first, and this session must start again with "
            f"its credential")


def binding_matches(row, context):
    """True when a session credential was given for this MCP route (owner API 1.12): the standing session (no
    context), an owner chat of this generation, or this attempt of this task in this generation."""
    if context is None:
        return row["kind"] == "standing"
    generation, task, attempt = context
    if row["generation"] != generation:
        return False
    if task == "owner-chat":
        return row["kind"] == "chat"
    if task == "conversation":          # /mcp/<agent>/<generation>/conversation/<id>: the id stands in task
        return row["kind"] == "conversation" and str(row["task"]) == str(attempt)
    try:
        return row["kind"] == "task" and row["task"] == parse_task(task) and row["attempt"] == int(attempt)
    except (ToolError, ValueError, TypeError):
        return False


def rpc(agent, m, headers, context=None, credential=None):
    """One JSON-RPC call of an MCP session. credential: the SHA-256 of the session credential it came with, if any."""
    mid, method, params = m.get("id"), m.get("method"), m.get("params") or {}
    if not isinstance(params, dict):        # the caller's mistake, and not a fault of the hub
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "params must be an object"}}
    try:
        if method == "initialize":
            want = params.get("protocolVersion")
            headers["Mcp-Session-Id"] = uuid.uuid4().hex
            info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
            client = " ".join(CONTROL.sub(" ", f"{info.get('name') or 'a client'} {info.get('version') or ''}").split())
            with LOCK:      # C9: the end of the keep, then the sign of a session, in one hold of the lock
                first_session(agent)    # a runtime's first MCP call is a session, with or without a credential
                q("UPDATE agents SET client=? WHERE name=? AND client IS NOT ?", (client[:60], agent, client[:60]))
                with area("quiet"):
                    q("UPDATE agents SET client_seen=? WHERE name=?", (now(), agent))
            result = {"protocolVersion": want if want in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[1],
                      "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "founderizer-hub", "version": "0.1"},
                      "instructions": (conversation_instructions(agent, context)
                                       if conversation_context(agent, context) else
                                       f"You are '{agent}' in its direct owner chat. Read messages without a task id; "
                                       "reply to the owner with tell_owner using the request UUID in in_reply_to, and "
                                       "to an agent with message_agent and its AM id in in_reply_to. Discussion only; "
                                       "no task execution here: when the owner asks you in their own words to do work, "
                                       "open it with start_task and the request UUID of their message (and with needs, "
                                       "when the work cannot be done without a browser or the screen), and it runs in "
                                       "its own task session; its result comes back here by itself, and you tell "
                                       "them with message_owner. A key or a login that the owner wants you to use and "
                                       "the fleet does not hold: ask them with request_secret, in reply to their "
                                       "message, never in words." + chat_kpi_text(agent)
                                       if chat_context(agent, context) else
                                       f"Team tools of Founderizer. You are '{agent}'. Execution work is a task; follow RULES.md.")}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            CALL.credential = credential        # R20: the packs that this session turned on (session_packs)
            result = {"tools": tools_listed(agent, context)}
            # **What the standing session is running with.** The manager's session stands for days, so this is the
            # only record of which contract it got; a worker's session is one task long and asks again with it.
            if context is None and agents().get(agent, {}).get("role") == "manager":
                kv_set("tools:" + agent, tool_contract(agent))
            if credential and chat_context(agent, context):
                chat_listed(credential)
            listed_window(agent, context)
        elif method == "tools/call":
            with area("quiet"):
                q("UPDATE agents SET client_seen=? WHERE name=? AND client IS NOT NULL", (now(), agent))
            if context and re.fullmatch(r"T-[1-9][0-9]{0,17}", str(context[1])) and str(context[2]).isdigit():
                # plan C6: the attempt came up, at its first call on its own route, with or without a credential
                q("UPDATE attempts SET started=? WHERE task=? AND attempt=? AND started IS NULL",
                  (now(), parse_task(context[1]), int(context[2])))
            # read_attachment puts the owner's picture here (CALL.picture), and this answer sends it after the words:
            # None before the call, so that no picture of an earlier call on this thread rides along
            CALL.picture = None
            CALL.credential = credential        # R20: enable_capabilities keeps the packs for this credential
            with diagnostics.counted("tool ", known_tool, params.get("name")):
                text, is_error = call_tool(agent, params.get("name"), params.get("arguments") or {}, context)
            picture, CALL.picture = CALL.picture, None
            result = {"content": [{"type": "text", "text": text}] + ([picture] if picture and not is_error else []),
                      "isError": is_error}
            # the tool that ran: call_capability's is the one that it names (R20), whose answer is as it would be
            called = params.get("name")
            if called == "call_capability" and isinstance(params.get("arguments"), dict):
                called = params["arguments"].get("name")
            # plan P9.4: a task's unread messages come with the answer of its session's other fleet calls, as a block
            # of their own, so the tool's answer stays what it is and the session needs no read_messages for them
            if not is_error and context and re.fullmatch(r"T-[1-9][0-9]{0,17}", str(context[1])) and \
                    called not in NO_TAIL and role_of(agent) in ("worker", "lead"):
                CALL.context = context              # the read is the session's own, fenced as its call was
                try:
                    tail = unread_tail(agent, parse_task(context[1]), len(text.encode(errors="replace")))
                except ToolError:
                    tail = ""                       # the tail never costs the call its answer
                finally:
                    CALL.context = None
                if tail:
                    result["content"].append({"type": "text", "text": tail.lstrip("\n")})
        elif method == "resources/list":
            result = {"resources": []}
        elif method == "resources/templates/list":
            result = {"resourceTemplates": []}
        elif method == "prompts/list":
            result = {"prompts": []}
        elif method == "logging/setLevel":
            result = {}
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    except Exception as e:
        if agent not in agents():       # it left the fleet while its call ran: no error of the hub's (Handler.gone)
            raise
        print_fault()
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": f"Founderizer error: {e}"}}
    finally:
        CALL.credential = None          # no other request of this thread reads this session's packs
    return {"jsonrpc": "2.0", "id": mid, "result": result}


LEAK_PIECE = 256        # rows of one table that leak_scan reads in one hold of LOCK


# The text columns of the records that leak_scan reads for a registered login, and the count of session credentials
# (token_count, T-12849) for a whole credential
LEAK_COLUMNS = {"tasks": ("title", "details", "done_when", "goal", "what", "where_", "how", "check_note", "job_name",
                "plain"),
    "notes": ("text",), "questions": ("text", "answer"), "prompts": ("input", "reason"),
    "rules": ("input",), "needs": ("title", "why", "todo", "answer"), "events": ("text", "extra"),
    "reminders": ("note", "ci"), "outbox": ("text",), "log": ("what",),
    # each tool call: its arguments and the start of its answer. call_tool keeps no login there that was
    # registered when the call came, but a login that the owner registers after the call stays
    "calls": ("args", "detail"),
    # a job: also the texts of create_login and save_key, and the request and the answer of call_api
    "jobs": ("login", "result", "label", "username", "url", "selector", "source_url", "path", "body", "auth",
             "headers", "response"),
    "sealed": ("label", "task"), "ui_requests": ("text", "edits", "asked"),
    "owner_reports": ("text", "about"),
    "agent_messages": ("text",), "thread_events": ("data",), "holds": ("note", "detail"),
    "outcomes": ("title", "note"),
    # a Shell-off session's own words, the customer's email that it gives, and a closing agent's words for
    # the customers of the tickets that its fix covers
    "duty_reports": ("summary", "email", "for_customer"), "report_questions": ("words", "email"),
    "case_notices": ("words",),
    "ui_controls": ("body", "result"), "chat_out": ("text", "error"), "chat_ignored": ("name", "preview"),
    "standing": ("words", "measure", "how", "ended_why"),
    # AUTONOMY.md P6: the words the history keeps, masked when they were indexed but not for a login the
    # owner registered after that
    "history": ("text",)}


def leak_scan():
    """Look for any registered login in everything the hub has stored.

    It reads each table in pieces of LEAK_PIECE rows, in the order of their rowid, and holds LOCK only for the read of
    one piece: the search of the texts runs with no lock held. On the owner's hub (22 November 2026) calls had 157 MiB,
    and thread_events, events and history had 187 MiB together. One read of a whole table held LOCK until SQLite gave
    its last row, and every other caller of the hub waited, with all the rows of that table in memory."""
    found = []
    tables = LEAK_COLUMNS
    for table, cols in tables.items():
        after = None            # the rowid of the last row of the piece before, or None for the first piece
        while True:
            rows = q(f"SELECT rowid AS rid, {', '.join(cols)} FROM {table}"
                     f"{'' if after is None else ' WHERE rowid > ?'} ORDER BY rowid LIMIT ?",
                     (() if after is None else (after,)) + (LEAK_PIECE,))
            for row in rows:
                if secret_hit(*[row[c] for c in cols]):
                    found.append(f"{table} row {row['rid']}")
            if len(rows) < LEAK_PIECE:
                break
            after = rows[-1]["rid"]
    return found


def settle_stopped_calls(restored=False):
    """The calls that were waiting when the hub last stopped are gone: say so in the records, at the start.

    A permission prompt is answered through the hook call that waits for it, so with the call gone the prompt is
    expired -- and its task waits on it no more. That second half was missing: the task stayed input-required on a
    prompt nothing could answer, so its silence was never nudged and every list said it waited on P-<id> for the
    rest of its life. A question is different: it is still asked, and its answer still reaches the task."""
    q("UPDATE questions SET waiting=0")
    # A hook that polls (plan C7) asks again after the hub's start, so its prompt is still open and is still decided.
    q("UPDATE prompts SET decision='expired', decided=? WHERE decision IS NULL AND IFNULL(polls, 0)=0", (now(),))
    q("UPDATE tasks SET state='working', waiting_on=NULL WHERE state='input-required' AND waiting_on LIKE 'P-%' AND "
      "waiting_on NOT IN (SELECT 'P-' || id FROM prompts WHERE decision IS NULL)")
    with transaction():         # a task that the owner's secret still holds waits on it again (secret_requests)
        for r in DB.execute(f"SELECT j.value AS task FROM needs n, json_each(n.secret, '$.tasks') j "
                            f"WHERE {SECRET_WAITS}").fetchall():
            secret_rewait(r["task"])
    # A request or a login that the vault had taken can have taken effect while the hub was down. It used to be
    # finished as not done, the vault's own report of it was refused, and the agent was free to send it again with a
    # new request_id -- a payment twice. Its outcome is unknown instead, as when its helper does not answer in time:
    # the job stays open, the vault's report is still taken, and a request gets the unknown outcome that gates a
    # second send. A job with an unknown outcome already stays as it is. Only what the vault never took is not done.
    #
    # All of that is for a call that the stop cut. A job whose call was answered "still running" (plan C7: `returned`)
    # is not one: its agent was told that the outcome comes as a message, its helper sends the report until a hub
    # takes it, and a helper that lost the job says so in its poll (lost_jobs). So a start leaves it open, with no
    # outcome of the hub's own. It was ended here as "the hub restarted" with no word to its task, and the helper's
    # report then got 409, which a helper reads as "the hub has it" and drops. A stop gives that answer to each call
    # that waits on such a helper (STOPPING), so that was every one of its jobs that was open at a stop.
    for job in q("SELECT * FROM jobs WHERE finished IS NULL AND unknown IS NULL AND released IS NOT NULL "
                 "AND returned IS NULL AND kind='request'"):
        request_unknown(job, "the hub restarted while the vault had this request.")
    q("UPDATE jobs SET unknown=?, result=? WHERE finished IS NULL AND unknown IS NULL AND released IS NOT NULL "
      "AND returned IS NULL AND kind IN ('create','capture')", (now(), "the hub restarted while the vault had this item."))
    # A sign-in or a handover takes no request_id, so "not done" left nothing to stop a second form fill or a second
    # sealed copy: its outcome is unknown too, as when its helper loses it (lost_jobs).
    with transaction():
        for job in DB.execute("SELECT * FROM jobs WHERE finished IS NULL AND unknown IS NULL AND released IS NOT "
                              "NULL AND returned IS NULL AND kind IN ('signin','handover')").fetchall():
            job_unknown_rows(job, "the hub restarted while the vault had this login open.", now())
    q("UPDATE jobs SET ok=0, result='the hub restarted', finished=? WHERE finished IS NULL AND unknown IS NULL "
      "AND returned IS NULL", (now(),))
    # P1 T6: a person's Send of a draft that a stop cut. Claimed (`sending`): it can have gone out, so its outcome is
    # unknown, as an agent's gmail_send that a stop cut; taken and not claimed (`started`): no Google call was made, so
    # nothing went, unless this start follows a restore (restored), whose copy can have been made before a claim and a
    # send that the lost hours held: then it is unknown too. Its task reads which, once
    with transaction():
        for r in DB.execute("SELECT a.id, a.agent, json_extract(c.receipt, '$.state') state FROM acts a JOIN "
                            "tool_commands c ON c.agent=a.agent AND c.request_id=a.id WHERE a.kind='draft' AND "
                            "a.started IS NOT NULL AND c.tool='gmail_send' AND json_valid(c.receipt) AND "
                            "json_extract(c.receipt, '$.state') IN ('started','sending')").fetchall():
            if r["state"] == "sending" or restored:
                draft_send_end_rows(r["id"], r["agent"], "unknown", "the hub's records were restored from a copy "
                                    "made while it sent the mail" if restored and r["state"] == "started" else
                                    "the hub stopped while it sent the mail", now())
            else:
                draft_send_end_rows(r["id"], r["agent"], "failed", "the hub stopped before it sent the mail", now())
    need_draft_settle(restored)         # and the email of a Needs-you card, which no card waits for after this


HUB_LOCK = []           # the open lock file of this process's records (hub_lock), held until the process ends


def hub_lock(db_path):
    """One hub process for each database, as there is one helper for each agent: an exclusive lock on
    `<database>.lock`, held until the process ends, so the kernel lets it go however the process stops.

    Everything that main() does after this takes the records as its own: a staged restore replaces their file, the
    start settles the calls and pings of a hub that has stopped, and the timers start. A second process on the same
    records (a start by hand beside the service, or one with another --port) did all of that to a hub that still ran,
    before its own port bind failed. It waits for the lock instead of ending: a start that ended would leave the
    service to restart into the same lock until systemd gave up, and the hub must start (build_schema). Returns the
    file descriptor that holds it."""
    fd = os.open(db_path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"Another hub process holds {db_path}. This one waits until it stops, and then starts.", flush=True)
        fcntl.flock(fd, fcntl.LOCK_EX)
    HUB_LOCK.append(fd)
    return fd


def stop_with_parent(fd):
    """A hub that a test started (--parent-pipe) stops when that test is gone, however the test ended. A test that its
    caller kills with SIGKILL at a time-out runs no cleanup of its own, and on 11 November 2026 ten hubs of such runs
    still served, the oldest for eight days. `fd` is the read end of a pipe whose write end only the test holds, so
    the read ends when the test has ended, and only then."""
    try:
        while os.read(fd, 4096):
            pass
    except OSError:
        pass
    os.kill(os.getpid(), signal.SIGTERM)        # the same stop as the test's own


# The hub's word to systemd that it lives (sd_notify): READY=1 when it serves, and WATCHDOG=1 while it truly works.
#
# On 14 December 2026 the main hub stopped answering for 9.5 minutes: a deadlock of Python's interpreter lock with
# SQLite's own lock of the writer stopped every thread, the stall watch among them, and no check inside the hub could
# see it. systemd's watchdog sees it from outside: the unit's WatchdogSec restarts the service when the pings stop, and
# WatchdogSignal=SIGABRT with faulthandler on writes every thread's stack to the journal first.
#
# So a ping must stop when the hub hangs, and only then. The pinger sends WATCHDOG=1 only when the accept loop turned
# in the last WATCHDOG_TURN_MOST seconds and the hub's lock made progress in the last WATCHDOG_LOCK_MOST seconds: a
# release that freed the lock (its `freed`), or a take of the pinger's own that does not wait. It never waits for
# the lock itself, so a lock that is held for ever stops the pings, and a deadlock of the interpreter lock stops the
# pinger with every other thread. Load alone stops neither: the loop turns, and the lock is let go between the writes.
#
# The words go to the socket that systemd names in NOTIFY_SOCKET (sd_notify). With no such socket, as under
# Type=simple, by hand and in every test, each send is a no-op, and with no WATCHDOG_USEC there is no pinger. The
# environment keeps both names: a restart in place (exec) gives them to the new code, in the same process.
#
# The contract with the unit (T-9118 with T-9119): READY=1 once for each start of the code, after its migrations and
# before it serves, with WATCHDOG_USEC set again to the unit's value; and before an exec
# WATCHDOG_USEC=WATCHDOG_EXEC_USEC, so that the new code's migrations have the start's time and not the watchdog's.

NOTIFY_VAR = "NOTIFY_SOCKET"
WATCHDOG_VAR = "WATCHDOG_USEC"
WATCHDOG_PID_VAR = "WATCHDOG_PID"
WATCHDOG_TURN_MOST = 20.0       # seconds since the accept loop's last turn (it turns every half second, idle too)
WATCHDOG_LOCK_MOST = 60.0       # seconds since the lock's last progress (every legitimate hold is well under the 90 s)
WATCHDOG_PINGS = 6              # pings in one watchdog period: every 15 s for WatchdogSec=90
WATCHDOG_EXEC_USEC = 1_800_000_000      # the watchdog of the new code's start after an exec: the TimeoutStartSec


def sd_notify(words, environ=None):
    """sd_notify: send `words` to systemd's notify socket. True when sent; False with no socket named (no-op), with a
    name that is neither a path nor an abstract name, or on any error of the send."""
    environ = os.environ if environ is None else environ
    path = environ.get(NOTIFY_VAR, "")
    if path.startswith("@"):
        path = "\0" + path[1:]
    elif not path.startswith("/"):
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | getattr(socket, "SOCK_CLOEXEC", 0)) as s:
            s.connect(path)
            s.sendall(words.encode("ascii"))
        return True
    except (OSError, UnicodeError):
        return False


def sd_watchdog_usec(environ=None):
    """The unit's watchdog period in microseconds, which systemd gives in WATCHDOG_USEC (for this process: WATCHDOG_PID
    when it is set); None when the unit has no watchdog."""
    environ = os.environ if environ is None else environ
    pid = environ.get(WATCHDOG_PID_VAR)
    if pid and pid != str(os.getpid()):
        return None
    try:
        usec = int(environ.get(WATCHDOG_VAR, ""))
    except ValueError:
        return None
    return usec if usec > 0 else None


def sd_ready(environ=None):
    """The hub serves now: READY=1, with the unit's watchdog period set again (an exec set it to WATCHDOG_EXEC_USEC).
    True when sent."""
    usec = sd_watchdog_usec(environ)
    return sd_notify("READY=1" + (f"\nWATCHDOG_USEC={usec}\nWATCHDOG=1" if usec else ""), environ)


def sd_before_exec(environ=None):
    """Just before the exec of the new code in this process: its start has WATCHDOG_EXEC_USEC, as a first start has
    the unit's TimeoutStartSec. True when sent."""
    if sd_watchdog_usec(environ) is None:
        return False
    return sd_notify(f"WATCHDOG_USEC={WATCHDOG_EXEC_USEC}\nWATCHDOG=1", environ)


class WatchdogPinger:
    """WATCHDOG=1 every `period` seconds while the hub works (alive). `turned`: a function that gives the monotonic
    time of the accept loop's last turn, or None before the first. `lock`: the hub's lock, with acquire(blocking=False),
    release() and the monotonic time of the last release that freed it in `freed` (0 before one)."""

    def __init__(self, turned, lock, period, send=sd_notify, clock=time.monotonic):
        self.turned, self.lock, self.period, self.send, self.clock = turned, lock, period, send, clock
        self.taken = clock()        # the start counts as progress: the lock had no time yet to show one
        self.stop = threading.Event()

    def lock_moved(self, now):
        """True when the lock made progress in the last WATCHDOG_LOCK_MOST seconds: a release that freed it, or a
        take of the pinger's own, which never waits."""
        if now - max(self.taken, getattr(self.lock, "freed", 0) or 0) <= WATCHDOG_LOCK_MOST:
            return True
        try:
            if not self.lock.acquire(blocking=False):
                return False
        except Exception:
            return False
        try:
            self.taken = self.clock()
        finally:
            self.lock.release()
        return True

    def alive(self):
        now = self.clock()
        turn = self.turned()
        return turn is not None and now - turn <= WATCHDOG_TURN_MOST and self.lock_moved(now)

    def run(self):
        while not self.stop.wait(self.period):
            try:
                if self.alive():
                    self.send("WATCHDOG=1")
            except Exception:       # a ping missed is the watchdog's to judge; the pinger goes on
                pass


def sd_watchdog_start(turned, lock, environ=None):
    """The pinger's thread, started; None when the unit has no watchdog or systemd named no socket."""
    environ = os.environ if environ is None else environ
    usec = sd_watchdog_usec(environ)
    if usec is None or not environ.get(NOTIFY_VAR):
        return None
    pinger = WatchdogPinger(turned, lock, usec / 1e6 / WATCHDOG_PINGS, send=lambda words: sd_notify(words, environ))
    thread = threading.Thread(target=pinger.run, name="watchdog-pings", daemon=True)
    thread.pinger = pinger
    thread.start()
    return thread


def main():
    global DB
    control_sign_take()     # first, before the hub starts any program: no program of the hub gets the signer's socket
    for name in compiled_checked(code_started()):   # first: the next start reads what this one compiled and kept
        print(f"WARNING: The hub could not read back the compiled file {name} and removed it. The "
              f"next start compiles it again.", file=sys.stderr, flush=True)
    # Before the parser, because an update run calls this on the *released* code and must get the same two words
    # from every version that has it, whatever options that version's parser has gained or lost.
    if len(sys.argv) == 3 and sys.argv[1] == "--check-schema":
        return check_schema(sys.argv[2])
    if sys.argv[1:] == [START_CHECK]:       # the proof of a start line, before a unit says it (unit_follows_code):
        print(os.path.realpath(__file__))   # this file ran, and what it compiled and kept was read back above
        return 0
    if sys.argv[1:2] in ([REVIEWER_SETUP_FLAG], [REVIEWER_READBACK_FLAG]):     # root's hubsetup.py reviewer-setup
        return reviewer_setup_main(sys.argv[1:])        # and reviewer-readback, as the hub's user: no service starts
    faulthandler.enable()       # SIGABRT (the watchdog's), SIGSEGV and the like: every thread's stack to the journal
    diagnostics.code_id()       # the lane "Bug reports": this code's id, before a thread or a release moves a file
    threading.excepthook = thread_fault     # and a thread that ends on an error is a fault of the hub too
    sys.setswitchinterval(SWITCH_INTERVAL)      # for every thread of the hub
    ap = argparse.ArgumentParser(description="Founderizer hub")
    ap.add_argument("--host", help="address to listen on; default: the hub machine's address in team.json")
    ap.add_argument("--port", type=int, help="default: the port in team.json")
    ap.add_argument("--db", default=DB_DEFAULT, help="where the hub keeps its records")
    ap.add_argument("--team", default=TEAM_DEFAULT)
    ap.add_argument("--silence", type=float, default=180, help="seconds of no activity before the first nudge")
    ap.add_argument("--question-wait", type=float, default=120, help="seconds before a waiting question is chased")
    ap.add_argument("--manager-silence", type=float, default=120, help="not read since plan C10: the manager's flag "
                    "rests on facts; kept so that an existing service command still starts")
    ap.add_argument("--hook-wait", type=float, default=240, help="seconds a permission prompt waits for a decision")
    ap.add_argument("--job-wait", type=float, default=50, help="seconds a sign-in or handover waits for the helper")
    ap.add_argument("--request-wait", type=float, default=API_WAIT,
                    help="seconds call_api waits for the helper: more than the vault's 60 seconds for the service")
    ap.add_argument("--stop-after", type=float, default=60, help="seconds after delivery before the session is closed")
    ap.add_argument("--offline-after", type=float, default=90, help="seconds without a helper check-in before it counts as offline")
    ap.add_argument("--tick", type=float, default=5)
    ap.add_argument("--chat-apps", help="the chat apps folder with the bridge's key; default: chat-apps next to --db")
    ap.add_argument("--restore", metavar="COPY", help="put a copy of a fleet back on this machine and stop; the "
                                                      "hub service takes it at its next start")
    ap.add_argument("--parent-pipe", type=int, metavar="FD", help="for a test: the read end of a pipe from the test "
                                                                  "that started this hub; the hub stops when it closes")
    ap.add_argument("--teams-dir", help="the folder of this hub's Teams packages; default: teams beside the records "
                                        "of a hub as hub.sh installs one, and none for any other hub")
    ap.add_argument("--teams-source", action="store_true", help="for a rig of the source repository: the Teams files "
                                                                "of this code's own folder, which holds no teams.lock")
    ap.add_argument("--cloud-socket", help="dedicated Unix domain socket for Founderizer Cloud mTLS door (Track B)")
    ap.add_argument("--cloud-ca-dir", help="folder holding the fleet Hub CA key and certificate for Founderizer Cloud")
    ap.add_argument("--cloud-revoked", help="revoked.txt path shared with cloud_gate.py")
    ap.add_argument("--cloud-host", action="append", help="allowed public cloud Host header (repeatable)")
    ap.add_argument("--cloud-gate-uid", type=int, help="expected OS peer UID of cloud_gate.py on --cloud-socket")
    ap.add_argument("--cloud-socket-mode", type=lambda v: int(v, 8), default=None,
                    help="octal permission mode for --cloud-socket (default 0600, never world-accessible)")
    ap.add_argument("--cloud-hub-config", metavar="HUB_JSON", help=f"root's hub.json of a Founderizer Cloud hub; "
                                                                   f"default: {CLOUD_HUB_CONFIG}")
    ap.add_argument("--no-cloud-config", action="store_true", help="never take root's hub.json: for a hub that a "
                    "self-test or a test starts beside the fleet's own hub on its machine (as --parent-pipe does)")
    args = ap.parse_args()
    if args.parent_pipe is not None:        # first, before this hub takes its records
        threading.Thread(target=stop_with_parent, args=(args.parent_pipe,), name="parent-pipe", daemon=True).start()
    CFG.update(silence=args.silence, question_wait=args.question_wait, manager_silence=args.manager_silence,
               hook_wait=args.hook_wait, job_wait=args.job_wait,
               request_wait=args.request_wait,
               stop_after=args.stop_after, offline_after=args.offline_after, tick=args.tick)
    CFG["team_path"] = os.path.abspath(args.team)
    read_code_time()            # the lane "Error reports": the time of this code, once, as its id above (git: the kit)
    CFG["release_floor"] = floor_path(os.path.expanduser("~"))      # DevOps plan 0.1: lifecycle.may_take's floor
    CFG["central_vault"] = CENTRAL_SOCKET       # owner feature central_vault: its socket, which hubsetup.py makes
    cloud_configure(
        socket_path=args.cloud_socket,
        ca_dir=args.cloud_ca_dir,
        revoked_path=args.cloud_revoked,
        hosts=args.cloud_host,
        gate_uid=args.cloud_gate_uid,
        socket_mode=args.cloud_socket_mode,
    )
    # C-M8: root's hub.json of a cloud hub, so its unit needs no --cloud-* flag. Only the fleet's own hub takes it
    # (C2b-M1): a hub that a test or selftest.py starts on the same machine (--parent-pipe, --no-cloud-config) would take
    # the owner's bootstrap, write the real revoked.txt and bind the owner's socket path, and refuse its own /ui routes.
    if args.cloud_hub_config:
        CFG["cloud_hub_config"] = args.cloud_hub_config
    if args.parent_pipe is None and not args.no_cloud_config:
        cloud_load_config()
    branches_lost = None
    try:                        # what a power cut in the middle of a write left, team.json with no bytes among it
        branches_lost = kit_cut_settled()
    except Exception:           # it stops no start: the file is read as it is
        print_fault()
    with open(args.team, encoding="utf-8") as f:
        TEAM.update(json.load(f))
    # The file the hub starts with has passed no check of its own: it is read, never validated. So read the rules
    # here and keep the answer, because a hub must start on a bad file (team_problem, PRODUCT.md 4.8).
    CFG["team_problem"] = team_problem(TEAM)
    host, port = hub_address()
    host, port = args.host or host or "127.0.0.1", args.port or port
    listener = inherited_listener(host, port)   # the open port, from the code before this one (restart_in_place)
    reap_children()                             # and the child processes that it left
    db_path = os.path.expanduser(args.db)
    CFG["db_path"] = db_path
    if os.path.dirname(db_path):
        os.makedirs(os.path.dirname(db_path), mode=0o700, exist_ok=True)
    CFG["teams_source"] = args.teams_source
    teams_folder(args.teams_dir)        # before build_schema, whose last term loads the Teams parts (teams_schema)
    if args.restore:
        return restore_by_hand(args.restore, db_path)
    unit_says = unit_follows_code()     # before the hub takes its records: systemd can start the hub again here
    if unit_says:
        print("WARNING: " + unit_says, flush=True)
    git_says = git_unit_follows_code()  # fleet-git's unit as this code writes it (Door's readers of round 19)
    if git_says:
        print("WARNING: " + git_says, flush=True)
    hub_lock(db_path)           # before anything that takes the records as this process's own
    copy_leftovers_gone(db_path)        # a copy's passing folder that a killed hub left: no copy stays on the host
    replaced_push = kit_push_row_of(db_path)    # a push of the records that a restore may replace now
    restored, restore_says = take_restore(db_path)      # the one moment a hub's records can be replaced
    refused_says = refused_said(db_path)    # the copies that no start took, at each start until a person removes them
    kept_says = kept_restored(db_path, restored)        # a restore's kept secrets (design B1): taken or gone with it
    DB = sqlite3.connect(db_path, check_same_thread=False)
    DB.row_factory = sqlite3.Row
    ensure_topics_wired()                   # before its first statement, which any route can make (topics_wire)
    if not secure_delete_on():              # cleared text is written over on the disk (person_remove, migrate)
        print("WARNING: SQLite did not turn secure_delete on: text that the hub clears can stay in the records' file.",
              flush=True)
    schema_problems = build_schema()        # it raises nothing: a hub that cannot start cannot be reached
    walled, unwalled = wal_on()             # a read of the state reads its own moment, without LOCK (state_moment)
    if walled:
        readers_for(os.path.abspath(db_path))
    try:            # C2b-S2: a cloud hub's fleet id is hub.json's before any thread can ask fleet_id()
        cloud_fleet_checked()
    except Exception as e:      # records of another fleet: the cloud socket stays shut (cloud_start says so again)
        print(f"Founderizer Cloud: {e}. The cloud socket stays shut.", flush=True)
    try:
        os_user_refresh()                   # the hold of one OS user for each agent holds from the first request
    except Exception as e:                  # a damaged row must not stop the start: the sweep makes it again
        print(f"WARNING: the faults of one OS user for each agent could not be read: {e}")
    kv_set("schema_problems", json.dumps(schema_problems) if schema_problems else None)
    if restored:
        capp_restored()         # the copy's tokens can be of a connection that the owner ended after the copy
        try:                    # the backlog's next pass takes the copy's attention as seen (spec A-204 4.4)
            backlog_restored()
        except Exception:
            print_fault()
    own_says = restored_own(db_path)        # what a copy still waits for, and what an older hub's start left
    if not kv_get("db_id"):
        kv_set("db_id", uuid.uuid4().hex[:12])      # helpers use it to notice a new or wiped database
    start_conversations()   # the first lines' marks of before; then plan P1, for a team.json with contacts.v2 on
    if not kv_get("site_phrase"):
        words = ["amber", "birch", "cobalt", "delta", "ember", "fjord", "garnet", "harbor", "indigo", "juniper"]
        kv_set("site_phrase", " ".join(secrets.choice(words) for _ in range(3)) + f" {secrets.randbelow(900) + 100}")
    for k in ("mgr_pending_since", "mgr_screen"):
        kv_set(k, None)
    if CFG["team_problem"]:             # the log is the record of it; the board says it for as long as it holds
        log("hub", CFG["team_problem"])
    for says in schema_problems:        # the records are the hub's own, so the log holds them before anything else
        log("hub", "this database refused a schema step: " + says)
    if unwalled:
        log("hub", f"the records are not in WAL mode, so each read of the state holds the hub's lock: {unwalled}")
    restore_says, *took_own = (restore_says or "").split("\n")      # the line of the copy, and of what went into it
    for line in filter(None, (restore_says, *took_own)):
        log("hub", line)
    for line in refused_says:
        log("hub", line)
    if kept_says:
        log("hub", kept_says)
    if unit_says:
        log("hub", unit_says)
    if git_says:
        log("hub", git_says)
    if own_says:
        log("hub", own_says)
    # owner feature chat_apps: the bridge's key, next to the records (~/.fleet/chat-apps with the default --db), so a
    # test hub with its own --db never writes in ~/.fleet
    CFG["chat_apps_dir"] = os.path.expanduser(args.chat_apps or os.path.join(os.path.dirname(db_path), "chat-apps"))
    # owner feature owner_key: the SHA-256 of the key of the owner's computer, beside the records too, where
    # hubsetup.py's claim writes it (owner_key_dir): a hub that holds none there keeps the address rule
    CFG["owner_key_dir"] = os.path.dirname(os.path.abspath(db_path))
    try:
        google_start()          # the hub's files, sealed before a timer or a request reads them (UI-API.md 1.202, R03)
    except Exception:           # a fault of it stops no start: the file is read as it is, and sealed at a write
        print_fault()
    ensure_bridge_key(rotate=bool(restored))
    chat_tokens_before_confirmed()      # UI-API.md 1.395: the tokens of before count as confirmed, once
    settle_stopped_calls(restored)
    settle_pings()
    if branches_lost:
        kit_branches_told(branches_lost)        # a branch file that names no commit: the hub changed nothing
    kit_leftovers_ended(replaced_push if restored else None, bool(restored))    # a stop's push and clones, before
    #                                                                             the ref is read
    settle_kit_push()           # before the release asks the machines, so they follow the commit that undoes it
    settle_owner_knowledge(restored=bool(restored))     # R15: a restore's owner files, and those still on the ref
    settle_knowledge_reads()    # once: a knowledge read of before keeps the first line of its answer (CALLS_FIRST_LINE)
    outputs_not_copied(bool(restored))                  # R15: the delivered files that the restored copy did not hold
    page_kits_start()           # the artifacts' kits in their folder again, from the records of now
    settle_releases(ask=not restored)
    with LOCK:
        pass_held_releases()    # the rows from before the state `passed`, or from a run that this start ended
    error_reports_started(restored)     # W15: this start in the error report's health, and an early one after a fault
    settle_task_numbers()
    settle_lost_numbers()           # after a restore: above the numbers of the tasks that the copy does not hold
    settle_attachment_numbers()     # a number that an older hub set free (the log), before the hub answers
    settle_handles_gone()       # a WhatsApp account that an older hub removed (the log), before anything is sent
    settle_refused_until()      # the newest call of now: the sweep of the refused calls of before reads up to it
    settle_people_names()
    settle_narrowed_rows()      # person access plan, section 5: the marks of rows of before, before the hub answers
    settle_key_takes()          # once: the takes of clarified key cards that the first build of H2 left wrong
    settle_key_words()          # once, after it: his words of a clarify that the first build of H2 wrote twice
    settle_talk_hands()         # once: the hand of his words under a card from before need_talk.hand (owner API 1.316)
    settle_history_index()      # once: the index holds only its rows' words (15 November 2026), before the hub answers
    settings_checked()          # the team that this hub starts with: a release that brings the check finds what is there
    kit_floor_kept()            # once: what the checkout holds at the first start of the record of its own commits
    key_swap_answered()         # an owner's press of a key swap item that a stop cut before it reached team.json
    settle_first_jobs()         # once: a fleet with a worker now is past its first job (P5 piece J)
    team_plans_pressed()        # owner API 1.214: a plan that the owner pressed, whose steps a stop cut
    settle_store_keys()         # B-520: no store key record of a name that this team lacks, for the same reason
    settle_action_yes()         # D143: no yes of a name that this team lacks, after the team and its plan's steps
    key_swap_checked()          # and the asks for the owner's word, again after a turn of the manager that failed
    settle_avatars()            # each agent with no avatar its avatar, at first by the apps' rule (UI-API.md 1.426)
    settle_item_keys()          # once: a key in a standing item of before the check of its write (B-790)
    catalog_started()           # the record of what the catalog had, before the central vault's thread reads it
    try:
        space_wakes_cancel()        # after a rollback: the open tasks that a newer release started by itself
    except Exception:           # a fault of it stops no start: space_wake_held gives no such task to a machine
        print_fault()
    try:
        settle_ended_sessions()     # T-12849: the credentials of the sessions that ended before this start
    except Exception:           # a fault of it stops no start: the tick's step ends them at its next pass
        print_fault()
    try:
        settle_old_answers()        # once: the answers that an older release gave to a task that is still open (B-595)
    except Exception:           # a fault of it stops no start: the next one tries again
        print_fault()
    try:
        settle_messages_back()      # the people's messages that a stop of the hub kept with a task that is over
    except Exception:           # a fault of it stops no start: the next one looks again
        print_fault()
    # The heartbeat starts here and not at the first complete pass (tick_heartbeat), so that a hub whose very first
    # pass raises -- a bad row is there before the timers are -- is visible on the owner's screen after TICK_WARN
    # instead of for ever reading as a hub that has not ticked yet. A process with no timers thread (every test)
    # writes this key nowhere and is asked nothing.
    kv_set("tick_ok", now())
    spans_kept(db_path)         # the search for logins in the state starts from what the last start searched
    try:
        config_keyed_start(now())   # step (c)'s mark and git daemon before the hub serves a request (a restore)
    except Exception:
        print_fault()
    threading.Thread(target=config_keyed_timer, name="config-keyed", daemon=True).start()
    threading.Thread(target=timers, daemon=True).start()
    threading.Thread(target=central_timer, name="central-vault", daemon=True).start()
    threading.Thread(target=google_revoke_timer, name="google-revokes", daemon=True).start()
    threading.Thread(target=door_timer, name="door-record", daemon=True).start()       # DevOps plan C4
    threading.Thread(target=knowledge_refresher, name="knowledge-pages", daemon=True).start()
    threading.Thread(target=ping_sender, name="pings", daemon=True).start()
    links_start()       # Teams design 4, S1: the members' links start their own two threads, and the start goes on
    threading.Thread(target=ci_watcher, name="ci-waits", daemon=True).start()       # set_reminder ci
    threading.Thread(target=read_watcher, name="read-checks", daemon=True).start()  # a read check of a wake-up rule
    # AUTONOMY.md P6: the records written before this start, into the history, a short step at a time (the backfill)
    threading.Thread(target=history_indexer, name="history-index", daemon=True).start()
    threading.Thread(target=skill_marks_warm, name="skill-marks", daemon=True).start()     # the start list's marks
    # B-374: who could ever write to each repository, from the configuration's history (about 1 s for 1,900 versions)
    threading.Thread(target=repo_writers_start, name="repo-writers", daemon=True).start()
    # B-1543: the changes of access that a stop cut, or that came while no hub ran, get their numbers
    threading.Thread(target=hold_changes_keep, name="hold-changes", daemon=True).start()
    # F14-3, part 3b: the index lets go of the words of session records that the raw sweep took
    threading.Thread(target=history_unindexer, name="history-unindex", daemon=True).start()
    diagnostics.watch_stalls()      # Hub core: a stall names itself in faults (kind "stall"), after the start's own work
    TAILNET_NAMES["names"] = tailnet_names()        # devops task 1.1: the names that a client may call this hub by
    capp_sync_later()           # the connected apps' socket, with guard 6(b) (nothing runs while it cannot be on)
    server = hub_server(host, port, listener)
    server.daemon_threads = True
    CLOUD["port"] = server      # its long waits and uploads count together with those of the servers' own socket
    cloud_start()               # Track B · B2b: bind cloud Unix socket only AFTER TCP bind succeeds (never steal live socket)
    review_socket_open()        # D4: the review poster's read-only verdict socket, when its user and folder are there
    print(f"Founderizer hub on http://{host}:{port}  board: http://{host}:{port}/board")
    print(f"It answers the Host values: {', '.join(sorted(allowed_hosts(server.server_address)))}.", flush=True)
    print(f"Agents: {', '.join(agents())}. Records: {db_path}.")
    if address_of("owner") and owner_key() is None and not cloud_mode():      # a cloud owner is never an address
        # In the service's own output, as the lines above: an operator reads it at the start. A key file that is gone
        # takes the key with it, and nothing on a screen says so.
        print("This hub holds no key of the owner's computer, so it knows that computer by its address alone, and so "
              "a VM or a container on it. Founderizer on that computer registers a key by itself, and a second claim "
              "on this server makes one: sh hub.sh --reclaim", flush=True)
    # flush, because the service writes this output to the journal, where a block buffer would hold a warning back
    # until the hub has printed 8 KiB of other things: an operator reads it at the start or not at all.
    if CFG["team_problem"]:
        print(f"WARNING: {CFG['team_problem'].rstrip('.')}. The hub runs this file as it is, and every owner write of "
              f"team.json is refused until the rule is met, except that a write may carry an MCP server of the "
              f"owner on as it is: no session gets that server. It says so on the board.", flush=True)
    if schema_problems:
        print(f"WARNING: this database refused {len(schema_problems)} schema step(s), and the hub runs without "
              f"them. /ui/health says so (warning: schema). " + " | ".join(schema_problems), flush=True)
    if unwalled:
        print(f"WARNING: the records are not in WAL mode, so each read of the state holds the hub's lock: {unwalled}",
              flush=True)
    if restored:
        print(f"Restored: {restore_says}. Its generation is new, so every app and helper reads the state again.",
              flush=True)
    elif restore_says:
        print(f"WARNING: {restore_says}", flush=True)
    for line in refused_says:
        print(f"WARNING: {line}", flush=True)
    unset = [m for m in sorted({a.get("machine", "") for a in agents().values()} | {"owner"}) if not address_of_machine(m)]
    if unset:
        print(f"WARNING: no address in team.json for: {', '.join(unset)}. "
              + ("A name on one of those machines is refused, because this hub tells its agents apart by address."
                 if address_checked() else "Calls under those names are accepted from anywhere.")
              + " Run: python3 fleet.py addresses ...", flush=True)
    memory_given_back()         # what the compile of this file and the start's own steps no longer use
    SERVING["server"] = server
    signal.signal(signal.SIGTERM, on_stop_signal)       # a stop of the service ends the open requests first
    error_reports_serving()     # W15: from here a stop is planned, and a start that finds the mark follows a crash
    sd_ready()                  # systemd (Type=notify): the start's work is done, after an exec too
    sd_watchdog_start(lambda: server.turned, LOCK)  # WATCHDOG=1 while the accept loop turns and LOCK moves
    while True:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            cloud_stop()
            review_socket_close()
            with LOCK:
                error_reports_stopping()
            print("\nstopped")
            return
        if after_serving(server) is not False:  # the new code in this process, or the end of it (stop_serving)
            return
        # a request stayed open through a release's restart in place: serve on, and switch_in_place tries again
