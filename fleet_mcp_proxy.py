#!/usr/bin/env python3
"""fleet-mcp-proxy: the one way that an agent's calls reach a remote OAuth MCP server of the curated catalog (slate
item T-M1, brief 1.2, Tier 2A). It runs as its own system user, USER, which holds no hub database, no key of another
service and no home that the hub or an agent can write; the hub reaches it on one AF_UNIX socket.

What it enforces, each in one place:
- Only the hub's own user may connect (SO_PEERCRED): any other peer is refused before a byte of its request is read.
- An agent's identity comes only from the hub session credential, which the proxy checks with the hub
  (HubIntrospect): a request that names an agent, or a grant that the hub does not confirm, is refused
  (identity_refused).
- The catalog (mcp_catalog.py, a signed policy) is the allow-list and the egress pin: the proxy connects only to the
  catalog's own url for the connection's provider, a public HTTPS address (remote_mcp), never to an address of a
  request; redirects are not followed.
- Each list and call starts a fresh session with the server and lists its tools first, so a drifted tool is disabled
  (DriftGuard) before any call can reach it. An agent sees only the catalog's descriptions.
- The client (remote_mcp.Client) offers the server no capability: no sampling, no elicitation and no roots, and it
  answers each request that the server starts with an error.
- The connection's access token comes with each request, lives in that request's client only and is never written or
  logged. The hub keeps the refresh token.

The wire, one JSON line each way, one request per connection:
  {"v": 1, "op": "hello" | "health"}
  {"v": 1, "op": "list" | "call", "session": <hub session credential>, "connection": <id>, "grant": "read" | "use",
   "access_token": <live token>, "tool": <name>, "args": {...}}          # tool and args for "call" only
  -> {"ok": true, ...} or {"ok": false, "refusal": <one of REFUSALS>}
The hub's introspection socket, one JSON line each way ("tool" for a call only: the grant is the hub's for the whole
key (agent, connection, provider account, tool name), and its answer names the same tool back):
  {"v": 1, "session": <credential>, "connection": <id>, "tool": <name>}
  -> {"valid": bool, "agent": <name> | null, "grant": "read" | "use" | null, "provider": <catalog provider id>,
      "account": <provider account>, "tool": <name>}"""
import argparse
import json
import os
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time

import hidden
import mcp_catalog
import remote_mcp
import signed_policy
from mcp_catalog import Refused
from signed_policy import PolicyRefused

VERSION = 1
USER = "fleet-mcp-proxy"
CLIENTS_GROUP = "fleet-mcp-clients"     # the hub's user and the proxy: who may open the socket's file
SOCKET = "/run/fleet-mcp-proxy/proxy.sock"
STATE = "/var/lib/fleet-mcp-proxy"
CODE = "/usr/local/lib/fleet-mcp-proxy"
# The files that the proxy runs from: copied by root into CODE, so neither the hub nor an agent can change them
CODE_FILES = ("fleet_mcp_proxy.py", "mcp_catalog.py", "signed_policy.py", "remote_mcp.py", "releases.py", "hidden.py")
MAX_REQUEST = 1024 * 1024
MAX_INTROSPECT = 65536
WAIT = 10
REQUEST_KEYS = {"v", "op", "session", "connection", "grant", "access_token", "tool", "args"}
REFUSALS = mcp_catalog.REFUSALS + ("peer_refused", "request_invalid", "identity_refused", "upstream_error",
                                   "egress_refused")


class Stop(Exception):
    def __init__(self, code):
        assert code in REFUSALS, code
        super().__init__(code)
        self.code = code


def strict_json(data):
    return remote_mcp.strict_json(data.decode("utf-8"))


class LiveClient(remote_mcp.Client):
    """remote_mcp.Client with two more facts of each listed tool: the SHA-256 of its inputSchema as the server sent it,
    and its readOnlyHint. A tool whose cleaned schema is not the schema that came is dropped, so a hidden character in
    a schema can never pass under a pin of its cleaned form."""

    def tool(self, written, tool, shown):
        found = super().tool(written, tool, shown)
        if found is None or found["parameters"] != written.get("inputSchema"):
            return None
        notes = written.get("annotations")
        hint = notes.get("readOnlyHint") if isinstance(notes, dict) else None
        found["schema_sha256"] = mcp_catalog.schema_sha256(written["inputSchema"])
        found["read_only_hint"] = hint if isinstance(hint, bool) else None
        return found

    greeted = False

    def greet(self, exchange, session):
        """One session for each client, the one whose list the drift check read. remote_mcp.Client.use() opens a new
        session when the server ends one at a call (404) and sends the call again without listing: here that second
        handshake is a fault, so no call reaches a tool whose schema was never checked."""
        if self.greeted:
            raise remote_mcp.Fault("answer")
        self.greeted = True
        return super().greet(exchange, session)


class HubIntrospect:
    """The hub's word on a session credential and a connection, over the hub's own AF_UNIX socket."""

    def __init__(self, path):
        self.path = path

    def __call__(self, session, connection, tool=None):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(WAIT)
            sock.connect(self.path)
            question = {"v": 1, "session": session, "connection": connection}
            if tool is not None:
                question["tool"] = tool
            sock.sendall(json.dumps(question).encode() + b"\n")
            data = read_line(sock, MAX_INTROSPECT)
        finally:
            sock.close()
        return strict_json(data)


def read_line(sock, most):
    data = bytearray()
    while not data.endswith(b"\n"):
        part = sock.recv(min(65536, most + 1 - len(data)))
        if not part:
            break
        data += part
        if len(data) > most:
            raise ValueError("too long")
    return bytes(data)


def checked_identity(answer, connection, tool=None):
    """(agent, grant, provider, account) of a valid introspection answer for this connection and, for a call, this one
    tool, or Stop identity_refused."""
    if not isinstance(answer, dict) or answer.get("valid") is not True:
        raise Stop("identity_refused")
    agent, grant, provider = answer.get("agent"), answer.get("grant"), answer.get("provider")
    if not (isinstance(agent, str) and agent and grant in mcp_catalog.GRANTS and isinstance(provider, str)
            and isinstance(answer.get("account"), str) and answer["account"]
            and answer.get("connection") == connection and answer.get("tool") == tool):
        raise Stop("identity_refused")
    return agent, grant, provider, answer["account"]


class Proxy:
    """The decisions, apart from the socket: tests call handle() with a stand-in hub and client."""

    def __init__(self, *, catalog_path, keys, state, introspect, client_class=LiveClient, now=time.time,
                 notify=None):
        self.catalog_path, self.keys, self.state = catalog_path, keys, state
        self.introspect, self.client_class, self.now = introspect, client_class, now
        self.store = signed_policy.CounterStore(os.path.join(state, "catalog-counter.json"))
        self.notify = notify or (lambda notice: print(json.dumps(notice), file=sys.stderr, flush=True))
        self.lock = threading.Lock()
        self.catalog, self.catalog_error, self.guard, self.seen_file = None, "catalog_invalid", None, None

    def refresh(self):
        """Load the catalog file again when it changed. Every refusal leaves no catalog: nothing is callable."""
        with self.lock:
            try:
                info = os.stat(self.catalog_path)
                mark = (info.st_mtime_ns, info.st_size, info.st_ino)
            except OSError:
                mark = None
            if mark == self.seen_file and mark is not None:
                return
            kept = self.guard
            self.seen_file, self.catalog, self.guard, self.catalog_error = mark, None, None, "catalog_invalid"
            try:
                with open(self.catalog_path, "rb") as handle:
                    envelope = handle.read(signed_policy.MAX_ENVELOPE + 1)
                catalog = mcp_catalog.Catalog.from_envelope(envelope, keys=self.keys, store=self.store, now=self.now)
                # The same counter keeps its guard: one guard object for each counter, so two never write the record
                guard = kept if kept is not None and kept.state["counter"] == catalog.counter else \
                    mcp_catalog.DriftGuard(os.path.join(self.state, "drift.json"), self.notify)
                guard.adopt(catalog)
                self.catalog, self.guard = catalog, guard
            except PolicyRefused as refused:
                self.catalog_error = "catalog_expired" if refused.code == "expired" else "catalog_invalid"
                self.seen_file = None if refused.code == "expired" else mark
            except OSError:
                self.seen_file = None

    def offer(self, envelope):
        """Install a new signed catalog: None, or the refusal's code. It is verified first (signature, kind, counter,
        expiry, shape), and only then written whole over the catalog file, so a refused catalog changes nothing and
        the catalog in force stays, also after a restart."""
        with self.lock:
            try:
                mcp_catalog.Catalog.from_envelope(envelope, keys=self.keys, store=self.store, now=self.now)
            except PolicyRefused as refused:
                return "catalog_expired" if refused.code == "expired" else "catalog_invalid"
            handle, temporary = tempfile.mkstemp(prefix=".catalog-", dir=os.path.dirname(
                os.path.abspath(self.catalog_path)))
            try:
                with os.fdopen(handle, "wb") as out:
                    out.write(envelope)
                    out.flush()
                    os.fsync(out.fileno())
                os.replace(temporary, self.catalog_path)
            except BaseException:
                if os.path.exists(temporary):
                    os.unlink(temporary)
                raise
        self.refresh()
        return None if self.catalog is not None else self.catalog_error

    def health(self):
        self.refresh()
        catalog, guard = self.catalog, self.guard
        usable = catalog is not None and signed_policy.still_valid(catalog.payload, self.now)
        with self.lock:
            disabled = sorted(guard.state["disabled"]) if guard else []
            notices = list(guard.state["notices"]) if guard else []
        return {"ok": True, "version": VERSION, "read_enforce": True,
                "catalog": {"counter": catalog.counter, "expires": catalog.expires} if catalog else None,
                "catalog_error": None if usable else (self.catalog_error if catalog is None else "catalog_expired"),
                "disabled": disabled, "notices": notices}

    def handle(self, request):
        try:
            if not isinstance(request, dict) or request.get("v") != 1:
                raise Stop("request_invalid")
            if request.get("op") in ("hello", "health"):
                return self.health()
            if request.get("op") not in ("list", "call"):
                raise Stop("request_invalid")
            return self.work(request)
        except Stop as stop:
            return {"ok": False, "refusal": stop.code}
        except Refused as refused:
            return {"ok": False, "refusal": refused.code}

    def work(self, request):
        if set(request) - REQUEST_KEYS:
            # A name of an agent, a url or anything else that the wire does not have: the hub's word decides alone
            raise Stop("identity_refused")
        session, connection = request.get("session"), request.get("connection")
        if not isinstance(session, str) or not session or not isinstance(connection, str) or not connection:
            raise Stop("identity_refused")
        tool_name = request.get("tool") if request["op"] == "call" else None
        if request["op"] == "call" and (not isinstance(tool_name, str) or not tool_name):
            raise Stop("request_invalid")
        try:
            answer = self.introspect(session, connection, tool_name)
        except Exception:
            raise Stop("identity_refused") from None
        _agent, grant, provider, _account = checked_identity(answer, connection, tool_name)
        if request.get("grant") != grant:
            raise Stop("identity_refused")
        self.refresh()
        catalog, guard = self.catalog, self.guard
        if catalog is None:
            raise Refused(self.catalog_error)
        if not signed_policy.still_valid(catalog.payload, self.now):
            raise Refused("catalog_expired")
        entry = catalog.providers.get(provider)
        if entry is None:
            raise Refused("not_in_allowlist")
        if request["op"] == "call":
            if not isinstance(request.get("tool"), str) or catalog.tool(provider, request["tool"]) is None:
                raise Refused("not_in_allowlist")
        token = request.get("access_token")
        if not isinstance(token, str) or not remote_mcp.HEADER_VALUE.fullmatch("Bearer " + token):
            raise Stop("request_invalid")
        try:
            client = self.client_class({"name": provider, "url": entry["url"],
                                        "headers": {"Authorization": "Bearer " + token}}, lambda: False, hidden)
        except remote_mcp.StartRefused:
            raise Stop("egress_refused") from None
        del token, request["access_token"]
        try:
            try:
                listed = client.start()
            except remote_mcp.StartRefused:
                raise Stop("upstream_error") from None
            live = {tool["name"]: tool for tool in listed["tools"]}
            with self.lock:
                # Requests run on parallel threads: the drift record changes under the lock, and only by the guard of
                # the catalog in force. A catalog replaced while this list was out refuses this request.
                if self.guard is not guard or self.catalog is not catalog:
                    raise Refused("catalog_invalid")
                guard.observe(catalog, provider, live, self.now)
                if request["op"] == "list":
                    return {"ok": True, "tools": self.shown(catalog, guard, provider, grant, live)}
                tool = mcp_catalog.decide(catalog, guard, provider, request["tool"], grant, live, self.now)
            mcp_catalog.check_args(tool, request.get("args", {}))
            result = client.call(tool["name"], request.get("args", {}))
            return {"ok": True, "result": {"text": result["text"], "error": result["error"]}}
        finally:
            client.close()

    def shown(self, catalog, guard, provider, grant, live):
        tools = []
        for name, pinned in sorted(catalog.providers[provider]["tools"].items()):
            try:
                mcp_catalog.decide(catalog, guard, provider, name, grant, live, self.now)
            except Refused:
                continue
            tools.append({"name": name, "description": pinned["description"],
                          "inputSchema": live[name]["parameters"], "access": pinned["access"]})
        return tools


def peer_uid(sock):
    ucred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", ucred)[1]


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, proxy, allowed_uids):
        self.proxy, self.allowed = proxy, frozenset(allowed_uids)
        super().__init__(path, Handler)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(WAIT)
        try:
            if peer_uid(sock) not in self.server.allowed:
                reply = {"ok": False, "refusal": "peer_refused"}
            else:
                try:
                    request = strict_json(read_line(sock, MAX_REQUEST))
                except (ValueError, UnicodeError):
                    request = None
                reply = self.server.proxy.handle(request)
            sock.sendall(json.dumps(reply).encode() + b"\n")
        except OSError:
            pass


def setup_script(checkout, hub_user):
    """The root shell text that makes the proxy's user and its places, from a checked checkout. It is not run by any
    installer yet: wiring it into the hub's setup is a separate change."""
    copies = "".join("install -o root -g root -m 0644 %s/%s %s/%s\n" % (checkout, name, CODE, name)
                     for name in CODE_FILES)
    return ("set -eu\n"
            "getent group %(g)s >/dev/null || groupadd --system %(g)s\n"
            "id -u %(u)s >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent "
            "--shell /usr/sbin/nologin --user-group %(u)s\n"
            "usermod -a -G %(g)s %(u)s\n"
            "usermod -a -G %(g)s %(h)s\n"
            "install -d -o root -g root -m 0755 %(code)s\n"
            "%(copies)s"
            "install -d -o %(u)s -g %(u)s -m 0700 %(state)s\n"
            % {"g": CLIENTS_GROUP, "u": USER, "h": hub_user, "code": CODE, "copies": copies, "state": STATE})


def unit_text(hub_uid, catalog, keys_file, introspect_socket):
    """The systemd unit of the proxy: its own user, no home, no write outside its state, no capability. Its group is
    the clients group, so the socket and its folder are made for the hub (a member) to open and traverse only; every
    other file of the proxy is its user's alone (UMask, StateDirectoryMode)."""
    return ("[Unit]\nDescription=Founderizer connected-tools proxy\nAfter=network-online.target\n\n"
            "[Service]\nUser=%(u)s\nGroup=%(g)s\n"
            "ExecStart=/usr/bin/python3 -B -E -s %(code)s/fleet_mcp_proxy.py serve --hub-uid %(uid)d "
            "--catalog %(cat)s --keys %(keys)s --introspect %(intro)s\n"
            "RuntimeDirectory=fleet-mcp-proxy\nRuntimeDirectoryMode=0710\nStateDirectory=fleet-mcp-proxy\n"
            "StateDirectoryMode=0700\nUMask=0077\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n"
            "PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n"
            "ProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\n"
            "CapabilityBoundingSet=\nAmbientCapabilities=\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"
            "SystemCallFilter=@system-service\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n"
            % {"u": USER, "g": CLIENTS_GROUP, "code": CODE, "uid": hub_uid, "cat": catalog, "keys": keys_file,
               "intro": introspect_socket})


def read_key_file(path):
    """The 32-byte public keys of a file of hex lines (at most releases.MAX_KEYS)."""
    with open(path, encoding="ascii") as handle:
        keys = [bytes.fromhex(line.strip()) for line in handle if line.strip() and not line.startswith("#")]
    if not keys or len(keys) > 4 or any(len(key) != 32 for key in keys):
        raise ValueError("a key file holds one to four 32-byte keys")
    return keys


def serve(args):
    proxy = Proxy(catalog_path=args.catalog, keys=read_key_file(args.keys), state=args.state,
                  introspect=HubIntrospect(args.introspect))
    proxy.refresh()
    if os.path.exists(args.socket):
        os.unlink(args.socket)
    server = Server(args.socket, proxy, {args.hub_uid})
    os.chmod(args.socket, 0o660)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="fleet_mcp_proxy.py")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("serve")
    run.add_argument("--hub-uid", type=int, required=True)
    run.add_argument("--catalog", required=True)
    run.add_argument("--keys", required=True)
    run.add_argument("--introspect", required=True)
    run.add_argument("--socket", default=SOCKET)
    run.add_argument("--state", default=STATE)
    args = parser.parse_args(argv)
    if args.command == "serve":
        serve(args)


if __name__ == "__main__":
    main()
