"""The address rules of an MCP server of the catalog: which address a session may reach (mcp_address), and which
entry a locked session of a person's work may load (mcp_remote, with LOCAL_NAME_ENDINGS).

One copy, for each program that checks a server: lifecycle.py keeps each name by an import from here (each caller of
lifecycle.mcp_address, lifecycle.mcp_remote and lifecycle.LOCAL_NAME_ENDINGS calls these same objects). The direct-API
runner of closed sessions, which is not in the checkout yet, is to load this file from the bytes that the helper hashed
(Door's Amendment 3 to (b), 4 December 2026). That runner is to start under `python3 -I` and load no other module of
the checkout, so this file imports the standard library only, at its start and later, and never a module of the
checkout.
"""
import http.client
import ipaddress
import re
import urllib.parse

# A chunk size below 0 ends the read of an answer (Door, 4 December 2026). http.client takes `-1` as a size and then
# reads all that the server sends, whatever the caller asked for (measured: 1,001 bytes asked, 32 MiB read), so one
# server could fill the memory of the hub. The rule is here because each program that reads the answer of a server of
# the catalog loads this file (lifecycle.py does). http.client makes IncompleteRead of the ValueError. A later Python
# may lack the method.
read_chunk_size = getattr(http.client.HTTPResponse, "_read_next_chunk_size", None)


def checked_chunk_size(response):
    size = read_chunk_size(response)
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
            any(c.isspace() for c in value) or "\\" in value or not value.isascii():
        return None
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost"):
        return None
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password or parts.fragment:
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
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    last = host.rsplit(".", 1)[-1]
    return "." in host and not re.fullmatch(r"[0-9]+|0x[0-9a-f]*", last)
