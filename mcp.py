"""The hub's client for the owner's own MCP servers (UI-API.md, "Custom MCP servers (owner feature mcp)").

Only hub.py imports it. Python standard library only. It does three things for a remote server: it finds the server's
OAuth endpoints (RFC 9728 and RFC 8414), it registers the hub as a client (RFC 7591) and it gets and refreshes the
owner's tokens (OAuth 2.1 with PKCE). It also asks a server for its tools, so that the owner sees what a connected
server gives. No redirect is followed, every address must be https (http only on 127.0.0.1), and each endpoint that the
hub calls must be on the host of its own authorization server: a token goes to no other host. Tests: test_mcp_api.py,
against a stand-in MCP server.
"""

import base64
import hashlib
import http.client
import io
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 20                        # seconds for one wait of a call: the connection, or the next bytes of the answer
ANSWER = 60                         # seconds for one whole answer, its trailers too
AGENT = "founderizer-hub"
VERSION = "2025-06-18"              # the MCP protocol version that the hub asks for
PAGE_MAX = 256 * 1024               # the largest answer that the hub reads
TOOLS_MAX = 200                     # the most tool names that the hub keeps
LIFE = 400 * 24 * 3600              # the longest access-token life that the hub takes from a server (400 days)
LOST = "the answer of the MCP server was lost: the request can have reached it"
GRANTS = ("authorization_code", "refresh_token")
# The hub's public client, where a server takes such an address. On the platform: an outside server reads it, and
# founderizer.com is the marketing site (test_platform_address). Under /.well-known/, which the platform's nginx sends
# to its app: it answers 404 for a path that its list does not name.
CLIENT = "https://platform.founderizer.com/.well-known/founderizer-mcp-client.json"
NO_OAUTH = "this MCP server has no OAuth metadata"      # a server that needs no Connect (hub: why "no_oauth")


class McpError(Exception):
    """An MCP or OAuth call without its result. The text is safe to show: it never holds a token, a secret, a code or
    a request body. status: the HTTP status, or None. reason: the server's short reason (invalid_grant, ...), or None.
    unknown: True only when the request can have arrived and its answer was lost. why: Fleet's own code of what it
    found, which the hub passes on in its refusal's `why` (no_oauth), or None."""
    def __init__(self, message, status=None, reason=None, unknown=False, why=None):
        super().__init__(message)
        self.status, self.reason, self.unknown, self.why = status, reason, unknown, why


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer (an McpError), never a second request: no token goes to another host."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Ending(io.RawIOBase):
    """The bytes of one answer from its socket, until `ends`: a server that sends a byte now and then, or trailers
    without end, keeps no thread of the hub. TIMEOUT alone is the limit of one wait, and each byte starts a new one."""
    def __init__(self, sock, raw, ends):
        super().__init__()
        self.sock, self.raw, self.ends = sock, raw, ends

    def readable(self):
        return True

    def readinto(self, into):
        left = self.ends - time.monotonic()
        if left <= 0:
            raise TimeoutError("the answer took too long")
        self.sock.settimeout(min(TIMEOUT, left))
        return self.raw.readinto(into)

    def close(self):
        self.raw.close()
        super().close()


class Answer(http.client.HTTPResponse):
    def __init__(self, sock, *args, **kwargs):
        super().__init__(sock, *args, **kwargs)
        self.fp = io.BufferedReader(Ending(sock, self.fp.detach(), time.monotonic() + ANSWER))


class Ends:
    """A urllib handler whose answers end (Answer)."""
    def do_open(self, http_class, req, **args):
        def connection(host, **more):
            made = http_class(host, **more)
            made.response_class = Answer
            return made
        return super().do_open(connection, req, **args)


class Http(Ends, urllib.request.HTTPHandler):
    pass


class Https(Ends, urllib.request.HTTPSHandler):
    pass


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}), Http, Https)


def address(value, host=None):
    """One checked address, or None: https anywhere, http on 127.0.0.1 only, with a host, no user part and no
    fragment. host: the only host that this address may have."""
    if not isinstance(value, str) or not 1 <= len(value) <= 400 or any(c.isspace() for c in value):
        return None
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost"):
        return None
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password or parts.fragment:
        return None
    return value if host is None or parts.hostname == host else None


def _host(url):
    return urllib.parse.urlsplit(url).hostname


def _refused(e):
    """The McpError of an answer that is not 2xx, with the server's own reason when it gives one."""
    try:
        raw = e.read(8192) or b"{}"
    except (OSError, http.client.HTTPException):
        raw = b"{}"
    finally:
        e.close()
    reason, text = None, None
    try:
        answer = json.loads(raw)
    except ValueError:
        answer = None
    if isinstance(answer, dict):
        for key in ("error", "error_description", "message"):
            value = answer.get(key)
            if isinstance(value, str) and value:
                reason, text = (value, text or value) if key == "error" else (reason, value)
            elif isinstance(value, dict) and isinstance(value.get("message"), str):
                text = text or value["message"]
    words = " ".join((text or reason or "").split())[:200]
    return McpError(f"the MCP server refused the request ({e.code})" + (f": {words}" if words else ""),
                    status=e.code, reason=reason)


def _open(method, url, access=None, data=None, headers=None):
    """The open answer to one request. A failure before the whole request went out is not unknown; one after it is."""
    head = {"User-Agent": AGENT}
    if access is not None:
        head["Authorization"] = "Bearer " + access
    head.update(headers or {})
    try:
        return OPENER.open(urllib.request.Request(url, data=data, method=method, headers=head), timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        raise _refused(e) from None
    except urllib.error.URLError:
        raise McpError("the MCP server cannot be reached now") from None
    except (http.client.HTTPException, OSError):
        raise McpError(LOST, unknown=True) from None


def _sse_answer(raw, expect_id=None):
    """One JSON-RPC object from a Streamable HTTP text/event-stream answer, or {} when the stream carries no message
    event (such as the answer to a notification). A server may send priming events, comments or notifications before
    the response to this call, so each SSE event is parsed on its own."""
    messages, event, data, bad = [], b"message", [], False

    def flush():
        nonlocal event, data, bad
        payload = b"\n".join(data).strip()
        if event == b"message" and payload:
            try:
                parsed = json.loads(payload)
            except ValueError:
                bad = True
            else:
                if isinstance(parsed, dict):
                    messages.append(parsed)
                else:
                    bad = True
        event, data = b"message", []

    for line in raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n"):
        if not line:
            flush()
            continue
        if line.startswith(b":"):
            continue
        field, sep, value = line.partition(b":")
        if not sep:
            continue
        if value.startswith(b" "):
            value = value[1:]
        if field == b"event":
            event = value
        elif field == b"data":
            data.append(value)
    flush()
    if expect_id is not None:
        for msg in messages:
            if msg.get("id") == expect_id:
                return msg
    for msg in reversed(messages):
        if "method" not in msg:
            return msg
    if messages:
        return messages[-1]
    if bad:
        raise McpError("the MCP server gave no JSON answer")
    return {}


def _json(method, url, access=None, body=None, form=None, headers=None, expect_id=None):
    """(the JSON answer, the answer's headers). body: a JSON request body; form: form fields, in which a client secret
    goes and nowhere else. The headers come as the message object of the answer, whose get() does not look at the case
    of a name: a server may send Mcp-Session-Id in any case."""
    data, head = None, dict(headers or {})
    if body is not None:
        data, head["Content-Type"] = json.dumps(body).encode(), "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        head["Content-Type"] = "application/x-www-form-urlencoded"
    with _open(method, url, access, data, head) as r:
        try:
            raw, kind = r.read(PAGE_MAX + 1), (r.headers.get("Content-Type") or "").lower()
        except (OSError, http.client.HTTPException):
            raise McpError(LOST, unknown=True) from None
        got = r.headers
    if len(raw) > PAGE_MAX:
        raise McpError("the answer of the MCP server is too large")
    if "text/event-stream" in kind:         # streamable HTTP: parse each SSE event on its own
        return _sse_answer(raw, expect_id=expect_id), got
    try:
        answer = json.loads(raw) if raw.strip() else {}
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        raise McpError("the MCP server gave no JSON answer", status=200)
    return answer, got


# OAuth: where the server sends the owner, and the hub's own client


def _metadata(url, path, unsure=None):
    """The metadata document at one well-known path of url's host, or None. Three forms are tried: RFC 8414
    (/.well-known/<path><folder>), OIDC Discovery 1.0 (<folder>/.well-known/<path>) and the host root
    (/.well-known/<path>). unsure: a list that gets each failure that is not a plain absence (no 404 or 410: an
    outage, a refusal, a timeout), so that a caller can tell "this server has none" from "this server did not answer
    now"."""
    parts = urllib.parse.urlsplit(url)
    base = f"{parts.scheme}://{parts.netloc}"
    folder = parts.path.rstrip("/")
    places = ([f"{base}/.well-known/{path}{folder}", f"{base}{folder}/.well-known/{path}"] if folder else []) + \
        [f"{base}/.well-known/{path}"]
    for place in places:
        try:
            answer, _ = _json("GET", place, headers={"Accept": "application/json"})
        except McpError as e:
            if unsure is not None and e.status not in (404, 410):
                unsure.append(e)
            continue
        if answer:
            return answer
    return None


def _www_authenticate(headers):
    """(resource_metadata URL or None, scopes list) parsed from 401 WWW-Authenticate Bearer header(s) (RFC 9728)."""
    meta, scopes = None, []
    for header in headers or ():
        if not isinstance(header, str) or not re.search(r"(?i)\bBearer\b", header):
            continue
        if meta is None:
            m = re.search(r'(?i)\bresource_metadata\s*=\s*(?:"([^"]+)"|([^\s,]+))', header)
            if m:
                meta = m.group(1) or m.group(2)
        if not scopes:
            m = re.search(r'(?i)\bscope\s*=\s*(?:"([^"]+)"|([^\s,]+))', header)
            if m:
                scopes = [s for s in (m.group(1) or m.group(2)).split() if s]
    return meta, scopes


def _challenge(url, unsure=None):
    """Probe url without credentials for a 401 WWW-Authenticate Bearer header (RFC 9728 / MCP 2025-06-18):
    (resource metadata dict or None, scopes list). A resource_metadata URL is fetched only when it is on url's own
    host, so an untrusted server cannot redirect discovery to another host."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": VERSION, "capabilities": {},
        "clientInfo": {"name": "founderizer", "title": "Founderizer", "version": "1"}}}).encode()
    head = {"User-Agent": AGENT, "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": VERSION}
    try:
        with OPENER.open(urllib.request.Request(url, data=body, method="POST", headers=head), timeout=TIMEOUT):
            return None, []
    except urllib.error.HTTPError as e:
        try:
            headers = e.headers.get_all("WWW-Authenticate") if e.code == 401 and e.headers else []
        finally:
            e.close()
    except (urllib.error.URLError, http.client.HTTPException, OSError):
        return None, []
    meta_url, scopes = _www_authenticate(headers)
    if not meta_url:
        return None, scopes
    checked = address(meta_url, host=_host(url))
    if not checked:
        return None, scopes
    try:
        answer, _ = _json("GET", checked, headers={"Accept": "application/json"})
    except McpError as e:
        if unsure is not None and e.status not in (404, 410):
            unsure.append(e)
        return None, scopes
    return (answer or None), scopes


def _page_of(page, issuer, site):
    """True when the consent page `page`, on another host than its authorization server `issuer`, is that server's own:
    both hosts are of one site (site: the registrable domain of a host), and the page's host has no OAuth metadata, so
    it is no authorization server of its own. Many customers can share one site (<name>.odoo.com): a false server on
    such a name could name another customer's consent page, and get the code that the owner's yes gives there. A host
    that answers each path with its own web page (200) has no metadata either; one that does not answer now may."""
    hosts = _host(page), _host(issuer)          # plain names only: a browser reads a backslash as the end of the host
    if not (all(re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", h) for h in hosts) and site(hosts[0]) == site(hosts[1])):
        return False
    root, unsure = f"https://{urllib.parse.urlsplit(page).netloc}", []
    return not (_metadata(root, "oauth-authorization-server", unsure) or _metadata(root, "openid-configuration", unsure)
                or any(e.status != 200 for e in unsure))


def discover(url, site=None):
    """The OAuth endpoints of one MCP server: {issuer, authorization_endpoint, token_endpoint, registration_endpoint,
    scopes, resource, takes_metadata (the address of a metadata document is a client there)}. The server names its
    authorization servers (RFC 9728, at its well-known path or in a 401 WWW-Authenticate resource_metadata pointer on
    the same host); without that document the server's own host is the authorization server, as a server that protects
    itself. Every endpoint must be on the host of its authorization server, so the hub sends a secret or a token to no
    other host. Only the consent page, which the owner's browser opens and which gets no secret, may be on another https
    host, such as app.example.com for mcp.example.com (_page_of). The resource is on the server's own host, or None: a
    token for another service must not come to this server (RFC 9728, 3.3)."""
    if not address(url):
        raise McpError("the address of the MCP server must be https (http only on 127.0.0.1)")
    unsure = []         # an outage of the resource's document too: it may name an authorization server elsewhere
    resource = _metadata(url, "oauth-protected-resource", unsure)
    challenge_scopes = []
    if not resource:
        resource, challenge_scopes = _challenge(url, unsure)
    resource = resource or {}
    servers = [s for s in resource.get("authorization_servers") or [] if address(s)]
    issuer = servers[0] if servers else f"{urllib.parse.urlsplit(url).scheme}://{urllib.parse.urlsplit(url).netloc}"
    found = _metadata(issuer, "oauth-authorization-server", unsure) or _metadata(issuer, "openid-configuration", unsure)
    if not found and unsure:            # no plain absence: the server did not answer now, which says nothing of OAuth
        raise McpError(f"the OAuth metadata of this MCP server cannot be read now: {unsure[0]}")
    if not found:
        raise McpError(NO_OAUTH + ": it needs no Connect, or it is not an OAuth server", why="no_oauth")
    host = _host(issuer)
    ends = {}
    for key in ("authorization_endpoint", "token_endpoint", "registration_endpoint"):
        value = found.get(key)
        ends[key] = address(value, host=host) if isinstance(value, str) else None
    page = address(found.get("authorization_endpoint"))
    if not ends["authorization_endpoint"] and page and site and _page_of(page, issuer, site):
        ends["authorization_endpoint"] = page
    if not ends["authorization_endpoint"] or not ends["token_endpoint"]:
        raise McpError(f"this MCP server gives no authorization and token endpoint on {host}")
    grants = found.get("grant_types_supported")
    if isinstance(grants, list) and "authorization_code" not in grants:
        raise McpError("this MCP server does not take an authorization code")
    scopes = [s for s in challenge_scopes or resource.get("scopes_supported") or found.get("scopes_supported") or []
              if isinstance(s, str) and s and not any(c.isspace() for c in s)][:20]
    return dict(ends, issuer=issuer, scopes=scopes,
                takes_metadata=found.get("client_id_metadata_document_supported") is True,
                grants=[g for g in grants if isinstance(g, str)] if isinstance(grants, list) else [],
                resource=address(str(resource.get("resource") or ""), host=_host(url)))


# A connection to an app has a narrower policy than a custom server. Pick the app by its trusted id, never by
# a name or URL supplied by an agent. The two Atlassian apps have separate consents on the same MCP server.
ATLASSIAN_URL = "https://mcp.atlassian.com/v2/mcp?tools=all"
APPS = {"jira": (ATLASSIAN_URL, "read:jira:agent-interface"),
        "confluence": (ATLASSIAN_URL, "read:confluence:agent-interface"),
        "holded": ("https://mcp.holded.com/mcp", None)}  # Holded asks the owner to choose areas on its own page.
ATLASSIAN_SITE = re.compile(r"(https://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.atlassian\.net/?)?")
CLOUD_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", re.ASCII | re.I)


def _app(provider):
    if not isinstance(provider, str) or provider not in APPS:
        raise McpError("Unknown connected app.")
    return APPS[provider]


def app_scopes(provider, renew):
    """The permissions that a sign-in to this app asks for: its own read scope, and a renewal only when `renew`."""
    if not isinstance(renew, bool):
        raise McpError("Choose whether the app can renew access.")
    _, scope = _app(provider)
    return ([scope] + (["offline_access"] if renew else [])) if scope else []


def app_url(provider):
    """The proxy's MCP address. Atlassian lists individual tools with tools=all. Its OAuth resource has no query."""
    return _app(provider)[0]


def discover_app(provider, *, renew=False):
    """The endpoints and permissions for register() and consent_url(). Never copy every supported scope into a
    sign-in. Check the issuer before a second GET, and every endpoint before a registration, code or token can go.
    The ordinary discover() fallback to a challenge or to another site does not apply to a built-in app."""
    scopes = app_scopes(provider, renew)
    resource = app_url(provider).split("?")[0]
    parts = urllib.parse.urlsplit(resource)
    doc, _ = _json("GET", "https://" + parts.netloc + "/.well-known/oauth-protected-resource" + parts.path)
    servers = doc.get("authorization_servers")
    if doc.get("resource") != resource or not isinstance(servers, list) or len(servers) != 1 or \
            not isinstance(servers[0], str):
        raise McpError("The app did not confirm its OAuth resource and issuer.")
    issuer = servers[0]
    holded = provider == "holded"
    if holded:
        host = "https://app.holded.com"
        if issuer != host:
            raise McpError("Unexpected Holded issuer.")
        base = host + "/api/v2/mcp/oauth"
        ends = dict(authorization_endpoint=base + "/authorize", token_endpoint=base + "/token",
                    registration_endpoint=base + "/register")
    else:
        host = "https://auth.atlassian.com"
        if not re.fullmatch(r"https://auth\.atlassian\.com/[A-Za-z0-9_-]{1,128}", issuer):
            raise McpError("Unexpected Atlassian issuer.")
        ends = dict(authorization_endpoint=host + "/authorize", token_endpoint=host + "/oauth/token",
                    registration_endpoint=issuer + "/dcr/register")
    auth, _ = _json("GET", host + "/.well-known/oauth-authorization-server" + issuer[len(host):])
    if auth.get("issuer") != issuer or any(auth.get(k) != v for k, v in ends.items()):
        raise McpError("The app changed its sign-in endpoints.")
    methods = auth.get("code_challenge_methods_supported")
    supported = auth.get("grant_types_supported")
    grants = ["authorization_code"] + (["refresh_token"] if renew else [])
    if not isinstance(methods, list) or "S256" not in methods or not isinstance(supported, list) or \
            any(g not in supported for g in grants):
        raise McpError("The app does not support this sign-in method.")
    if holded:
        if doc.get("scopes_supported") or auth.get("scopes_supported"):
            raise McpError("Holded changed how you select permissions. Check the app before connecting.")
    else:
        offered = doc.get("scopes_supported")
        if not isinstance(offered, list) or any(scope not in offered for scope in scopes):
            raise McpError("Atlassian does not offer the requested permissions for this app.")
    return dict(ends, issuer=issuer, resource=resource, scopes=scopes, grants=grants, takes_metadata=False)


def app_tokens(provider, got, *, renew=False):
    """Check exchange() and refresh() before storing a built-in app's credentials. An OAuth server can omit
    unchanged scopes. It may also issue a refresh token even when only authorization_code was requested (Holded).
    The proxy still has to enforce the tool and account grant on every call, including when scopes are omitted."""
    expected = app_scopes(provider, renew)
    scopes = got["scopes"]
    if scopes and (any(s not in expected for s in scopes) or _app(provider)[1] not in scopes):
        raise McpError("The app returned different permissions. Connect the app again.", why="app_permissions")
    return dict(got, refresh_token=got["refresh_token"] if renew else None)


def atlassian_cloud_id(site):
    """Resolve the site the owner selected without requesting a user profile or access to other sites. An
    identifier is not proof of access. Verify it by reading the selected app with the customer's own token."""
    match = ATLASSIAN_SITE.fullmatch(site.strip().lower()) if isinstance(site, str) and site.isascii() else None
    if not match or (match[1] and not match[3]):
        raise McpError("Enter your Atlassian site name or its https:// address ending in .atlassian.net.")
    data, _ = _json("GET", "https://" + match[2] + ".atlassian.net/_edge/tenant_info")
    cloud = data.get("cloudId")
    if not isinstance(cloud, str) or not CLOUD_ID.fullmatch(cloud):
        raise McpError("Atlassian did not return a valid site ID.")
    return cloud.lower()


def register(endpoint, redirect_uri, name="Founderizer", scopes=(), grants=()):
    """The hub as a new client of one authorization server (RFC 7591): {client_id, client_secret}. A server that gives
    no secret makes a public client, which PKCE protects. A server without this endpoint needs a client that the owner
    registers himself. grants: the grant types that this server has, so that a strict server takes the registration."""
    asked = [g for g in GRANTS if not grants or g in grants] or ["authorization_code"]
    answer, _ = _json("POST", endpoint, body={
        "client_name": name, "redirect_uris": [redirect_uri], "grant_types": asked,
        "response_types": ["code"], "token_endpoint_auth_method": "none",
        "application_type": "native", **({"scope": " ".join(scopes)} if scopes else {})})
    client_id = answer.get("client_id")
    if not isinstance(client_id, str) or not client_id or len(client_id) > 400:
        raise McpError("this MCP server gave no client_id")
    secret = answer.get("client_secret")
    return {"client_id": client_id,
            "client_secret": secret if isinstance(secret, str) and 0 < len(secret) <= 400 else None}


def pkce():
    """(verifier, challenge): a verifier of URL-safe characters and its S256 challenge."""
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def consent_url(endpoint, client_id, redirect_uri, state, challenge, scopes=(), resource=None):
    """The address where the owner gives the hub access. resource: what the token is for (RFC 8707), so that a server
    that follows it gives a token for itself only."""
    query = {"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "state": state,
             "code_challenge": challenge, "code_challenge_method": "S256"}
    if scopes:
        query["scope"] = " ".join(scopes)
    if resource:
        query["resource"] = resource
    glue = "&" if urllib.parse.urlsplit(endpoint).query else "?"
    return endpoint + glue + urllib.parse.urlencode(query, quote_via=urllib.parse.quote)


# The text that a session's MCP file would replace (lifecycle.MCP_EXPANDS, which this file does not import), and each
# $, which Grok and OpenCode may take for a variable (lifecycle.MCP_LOOSE_RUNTIMES). Not RFC 6750's form alone: a
# token of a known service holds "!" (Salesforce's).
REPLACED = ("$", "{env:", "{file:")
# The words of such a token, and of one with a character that no header takes: the hub refused it, and a new sign-in
# gets the same kind of token
TOKEN_FORM_SAYS = ("the server gave an access token that holds $, {env: or {file:, or a character that no header "
                   "takes, so Fleet sends it to no session. A new sign-in gets the same kind of token: the server's "
                   "maker must change it")


def _tokens(answer, had=None):
    """The token fields of one OAuth answer. A server that gives no new refresh token keeps the one that it had; a
    server that gives none at all (an authorization_code server) gives its access token a long life instead, and the
    hub keeps that token until it ends."""
    access = answer.get("access_token")
    if not isinstance(access, str) or not access:
        raise McpError("this MCP server gave no access token")
    # A token is sent in a header: one that a session's file would replace would send a variable of the session with it
    # (the T6 of the F6 validation), and a character that no header takes makes the request fail
    if any(text in access for text in REPLACED) or any(c < " " or c > "~" for c in access):
        raise McpError(TOKEN_FORM_SAYS, why="token_form")
    seconds = answer.get("expires_in")
    seconds = seconds if isinstance(seconds, int) and not isinstance(seconds, bool) and 0 < seconds <= LIFE else 3600
    token = answer.get("refresh_token")
    return {"access_token": access, "expires_at": int(time.time()) + seconds,
            "refresh_token": token if isinstance(token, str) and token else had,
            "scopes": str(answer.get("scope") or "").split()}


def exchange(endpoint, client_id, client_secret, code, verifier, redirect_uri, resource=None):
    """The owner's tokens for the code of a finished Connect. refresh_token is None for a server that gives none: then
    its access token is the whole connection, and expires_at says when the owner must connect again."""
    fields = {"grant_type": "authorization_code", "client_id": client_id, "code": code, "code_verifier": verifier,
              "redirect_uri": redirect_uri}
    if client_secret:
        fields["client_secret"] = client_secret
    if resource:
        fields["resource"] = resource
    answer, _ = _json("POST", endpoint, form=fields)
    return _tokens(answer)


def refresh(endpoint, client_id, client_secret, refresh_token, resource=None, scopes=()):
    """A new access token from the saved refresh token. A refusal is an McpError with the server's reason."""
    fields = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh_token}
    if client_secret:
        fields["client_secret"] = client_secret
    if resource:
        fields["resource"] = resource
    if scopes:
        fields["scope"] = " ".join(scopes)
    answer, _ = _json("POST", endpoint, form=fields)
    return _tokens(answer, had=refresh_token)


# The server itself: what it is and which tools it gives


def _rpc(url, access, method, params=None, number=None, session=None, version=VERSION):
    """One JSON-RPC call to the MCP server. A notification (no number) has no answer."""
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if number is not None:
        body["id"] = number
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": version}
    if session:
        headers["Mcp-Session-Id"] = session
    answer, got = _json("POST", url, access=access, body=body, headers=headers, expect_id=number)
    error = answer.get("error")
    if isinstance(error, dict):
        words = " ".join(str(error.get("message") or "").split())[:200]
        raise McpError(f"the MCP server refused {method}" + (f": {words}" if words else ""),
                       reason=str(error.get("code")) if error.get("code") is not None else None)
    result = answer.get("result")
    return (result if isinstance(result, dict) else {}), got.get("Mcp-Session-Id")


def check(url, access=None):
    """What one server says about itself: {"server", "version", "tools", "note"}. It is one initialize call, the
    notification that follows it, and one tools/list; note says why a tool list did not come. 401 means that the
    server wants a Connect."""
    first, session = _rpc(url, access, "initialize", number=1, params={
        "protocolVersion": VERSION, "capabilities": {},
        "clientInfo": {"name": "founderizer", "title": "Founderizer", "version": "1"}})
    version = first.get("protocolVersion") if isinstance(first.get("protocolVersion"), str) else VERSION
    info = first.get("serverInfo") if isinstance(first.get("serverInfo"), dict) else {}
    name = info.get("name") if isinstance(info.get("name"), str) else None
    tools, note = [], None
    try:
        _rpc(url, access, "notifications/initialized", session=session, version=version)
        listed, _ = _rpc(url, access, "tools/list", number=2, session=session, version=version)
        tools = [t["name"] for t in listed.get("tools") or []
                 if isinstance(t, dict) and isinstance(t.get("name"), str)][:TOOLS_MAX]
    except McpError as e:   # a server that gives no tool list is still connected; the session itself will list them
        note = str(e)
    if session:             # end the session: the hub keeps none
        try:
            _open("DELETE", url, access, headers={"Mcp-Session-Id": session, "MCP-Protocol-Version": version}).close()
        except McpError:
            pass
    return {"server": " ".join(str(name).split())[:60] if name else None,
            "version": " ".join(str(info.get("version") or "").split())[:40] or None, "tools": sorted(tools),
            "note": note}
