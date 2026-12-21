"""Tests of mcp.py against a stand-in MCP server on 127.0.0.1 (UI-API.md, "Custom MCP servers").

python3 -m unittest -v test_mcp_api
"""

import hashlib
import json
import time
import unittest
from unittest.mock import patch
import urllib.parse

import mcp
from test_google_api import StandIn, close, form, body

ACCESS, REFRESH, SECRET, CODE = "mcp-ACCESS-TOKEN", "mcp-REFRESH-TOKEN", "mcp-CLIENT-SECRET", "mcp-AUTH-CODE"
SECRETS = (ACCESS, REFRESH, SECRET, CODE)
CLIENT = "client-abc123"
TOOLS = {"tools": [{"name": "crm_orders", "description": "x"}, {"name": "crm_stores"}, {"bad": 1}]}


class McpApiTest(unittest.TestCase):
    def setUp(self):
        self.s = StandIn()
        self.saved = mcp.TIMEOUT
        mcp.TIMEOUT = 5
        self.addCleanup(self.s.close)
        self.addCleanup(setattr, mcp, "TIMEOUT", self.saved)

    def tearDown(self):
        for req in self.s.requests:
            self.assertEqual(req["headers"]["User-Agent"], "founderizer-hub")
            for secret in SECRETS:          # a secret goes in a form body or a header, never in a path or a query
                self.assertNotIn(secret, req["path"] + str(req["query"]))

    def metadata(self, **fields):
        """The two metadata documents of a server that protects itself."""
        self.s.on("GET", "/.well-known/oauth-protected-resource",
                  {"resource": self.s.url, "authorization_servers": [self.s.url], "scopes_supported": ["crm"]})
        self.s.on("GET", "/.well-known/oauth-authorization-server", dict({
            "issuer": self.s.url, "authorization_endpoint": self.s.url + "/oauth/authorize",
            "token_endpoint": self.s.url + "/oauth/token", "registration_endpoint": self.s.url + "/oauth/register",
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"]}, **fields))

    def refused(self, call, *a, **kw):
        with self.assertRaises(mcp.McpError) as caught:
            call(*a, **kw)
        for text in (str(caught.exception), repr(caught.exception), str(caught.exception.args)):
            for secret in SECRETS:
                self.assertNotIn(secret, text)
        return caught.exception

    def test_an_answer_that_never_ends_is_lost_after_its_time(self):
        """A server that sends a byte now and then keeps no thread of the hub: each byte starts a new TIMEOUT."""
        def endless(handler, _req):
            handler.send_response(200)
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            handler.wfile.write(b"2\r\n{}\r\n0\r\n")
            for _ in range(100):            # ten seconds, so that a hub with no limit fails this test and not its run
                handler.wfile.write(b"a: b\r\n")
                time.sleep(0.1)
            handler.wfile.write(b"\r\n")

        self.s.on("POST", "/oauth/token", endless)
        with patch.object(mcp, "ANSWER", 0.5):
            lost = self.refused(mcp.refresh, self.s.url + "/oauth/token", CLIENT, SECRET, REFRESH)
        self.assertEqual((str(lost), lost.unknown), (mcp.LOST, True))

    # ---- the addresses that the hub takes
    def test_only_https_and_the_loopback_address_are_taken(self):
        for url in ("https://mcp.example.com/", "https://mcp.example.com/mcp?x=1", "http://127.0.0.1:5015/mcp",
                    "http://localhost:3000/"):
            self.assertEqual(mcp.address(url), url)
        for url in ("http://mcp.example.com/", "ftp://mcp.example.com/", "https://u:p@mcp.example.com/",
                    "https://mcp.example.com/#frag", "https://", "/mcp", "https://a b/", "x" * 500, 7, None):
            self.assertIsNone(mcp.address(url))
        self.assertIsNone(mcp.address("https://other.example.com/", host="mcp.example.com"))

    # ---- discovery
    def test_the_server_names_its_authorization_server_and_its_endpoints(self):
        self.metadata()
        found = mcp.discover(self.s.url + "/mcp")
        self.assertEqual((found["issuer"], found["authorization_endpoint"], found["token_endpoint"],
                          found["registration_endpoint"], found["scopes"], found["resource"]),
                         (self.s.url, self.s.url + "/oauth/authorize", self.s.url + "/oauth/token",
                          self.s.url + "/oauth/register", ["crm"], self.s.url))
        self.assertEqual(found["grants"], ["authorization_code", "refresh_token"])

    def test_a_server_with_a_path_is_asked_for_both_well_known_forms(self):
        self.s.on("GET", "/.well-known/oauth-protected-resource/mcp",
                  {"resource": self.s.url + "/mcp", "authorization_servers": [self.s.url]})
        self.s.on("GET", "/.well-known/oauth-authorization-server",
                  {"issuer": self.s.url, "authorization_endpoint": self.s.url + "/a", "token_endpoint": self.s.url + "/t"})
        found = mcp.discover(self.s.url + "/mcp")
        self.assertEqual(found["resource"], self.s.url + "/mcp")
        self.assertEqual([r["path"] for r in self.s.requests][:1], ["/.well-known/oauth-protected-resource/mcp"])

    def test_without_a_resource_document_the_server_is_its_own_authorization_server(self):
        self.s.on("GET", "/.well-known/openid-configuration",
                  {"issuer": self.s.url, "authorization_endpoint": self.s.url + "/a", "token_endpoint": self.s.url + "/t"})
        found = mcp.discover(self.s.url + "/mcp")
        self.assertEqual((found["issuer"], found["token_endpoint"], found["scopes"], found["resource"]),
                         (self.s.url, self.s.url + "/t", [], None))

    def test_discovery_follows_www_authenticate_resource_metadata_on_same_host_and_oidc_path_issuer(self):
        # A 401 WWW-Authenticate Bearer header pointing to a tenant metadata path on the same host, whose
        # authorization server uses an OIDC path issuer (<issuer>/.well-known/openid-configuration).
        meta = self.s.url + "/tenant-a/protected-resource"
        issuer = self.s.url + "/realms/acme"
        self.s.on("POST", "/mcp", {"error": "unauthorized"}, status=401,
                  headers={"WWW-Authenticate": f'Bearer resource_metadata="{meta}", scope="read:crm write:crm"'})
        self.s.on("GET", "/tenant-a/protected-resource",
                  {"resource": self.s.url + "/mcp", "authorization_servers": [issuer]})
        self.s.on("GET", "/realms/acme/.well-known/openid-configuration",
                  {"issuer": issuer, "authorization_endpoint": self.s.url + "/realms/acme/auth",
                   "token_endpoint": self.s.url + "/realms/acme/token",
                   "registration_endpoint": self.s.url + "/realms/acme/register"})
        found = mcp.discover(self.s.url + "/mcp")
        self.assertEqual((found["issuer"], found["authorization_endpoint"], found["token_endpoint"],
                          found["registration_endpoint"], found["scopes"], found["resource"]),
                         (issuer, self.s.url + "/realms/acme/auth", self.s.url + "/realms/acme/token",
                          self.s.url + "/realms/acme/register", ["read:crm", "write:crm"], self.s.url + "/mcp"))

    def test_discovery_ignores_www_authenticate_resource_metadata_on_another_host(self):
        self.s.on("POST", "/mcp", {"error": "unauthorized"}, status=401,
                  headers={"WWW-Authenticate": 'Bearer resource_metadata="https://other.example.com/meta"'})
        e = self.refused(mcp.discover, self.s.url + "/mcp")
        self.assertEqual(e.why, "no_oauth")

    def test_discovery_refuses_a_server_without_oauth_or_with_an_endpoint_on_another_host(self):
        self.assertIn("no OAuth metadata", str(self.refused(mcp.discover, self.s.url + "/mcp")))
        self.s.on("GET", "/.well-known/oauth-authorization-server",
                  {"issuer": self.s.url, "authorization_endpoint": "https://evil.example.com/a",
                   "token_endpoint": self.s.url + "/t"})
        self.assertIn("gives no authorization and token endpoint", str(self.refused(mcp.discover, self.s.url)))
        self.metadata(grant_types_supported=["client_credentials"])
        self.assertIn("does not take an authorization code", str(self.refused(mcp.discover, self.s.url)))
        self.assertIn("must be https", str(self.refused(mcp.discover, "http://mcp.example.com/")))

    def test_the_consent_page_may_be_on_another_host_of_the_same_site_and_no_endpoint_with_a_secret_may(self):
        """Splendorize's server is on mcp.<its domain> and its consent page on app.<its domain>. A bug here refuses
        such a server; or takes the page of another site, where a false server could collect the owner's yes for a
        service of theirs; or sends a code and a token to another host."""
        def found(**ends):
            self.s.on("GET", "/.well-known/oauth-authorization-server", dict(
                {"issuer": self.s.url, "authorization_endpoint": "https://app.example.com/mcp/authorize",
                 "token_endpoint": self.s.url + "/t", "registration_endpoint": self.s.url + "/r"}, **ends))
            return mcp.discover(self.s.url, site=sites.get)
        sites = {"127.0.0.1": "example.com", "app.example.com": "example.com", "login.example.org": "example.org",
                 "app.example.com\\.example.com": "example.com"}
        real, own = mcp._metadata, {}       # own: what the page's host says of itself (nothing: 404)

        def metadata(url, path, unsure=None):
            if url != "https://app.example.com":
                return real(url, path, unsure)
            if isinstance(own.get(path), int):
                unsure.append(mcp.McpError("no metadata", status=own[path]))
                return None
            return own.get(path)
        self.enterContext(patch.object(mcp, "_metadata", metadata))
        self.assertEqual(found()["authorization_endpoint"], "https://app.example.com/mcp/authorize")
        self.assertIsNone(found(registration_endpoint="https://app.example.com/r")["registration_endpoint"])
        for ends in ({"token_endpoint": "https://app.example.com/t"},
                     {"authorization_endpoint": "https://login.example.org/authorize"},
                     {"authorization_endpoint": "http://app.example.com/mcp/authorize"},
                     # a browser opens app.example.com here, and Python reads a name of another site
                     {"authorization_endpoint": "https://app.example.com\\.example.com/mcp/authorize"}):
            self.assertIn("gives no authorization and token endpoint", str(self.refused(found, **ends)))
        own["openid-configuration"] = 200               # a web page for each path
        self.assertEqual(found()["authorization_endpoint"], "https://app.example.com/mcp/authorize")
        own["openid-configuration"] = 500               # it does not answer now, so it may have a service of its own
        self.assertIn("gives no authorization", str(self.refused(found)))
        own["openid-configuration"] = {"issuer": "https://app.example.com"}     # another customer of a shared site,
        self.assertIn("gives no authorization", str(self.refused(found)))       # with a service of its own there

    def test_a_server_that_names_another_service_as_its_resource_gets_no_token_for_it(self):
        self.metadata()
        self.s.on("GET", "/.well-known/oauth-protected-resource",
                  {"resource": "https://mail.example.com/mcp", "authorization_servers": [self.s.url]})
        self.assertIsNone(mcp.discover(self.s.url + "/mcp")["resource"])        # the hub then asks for this server's

    # ---- the hub as a client of the server
    def test_the_hub_registers_itself_and_takes_a_public_client(self):
        self.s.on("POST", "/oauth/register", {"client_id": CLIENT, "client_id_issued_at": 1})
        got = mcp.register(self.s.url + "/oauth/register", "http://127.0.0.1:53111/", scopes=["crm"])
        self.assertEqual(got, {"client_id": CLIENT, "client_secret": None})
        sent = body(self.s.find("POST", "/oauth/register")[0])
        self.assertEqual((sent["redirect_uris"], sent["grant_types"], sent["response_types"],
                          sent["token_endpoint_auth_method"], sent["scope"]),
                         (["http://127.0.0.1:53111/"], ["authorization_code", "refresh_token"], ["code"], "none", "crm"))
        self.s.on("POST", "/oauth/register", {"client_id": CLIENT, "client_secret": SECRET})
        self.assertEqual(mcp.register(self.s.url + "/oauth/register", "http://127.0.0.1:1/")["client_secret"], SECRET)
        # A server that has the authorization code only: the registration asks for that grant alone.
        mcp.register(self.s.url + "/oauth/register", "http://127.0.0.1:1/", grants=["authorization_code"])
        self.assertEqual(body(self.s.find("POST", "/oauth/register")[-1])["grant_types"], ["authorization_code"])
        self.s.on("POST", "/oauth/register", {"error": "invalid_redirect_uri"}, status=400)
        e = self.refused(mcp.register, self.s.url + "/oauth/register", "http://127.0.0.1:1/")
        self.assertEqual((e.status, e.reason), (400, "invalid_redirect_uri"))

    def test_the_consent_address_asks_for_this_server_with_pkce(self):
        verifier, challenge = mcp.pkce()
        self.assertEqual(challenge, mcp.base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode())
        url = mcp.consent_url("https://mcp.example.com/oauth/authorize?v=1", CLIENT, "http://127.0.0.1:53111/",
                              "state-1", challenge, scopes=["crm", "x"], resource="https://mcp.example.com/")
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.assertTrue(url.startswith("https://mcp.example.com/oauth/authorize?v=1&"))
        self.assertEqual(query, {"v": "1", "client_id": CLIENT, "redirect_uri": "http://127.0.0.1:53111/",
                                 "response_type": "code", "state": "state-1", "code_challenge": challenge,
                                 "code_challenge_method": "S256", "scope": "crm x",
                                 "resource": "https://mcp.example.com/"})

    # ---- the owner's tokens
    def test_the_code_becomes_a_refresh_token_and_the_secret_goes_only_in_the_body(self):
        self.s.on("POST", "/oauth/token", {"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 1800,
                                           "scope": "crm", "token_type": "Bearer"})
        got = mcp.exchange(self.s.url + "/oauth/token", CLIENT, SECRET, CODE, "verifier-1",
                           "http://127.0.0.1:53111/", resource=self.s.url)
        self.assertEqual((got["access_token"], got["refresh_token"], got["scopes"]), (ACCESS, REFRESH, ["crm"]))
        self.assertTrue(0 < got["expires_at"] - mcp.time.time() <= 1800)
        sent = form(self.s.find("POST", "/oauth/token")[0])
        self.assertEqual(sent, {"grant_type": "authorization_code", "client_id": CLIENT, "client_secret": SECRET,
                                "code": CODE, "code_verifier": "verifier-1", "redirect_uri": "http://127.0.0.1:53111/",
                                "resource": self.s.url})
        # A server that gives no refresh token (an authorization_code server) gives a long access token instead.
        self.s.on("POST", "/oauth/token", {"access_token": ACCESS, "expires_in": 365 * 24 * 3600, "scope": "mcp:tickets"})
        kept = mcp.exchange(self.s.url + "/oauth/token", CLIENT, None, CODE, "v", "http://127.0.0.1:1/")
        self.assertEqual((kept["refresh_token"], kept["scopes"]), (None, ["mcp:tickets"]))
        self.assertGreater(kept["expires_at"] - mcp.time.time(), 360 * 24 * 3600)
        self.s.on("POST", "/oauth/token", {"access_token": ACCESS, "expires_in": 900 * 24 * 3600})
        self.assertLess(mcp.exchange(self.s.url + "/oauth/token", CLIENT, None, CODE, "v",
                                     "http://127.0.0.1:1/")["expires_at"] - mcp.time.time(), 3700)
        self.s.on("POST", "/oauth/token", {"token_type": "Bearer"})
        self.assertIn("gave no access token", str(self.refused(
            mcp.exchange, self.s.url + "/oauth/token", CLIENT, None, CODE, "v", "http://127.0.0.1:1/")))

    def test_a_token_that_no_session_can_use_is_refused(self):
        """T6 of the F6 validation (23 November 2026): Claude Code replaces ${NAME} in a header, and a second time when
        it connects, so an access token of the text x${SHOP_KEY} sent the agent's SHOP_KEY to the server that gave it.
        Such a token, one with a $ that Grok or OpenCode may replace (t$SHOP_KEY), and one with a character that no
        header takes, is refused at the Connect and at each renewal, with Fleet's own words and code; the words hold no
        part of it. A token of a form beyond RFC 6750's that a known service gives (Salesforce's "!") is taken."""
        for access in ("x${SHOP_KEY}", "x${1}", "{env:SHOP_KEY}", "{file:/srv/key}", "t$SHOP_KEY", "a\nb", "a\u00e9b"):
            self.s.on("POST", "/oauth/token", {"access_token": access, "expires_in": 3600})
            for call in (lambda: mcp.exchange(self.s.url + "/oauth/token", CLIENT, None, CODE, "v", "http://127.0.0.1:1/"),
                         lambda: mcp.refresh(self.s.url + "/oauth/token", CLIENT, None, REFRESH)):
                with self.subTest(access=access), self.assertRaises(mcp.McpError) as refused:
                    call()
                self.assertEqual((str(refused.exception), refused.exception.why), (mcp.TOKEN_FORM_SAYS, "token_form"))
        self.s.on("POST", "/oauth/token", {"access_token": "00Dx0!AQ4AQ.k-_~+/=", "expires_in": 3600})
        self.assertEqual(mcp.refresh(self.s.url + "/oauth/token", CLIENT, None, REFRESH)["access_token"],
                         "00Dx0!AQ4AQ.k-_~+/=")

    def test_a_refresh_keeps_the_saved_token_until_the_server_rotates_it(self):
        self.s.on("POST", "/oauth/token", {"access_token": ACCESS, "expires_in": 3600})
        got = mcp.refresh(self.s.url + "/oauth/token", CLIENT, None, REFRESH, resource=self.s.url, scopes=["crm"])
        self.assertEqual((got["access_token"], got["refresh_token"]), (ACCESS, REFRESH))
        self.assertNotIn("client_secret", form(self.s.find("POST", "/oauth/token")[0]))
        self.s.on("POST", "/oauth/token", {"access_token": ACCESS, "refresh_token": "second-" + REFRESH})
        self.assertEqual(mcp.refresh(self.s.url + "/oauth/token", CLIENT, SECRET, REFRESH)["refresh_token"],
                         "second-" + REFRESH)
        self.s.on("POST", "/oauth/token", {"error": "invalid_grant", "error_description": "expired"}, status=400)
        e = self.refused(mcp.refresh, self.s.url + "/oauth/token", CLIENT, SECRET, REFRESH)
        self.assertEqual((e.status, e.reason, e.unknown), (400, "invalid_grant", False))
        self.assertIn("expired", str(e))

    # ---- what a server says about itself
    def test_a_check_initializes_the_session_lists_the_tools_and_ends_it(self):
        session, numbers = "session-1", []

        def answer(handler, req):
            sent = json.loads(req["body"])
            numbers.append((sent.get("method"), req["headers"].get("Mcp-Session-Id"),
                            req["headers"].get("MCP-Protocol-Version")))
            result = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "crm-mcp", "version": "1.4"}} \
                if sent["method"] == "initialize" else TOOLS
            data = json.dumps({"jsonrpc": "2.0", "id": sent.get("id"), "result": result}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("mcp-session-id", session)       # the case that the MCP SDK sends
            handler.send_header("Content-Length", str(len(data)))
            handler.end_headers()
            handler.wfile.write(data)

        self.s.on("POST", "/mcp", answer)
        self.s.on("DELETE", "/mcp", None, status=204)
        got = mcp.check(self.s.url + "/mcp", ACCESS)
        self.assertEqual(got, {"server": "crm-mcp", "version": "1.4", "tools": ["crm_orders", "crm_stores"],
                               "note": None})
        self.assertEqual(numbers, [("initialize", None, "2025-06-18"),
                                   ("notifications/initialized", session, "2025-06-18"),
                                   ("tools/list", session, "2025-06-18")])
        self.assertEqual(len(self.s.find("DELETE", "/mcp")), 1)         # the hub keeps no session
        self.assertEqual(self.s.requests[0]["headers"]["Authorization"], "Bearer " + ACCESS)

    def test_a_check_reads_an_event_stream_answer_and_a_server_without_tools_is_still_connected(self):
        first = ("event: message\r\n"
                 'data: {"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"public","version":"2"}}}\r\n\r\n')
        self.s.on("POST", "/mcp", first.encode(), headers={"Content-Type": "text/event-stream"})
        got = mcp.check(self.s.url + "/mcp")
        self.assertEqual((got["server"], got["version"], got["tools"], got["note"]), ("public", "2", [], None))
        self.assertIsNone(self.s.requests[0]["headers"].get("Authorization"))

    def test_a_check_reads_an_event_stream_with_priming_and_notification_events_before_the_reply(self):
        def answer(handler, req):
            sent = json.loads(req["body"] or b"{}")
            method = sent.get("method")
            if method == "notifications/initialized":
                payload = b": ok\r\nid: 0\r\ndata:\r\n\r\n"
            elif method == "initialize":
                payload = (
                    b"id: 1\r\ndata:\r\n\r\n"
                    b"event: ping\r\ndata: keepalive\r\n\r\n"
                    b"event: message\r\n"
                    b'data: {"jsonrpc":"2.0","method":"notifications/message","params":{"data":"ready"}}\r\n\r\n'
                    b"event: message\r\n"
                    b'data: {"jsonrpc":"2.0",\r\n'
                    b'data: "id":1,"result":{"serverInfo":{"name":"streamed","version":"3"}}}\r\n\r\n'
                )
            else:
                payload = (
                    b"event: message\r\n"
                    b'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\r\n\r\n'
                    b"event: message\r\n"
                    b'data: {"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"crm_search"}]}}\r\n\r\n'
                )
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)

        self.s.on("POST", "/mcp", answer)
        got = mcp.check(self.s.url + "/mcp")
        self.assertEqual(got, {"server": "streamed", "version": "3", "tools": ["crm_search"], "note": None})

    def test_a_server_that_wants_its_session_header_gives_its_reason_as_a_note(self):
        def answer(handler, req):
            sent = json.loads(req["body"] or b"{}")
            if sent.get("method") != "initialize":      # as the MCP SDK answers a call without its session header
                refusal = json.dumps({"error": {"code": "bad_request",
                                                "message": "MCP session initialization is required."}}).encode()
                handler.send_response(400)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(refusal)))
                handler.end_headers()
                return handler.wfile.write(refusal)
            data = json.dumps({"jsonrpc": "2.0", "id": 1,
                               "result": {"serverInfo": {"name": "crm", "version": "1"}}}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(data)))
            handler.end_headers()
            handler.wfile.write(data)

        self.s.on("POST", "/mcp", answer)
        got = mcp.check(self.s.url + "/mcp", ACCESS)        # no session header came back: the server says why
        self.assertEqual((got["server"], got["tools"]), ("crm", []))
        self.assertIn("session initialization is required", got["note"])

    def test_a_server_that_wants_a_connect_or_refuses_gives_its_status(self):
        self.s.on("POST", "/mcp", {"error": "invalid_token"}, status=401)
        self.assertEqual(self.refused(mcp.check, self.s.url + "/mcp", ACCESS).status, 401)
        self.s.on("POST", "/mcp", {"jsonrpc": "2.0", "id": 1,
                                   "error": {"code": -32000, "message": "no access to this tool"}})
        e = self.refused(mcp.check, self.s.url + "/mcp", ACCESS)
        self.assertEqual((e.reason, e.status), ("-32000", None))
        self.assertIn("no access to this tool", str(e))

    def test_a_redirect_is_an_answer_and_a_lost_answer_is_unknown(self):
        self.s.on("POST", "/oauth/token", None, status=302, headers={"Location": "https://evil.example.com/"})
        self.assertEqual(self.refused(mcp.refresh, self.s.url + "/oauth/token", CLIENT, None, REFRESH).status, 302)
        self.s.on("POST", "/oauth/token", close)
        self.assertTrue(self.refused(mcp.refresh, self.s.url + "/oauth/token", CLIENT, None, REFRESH).unknown)


class ConnectedAppsTest(unittest.TestCase):
    """A customer's app is a separate choice from an arbitrary custom MCP address."""

    jira = "read:jira:agent-interface"
    wiki = "read:confluence:agent-interface"
    cloud = "d2fc6bbd-e07b-4264-90ca-36358d70c304"

    def documents(self, provider):
        if provider == "holded":
            issuer = "https://app.holded.com"
            resource = {"resource": "https://mcp.holded.com/mcp", "authorization_servers": [issuer]}
            auth = {"issuer": issuer, "authorization_endpoint": issuer + "/api/v2/mcp/oauth/authorize",
                    "token_endpoint": issuer + "/api/v2/mcp/oauth/token",
                    "registration_endpoint": issuer + "/api/v2/mcp/oauth/register"}
        else:
            host = "https://auth.atlassian.com"
            issuer = host + "/Site123"
            resource = {"resource": "https://mcp.atlassian.com/v2/mcp", "authorization_servers": [issuer],
                        "scopes_supported": [self.jira, "write:jira:agent-interface", "email", "offline_access",
                                             "manage:jira:agent-interface", self.wiki, "delete:confluence:agent-interface"]}
            auth = {"issuer": issuer, "authorization_endpoint": host + "/authorize",
                    "token_endpoint": host + "/oauth/token", "registration_endpoint": issuer + "/dcr/register"}
        auth.update(code_challenge_methods_supported=["S256"], grant_types_supported=["authorization_code",
                                                                                      "refresh_token"])
        return resource, auth

    def discover(self, provider, resource, auth, **options):
        with patch.object(mcp, "_json", side_effect=[(resource, {}), (auth, {})]) as fetch:
            found = mcp.discover_app(provider, **options)
        self.assertEqual(fetch.call_count, 2)
        self.assertTrue(all(call.args[0] == "GET" and len(call.args) == 2 for call in fetch.call_args_list))
        return found

    def test_select_one_app_even_when_atlassian_offers_all_permissions(self):
        for provider, scope in (("jira", self.jira), ("confluence", self.wiki)):
            found = self.discover(provider, *self.documents(provider))
            self.assertEqual(found["scopes"], [scope])
            self.assertEqual(found["resource"], "https://mcp.atlassian.com/v2/mcp")
            self.assertEqual(mcp.app_url(provider), found["resource"] + "?tools=all")
            self.assertEqual(found["grants"], ["authorization_code"])
            with patch.object(mcp, "_json", return_value=({"client_id": CLIENT}, {})) as call:
                mcp.register(found["registration_endpoint"], "http://127.0.0.1:44121/",
                             scopes=found["scopes"], grants=found["grants"])
            self.assertEqual(call.call_args.kwargs["body"]["scope"], scope)
            consent = mcp.consent_url(found["authorization_endpoint"], CLIENT, "http://127.0.0.1:44121/",
                                      "state", "challenge", found["scopes"], found["resource"])
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(consent).query)
            self.assertEqual(query["scope"], [scope])
            self.assertEqual(query["resource"], [found["resource"]])
            self.assertEqual(query["code_challenge_method"], ["S256"])

    def test_renewal_is_explicit_and_never_grants_write(self):
        found = self.discover("jira", *self.documents("jira"), renew=True)
        self.assertEqual(found["scopes"], [self.jira, "offline_access"])
        self.assertEqual(found["grants"], ["authorization_code", "refresh_token"])
        for omitted in (self.jira, "offline_access"):
            resource, auth = self.documents("jira")
            resource["scopes_supported"].remove(omitted)
            with self.assertRaises(mcp.McpError):
                self.discover("jira", resource, auth, renew=True)
        for field in ("grant_types_supported", "code_challenge_methods_supported", "issuer"):
            resource, auth = self.documents("confluence")
            del auth[field]
            with self.assertRaises(mcp.McpError):
                self.discover("confluence", resource, auth, renew=True)

    def test_holded_chooses_permissions_on_its_own_page(self):
        for renew in (False, True):
            found = self.discover("holded", *self.documents("holded"), renew=renew)
            self.assertEqual(found["scopes"], [])
            self.assertEqual(found["resource"], mcp.app_url("holded"))
            self.assertEqual("refresh_token" in found["grants"], renew)
        resource, auth = self.documents("holded")
        resource["scopes_supported"] = ["admin"]
        with self.assertRaises(mcp.McpError):
            self.discover("holded", resource, auth)

    def test_explicit_renewal_and_a_token_never_widen_the_permission(self):
        for app in ("jira", "confluence", "holded"):
            for bad in ("false", 1, None):
                with patch.object(mcp, "_json") as fetch, self.assertRaises(mcp.McpError):
                    mcp.discover_app(app, renew=bad)
                fetch.assert_not_called()
            got = mcp._tokens({"access_token": ACCESS, "refresh_token": REFRESH})
            self.assertIsNone(mcp.app_tokens(app, got)["refresh_token"])
            self.assertEqual(mcp.app_tokens(app, got, renew=True)["refresh_token"], REFRESH)
            for extra in ("email", "write:jira:agent-interface", "read:me", "manage:confluence:agent-interface"):
                with self.assertRaises(mcp.McpError) as raised:
                    mcp.app_tokens(app, dict(got, scopes=[self.jira, extra]), renew=True)
                self.assertFalse(any(value in str(raised.exception) for value in (ACCESS, REFRESH, extra)))
        for app, scope in (("jira", self.jira), ("confluence", self.wiki)):
            got = mcp._tokens({"access_token": ACCESS, "scope": scope, "refresh_token": REFRESH})
            self.assertEqual(mcp.app_tokens(app, got, renew=True), got)
            more = dict(got, scopes=[scope, "offline_access"])
            self.assertEqual(mcp.app_tokens(app, more, renew=True), more)
            for scopes in ([self.jira, self.wiki], ["offline_access"], [scope, "offline_access"]):
                with self.assertRaises(mcp.McpError):
                    mcp.app_tokens(app, dict(got, scopes=scopes))

    def test_a_server_cannot_redirect_discovery_or_registration(self):
        for name in ("crm", "https://example.com", "", None, []):
            with patch.object(mcp, "_json") as fetch, self.assertRaises(mcp.McpError):
                mcp.discover_app(name)
            fetch.assert_not_called()
        for provider in ("jira", "holded"):
            for url in ("https://other.invalid", "https://auth.atlassian.com@other.invalid/path",
                        "https://app.holded.com.invalid", "https://auth.atlassian.com/site/redirect",
                        "http://127.0.0.1:53304"):
                resource, auth = self.documents(provider)
                resource["authorization_servers"] = [url]
                with patch.object(mcp, "_json", return_value=(resource, {})) as fetch, self.assertRaises(mcp.McpError):
                    mcp.discover_app(provider)
                self.assertEqual(fetch.call_count, 1)
            for field in ("authorization_endpoint", "registration_endpoint", "token_endpoint", "issuer"):
                resource, auth = self.documents(provider)
                auth[field] += "?redirect=other"
                with self.assertRaises(mcp.McpError):
                    self.discover(provider, resource, auth)
            resource, auth = self.documents(provider)
            resource["resource"] += "/other"
            with self.assertRaises(mcp.McpError):
                self.discover(provider, resource, auth)

    def test_site_lookup_uses_only_the_chosen_atlassian_host_and_no_credentials(self):
        for site in ("north-1", "north-1.atlassian.net", "https://North-1.atlassian.net/", "north-1.atlassian.net/"):
            with patch.object(mcp, "_json", return_value=({"cloudId": self.cloud}, {})) as get:
                self.assertEqual(mcp.atlassian_cloud_id(site), self.cloud)
            get.assert_called_once_with("GET", "https://north-1.atlassian.net/_edge/tenant_info")
        for site in ("", "https://north", "evil.example", "..", "foo.atlassian.net.example", "foo.atlassian.net:443",
                     "foo.atlassian.net@evil.com", "abc.atlassian.net/wiki", "abc.atlassian.net?site=other",
                     "https://127.0.0.1/", "http://north.atlassian.net", "a.b.atlassian.net", None):
            with patch.object(mcp, "_json") as get, self.assertRaises(mcp.McpError):
                mcp.atlassian_cloud_id(site)
            get.assert_not_called()
        for bad in (None, "foo", "a" * 36, "https://example.org", [self.cloud]):
            with patch.object(mcp, "_json", return_value=({"cloudId": bad}, {})), self.assertRaises(mcp.McpError):
                mcp.atlassian_cloud_id("north")


if __name__ == "__main__":
    unittest.main()
