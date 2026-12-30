"""Read-only grants of a connected app (tool:<name>:read), the hub's half: an agent reads the app through Founderizer
and never gets its access. What must hold: a grant is of one sign-in, so a Disconnect ends every grant at once and
nothing brings one back; the hub keeps and hands on only what the owner allowed at the sign-in; an access that the app
ended is told once and is not asked for again and again.

The real hub, its routes and mcp.py run against a stand-in app on 127.0.0.1, so no call leaves this machine, and each
token here is made up. Temporary folders and local git repositories only; no real hub, ~/.fleet or AI call.

python3 -m unittest -v test_mcp_reads
"""
import hashlib
import json
import unittest
from unittest.mock import patch

import hub
import lifecycle
import mcp
import test_mcp
from leftovers import scratch_home
from test_google_api import form

BOOKS = {"title": "Books", "auth": "oauth", "app": "holded", "account": "company-1"}
JIRA = "read:jira:agent-interface"
NO = {"valid": False}
OTHER = "The app returned different permissions. Connect the app again."


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    """The tests of this file, and not those of HubSide, of which Reads takes the stand-in server and the helpers."""
    suite = unittest.TestSuite(Reads(name) for name in Reads.__dict__ if name.startswith("test_"))
    suite.addTests(loader.loadTestsFromTestCase(Marks))
    return suite


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Marks(unittest.TestCase):
    """What needs no hub: the marks of an app in team.json, and the grant itself."""

    def test_no_session_loads_a_connected_app(self):
        """The hub and each helper ask this of every server of a session, whatever a team.json gives an agent."""
        app = lifecycle.mcp_server("books", dict(BOOKS, url="https://books.example.com/mcp"))
        plain = lifecycle.mcp_server("crm", dict(test_mcp.CRM))
        self.assertEqual((app.get("app"), "app" in plain), ("holded", False))
        for runtime in ("claude", "codex", None):
            self.assertEqual((lifecycle.mcp_left_out(app, runtime), lifecycle.mcp_left_out(plain, runtime)),
                             (lifecycle.MCP_APP_SAYS, None))

    def test_marks_that_are_not_well_formed_make_no_server(self):
        entry = dict(BOOKS, url="https://books.example.com/mcp")
        for wrong in ({"app": ""}, {"app": 1}, {"app": "Books App"}, {"account": 7}, {"account": "two words"},
                      {"account": "x" * 201}, {"renew": "yes"}, {"auth": "none"}):
            with self.subTest(wrong), self.assertRaisesRegex(ValueError, "a connected app has a url"):
                lifecycle.mcp_server("books", dict(entry, **wrong))
        with self.assertRaisesRegex(ValueError, "a connected app has a url"):       # an account or a renewal of no app
            lifecycle.mcp_server("books", {k: v for k, v in entry.items() if k != "app"})

    def test_a_reader_with_no_proxy_uses_the_same_three_fields(self):
        """read_grant and with_reader know no sign-in and no token, so a connection that has a key in place of both
        keeps the same account, generation and readers."""
        kept = {"key_ref": "a key's name", "account": "company-1", "generation": "g-1"}
        self.assertIsNone(hub.read_grant(kept, "dev"))
        kept = hub.with_reader(kept, "dev", ["dev", "ops"])
        self.assertEqual((hub.read_grant(kept, "dev"), hub.read_grant(kept, "ops"), kept["key_ref"]),
                         ({"agent": "dev", "grant": "read", "account": "company-1", "generation": "g-1"}, None,
                          "a key's name"))
        self.assertEqual(hub.with_reader(kept, "ops", ["ops"])["readers"], ["ops"])     # dev is no agent any more
        for gone in ("account", "generation"):
            for value in (None, "", 5):
                self.assertIsNone(hub.read_grant(dict(kept, **{gone: value}), "dev"), (gone, value))
        self.assertIsNone(hub.read_grant(None, "dev"))


class Reads(test_mcp.HubSide):
    """One app, books, that dev and ops may read by the owner's word, on a hub whose wall for reads is open."""

    def setUp(self):
        super().setUp()
        self.clear()
        self.addCleanup(self.clear)
        self.count, self.scope, self.renews = 0, None, []
        hub.kv_set("mcp_renew_at", 0)
        for change in (patch.object(hub, "TOOL_READ_SHIPPED", True),
                       patch.object(mcp, "app_url", lambda app: self.stand.url + "/mcp"),
                       patch.object(mcp, "discover_app", self.found)):
            change.start()
            self.addCleanup(change.stop)
        self.oauth(token=self.tokens)
        self.team(renew=True)

    def clear(self):
        """A restart of the hub: what it holds in memory of its connections goes."""
        with hub.MCP_LOCK:
            for part in ("tokens", "problems", "kinds", "ended", "refused", "failed", "sessions", "finishing"):
                hub.MCP.setdefault(part, {}).clear()

    def found(self, app, *, renew=False):
        """mcp.discover_app at the stand-in, which has no https: the real one is test_mcp_api's."""
        self.renews.append(renew)
        return {"issuer": self.stand.url, "authorization_endpoint": self.stand.url + "/oauth/authorize",
                "token_endpoint": self.stand.url + "/oauth/token", "resource": self.stand.url + "/mcp",
                "registration_endpoint": self.stand.url + "/oauth/register", "takes_metadata": False,
                "scopes": mcp.app_scopes(app, renew),
                "grants": ["authorization_code"] + (["refresh_token"] if renew else [])}

    def give(self, handler, answer, status=200):
        data = json.dumps(answer).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)

    def tokens(self, handler, _req):
        """The app's token endpoint: each answer is a new access and a new refresh token, also when nobody asked for
        a refresh token."""
        self.count += 1
        self.give(handler, {"access_token": f"made-up-access-{self.count}", "expires_in": 3600,
                            "refresh_token": f"made-up-refresh-{self.count}",
                            **({} if self.scope is None else {"scope": self.scope})})

    def team(self, readers=("dev", "ops"), **marks):
        """team.json with the app and the agents that the owner lets read it: a commit of the hub's own, as only the
        hub writes the marks."""
        def change(team):
            team["mcp"] = {"books": dict(BOOKS, url=self.stand.url + "/mcp", **marks)}
            for agent in ("dev", "ops"):
                team["agents"][agent].pop("tool_reads", None)
                if agent in readers:
                    team["agents"][agent]["tool_reads"] = ["books"]
            return True
        with hub.LOCK:
            hub.save_integration(None, change, "a team with a connected app")

    def signed_in(self, *readers):
        """The owner signs in at the app, and gives these agents the read of that connection."""
        code, data = self.connect_server("books")
        self.assertEqual(code, 200, data)
        for agent in readers:
            hub.mcp_grant_read(agent, "books")

    def kept(self):
        return hub.mcp_saved()[0].get("servers", {}).get("books")

    def reads(self, *sessions):
        return [hub.mcp_introspect(one, "books")["valid"] for one in sessions]

    def refused(self, call, *args):
        """The status and the words of the hub's refusal of this call."""
        with self.assertRaises(hub.Refusal) as said:
            call(*args)
        return said.exception.status, str(said.exception)

    def renewals(self):
        """The refresh token of each renewal that came to the app."""
        return [form(r)["refresh_token"] for r in self.stand.find("POST", "/oauth/token")
                if form(r)["grant_type"] == "refresh_token"]

    def renew(self):
        """The access that the hub holds is gone, so that the next call must renew it."""
        with hub.MCP_LOCK:
            hub.MCP["tokens"].clear()
        return hub.mcp_access("books")[0]

    def said(self):
        """What the manager heard of books when the hub looked over its connections once more."""
        self.look = getattr(self, "look", hub.now()) + hub.MCP_RENEW_EVERY + 1
        hub.mcp_renew_sweep(self.look)
        return [r["text"] for r in hub.q("SELECT text FROM events WHERE agent='manager' AND kind='say' ORDER BY id")
                if "The access of the MCP server Books (books) " in r["text"]]

    # ---- team.json
    def test_an_owners_write_names_no_mark_of_an_app(self):
        """Else a server at any address could call itself an app, or an app could move to another account."""
        plain = {"title": "Books", "url": "https://books.example.com/mcp", "auth": "oauth"}
        for mark, value in (("app", "holded"), ("account", "company-2"), ("renew", True)):
            code, data = self.save("/ui/team/mcp", name="other", server=dict(plain, **{mark: value}))
            said = f"{mark} is Founderizer's own mark of a connected app" in data["error"]
            self.assertEqual((code, said), (400, True), data)
        self.assertEqual(self.save("/ui/team/mcp", name="other", server=plain)[0], 200)

    def test_an_app_stands_at_its_own_address_on_a_hub_that_gives_reads(self):
        def takes(**fields):
            team = json.loads(json.dumps(test_mcp.TEAM))
            team["mcp"] = {"books": {**BOOKS, "url": self.stand.url + "/mcp", **fields}}
            try:
                hub.validate_team(team)
            except ValueError as e:
                return str(e)
            return True
        no = "the MCP server books is no connected app that Founderizer gives to agents, at that app's own address"
        self.assertIs(takes(), True)
        self.assertEqual([takes(url="https://books.example.com/mcp"), takes(app="other")], [no] * 2)
        with patch.object(hub, "TOOL_READ_SHIPPED", False):
            self.assertEqual(takes(), no)

    def test_no_agent_holds_an_app_at_use_and_no_session_start_gives_its_access(self):
        self.signed_in("dev")
        code, data = self.save("/ui/team/tools", tool="books", agents=["dev"])
        self.assertEqual((code, "books is a connected app, which agents only read" in data["error"]), (400, True), data)
        hub.TEAM["agents"]["dev"]["tools"] = ["books"]          # a team.json that says it all the same
        code, data = self.request("/helper/integrations/dev", {})
        self.assertEqual((code, data["mcp"]), (200, {}))
        self.assertNotIn("made-up-access", json.dumps(data))
        self.assertIn(lifecycle.MCP_APP_SAYS, " ".join(data["mcp_problems"]))

    def test_the_owners_team_shows_the_connection_and_nothing_of_its_grants(self):
        self.signed_in("dev")
        text = json.dumps(self.view())
        self.assertIs(self.view()["tools"]["books"]["connected"], True)
        for secret in (self.kept()["generation"], "made-up-access", "made-up-refresh", "readers"):
            self.assertNotIn(secret, text)

    # ---- the sign-in and the renewal
    def test_a_sign_in_keeps_only_what_the_owner_allowed(self):
        """The app gives a refresh token to a sign-in that asked for none: the hub does not keep it."""
        self.signed_in()
        self.assertEqual((self.kept()["refresh_token"], self.renews), ("made-up-refresh-1", [True]))
        self.team()
        self.signed_in()
        kept = self.kept()
        self.assertEqual((kept["refresh_token"], kept.get("access_token"), kept["account"], self.renews),
                         (None, "made-up-access-2", "company-1", [True, False]))

    def test_a_sign_in_with_other_permissions_is_not_kept(self):
        self.team(app="jira", account="site-1", renew=True)
        self.scope = JIRA + " offline_access write:jira:agent-interface"
        code, data = self.connect_server("books")
        self.assertEqual((code, data.get("error"), self.kept()), (502, OTHER, None))
        self.scope = JIRA + " offline_access"
        self.signed_in("dev")
        self.assertEqual(hub.mcp_reader("dev", "books"),
                         {"agent": "dev", "grant": "read", "account": "site-1", "provider": "jira",
                          "connection": "books", "generation": self.kept()["generation"]})

    def test_a_renewal_with_other_permissions_ends_the_connection(self):
        """The new access goes nowhere, the app is asked no more, and the manager reads why, once."""
        self.team(app="jira", account="site-1", renew=True)
        self.scope = JIRA + " offline_access"
        self.signed_in("dev")
        session = hub.mcp_proxy_session("dev")
        self.scope = "write:jira:agent-interface"
        self.assertEqual(self.refused(self.renew), (502, OTHER))
        self.assertEqual((self.kept()["refresh_token"], hub.MCP["tokens"], self.reads(session)),
                         ("made-up-refresh-1", {}, [False]))
        self.assertEqual((self.refused(hub.mcp_access, "books"), len(self.renewals())), ((409, hub.MCP_ENDED), 1))
        told = self.said() + self.said()
        self.assertEqual([hub.MCP_END_SAYS["permissions"] in text for text in told], [True, True])
        self.assertEqual(told[0], told[1])          # two looks, one message

    def test_a_sign_in_that_began_for_another_account_keeps_nothing(self):
        code, start = self.post("/ui/mcp/connect", name="books", redirect_uri="http://127.0.0.1:53111/")
        self.assertEqual(code, 200, start)
        self.team(renew=True, account="company-2")
        code, data = self.post("/ui/mcp/finish", state=start["state"], code=test_mcp.CODE)
        self.assertEqual((code, data.get("code"), self.kept()), (409, "connect_stale", None), data)

    # ---- the grant
    def test_a_read_needs_the_owners_word_and_the_sign_in(self):
        self.signed_in()
        self.assertIsNone(hub.mcp_reader("dev", "books"))       # the word alone: it was not given for this sign-in
        self.assertEqual(hub.mcp_grant_read("dev", "books"), hub.mcp_reader("dev", "books"))
        self.assertEqual(hub.mcp_reader("dev", "books"),
                         {"agent": "dev", "grant": "read", "account": "company-1", "provider": "holded",
                          "connection": "books", "generation": self.kept()["generation"]})
        self.assertEqual([hub.mcp_reader(who, "books") for who in ("ops", "manager", "nobody")], [None] * 3)
        with patch.object(hub, "TOOL_READ_SHIPPED", False):
            self.assertIsNone(hub.mcp_reader("dev", "books"))
            self.assertEqual(self.refused(hub.mcp_grant_read, "ops", "books")[0], 409)
        with patch.object(hub, "agent_active", lambda name: name != "dev"):
            self.assertIsNone(hub.mcp_reader("dev", "books"))
        self.team(readers=("ops",), renew=True)                 # the owner takes the word back: the sign-in stays
        self.assertIsNone(hub.mcp_reader("dev", "books"))
        self.assertEqual(self.refused(hub.mcp_grant_read, "dev", "books"), (409, "dev does not hold books at read."))
        self.assertEqual(self.kept()["readers"], ["dev"])       # and a refused grant writes nothing

    def test_a_disconnect_ends_every_read_and_a_new_sign_in_of_the_same_second_brings_none_back(self):
        second = int(hub.now())
        with patch.object(hub, "now", lambda: second):
            self.signed_in("dev", "ops")
            old = [hub.mcp_proxy_session("dev"), hub.mcp_proxy_session("ops")]
            before = self.kept()
            self.assertEqual(self.reads(*old), [True, True])
            self.assertEqual(self.post("/ui/mcp/disconnect", name="books")[0], 200)
            self.assertEqual((self.reads(*old), self.kept()), ([False, False], None))
            self.assertNotIn("made-up", json.dumps(hub.MCP["tokens"]))
            self.signed_in()
            self.assertEqual(self.kept()["connected_at"], before["connected_at"])
            self.assertEqual(self.reads(*old, hub.mcp_proxy_session("dev"), hub.mcp_proxy_session("ops")), [False] * 4)
            hub.mcp_grant_read("dev", "books")
            self.assertEqual(self.reads(*old, hub.mcp_proxy_session("dev"), hub.mcp_proxy_session("ops")),
                             [False, False, True, False])
            self.assertNotEqual(self.kept()["generation"], before["generation"])

    def test_a_disconnect_while_the_app_renews_is_not_undone(self):
        """The app answers the renewal after the owner's Disconnect, and after a new sign-in too."""
        for again in (False, True):
            with self.subTest(again=again):
                self.oauth(token=self.tokens)
                self.signed_in("dev")
                session = hub.mcp_proxy_session("dev")

                def late(handler, req):
                    self.oauth(token=self.tokens)
                    self.assertEqual(self.post("/ui/mcp/disconnect", name="books")[0], 200)
                    if again:
                        self.signed_in()
                    self.give(handler, {"access_token": "made-up-late", "refresh_token": "made-up-late-refresh",
                                        "expires_in": 3600})
                self.stand.on("POST", "/oauth/token", late)
                if again:           # the call gets the access of the connection that is there now
                    self.assertNotEqual(self.renew(), "made-up-late")
                    self.assertNotIn("readers", self.kept())
                else:
                    self.assertEqual(self.refused(self.renew), (409, hub.MCP_UNCONNECTED))
                    self.assertIsNone(self.kept())
                self.assertEqual(self.reads(session, hub.mcp_proxy_session("dev")), [False, False])
                self.assertNotIn("made-up-late", json.dumps([hub.MCP["tokens"], hub.mcp_saved()[0]]))

    def test_a_grant_that_comes_while_the_app_renews_stays(self):
        self.signed_in("dev")

        def late(handler, req):
            hub.mcp_grant_read("ops", "books")
            self.tokens(handler, req)
        self.stand.on("POST", "/oauth/token", late)
        self.assertEqual(self.renew(), "made-up-access-2")
        self.assertEqual((self.kept()["readers"], self.kept()["refresh_token"]), (["dev", "ops"], "made-up-refresh-2"))

    def test_a_deleted_or_changed_app_takes_its_reads_with_it(self):
        self.signed_in("dev", "ops")
        plain = {"title": "Books", "url": self.stand.url + "/mcp", "auth": "oauth"}
        code, data = self.save("/ui/team/mcp", name="books", server=plain)      # the same address, and no app any more
        self.assertEqual((code, self.kept(), hub.mcp_reader("dev", "books")), (200, None, None), data)
        self.team(renew=True)
        self.signed_in("dev", "ops")
        code, data = self.save("/ui/team/mcp", name="books", delete=True)
        self.assertEqual((code, self.kept()), (200, None), data)
        self.assertEqual([self.origin_team()["agents"][a].get("tool_reads") for a in ("dev", "ops")], [None, None])

    def test_a_renamed_agent_keeps_its_read_and_its_old_name_has_none(self):
        self.signed_in("dev", "ops")
        with hub.transaction():         # w1 runs its service, which a rename needs
            hub.DB.execute("INSERT INTO server_keys(server,sha256,created) VALUES('w1','made-up',?)", (hub.now(),))
            hub.DB.execute("INSERT INTO server_status(server,data,reported) VALUES('w1','{}',?)", (hub.now(),))
        code, data = self.save("/ui/team/agents/dev/rename", name="nova")
        self.assertEqual(code, 200, data)
        self.assertEqual((self.kept()["readers"], hub.mcp_reader("dev", "books")), (["nova", "ops"], None))
        self.assertEqual(hub.mcp_reader("nova", "books")["agent"], "nova")
        with patch.object(hub, "mcp_store", side_effect=OSError("the disk is full")):   # the grant is gone, not wrong
            hub.mcp_reader_renamed("nova", "dev")
        self.assertEqual(self.kept()["readers"], ["nova", "ops"])

    # ---- the hub's answer to the proxy
    def test_the_answer_to_the_proxy_names_the_access_that_the_hub_holds_and_shows_none(self):
        self.signed_in("dev")
        session = hub.mcp_proxy_session("dev")
        first = hub.mcp_introspect(session, "books", "list_projects_v2")
        self.assertEqual(first, {"valid": True, "agent": "dev", "grant": "read", "provider": "holded",
                                 "account": "company-1", "connection": "books", "tool": "list_projects_v2",
                                 "generation": self.kept()["generation"], "token_sha256": digest("made-up-access-1")})
        self.assertEqual(self.renew(), "made-up-access-2")
        second = hub.mcp_introspect(session, "books")
        self.assertEqual(second, dict(first, tool=None, token_sha256=digest("made-up-access-2")))
        with patch.object(hub, "now", lambda late=hub.now() + 3700: late):      # an access that ran out is none
            self.assertIsNone(hub.mcp_introspect(session, "books")["token_sha256"])
        self.assertNotIn(session, json.dumps(hub.MCP["sessions"]))
        self.assertEqual([hub.mcp_introspect(*asked) for asked in
                          ((session, "other"), (session, None), (session, ["books"]), ("", "books"), (None, "books"),
                           (digest(session), "books"))], [NO] * 6)
        hub.mcp_proxy_session_end(session)
        self.assertEqual(hub.mcp_introspect(session, "books"), NO)

    def test_a_session_holds_only_the_grants_of_its_start(self):
        """A grant that comes later is for the next session, so that a session never moves to another account."""
        self.signed_in()
        session = hub.mcp_proxy_session("dev")
        hub.mcp_grant_read("dev", "books")
        self.assertEqual(self.reads(session, hub.mcp_proxy_session("dev")), [False, True])

    # ---- what the app says of the access
    def test_an_app_that_takes_no_new_access_ends_after_three(self):
        self.signed_in("dev")
        session = hub.mcp_proxy_session("dev")
        hub.mcp_access_refused("books", "made-up-access-1")
        self.assertEqual((hub.mcp_access("books")[0], self.renewals()), ("made-up-access-2", ["made-up-refresh-1"]))
        hub.mcp_access_refused("books", "made-up-access-1")     # a late word of the access before: nothing happens
        self.assertEqual((hub.mcp_access("books")[0], len(self.renewals())), ("made-up-access-2", 1))
        hub.mcp_access_refused("books", "made-up-access-2")
        hub.mcp_access_worked("books", "made-up-access-3")      # a good answer: the two refusals count no more
        for number in (3, 4):
            hub.mcp_access_refused("books", f"made-up-access-{number}")
        self.assertEqual((self.said(), self.reads(session)), ([], [True]))
        hub.mcp_access_refused("books", "made-up-access-5")
        self.assertEqual((self.refused(hub.mcp_access, "books"), len(self.renewals()), self.reads(session)),
                         ((409, hub.MCP_ENDED), 4, [False]))
        self.assertEqual((len(self.said()), len(self.said())), (1, 1))

    def test_an_access_with_no_renewal_ends_when_the_app_refuses_it(self):
        self.team()
        self.signed_in("dev")
        session = hub.mcp_proxy_session("dev")
        hub.mcp_access_refused("books", "made-up-access-1")
        self.assertEqual((self.refused(hub.mcp_access, "books"), self.reads(session), self.renewals()),
                         ((409, hub.MCP_ENDED), [False], []))
        told = self.said()
        self.assertEqual([hub.MCP_END_SAYS["refused"] in text for text in told], [True])
        self.assertNotIn("removed", told[0])        # why the app refuses it, the hub does not know

    def test_an_app_that_ended_the_access_is_told_once_and_never_of_the_next_sign_in(self):
        """Also over a restart of the hub, and when the new sign-in is of the same second."""
        second = int(hub.now())
        for status, reason in ((400, "invalid_grant"), (403, "unauthorized_client")):
            with self.subTest(reason), patch.object(hub, "now", lambda: second):
                self.oauth(token=self.tokens)
                self.signed_in("dev")
                before = len(self.said())
                self.stand.on("POST", "/oauth/token", {"error": reason}, status=status)
                sent = len(self.renewals())
                self.assertEqual(self.refused(self.renew)[0], 502)
                self.assertEqual((self.refused(self.renew), len(self.renewals()) - sent), ((409, hub.MCP_ENDED), 1))
                self.assertEqual(len(self.said()) - before, 1)
                self.clear()
                self.assertEqual((self.refused(self.renew), hub.mcp_reader("dev", "books")),
                                 ((409, hub.MCP_ENDED), None))
                self.assertEqual(len(self.renewals()) - sent, 1)
                self.assertEqual(len(self.said()) - before, 1)
                self.oauth(token=self.tokens)
                self.signed_in()
                self.assertEqual((hub.mcp_state(hub.TEAM)["books"]["ended"], len(self.said()) - before), (False, 1))
                self.assertEqual(hub.mcp_grant_read("dev", "books")["agent"], "dev")

    def test_renewals_that_fail_wait_after_three_and_an_outage_ends_nothing(self):
        self.signed_in("dev")
        session = hub.mcp_proxy_session("dev")
        self.stand.on("POST", "/oauth/token", {"error": "temporarily_unavailable"}, status=503)
        clock = [hub.now()]
        with patch.object(hub, "now", lambda: clock[0]):
            for _ in range(8):
                self.assertEqual(self.refused(self.renew)[0], 502)
            self.assertEqual((len(self.renewals()), self.reads(session), self.said()), (3, [True], []))
            clock[0] += hub.MCP_RENEW_PAUSE
            for _ in range(3):
                self.assertEqual(self.refused(self.renew)[0], 502)
            self.assertEqual(len(self.renewals()), 4)
            clock[0] += hub.MCP_RENEW_PAUSE
            self.stand.on("POST", "/oauth/token", self.tokens)
            self.assertEqual((self.renew(), self.renew(), len(self.renewals())),        # no pause after a good one
                             ("made-up-access-2", "made-up-access-3", 6))

    def test_a_file_that_cannot_be_read_gives_no_read_and_forgets_no_end(self):
        """An end that the manager knows is not told again when the file is readable once more."""
        self.signed_in("dev")
        session = hub.mcp_proxy_session("dev")
        with patch.object(hub, "mcp_saved", lambda: ({}, "the file cannot be read")):
            self.assertEqual((self.reads(session), hub.mcp_reader("dev", "books"), self.said()), ([False], None, []))
        self.assertEqual(self.reads(session), [True])
        self.stand.on("POST", "/oauth/token", {"error": "invalid_grant"}, status=400)
        self.assertEqual((self.refused(self.renew)[0], len(self.said())), (502, 1))
        with patch.object(hub, "mcp_saved", lambda: ({}, "the file cannot be read")):
            self.assertEqual(len(self.said()), 1)
        self.assertEqual(len(self.said()), 1)


if __name__ == "__main__":
    unittest.main()
