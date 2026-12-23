"""One renewal at a time for the sign-in of a connected MCP server (hub.mcp_access). A server that rotates its refresh
tokens takes the second use of one for a theft and ends the whole sign-in. Two session starts at the same moment sent
the same refresh token twice, so the owner had to connect the server again.

The real hub, its routes and mcp.py run against a stand-in server on 127.0.0.1, so no call leaves this machine, and
each token here is made up. Temporary folders and local git repositories only; no real hub, ~/.fleet or AI call.

python3 -m unittest -v test_mcp_renewal
"""
import json
import os
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import hub
import mcp
import test_mcp
from leftovers import scratch_home
from test_google_api import form


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(_loader, _tests, _pattern):
    """The tests of this file, and not those of HubSide, of which Renewals takes the stand-in server and the helpers."""
    return unittest.TestSuite(Renewals(name) for name in Renewals.__dict__ if name.startswith("test_"))


class Provider:
    """The token endpoint of a server that rotates its refresh tokens: each one works once, and one that comes a second
    time ends the whole sign-in, with every token that came of it."""
    def __init__(self):
        self.lock, self.count = threading.Lock(), 0
        self.sign_in, self.used, self.ended = {}, set(), set()      # of each token; the used tokens; the ended sign-ins
        self.renewals = []                      # the refresh token of each renewal that came
        self.life, self.rotates = 3600, True    # an access token's seconds; False: a sign-in keeps its refresh token
        self.refusal = None                     # its (status, answer) to each renewal, in place of an access
        self.hold = lambda token: None          # what its answer to the renewal of this refresh token waits for

    def tokens(self, sign_in):
        self.count += 1
        access, refresh = f"made-up-access-{self.count}", f"made-up-refresh-{self.count}"
        self.sign_in.update({access: sign_in, refresh: sign_in})
        return {"access_token": access, "refresh_token": refresh, "expires_in": self.life, "scope": "crm"}

    def renewal(self, token):
        with self.lock:
            self.renewals.append(token)
            if token in self.used:
                self.ended.add(self.sign_in[token])
            elif self.rotates and not self.refusal:
                self.used.add(token)
        self.hold(token)
        with self.lock:
            if self.refusal or self.sign_in[token] in self.ended:
                return self.refusal or (400, {"error": "invalid_grant"})
            answer = self.tokens(self.sign_in[token])
            return 200, answer if self.rotates else {k: v for k, v in answer.items() if k != "refresh_token"}

    def answer(self, handler, req):
        sent = form(req)
        if sent["grant_type"] == "refresh_token":
            status, answer = self.renewal(sent["refresh_token"])
        else:                                   # the code of a Connect: a new sign-in
            with self.lock:
                status, answer = 200, self.tokens(object())
        data = json.dumps(answer).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)

    def works(self, token):
        return token in self.sign_in and token not in self.used and self.sign_in[token] not in self.ended


class Renewals(test_mcp.HubSide):
    patience = 60       # seconds for one request: a test lets the stand-in server wait with its answer

    def setUp(self):
        super().setUp()
        self.provider, self.asked, self.signed_at, real = Provider(), [], int(time.time()), hub.mcp_access

        def access(name):
            self.asked.append(name)             # each call that asks the hub for an access
            return real(name)
        counted = patch.object(hub, "mcp_access", access)
        counted.start()
        self.addCleanup(counted.stop)
        self.addCleanup(self.until, lambda: not hub.MCP.get("renewals"))    # no renewal goes on into the next test
        self.oauth(token=self.provider.answer)
        self.assertEqual(self.crm()[0], 200)
        self.signed_in()
        self.assertEqual(self.save("/ui/team/tools", tool="crm", agents=["dev", "ops"])[0], 200)
        self.expire()

    def signed_in(self, name="crm", later=60):
        """The owner signs in, this many seconds after the sign-in before: the hub keeps the time in whole seconds."""
        self.signed_at += later
        with patch.object(hub, "now", lambda: self.signed_at):
            code, data = self.connect_server(name)
        self.assertEqual(code, 200, data)

    def signed_in_at(self, rotates):
        """A new sign-in at a server of this kind, whose access the hub holds no more."""
        self.provider.hold, self.provider.rotates = lambda token: None, rotates
        self.signed_in()
        self.expire()

    def expire(self):
        """No access of a server is held any more: as after a restart of the hub, or at the end of its hour."""
        hub.MCP["tokens"].clear()
        for seen in (self.asked, self.provider.renewals, self.stand.requests):
            seen.clear()

    def kept(self, name="crm"):
        """The refresh token that the hub keeps for this server."""
        return hub.mcp_saved()[0]["servers"][name]["refresh_token"]

    def start(self, agent="dev"):
        """A session start of this agent: the access token that it gets, or the hub's words why it gets none."""
        code, data = self.request(f"/helper/integrations/{agent}", {})
        self.assertEqual(code, 200, data)
        return data["mcp"].get(test_mcp.TOKEN) or " ".join(data["mcp_problems"])

    def check(self):
        """The owner's Check of the server, which the hub asks with the access that it holds."""
        code, data = self.post("/ui/mcp/check", name="crm")
        self.assertEqual((code, data["answers"]), (200, True), data)

    def ask(self, name="crm"):
        """The access token that a call gets, or the status and the words of its refusal."""
        try:
            return hub.mcp_access(name)[0]
        except hub.Refusal as e:
            return e.status, str(e)

    def until(self, ready, seconds=30):
        end = time.monotonic() + seconds
        while not ready() and time.monotonic() < end:
            time.sleep(0.005)
        return ready()

    def all_come(self, count):
        """Wait until so many calls asked the hub for an access, and a second more: each of them then waits for the
        renewal that runs, or it sent one of its own."""
        self.until(lambda: len(self.asked) >= count)
        self.until(lambda: len(self.provider.renewals) >= count, 1)

    def at_once(self, *calls):
        """What these calls gave, which all meet the first one's renewal: the server answers it when all have come."""
        self.provider.hold = lambda token: self.all_come(len(calls))
        with ThreadPoolExecutor(len(calls)) as pool:
            got = [one.result() for one in [pool.submit(call) for call in calls]]
        self.provider.hold = lambda token: None
        return got

    def at_the_last_step(self, act):
        """What two calls get when `act` comes after the server answered their renewal, and before the renewal has LOCK
        to keep what it got: google_vault_ask is its step before LOCK."""
        answered, acted, real = threading.Event(), [], hub.google_vault_ask

        def last_step():
            if answered.is_set() and not acted:
                acted.append(1)
                act()
            return real()

        def hold(_token):
            self.all_come(2)
            answered.set()
        self.provider.hold = hold
        with patch.object(hub, "google_vault_ask", last_step), ThreadPoolExecutor(2) as pool:
            got = [one.result(30) for one in [pool.submit(self.ask) for _ in range(2)]]
        self.assertEqual((len(self.provider.renewals), acted), (1, [1]))
        return got

    def after_it_is_kept(self, act):
        """What two calls get when `act` comes after the renewal kept its access, and before a call has its answer."""
        acted, real = [], getattr(hub, "mcp_renewed", None)

        def renewed(*a):
            got = real(*a)
            if not acted:
                acted.append(1)
                act()
            return got
        self.provider.hold = lambda token: self.all_come(2)
        with patch.object(hub, "mcp_renewed", renewed, create=True), ThreadPoolExecutor(2) as pool:
            got = [one.result(30) for one in [pool.submit(self.ask) for _ in range(2)]]
        self.assertEqual((len(self.provider.renewals), acted), (1, [1]))
        return got

    def outcome(self, tokens):
        """The whole result in one value, so that a failure shows all of it."""
        return {"renewals sent": len(self.provider.renewals), "tokens that work": sum(map(self.provider.works, tokens)),
                "the sign-in works": self.provider.works(self.kept())}

    def test_two_session_starts_at_the_same_moment_renew_a_sign_in_once(self):
        """Bug: both sent the same refresh token, the server took the second one for a theft, and the owner had to
        connect it again. The sign-in also works after it: the next renewal sends the new refresh token."""
        tokens = self.at_once(lambda: self.start("dev"), lambda: self.start("ops"))
        self.assertEqual(self.outcome(tokens),
                         {"renewals sent": 1, "tokens that work": 2, "the sign-in works": True})
        self.expire()
        self.assertEqual(self.outcome([self.start("dev")]),
                         {"renewals sent": 1, "tokens that work": 1, "the sign-in works": True})

    def test_ten_calls_at_once_share_one_renewal_of_each_kind_of_server(self):
        """Session starts and the owner's Check. An access that lives less than MCP_REFRESH seconds is shared too: a
        call that waited and then asked again would renew the sign-in once more for each call."""
        for kind, life, rotates in (("a long access", 3600, True), ("a short access", 60, True),
                                    ("one refresh token for good", 3600, False)):
            with self.subTest(kind):
                self.provider.life, self.provider.rotates = life, rotates
                self.signed_in()
                self.expire()
                calls = [self.check] * 3 + [lambda: self.start("dev")] * 4 + [lambda: self.start("ops")] * 3
                tokens = self.at_once(*calls)[3:]
                self.assertEqual(self.outcome(tokens),
                                 {"renewals sent": 1, "tokens that work": 7, "the sign-in works": True})
                self.assertEqual({r["headers"]["Authorization"] for r in self.stand.find("POST", "/mcp")},
                                 {"Bearer " + tokens[0]})           # the three checks asked the server with it

    def test_a_refused_renewal_is_the_answer_of_every_call_that_waited_for_it(self):
        """One request, one reason for each of them, and the next call asks the server again."""
        self.provider.refusal = 503, {"error": "temporarily_unavailable"}
        said = self.at_once(*[self.ask] * 4)
        self.assertEqual((len(self.provider.renewals), said),
                         (1, [(502, "the MCP server crm refused the saved access: temporarily_unavailable")] * 4))
        self.provider.refusal = None
        self.assertEqual(self.outcome([self.ask()]),
                         {"renewals sent": 2, "tokens that work": 1, "the sign-in works": True})

    def test_a_server_that_hangs_holds_its_own_calls_to_their_limit_and_no_other_server(self):
        """The calls that wait get their refusal together, at the limit of the one request. Bug of a plain lock: each
        of them waited for the one before and then for a request of its own."""
        self.assertEqual(self.crm(name="shop")[0], 200)
        self.signed_in("shop", later=0)         # in the same second: two servers are never one sign-in
        self.expire()
        self.provider.rotates = False
        hangs, go = self.kept(), threading.Event()
        self.addCleanup(go.set)
        self.provider.hold = lambda token: token == hangs and go.wait(30)
        with patch.object(mcp, "TIMEOUT", 5), ThreadPoolExecutor(3) as pool:
            waiting = [pool.submit(self.ask) for _ in range(3)]
            self.assertTrue(self.until(lambda: len(self.asked) == 3 and self.provider.renewals))
            other = self.ask("shop")
            self.assertEqual((self.provider.works(other), [one.done() for one in waiting]), (True, [False] * 3))
            said = [one.result(20) for one in waiting]
        self.assertEqual((self.provider.renewals.count(hangs), said),
                         (1, [(502, f"the MCP server crm refused the saved access: {mcp.LOST}")] * 3))
        go.set()
        self.assertTrue(self.provider.works(self.ask()))        # the server is well again

    def test_a_call_waits_as_long_as_a_call_to_a_server_may_last_and_never_with_the_hubs_lock(self):
        """No longer, also when the renewal itself is stuck past its own limits. A call that holds LOCK does not wait at
        all: every route of the hub would wait with it, and the renewal needs LOCK to keep its new refresh token."""
        sent, go = [], threading.Event()
        self.addCleanup(go.set)

        def stuck(*_, **__):
            sent.append(1)
            go.wait(20)
            raise mcp.McpError("no answer")

        def locked():
            with hub.LOCK:
                return self.ask()
        with patch.object(mcp, "refresh", stuck), ThreadPoolExecutor(5) as pool:
            first = pool.submit(self.ask)
            self.assertTrue(self.until(lambda: sent))
            with patch.object(mcp, "ANSWER", 0.2):
                connects = pool.submit(self.ask)        # past the wait for an answer, the connection can still come
                self.all_come(2)
            with patch.object(mcp, "TIMEOUT", 0.2):
                waits = pool.submit(self.ask)           # past the wait for a connection, the answer can still come
                self.all_come(3)
                with patch.object(mcp, "ANSWER", 0.2):
                    ends = pool.submit(self.ask)
                    self.until(ends.done, 10)
            holds = pool.submit(locked)
            self.until(holds.done, 10)
            self.assertEqual((len(sent), [one.done() for one in (first, connects, waits, ends, holds)]),
                             (1, [False, False, False, True, True]))
            go.set()
            said = [one.result(30)[1] for one in (first, connects, waits, ends, holds)]
        self.assertEqual(said, ["the MCP server crm refused the saved access: no answer"] * 3 +
                         ["the MCP server crm gave no access now"] * 2)

    def test_an_error_of_the_hub_in_a_renewal_ends_the_wait_of_every_call(self):
        """It is a fault of the hub (threading.excepthook). The calls get a refusal and send nothing, for the server may
        have taken the refresh token already, and the next call can renew again."""
        sent, faults = [], []

        def broken(*_, **__):
            sent.append(1)
            self.all_come(3)
            raise RuntimeError("an error of the hub's own")

        def ask():
            try:
                return self.ask()
            except RuntimeError as e:
                return e.args
        with patch.object(mcp, "refresh", broken), ThreadPoolExecutor(3) as pool, \
                patch.object(threading, "excepthook", lambda args: faults.append(args.exc_value.args)):
            said = [one.result(30) for one in [pool.submit(ask) for _ in range(3)]]
            self.until(lambda: faults)
        self.assertEqual((len(sent), said, faults),
                         (1, [(502, "the MCP server crm gave no access now")] * 3, [("an error of the hub's own",)]))
        self.assertEqual(self.outcome([self.ask()]),
                         {"renewals sent": 1, "tokens that work": 1, "the sign-in works": True})

    def test_a_call_that_holds_the_hubs_lock_begins_no_renewal(self):
        """The hub would ask the server with its lock held, and every route would wait. An access that the hub holds
        needs no renewal, so such a call gets it."""
        with hub.LOCK:
            said = self.ask()
        self.assertEqual((self.provider.renewals, said), ([], (502, "the MCP server crm gave no access now")))
        token = self.ask()
        with hub.LOCK:
            self.assertEqual((self.provider.works(token), self.ask()), (True, token))

    def test_a_call_that_meets_two_slow_renewals_keeps_to_one_limit(self):
        """The owner signs in anew while a renewal runs, and the new sign-in needs a renewal too. Bug: the call waited
        its whole limit once more, and the helper had given up. The second renewal goes on after its calls left, for
        the refresh token that it sent works no more: the next call gets its access and sends nothing."""
        old, real = self.kept(), mcp.refresh
        go = {old: threading.Event()}

        def slow(*a, **kw):
            go[a[3]].wait(30)
            return real(*a, **kw)
        self.addCleanup(lambda: [one.set() for one in go.values()])
        with patch.object(mcp, "refresh", slow), patch.object(mcp, "TIMEOUT", 3), patch.object(mcp, "ANSWER", 1), \
                ThreadPoolExecutor(2) as pool:
            began = time.monotonic()
            waiting = [pool.submit(self.ask) for _ in range(2)]
            self.all_come(2)
            self.signed_in()
            new = self.kept()
            go[new] = threading.Event()
            hub.MCP["tokens"].clear()
            time.sleep(max(0, began + 3 - time.monotonic()))
            go[old].set()
            said = [one.result(40) for one in waiting]
            took = time.monotonic() - began
            self.assertEqual(said, [(502, "the MCP server crm gave no access now")] * 2)
            self.assertLess(took, 6, "the limit is 4 seconds, and 7 with a second wait")
            go[new].set()
            self.assertTrue(self.until(lambda: not hub.MCP["renewals"]))
            token = self.ask()
        self.assertEqual((self.provider.renewals, self.provider.works(token), self.provider.works(self.kept())),
                         ([old, new], True, True))

    def test_a_hub_that_gets_no_thread_refuses_and_the_next_call_renews(self):
        with patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            said = self.ask()
        self.assertEqual((self.provider.renewals, said), ([], (502, "the MCP server crm gave no access now")))
        self.assertEqual(self.outcome([self.ask()]),
                         {"renewals sent": 1, "tokens that work": 1, "the sign-in works": True})

    def test_a_disconnect_while_a_renewal_runs_leaves_no_call_an_access(self):
        for rotates in (True, False):
            with self.subTest(rotates=rotates):
                self.signed_in_at(rotates)
                go = threading.Event()
                self.addCleanup(go.set)
                self.provider.hold = lambda token, go=go: go.wait(30)
                with ThreadPoolExecutor(2) as pool:
                    waiting = [pool.submit(self.ask) for _ in range(2)]
                    self.all_come(2)
                    self.disconnects()
                    go.set()
                    said = [one.result(30) for one in waiting]
                self.assertEqual((len(self.provider.renewals), said), (1, [(409, hub.MCP_UNCONNECTED)] * 2))
                self.assertEqual((hub.mcp_saved()[0]["servers"], hub.MCP["tokens"]), ({}, {}))

    def disconnects(self):
        self.assertEqual(self.post("/ui/mcp/disconnect", name="crm")[0], 200)

    def test_the_owner_who_acts_at_the_end_of_a_renewal_leaves_no_call_the_old_access(self):
        """The server has answered, and only then the owner disconnects or signs in with another account: just before
        the renewal has LOCK to keep what it got, or just after, when no call has its answer yet. The new sign-in can
        come in the same second as the one before. Bugs: a call gets an access of the sign-in that the owner left; the
        old account's new refresh token takes the new sign-in's place."""
        for when in (self.at_the_last_step, self.after_it_is_kept):
            for rotates in (True, False):
                for later in (60, 0):
                    with self.subTest(when.__name__, rotates=rotates, later=later):
                        self.signed_in_at(rotates)
                        new = []

                        def signs_in(new=new, later=later):
                            self.signed_in(later=later)
                            new.append(self.kept())
                        tokens = when(signs_in)
                        self.assertEqual([self.provider.sign_in[token] is self.provider.sign_in[new[0]]
                                          for token in tokens], [True] * 2, "an access of the account that was left")
                        self.assertEqual((self.kept(), all(map(self.provider.works, tokens + new))), (new[0], True))
                with self.subTest(when.__name__, rotates=rotates, act="disconnects"):
                    self.signed_in_at(rotates)
                    self.assertEqual(when(self.disconnects), [(409, hub.MCP_UNCONNECTED)] * 2)
                    self.assertEqual((hub.mcp_saved()[0]["servers"], hub.MCP["tokens"]), ({}, {}))

    def test_a_sign_in_file_that_cannot_be_read_at_the_end_of_a_renewal_gives_no_access(self):
        """Nothing says then whether the owner left this sign-in. Bug: each call got its access."""
        path = hub.CFG.get("mcp_file") or hub.MCP_FILE
        self.addCleanup(lambda: os.path.exists(path) and os.chmod(path, 0o600))
        for rotates in (True, False):
            with self.subTest(rotates=rotates):
                self.signed_in_at(rotates)
                said = self.at_the_last_step(lambda: os.chmod(path, 0o644))
                self.assertEqual((said, hub.MCP["tokens"]), ([(409, hub.mcp_saved()[1])] * 2, {}))
                self.assertIn("mode 600", said[0][1])
                os.chmod(path, 0o600)
        self.assertTrue(self.provider.works(self.ask()))        # the file is well again

    def test_a_sign_in_file_that_cannot_be_read_for_one_moment_brings_no_second_renewal(self):
        """Bug: the calls that waited began a renewal of their own, with the refresh token that the first one used."""
        bad, real = [], hub.mcp_saved
        with patch.object(hub, "mcp_saved", lambda: ({}, bad.pop()) if bad else real()):
            said = self.at_the_last_step(lambda: bad.append("made up: it cannot be read now"))
        self.assertEqual(said, [(409, "made up: it cannot be read now")] * 2)

    def test_a_new_sign_in_while_a_renewal_runs_serves_the_calls_of_before_and_waits_for_nothing(self):
        """The old sign-in's server answers no more. The calls of now get the new sign-in's access at once, also when
        it needs a renewal itself, or came in the same second. The calls that waited for the old one get it at the end
        of that."""
        for rotates, later in ((True, 60), (False, 60), (True, 0), (False, 0)):
            with self.subTest(rotates=rotates, later=later):
                self.signed_in_at(rotates)
                old, go = self.kept(), threading.Event()
                self.addCleanup(go.set)
                self.provider.hold = lambda token, old=old, go=go: token == old and go.wait(30)
                with ThreadPoolExecutor(3) as pool:
                    waiting = [pool.submit(self.ask) for _ in range(2)]
                    self.all_come(2)
                    self.signed_in(later=later)
                    new = self.kept()
                    tokens = [self.ask()]
                    hub.MCP["tokens"].clear()
                    renews = pool.submit(self.ask)
                    self.until(renews.done, 10)
                    self.assertEqual([one.done() for one in [renews] + waiting], [True, False, False])
                    go.set()
                    tokens += [one.result(30) for one in [renews] + waiting]
                self.assertEqual(self.provider.renewals, [old, new])
                self.assertEqual({self.provider.sign_in[token] for token in tokens},
                                 {self.provider.sign_in[self.kept()]})
                self.assertTrue(all(map(self.provider.works, tokens + [self.kept()])))

    def test_a_call_that_read_the_sign_in_before_it_changed_never_sends_the_token_of_before(self):
        """It read the file, then a renewal of another call ended, or the owner signed in again, and only then it has
        its turn. An access of a sign-in at another address is not for this call, whose address is the old one."""
        def moves():
            hub.TEAM["mcp"]["crm"] = dict(hub.TEAM["mcp"]["crm"], url="https://b.example.org/mcp")
        for what, lands, sent, gets in (("another renewal", self.ask, 1, True),
                                        ("a new sign-in", self.signed_in, 0, True),
                                        ("a new address", lambda: (self.signed_in(), moves()), 0, False)):
            with self.subTest(what):
                self.expire()
                got, read, landed, real = [], threading.Event(), threading.Event(), hub.mcp_saved

                def saved():
                    answer = real()
                    if threading.current_thread() is late and not read.is_set():
                        read.set()
                        landed.wait(30)
                    return answer
                late = threading.Thread(target=lambda: got.append(self.ask()))
                with patch.object(hub, "mcp_saved", saved):
                    late.start()
                    self.assertTrue(read.wait(30))
                    lands()
                    landed.set()
                    late.join(30)
                self.assertEqual(self.outcome(got), {"renewals sent": sent, "tokens that work": int(gets),
                                                     "the sign-in works": True})
                if not gets:
                    self.assertEqual(got, [(409, hub.MCP_UNCONNECTED)])

    def test_the_agent_whose_start_runs_the_renewal_can_leave_the_fleet_meanwhile(self):
        """Its own request ends with 404, and the start of another agent that waits for its renewal gets the access.
        Bug: the new refresh token was not kept, for the lock refuses a request of an agent that is gone."""
        def allowed(handler, who, broker=False):
            handler.works_for(who)      # as the real check does, which refuses the one address of these tests
            return True
        go = threading.Event()
        self.addCleanup(go.set)
        self.provider.hold = lambda token: go.wait(30)
        with patch.object(hub.Handler, "allowed", allowed), ThreadPoolExecutor(2) as pool:
            leaves = pool.submit(self.request, "/helper/integrations/dev", {})
            self.assertTrue(self.until(lambda: self.provider.renewals))
            stays = pool.submit(self.start, "ops")
            self.all_come(2)
            with hub.LOCK:
                hub.TEAM = dict(hub.TEAM, agents={k: v for k, v in hub.TEAM["agents"].items() if k != "dev"})
            go.set()
            self.assertEqual(leaves.result(30)[0], 404)
            token = stays.result(30)
        self.assertEqual(self.outcome([token]),
                         {"renewals sent": 1, "tokens that work": 1, "the sign-in works": True})


if __name__ == "__main__":
    unittest.main()
