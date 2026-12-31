"""The owner signs a machine in from the app (machine_signin): the hub starts the provider's own flow on the machine
the credential belongs to, passes the link along, and hands the code the owner got back to that machine.

What these checks are really about. A platform may host the unmodified Claude Code only while each end user signs in
through the provider's own flow and the operator never collects, stores or intermediates the credential. The whole
feature is that sentence turned into code, so the tests that matter here are the refusals and the absences:

  - no long-lived token path (`claude setup-token` and anything like it),
  - the link, the code the provider shows and the code the owner pastes reach no row, no event and no log line,
  - the code reaches the machine once and is then gone,
  - a machine cannot send the owner to an address that is not the provider's own,
  - Grok has no sign-in path at all: it needs none, because it runs on the owner's xAI key.

In-process hub, no machine, no provider and no AI call; tmux only in one test, on a tmux server of its own (skipped
where tmux is not installed). The helper side is checked against its own stand-ins: the exact `claude` invocation and
what it prints cannot be checked here, because checking them means signing in with a real credential. That is the
operator's first live step, and `runtime_login_command` keeps it to one line.
"""
import hashlib
import http.client
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import fleet
import lifecycle
import hub
from test_release_turns import helper_reports
from test_ui_api import OwnerAPI, SourceHandler
from leftovers import ROOT, hub_source, removed_when_gone, scratch_home, when_gone

CLAUDE_URL = "https://claude.ai/oauth/authorize?code=1&state=abc"
CODEX_URL = "https://auth.openai.com/activate?user_code=WXYZ-1234"
# What the provider gives the owner, and the one thing that must leave no trace. Claude's is `<code>#<state>`, and only
# such a text is ever typed into its window (fleet.sign_in_code_ok).
CODE = "AbCd-1234-EfGh#St4te-Xy_9"
KIT = Path(ROOT)
REAL_SLEEP = time.sleep             # the test's own waits, while a helper under test sleeps a stand-in
FAKE_TOKEN = "fake-token-" + "Q7x" * 14      # a credential's shape on a screen: it reaches no row, line or word

# The provider's window as the machine reads it: its link before the owner's code, and after the code the screens of
# Claude Code 2.1.339's `/login`, which stays open (pane_dead 0) on its own error, with the code still in its input
# line (9 December 2026).
LINK_SCREEN = (f"  Browser didn't open? Use the url below to sign in:\n  {CLAUDE_URL}\n\n"
               f"  Paste code here if prompted >\n  {FAKE_TOKEN}\n")
FINISHING_SCREEN = f"  Paste code here if prompted > {CODE}\n\n  \u00b7 Finishing sign-in\u2026\n"
RESET_SCREEN = (f"  Paste code here if prompted > {CODE}\n\n"
                "  \u2718 OAuth error: Couldn't get an answer from the sign-in service (ECONNRESET)\n\n"
                f"  Press Enter to retry\n  {FAKE_TOKEN}\n")
REFUSED_SCREEN = (f"  Paste code here if prompted > {CODE}\n\n"
                  "  \u2718 OAuth error: That code wasn\u2019t accepted.\n\n  Press Enter to retry\n")
ERROR_SCREEN = (f"  Paste code here if prompted > {CODE}\n\n"
                "  \u2718 OAuth error: Request failed with status code 500\n\n  Press Enter to retry\n")
CODEX_PAGE = f"Open {CODEX_URL}\nEnter WXYZ-1234\n"


class FleetClock:
    """fleet's own `time` for one test (patch.object(fleet, "time", ...)): monotonic reads this clock and sleep moves
    it on, so no wait of a sign-in takes a real second and none can run for its real quarter of an hour. Every other
    name is the real module's, and the hub of a test and the test itself keep the real clock."""

    def __init__(self, start=1000.0):
        self.start = self.now = start

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def __getattr__(self, name):
        return getattr(time, name)


class FastTime:
    """fleet's own `time` for a test with a real tmux: the real clock, and no wait longer than a tenth of a second."""

    def sleep(self, seconds):
        REAL_SLEEP(min(seconds, 0.1))

    def __getattr__(self, name):
        return getattr(time, name)


class Window:
    """fleet.tmux's stand-in for the sign-in's own window: the screens before the owner's code, then `after` from the
    Enter that follows the code, one at each read and the last one staying. A screen of None is a window whose program
    ended: tmux has no such window any more. panes: what list-panes answers while the window runs, as (returncode,
    stdout, stderr); a list-panes for the pane's PID takes only whether it is dead from it, so a tmux that cannot
    say whether the window is gone after the code does not stop the code from going in. It keeps which commands were
    asked, and no key that was sent."""

    GONE = (1, "", "can't find window: login")

    def __init__(self, before=(LINK_SCREEN,), after=(None,), panes=(0, "0\n", ""), pids=None):
        self.before, self.after, self.panes = list(before), list(after), panes
        self.entered, self.asked = False, []
        # pids: the pane's PID at each list-panes that asks for it, the last one staying. This test's own process by
        # default, so that the helper's `kill -0` finds it alive (fleet.login_pane_ready).
        self.pids = list(pids or (os.getpid(),))

    def shown(self, read):
        screens = self.after if self.entered else self.before
        return screens.pop(0) if read and len(screens) > 1 else screens[0]

    def __call__(self, *args, **_):
        self.asked.append(args[0])
        answer = (0, "", "")
        if args[0] == "capture-pane":
            screen = self.shown(read=True)
            answer = self.GONE if screen is None else (0, screen, "")
        elif args[0] == "list-panes" and "#{pane_pid}" in args[-1]:
            pid = self.pids.pop(0) if len(self.pids) > 1 else self.pids[0]
            dead = "1" if self.panes[0] == 0 and self.panes[1].split("\n")[0] == "1" else "0"
            if self.shown(read=False) is None:
                answer = self.GONE
            else:
                answer = (0, f"{dead}\t{pid}\n" if "#{pane_dead}" in args[-1] else f"{pid}\n", "")
        elif args[0] == "list-panes":
            answer = self.GONE if self.shown(read=False) is None else self.panes
        elif args[0] == "display-message":
            # tmux answers a display-message for a window that is gone with exit 0 and ANOTHER pane's values (T-13017
            # MAC-PANE-PID.md): here, a live pane with the PID recorded at the start, so a check that asks it is fooled.
            answer = (0, f"0\t{self.pids[0]}\n" if "#{pane_dead}" in args[-1] else f"{self.pids[0]}\n", "")
        elif args[0] == "send-keys" and args[-1] == "Enter":
            self.entered = True
        return subprocess.CompletedProcess(["tmux", *args], *answer)


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real home folder (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (Signin, AnotherAccount, KeepsTheOldAccount, NoCredentialKept, SignInUnit, HubRestart, HelperSide,
                NoTokenPath):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class Machines(OwnerAPI):
    """One worker, `solo`, on a machine of its own, with a helper that reports."""

    def setUp(self):
        super().setUp()
        hub.TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "box": "127.0.0.3"},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                               "solo": {"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"]}}}
        hub.LIVE_LOGINS.clear()
        self.addCleanup(hub.LIVE_LOGINS.clear)
        self.reports("solo")

    # ---- helpers
    def reports(self, agent, claude=False, codex=None, seen=0.0):
        """This machine's helper is checking in, and says whether each runtime is signed in."""
        hub.q("INSERT OR REPLACE INTO agents(name,last_seen) VALUES(?,?)", (agent, hub.now() - seen))
        data = {"runtimes": {"claude": {"version": "2.1.287", "signed_in": claude},
                             "codex": {"version": "0.160.0", "signed_in": codex}}}
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)",
              (agent, json.dumps(data), hub.now()))

    def start(self, agent="solo", runtime="claude", **changes):
        return self.request(f"/ui/machines/{agent}/signin",
                            self.command(**dict({"runtime": runtime}, **changes)))

    def send_code(self, agent="solo", code=CODE, **changes):
        return self.request(f"/ui/machines/{agent}/signin/code", self.command(**dict({"code": code}, **changes)))

    def machine_report(self, lid, agent="solo", **fields):
        """As that machine's own helper: from its own address, which is the rule these routes keep."""
        return self.request(f"/helper/login/{agent}/{lid}", fields, source="127.0.0.3")

    def machine_asks(self, lid, agent="solo"):
        return self.request(f"/helper/login/{agent}/{lid}", None, source="127.0.0.3")

    def row(self, lid):
        return hub.q1("SELECT * FROM signin_jobs WHERE id=?", (lid,))

    def view(self, agent="solo"):
        code, state = self.request("/ui/machines?db=test-generation")
        self.assertEqual(code, 200, state)
        return next(m for m in state["machines"] if m["agent"] == agent)["login"]

    def machine_says(self, agent="solo", claude=None, codex=None, ends=None, **more):
        """That machine's helper checking in through its own route, so the hub reads the report as it really does.
        ends: the date of its Claude sign-in (`signin_ends`), as a helper of 2026.11.22 and later sends it."""
        dated = {} if ends is None else {"signin_ends": ends}
        return self.request(f"/helper/status/{agent}", dict({
            "os": {"name": "Debian GNU/Linux 12", "kernel": "6.1.0"}, "update": {"state": None, "detail": None},
            "runtime": {"name": "claude", "version": "2.1.287", "signed_in": claude, **dated},
            "runtimes": {"claude": {"version": "2.1.287", "signed_in": claude, **dated},
                         "codex": {"version": "0.160.0", "signed_in": codex}}}, **more), source="127.0.0.3")

    def waiting_job(self, runtime="claude", agent="solo", kind="install"):
        """A server job of that agent parked at its sign-in step, as a server service leaves one."""
        t0 = hub.now()
        return hub.ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,step,detail,prompt,created,updated) "
                       "VALUES('box',?,?,?,'needs_owner','sign_in',?,?,?,?)",
                       (kind, agent, runtime, "Sign in to Codex with this code.",
                        json.dumps({"kind": "open_url", "purpose": "codex_login",
                                    "url": CODEX_URL, "code": "WXYZ-1234"}), t0, t0))

    def job(self, jid):
        return hub.q1("SELECT * FROM server_jobs WHERE id=?", (jid,))

    def everything_written(self):
        """Every byte this hub kept: its whole records file, and the files beside it."""
        rows = []
        for (table,) in hub.DB.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
            for row in hub.DB.execute(f"SELECT * FROM {table}").fetchall():
                rows.append(json.dumps({k: row[k] for k in row.keys()}, default=str))
        return "\n".join(rows) + "\n" + Path(self.path).read_bytes().decode("utf-8", "replace")

    def open_one(self, runtime="claude", url=CLAUDE_URL, wants=True, shown=None):
        """A sign-in that waits for the owner, as the machine would leave it."""
        code, answer = self.start(runtime=runtime)
        self.assertEqual(code, 200, answer)
        lid = answer["login"]["id"]
        code, said = self.machine_report(lid, state="needs_owner", url=url, wants_code=wants, shows_code=shown)
        self.assertEqual(code, 200, said)
        return lid


class Signin(Machines):
    """The flow and its refusals."""

    def test_the_owner_starts_it_and_the_machine_is_asked(self):
        code, answer = self.start()
        self.assertEqual(code, 200, answer)
        self.assertEqual((answer["changed"], answer["login"]["state"], answer["login"]["runtime"]),
                         (True, "starting", "claude"))
        event = hub.q1("SELECT * FROM events WHERE agent='solo' AND kind='login' ORDER BY id DESC")
        extra = json.loads(event["extra"])
        self.assertIsInstance(extra.pop("sent_at"), int)
        # solo's reading names no uid, so its unit is its own (agent:solo), and no account is known before it
        self.assertEqual(extra, {"login": answer["login"]["id"], "runtime": "claude", "replace": False,
                                 "another": False, "expect": {"email": None},
                                 "unit": {"server": "box", "provider": "claude", "uid": None, "os_user": None}})

    def test_a_second_start_gives_back_the_open_one(self):
        first = self.start()[1]["login"]["id"]
        code, answer = self.start()
        self.assertEqual((code, answer["changed"], answer["login"]["id"]), (200, False, first))
        self.assertEqual(self.count("signin_jobs"), 1)

    def test_grok_has_no_sign_in_path(self):
        code, answer = self.start(runtime="grok")
        self.assertEqual(code, 409, answer)
        self.assertIn("It runs on your xAI key", answer["error"])
        self.assertEqual(self.count("signin_jobs"), 0)

    def test_only_claude_and_codex(self):
        self.assertEqual(hub.LOGIN_RUNTIMES, ("claude", "codex"))
        for runtime in ("gemini", "", "CLAUDE", "llama"):
            code, answer = self.start(runtime=runtime)
            self.assertEqual(code, 400, answer)
        self.assertEqual(self.count("signin_jobs"), 0)

    def test_a_runtime_that_is_signed_in_already_is_refused(self):
        self.reports("solo", claude=True)
        code, answer = self.start()
        self.assertEqual(code, 409, answer)
        self.assertIn("signed in", answer["error"])

    def test_a_machine_whose_helper_is_silent_is_refused(self):
        self.reports("solo", seen=hub.MACHINE_STALE + 60)
        code, answer = self.start()
        self.assertEqual(code, 409, answer)
        self.assertEqual("Solo isn't responding. Check that its server is on.", answer["error"])

    def test_a_sign_in_reading_from_an_hour_ago_does_not_refuse_the_sign_in(self):
        """A machine whose last reading said "signed in" and whose credential has gone since must not be refused
        on that reading. Its helper is still reporting here, so there is nothing wrong with this machine but the
        age of the one thing the route read, and the owner was told "its own sign-out comes first" — a dead end
        with the wrong reason. A reading older than MACHINE_STALE says nothing, as it does everywhere else."""
        self.reports("solo", claude=True)
        hub.q("UPDATE machine_status SET reported=? WHERE agent=?", (hub.now() - hub.MACHINE_STALE - 60, "solo"))
        self.assertIsNone(hub.signed_in_now("solo", "claude"))
        code, answer = self.start()
        self.assertEqual(code, 200, answer)

    def test_an_unknown_agent_is_refused(self):
        self.assertEqual(self.start(agent="nobody")[0], 404)

    def test_the_machine_reports_the_link_and_the_owner_sees_it(self):
        lid = self.open_one()
        self.assertEqual(self.row(lid)["state"], "needs_owner")
        seen = self.view()
        self.assertEqual((seen["state"], seen["url"], seen["wants_code"], seen["shows_code"]),
                         ("needs_owner", CLAUDE_URL, True, None))

    def test_codex_shows_its_own_code_and_asks_for_none_back(self):
        """Codex's device sign-in is the other direction: its code goes into the provider's page, not into the
        machine. One mechanism carries both."""
        self.reports("solo", codex=False)
        lid = self.open_one(runtime="codex", url=CODEX_URL, wants=False, shown="WXYZ-1234")
        seen = self.view()
        self.assertEqual((seen["url"], seen["shows_code"], seen["wants_code"]), (CODEX_URL, "WXYZ-1234", False))
        code, answer = self.send_code()
        self.assertEqual(code, 409, answer)
        self.assertIn("No code is needed right now", answer["error"])

    def test_the_code_goes_to_the_machine_once(self):
        lid = self.open_one()
        self.assertEqual(self.send_code()[0], 200)
        self.assertEqual(self.row(lid)["state"], "signing_in")
        code, first = self.machine_asks(lid)
        self.assertEqual((code, first["code"], first["stop"]), (200, CODE, False))
        code, again = self.machine_asks(lid)
        self.assertEqual((code, again.get("code")), (200, None), "the code was given a second time")

    def test_a_code_without_a_sign_in_waiting_is_refused(self):
        code, answer = self.send_code()
        self.assertEqual(code, 409, answer)
        self.start()                        # starting, not needs_owner yet
        code, answer = self.send_code()
        self.assertEqual(code, 409, answer)
        self.assertIn("No code is needed right now", answer["error"])

    def test_the_shape_of_a_code_is_checked(self):
        self.open_one()
        # A provider's own code can be long and carry a hash (Claude's is `code#state`); a terminal key cannot.
        for bad in ("ab", "x" * 220, "code with spaces", "code;rm -rf /", "e\\nEnter", "../etc"):
            code, answer = self.send_code(code=bad)
            self.assertEqual(code, 400, (bad, answer))

    def test_a_machine_cannot_send_the_owner_anywhere_else(self):
        """The link comes from the machine, so the hub pins it to the provider's own address: otherwise a machine
        could put a page of its own in front of the owner."""
        code, answer = self.start()
        lid = answer["login"]["id"]
        for bad in ("https://claude.ai.example.com/login", "https://evil.example/claude.ai", "http://claude.ai/login",
                    "https://auth.openai.com/activate", "javascript:alert(1)", "https://console.anthropic.com\\n"):
            code, said = self.machine_report(lid, state="needs_owner", url=bad, wants_code=True)
            self.assertEqual(code, 400, (bad, said))
        self.assertIsNone(self.view()["url"])
        self.assertEqual(self.row(lid)["state"], "starting")

    # ---- the screen follows the machine, not a clock
    #
    # The owner, 19 October 2026: "I entered the code, signed in but the app still said waiting for sign in?" He had
    # signed Codex in on the provider's own page, the credential was on the machine and its helper was saying so —
    # and both the sign-in and the install job that waited for it were still on the screen, with the code.

    def test_a_sign_in_the_machine_made_is_over(self):
        lid = self.open_one()
        self.assertEqual(self.machine_says(claude=True)[0], 200)
        row = self.row(lid)
        self.assertEqual((row["state"], row["detail"]), ("done", None))
        self.assertEqual(hub.LIVE_LOGINS, {}, "the link and any code must go with the sign-in")
        seen = self.view()
        self.assertEqual((seen["state"], seen["url"], seen["shows_code"]), ("done", None, None))

    def test_a_sign_in_that_ends_done_asks_the_other_agents_of_that_os_user_for_their_status(self):
        """The agents of one OS user keep one sign-in of each provider, as the agents of a Mac do, and each helper
        keeps its own word of the account read. After a sign-in from one agent's row, a second agent of that user
        read "signed out" for up to five minutes more, and a press of Sign in on its row started a second sign-in.
        So each end "done" asks those agents for their status now, by each way that a sign-in ends: the machine's
        status or its helper's report for a sign-in job, and a status or the service's report for a server job."""
        hub.TEAM["agents"].update(
            ivy={"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"]},
            nova={"role": "worker", "runtime": "codex", "machine": "box", "can": ["shell"]},
            far={"role": "worker", "runtime": "claude", "machine": "hub", "can": ["shell"]})

        def reading(uid, codex=False):
            return {"runtimes": {"claude": {"version": "2.1.287", "signed_in": True},
                                 "codex": {"version": None, "signed_in": codex}},
                    "access": {"user": "desk", "uid": uid}, "features": ["status_now"]}

        def asked():
            return sorted(r["agent"] for r in hub.q("SELECT agent FROM events WHERE kind='status_now'"))

        def says(agent, uid, codex=False):
            hub.q("INSERT OR REPLACE INTO agents(name,last_seen) VALUES(?,?)", (agent, hub.now()))
            hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)",
                  (agent, json.dumps(reading(uid, codex)), hub.now()))

        def machine(agent, lid, **fields):      # that agent's helper, past the key that several agents of a machine send
            with hub.LOCK:
                return hub.login_report(agent, lid, hub.login_input(fields))

        # ivy shares solo's user on the same machine; nova has a user of its own there; far is on another machine
        for agent, uid in (("solo", 501), ("ivy", 501), ("nova", 1002), ("far", 501)):
            says(agent, uid)
        code, answer = self.start(runtime="codex")
        self.assertEqual(code, 200, answer)
        lid = answer["login"]["id"]
        machine("solo", lid, state="needs_owner", url=CODEX_URL, wants_code=False, shows_code="WXYZ-1234")
        self.assertEqual(asked(), [])                               # a sign-in that waits asks nobody
        says("solo", 501, codex=True)                               # the machine's own status ends it
        hub.end_signed_in_waits("solo")
        self.assertEqual((self.row(lid)["state"], asked()), ("done", ["ivy"]))
        # the helper's own report ends it, where no status came first: a sign-in from ivy's row asks solo. That sign-in
        # was ivy's too (one OS user, T-13014), so a later reading that says signed out comes first
        hub.q("DELETE FROM events WHERE kind='status_now'")
        hub.q("UPDATE signin_jobs SET updated=updated-60 WHERE id=?", (lid,))
        says("solo", 501)
        says("ivy", 501)
        code, answer = self.start(agent="ivy", runtime="codex")
        self.assertEqual(code, 200, answer)
        machine("ivy", answer["login"]["id"], state="done", detail="Codex is signed in on this machine.")
        self.assertEqual((self.row(answer["login"]["id"])["state"], asked()), ("done", ["solo"]))
        # an end that is not "done" asks nobody
        hub.q("DELETE FROM events WHERE kind='status_now'")
        code, answer = self.start(agent="nova", runtime="codex")
        self.assertEqual(code, 200, answer)
        machine("nova", answer["login"]["id"], state="failed", detail="Codex printed no sign-in link.")
        self.assertEqual((self.row(answer["login"]["id"])["state"], asked()), ("failed", []))
        # an install or a preparation that ends at its sign-in step made such a sign-in too
        says("solo", 501)
        jid = self.waiting_job(runtime="codex")
        says("solo", 501, codex=True)
        hub.end_signed_in_waits("solo")
        self.assertEqual((self.job(jid)["state"], asked()), ("done", ["ivy"]))
        # the server's own service reports the job done, where no status came first: no reading finds that job open
        # later, so its report asks each agent beside it of that OS user too. A job that fails asks only its own agent
        hub.q("INSERT INTO server_keys(server,sha256,created) VALUES('box',?,0)",
              (hashlib.sha256(b"key-of-box").hexdigest(),))

        def service(jid, **fields):         # that server's own service: from its address, with its key
            return self.request(f"/server/box/jobs/{jid}", fields, source="127.0.0.3", headers={
                "Content-Type": "application/json", "X-Fleet-Client": "server-test",
                "Authorization": "Bearer key-of-box"})

        for state, detail, wanted in (("done", None, ["ivy", "solo"]), ("failed", "Codex printed no link.", ["solo"])):
            hub.q("DELETE FROM events WHERE kind='status_now'")
            jid = self.waiting_job(runtime="codex")
            code, said = service(jid, state=state, step="sign_in", detail=detail)
            self.assertEqual((code, self.job(jid)["state"], asked()), (200, state, wanted), said)

    def test_a_job_that_waits_at_its_sign_in_ends_with_it(self):
        """The sign-in is the last step of an install and of a preparation, so a job parked there is finished. Its
        words go with its prompt: a done job says what a done job of its kind did, not "Sign in with this code"."""
        self.reports("solo", codex=False)
        jid = self.waiting_job(runtime="codex")
        self.assertEqual(self.machine_says(codex=True)[0], 200)
        row = self.job(jid)
        self.assertEqual((row["state"], row["step"], row["detail"], row["prompt"]), ("done", "sign_in", None, None))

    def test_a_machine_that_is_not_signed_in_ends_nothing(self):
        lid, jid = self.open_one(), self.waiting_job()
        for says in (False, None):
            self.assertEqual(self.machine_says(claude=says)[0], 200)
            self.assertEqual(self.row(lid)["state"], "needs_owner")
            self.assertEqual(self.job(jid)["state"], "needs_owner")
        self.assertEqual(self.view()["url"], CLAUDE_URL, "a sign-in still waiting keeps its link")

    def test_only_what_that_runtime_was_waiting_for_ends(self):
        self.reports("solo", codex=False)
        lid = self.open_one(runtime="codex", url=CODEX_URL, wants=False, shown="WXYZ-1234")
        jid = self.waiting_job(runtime="codex")
        self.assertEqual(self.machine_says(claude=True, codex=False)[0], 200)
        self.assertEqual(self.row(lid)["state"], "needs_owner")
        self.assertEqual(self.job(jid)["state"], "needs_owner")

    def test_a_job_that_waits_somewhere_else_is_left_alone(self):
        self.reports("solo", codex=False)
        jid = self.waiting_job(runtime="codex")
        hub.q("UPDATE server_jobs SET step='runtime', prompt=NULL, detail='Installing Codex.' WHERE id=?", (jid,))
        self.assertEqual(self.machine_says(codex=True)[0], 200)
        self.assertEqual(self.job(jid)["state"], "needs_owner", "only the step that waits for a sign-in ends here")

    def test_the_machine_saying_it_too_is_not_a_conflict(self):
        """The machine's own report closed it here first; the machine says the same thing a few seconds later."""
        lid = self.open_one()
        self.assertEqual(self.machine_says(claude=True)[0], 200)
        code, said = self.machine_report(lid, state="done", detail=None)
        self.assertEqual((code, said.get("state")), (200, "done"), said)
        code, said = self.machine_report(lid, state="failed", detail="Claude Code did not report itself signed in.")
        self.assertEqual(code, 409, "a sign-in that is done does not become failed")
        self.assertEqual(self.row(lid)["state"], "done")

    def test_the_helper_watches_as_long_as_the_hub_keeps_it_open(self):
        """Three minutes was the measure of a person in a browser, and it called a real sign-in failed."""
        self.assertGreaterEqual(fleet.LOGIN_DONE_WAIT, hub.LOGIN_LIFE)

    def test_each_runtime_keeps_to_its_own_provider(self):
        self.reports("solo", codex=False)
        lid = self.open_one(runtime="codex", url=CODEX_URL, wants=False)
        self.assertEqual(self.row(lid)["state"], "needs_owner")
        code, answer = self.start()                 # the codex one is still open
        self.assertEqual(code, 409, answer)         # so its page never gets the Codex link
        self.assertIn("open Codex sign-in", answer["error"])
        self.assertEqual(self.machine_report(lid, state="needs_owner", url=CLAUDE_URL, wants_code=True)[0], 400)

    def test_done_and_failed_end_it(self):
        lid = self.open_one()
        self.assertEqual(self.machine_report(lid, state="done", detail="Claude Code is signed in.")[0], 200)
        self.assertEqual(self.row(lid)["state"], "done")
        # A finished sign-in cannot be CHANGED. The machine saying the same thing again changes nothing and is no
        # conflict: the hub may have ended it first, from that machine's own status report.
        self.assertEqual(self.machine_report(lid, state="done")[0], 200)
        self.assertEqual(self.row(lid)["detail"], "Claude Code is signed in.")
        self.assertEqual(self.machine_report(lid, state="failed", detail="it did not")[0], 409)
        self.assertEqual(self.row(lid)["state"], "done")
        self.assertEqual(self.machine_asks(lid)[1], {"stop": True, "why": "done"})
        self.reports("solo", claude=True)
        self.assertEqual(self.start()[0], 409)                                   # and now it is signed in

    def test_a_sign_in_nobody_finishes_is_given_up(self):
        lid = self.open_one()
        hub.q("UPDATE signin_jobs SET updated=? WHERE id=?", (hub.now() - hub.LOGIN_LIFE - 1, lid))
        self.assertEqual((self.view()["state"], self.view()["timed_out"]), ("failed", True))   # it waited for him
        self.assertEqual(hub.LIVE_LOGINS, {})
        self.assertEqual(self.start()[1]["changed"], True)      # and the owner can start a new one

    def test_a_sign_in_that_only_waited_too_long_for_the_owner_says_so(self):
        """The owner, 6 November 2026, of "No code came back in 14 minutes." in orange under his provider cards: "that
        orange message does not make sense for the user! what is that?!" A sign-in that waited for him and got
        nothing is no fault, so the hub says which failure it was (`timed_out`), and the app shows no line for it."""
        lid = self.open_one()
        self.assertIs(self.view()["timed_out"], False)
        for bad in ({"state": "needs_owner", "url": CLAUDE_URL, "wants_code": True, "timed_out": True},
                    {"state": "failed", "detail": "x", "timed_out": "yes"}):
            self.assertEqual(self.machine_report(lid, **bad)[0], 400, bad)
        self.assertEqual(self.machine_report(lid, state="failed", timed_out=True,
                                             detail="No code came back in 14 minutes. Start the sign-in again.")[0], 200)
        self.assertEqual((self.view()["state"], self.view()["timed_out"]), ("failed", True))
        # Every other end is a failure he hears of: the machine's own error, and a code that went and did not sign in.
        lid = self.open_one()
        self.assertEqual(self.machine_report(lid, state="failed",
                                             detail="The machine hit an error during the sign-in. Try again.")[0], 200)
        self.assertEqual((self.view()["state"], self.view()["timed_out"]), ("failed", False))
        lid = self.open_one()
        self.assertEqual(self.send_code()[0], 200)
        hub.q("UPDATE signin_jobs SET updated=? WHERE id=?", (hub.now() - hub.LOGIN_LIFE - 1, lid))
        self.assertEqual((self.view()["state"], self.view()["timed_out"]), ("failed", False))

    def test_a_real_providers_link_is_not_too_long_for_the_hub(self):
        """The link Claude Code printed on 21 October 2026 ran to 465 characters — its scopes, its challenge and the
        page it comes back to — and the pattern allowed 400, so the hub refused the machine's report of the only
        link the owner could have opened."""
        link = ("https://claude.com/cai/oauth/authorize?code=true&client_id=" + "a" * 36 +
                "&response_type=code&redirect_uri=https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback"
                "&scope=org%3Acreate_api_key+user%3Aprofile+user%3Ainference+user%3Asessions%3Aclaude_code"
                "+user%3Afile_upload+user%3Aplugins&code_challenge=" + "b" * 43 +
                "&code_challenge_method=S256&state=" + "c" * 43)
        self.assertGreater(len(link), 400, "longer than the pattern used to allow")
        self.assertRegex(link, fleet.LOGIN_URLS["claude"])
        lid = self.open_one(url=link)
        self.assertEqual(self.view()["url"], link, "the whole of it reaches the app")
        self.assertEqual(self.view()["state"], "needs_owner")
        self.assertEqual(lid, self.view()["id"])

    def test_the_code_a_provider_gives_is_the_shape_that_provider_gives(self):
        """**Claude's own code is `code#state`** — two random parts and a hash, about ninety characters. The hub's
        rule took forty-one and no hash, so the one code the owner had was refused before it was ever sent (21
        October 2026). The machine types it with `send-keys -l`, and what that allows is what this takes."""
        real = "Xq7Lm2Np9Rs4Tv6Wy8Za1Bc3De5Fg0Hj#mK3bQ9wR2tV5yH8jL4nC6dF0gS1aZ7eX"
        lid = self.open_one()
        for bad in ("abc", "has space 1234", "semi;colon1234", "x" * 220):
            self.assertEqual(self.send_code(code=bad)[0], 400, bad[:20])
        self.assertEqual(self.send_code(code=real)[0], 200)
        self.assertEqual(hub.LIVE_LOGINS[lid]["code"], real)

    def test_a_sign_in_whose_link_the_hub_lost_is_over(self):
        """**A hub that restarted kept no link.** The live part is in memory on purpose, so after a restart the
        owner has nothing to open and nothing can finish the sign-in — and the row would stand for a quarter of an
        hour refusing the next one, which is what the owner met on 21 October 2026."""
        lid = self.open_one()
        self.assertEqual(self.view()["state"], "needs_owner")
        hub.LIVE_LOGINS.clear()                                  # the hub restarted
        got = self.view()
        self.assertEqual((got["state"], got["url"], got["timed_out"]), ("failed", None, False))
        self.assertIn("restarted", got["detail"])
        self.assertEqual(self.start()[1]["changed"], True)       # and the owner can start a new one at once

    def test_a_sign_in_whose_machine_restarted_is_over(self):
        """A helper leaves `starting` within its own ninety seconds, one way or the other. One that stood there far
        longer went with its machine — an update of it, most often — and the window it left behind reads to nobody."""
        code, answer = self.start()
        lid = answer["login"]["id"]
        self.assertEqual((code, self.view()["state"]), (200, "starting"))
        hub.q("UPDATE signin_jobs SET updated=? WHERE id=?", (hub.now() - hub.LOGIN_START_LIFE - 1, lid))
        self.assertEqual((self.view()["state"], self.view()["timed_out"]), ("failed", False))    # a link never came
        self.assertIn("Start the sign-in again", self.view()["detail"])
        self.assertEqual(self.start()[1]["changed"], True)       # and the owner can start a new one at once

    def test_the_hub_keeps_the_date_of_a_claude_sign_in_as_a_number_and_nothing_else(self):
        """The design of 22 November 2026 (piece 1): the hub tells the manager from this date, and the app reads it
        from /ui/machines. Bug: a helper puts any text, a number of milliseconds or a date years away into the
        field, and the hub stores it and shows it; or such a value refuses the whole report, with its sign-in word."""
        soon = int(hub.now()) + 5 * 86400

        def kept(value):
            code, said = self.machine_says(claude=True, ends=value)
            self.assertEqual(code, 200, said)
            code, state = self.request("/ui/machines?db=test-generation")
            row = next(m for m in state["machines"] if m["agent"] == "solo")
            self.assertIs(row["runtimes"]["claude"]["signed_in"], True, value)
            self.assertEqual(row["runtime"].get("signin_ends"), row["runtimes"]["claude"].get("signin_ends"))
            return row["runtimes"]["claude"].get("signin_ends")
        self.assertEqual(kept(soon), soon)
        self.assertEqual(kept(soon + 0.5), soon)
        self.assertEqual(hub.signin_ends_said("solo", "claude")[0], soon)
        for wrong in ("2026-11-24T18:22:49Z", True, soon * 1000, int(hub.now()) + 401 * 86400,
                      int(hub.now()) - 401 * 86400, {"token": "x"}, float("nan"), float("inf"), 10 ** 400):
            self.assertIsNone(kept(wrong), wrong)
        self.assertIsNone(hub.signin_ends_said("solo", "claude")[0])
        stored = hub.q1("SELECT data FROM machine_status WHERE agent='solo'")["data"]
        self.assertNotIn("token", stored)

    def test_the_machines_page_shows_the_last_sign_in(self):
        self.assertIsNone(self.view())
        lid = self.open_one()
        self.assertEqual(self.view()["id"], lid)
        self.assertIn("machine_signin", self.request("/ui/state")[1]["ui_features"])

    def test_a_sign_in_whose_window_ended_after_the_code_fails_at_once_and_can_start_again(self):
        """**Claude Code's `/login` can end after the owner's code** (9 December 2026). The machine read only the
        status command, which says "signed out", so the owner waited a quarter of an hour, and the app refused a new
        sign-in all that time. The machine's own helper against this hub, with nothing of runtime_login,
        await_login_code or type_login_code replaced: the window that ended is read at the first look after the code,
        the sign-in fails in seconds in Fleet's own words, the link, the code and a credential on the screen reach no
        row, line or word, and the owner can start again at once."""
        lid = self.start()[1]["login"]["id"]
        order, said, sent, clock, window = [], [], [], FleetClock(), Window()
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf, helper.say = "solo", {"role": "worker"}, said.append
        helper.lifecycle = type("Lifecycle", (), {"report": lambda _self, **_: order.append("status") or True,
                                                  "read_models": lambda _self, **_: None,
                                                  "report_soon": lambda _self: order.append("soon")})()
        helper.signed_in = lambda _runtime: False           # the runtime never says that it is signed in

        def machine(method, path, data=None, timeout=40):    # solo's helper, from its own address
            code, answer = self.request(path, data if method == "POST" else None, source="127.0.0.3")
            if method == "POST":
                order.append(data["state"])
                if data["state"] == "needs_owner":
                    sent.append(self.send_code()[0])        # the owner pastes the code at once
            return code, answer

        with patch.object(fleet, "http", machine), patch.object(fleet, "time", clock), \
                patch.object(fleet, "tmux", window), \
                patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
                patch.object(fleet, "ensure_session", lambda *a, **k: None), \
                patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
                patch.object(fleet, "start_window", lambda *a, **k: None):
            helper.runtime_login({"login": lid, "runtime": "claude"})

        self.assertEqual(sent, [200])
        self.assertEqual(order, ["needs_owner", "status", "failed"])
        self.assertEqual(window.asked.count("send-keys"), 2, "the code and its Enter, once")
        self.assertLess(clock.now - clock.start, 5, "it failed at its first look after the code")
        row = self.row(lid)
        self.assertEqual((row["state"], row["detail"], row["timed_out"]),
                         ("failed", "Claude Code's sign-in stopped before finishing. Try again.", None))
        self.assertIs(self.view()["timed_out"], False)
        self.assertNotIn(lid, hub.LIVE_LOGINS)
        written = self.everything_written() + "\n".join(said)
        for secret in (CODE, CLAUDE_URL, FAKE_TOKEN):
            self.assertNotIn(secret, written)
        code, again = self.start()
        self.assertEqual((code, again["changed"]), (200, True), again)
        self.assertNotEqual(again["login"]["id"], lid)


class AnotherAccount(Machines):
    """**Using a DIFFERENT account of the same provider** (`replace`), which is the whole reason a sign-out exists.

    No provider starts a second sign-in while one is live, so without this half the hub answered "its own sign-out
    comes first" — a step Founderizer had nowhere, which made the app's own button inert. The owner, 20 October
    2026, had a manager at 92% of its weekly allowance and an idle account of his own beside it.

    A sign-out stops the agent, so it is refused while the agent has work open, and the machine's own report of the
    account he is LEAVING must never be read as the sign-in he is waiting for.
    """

    def signed_in(self, agent="solo"):
        self.reports(agent, claude=True)

    def test_a_signed_in_runtime_is_refused_until_the_owner_asks_for_another_account(self):
        self.signed_in()
        code, answer = self.start()
        self.assertEqual(code, 409, answer)
        self.assertIn("Switching accounts will sign out the current account first", answer["error"])
        self.assertEqual(self.count("signin_jobs"), 0)

    def test_another_account_signs_out_first_in_the_same_job(self):
        self.signed_in()
        code, answer = self.start(replace=True)
        self.assertEqual(code, 200, answer)
        self.assertEqual(answer["login"]["state"], "signing_out")
        event = hub.q1("SELECT * FROM events WHERE agent='solo' AND kind='login' ORDER BY id DESC")
        sent = json.loads(event["extra"])
        self.assertEqual(sent,
                         dict({"login": answer["login"]["id"], "runtime": "claude", "replace": True, "another": True},
                              unit={"server": "box", "provider": "claude", "uid": None, "os_user": None},
                              sent_at=sent["sent_at"], expect={"email": None}))
        self.assertEqual(self.count("signin_jobs"), 1, "one job, not a sign-out job and a sign-in job")

    def test_asking_for_another_account_when_it_is_already_signed_out_is_an_ordinary_sign_in(self):
        """Nothing to sign out of, so no first half and nothing for the machine to do twice."""
        self.reports("solo", claude=False)
        code, answer = self.start(replace=True)
        self.assertEqual((code, answer["login"]["state"]), (200, "starting"), answer)
        event = hub.q1("SELECT * FROM events WHERE agent='solo' AND kind='login' ORDER BY id DESC")
        extra = json.loads(event["extra"])
        # no sign-out comes first, and the helper still knows that the owner asked for another account: it asks no
        # account read whether the sign-in that the machine keeps works (fleet.Helper.sign_in_works)
        self.assertEqual((extra["replace"], extra["another"]), (False, True))

    def test_the_machine_still_saying_signed_in_does_not_finish_a_sign_out(self):
        """The reading is about the account he is LEAVING. Before this, the first report after the owner pressed
        the button closed the whole thing as done, and no link ever reached him."""
        self.signed_in()
        lid = self.start(replace=True)[1]["login"]["id"]
        self.assertEqual(self.machine_says(claude=True)[0], 200)
        self.assertEqual(self.row(lid)["state"], "signing_out")

    def test_a_reading_older_than_the_sign_out_finishes_nothing_either(self):
        """The machine's own status loop can post a reading it took before the sign-out. It says "signed in" about
        the old account, and it must not end the sign-in that is waiting for the new one."""
        self.signed_in()
        lid = self.start(replace=True)[1]["login"]["id"]
        code, said = self.machine_report(lid, state="starting", detail="Claude Code is signed out.")
        self.assertEqual(code, 200, said)
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)",
              ("solo", json.dumps({"runtimes": {"claude": {"signed_in": True}}}),
               self.row(lid)["updated"] - 5))
        hub.end_signed_in_waits("solo")
        self.assertEqual(self.row(lid)["state"], "starting")

    def test_the_sign_in_that_follows_the_sign_out_ends_as_any_other_does(self):
        self.signed_in()
        lid = self.start(replace=True)[1]["login"]["id"]
        self.assertEqual(self.machine_report(lid, state="starting", detail="Claude Code is signed out.")[0], 200)
        code, said = self.machine_report(lid, state="needs_owner", url=CLAUDE_URL, wants_code=True, shows_code=None)
        self.assertEqual(code, 200, said)
        self.assertEqual(self.view()["url"], CLAUDE_URL)
        self.assertEqual(self.machine_says(claude=True)[0], 200)
        self.assertEqual(self.row(lid)["state"], "done")
        self.assertEqual(hub.LIVE_LOGINS, {}, "the link goes with the sign-in, as on any other end")

    def test_a_machine_cannot_send_a_waiting_sign_in_back_to_the_beginning(self):
        """`starting` is the end of a replace's first half and nothing else: a machine that could send a sign-in
        waiting for the owner back there would drop the link he is about to use."""
        lid = self.open_one()
        code, answer = self.machine_report(lid, state="starting", detail="again")
        self.assertEqual(code, 409, answer)
        self.assertEqual(self.view()["url"], CLAUDE_URL)

    def beside(self, stale=()):
        """ivy shares solo's OS user on solo's machine, and so its one sign-in of each provider; nova has a user of its
        own there, and far is on another machine with a user of the same number. All are signed in to Claude Code."""
        hub.TEAM["agents"].update(
            ivy={"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"], "title": "Research"},
            nova={"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"]},
            far={"role": "worker", "runtime": "claude", "machine": "hub", "can": ["shell"]})
        for agent, uid in (("solo", 501), ("ivy", 501), ("nova", 1002), ("far", 501)):
            hub.q("INSERT OR REPLACE INTO agents(name,last_seen) VALUES(?,?)", (agent, hub.now()))
            hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)", (agent, json.dumps(
                {"runtimes": {"claude": {"version": "2.1.287", "signed_in": True}}, "access": {"user": "desk", "uid": uid}}),
                hub.now() - (hub.MACHINE_STALE + 60 if agent in stale else 0)))

    def working(self, *owners):
        hub.q("DELETE FROM tasks")
        for tid, owner in enumerate(owners, 7):
            hub.q("INSERT INTO tasks(id,owner,requester,title,done_when,state,created) "
                  "VALUES(?,?,'manager','A task','It is done','working',?)", (tid, owner, hub.now()))

    def test_a_sign_out_is_refused_while_an_agent_of_that_sign_in_has_work_open(self):
        """It stops every agent that keeps that sign-in, so nothing is signed out from under a running task: the agent
        whose row the owner pressed, and each agent of the same OS user on its machine, which keeps the same one.
        Before 20 November 2026 only the first was read, and a switch from one agent's row signed the others out in
        the middle of a turn. An agent of another user, or of another machine, keeps its own and is not read. The
        words are the owner's: a role, and no task code."""
        self.beside()
        self.working("solo")
        code, answer = self.start(replace=True)
        self.assertEqual(code, 409, answer)
        self.assertIn("has 1 task running", answer["error"])
        self.assertNotIn("T-7", answer["error"])
        self.assertIn("has 1 task running. Signing out will stop it.", answer["error"])
        self.assertEqual(hub.busy_words({"open_tasks": [7, 8], "chats_waiting": 2, "checks": [1, 2], "jobs": [3, 4]}),
                         "2 tasks running, 2 chats waiting, 2 checks running, 2 credential jobs open")
        self.assertEqual(hub.busy_words({"checks": [1], "jobs": [3]}), "1 check running, 1 credential job open")
        self.working("ivy")
        code, answer = self.start(replace=True)
        self.assertEqual(code, 409, answer)
        self.assertIn("uses the same Claude Code account on this server", answer["error"])
        self.assertIn(hub.shown_role("ivy"), answer["error"])
        self.assertEqual(self.count("signin_jobs"), 0)
        rows = self.request("/ui/machines?db=test-generation")[1]["machines"]
        self.assertEqual(next(m for m in rows if m["agent"] == "solo")["sign_in_shared"], {"claude": ["ivy"]})
        # An older helper's reading names no uid, so ivy may share solo's user and is read too; not on a Linux server,
        # where each agent has an OS user of its own and one with no reading is still in setup.
        hub.q("UPDATE machine_status SET data=? WHERE agent='ivy'",
              (json.dumps({"runtimes": {"claude": {"version": "2.1.287", "signed_in": True}}}),))
        self.assertEqual(self.start(replace=True)[0], 409)
        hub.TEAM["servers"] = {"box": {"kind": "linux"}}
        self.assertEqual(self.start(replace=True)[0], 200)
        hub.q("DELETE FROM signin_jobs")
        del hub.TEAM["servers"]
        self.working("nova", "far")
        self.assertEqual(self.start(replace=True)[0], 200)

    def test_a_change_of_account_with_no_recent_reading_is_refused_under_running_work_too(self):
        """With no reading of the last ten minutes the hub cannot say whether the runtime is signed in, and the
        provider's own new sign-in can remove a sign-in that is there at its start: so it is read as one."""
        self.beside(stale=("solo",))
        self.working("ivy")
        code, answer = self.start(replace=True)
        self.assertEqual(code, 409, answer)
        self.assertIn(hub.shown_role("ivy"), answer["error"])

    def test_a_limited_agent_changes_its_account_while_its_owner_message_waits(self):
        """A message to an agent that a usage limit holds waits for the end of that hold, and a change of account is
        how the owner ends it. Counted as work open, it refused the one switch that the agent needed."""
        self.signed_in()
        hub.q("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
              "VALUES('r1','message','Where are we?',1,?,'owner','solo')", (hub.now(),))
        self.assertEqual(self.start(replace=True)[0], 409)
        hub.q("INSERT INTO agent_limits(agent,since,until,reset_known) VALUES('solo',?,?,1)",
              (hub.now() - 60, hub.now() + 86400))
        self.assertEqual(self.start(replace=True)[0], 200)

    def test_a_browser_task_refuses_a_change_of_account_only_while_its_turn_runs(self):
        """A browser or screen task holds its machine's desktop until its session is closed, also while it sleeps until
        a reminder and while the owner's Stop holds it. Counted as work that a sign-out stops, it refused the only way
        out of an account that Claude refused, for as long as the task was open (23 November 2026)."""
        self.beside()

        def turn(running):
            hub.q("INSERT OR REPLACE INTO attempts(task,attempt,created,started,turn) VALUES(7,1,?,?,?)",
                  (hub.now(), hub.now(), json.dumps({"running": running, "how": None, "turns": 1, "calls": {}})))

        for needs in ("browser", "screen"):
            self.working("ivy")
            hub.q("UPDATE tasks SET needs=?", (needs,))
            hub.q("DELETE FROM attempts")                   # its first turn, with no record yet
            for agent in ("ivy", "solo"):                   # solo keeps the same sign-in
                self.assertEqual(self.start(agent=agent, replace=True)[0], 409)
            turn(True)
            code, answer = self.start(agent="ivy", replace=True)
            self.assertEqual(code, 409, answer)
            self.assertIn("has 1 task running", answer["error"])
            turn(False)
            for state in ("working", "completed"):          # ended, and its session is not confirmed closed
                hub.q("UPDATE tasks SET state=?", (state,))
                self.assertEqual(hub.switch_busy("ivy")["desktop"], "T-7", "it holds the desktop for a switch")
                for agent in ("ivy", "solo"):
                    code, answer = self.start(agent=agent, replace=True)
                    self.assertEqual(code, 200, answer)
                    hub.q("DELETE FROM signin_jobs")
        self.working("ivy")
        hub.q("UPDATE tasks SET needs='browser'")
        hub.q("UPDATE agents SET last_seen=? WHERE name='ivy'", (hub.now() - 200,))     # silent: its turn is not known
        code, answer = self.start(agent="solo", replace=True)
        self.assertEqual(code, 409, answer)
        self.assertIn("a browser or screen task open", answer["error"])

    def test_a_runtime_fleet_drives_no_sign_out_for_says_so(self):
        self.reports("solo", codex=True)
        with patch.object(hub, "LOGIN_OUT_RUNTIMES", ()):
            code, answer = self.start(runtime="codex", replace=True)
        self.assertEqual(code, 409, answer)
        self.assertIn("sign out on the server", answer["error"])

    def test_replace_is_part_of_the_command_body(self):
        """So a repeat of one request_id is the same request, and a change of mind is a new one."""
        self.signed_in()
        rid = str(uuid.uuid4())
        first = self.request("/ui/machines/solo/signin", self.command(runtime="claude", replace=True, request_id=rid))
        self.assertEqual(first[0], 200, first)
        again = self.request("/ui/machines/solo/signin", self.command(runtime="claude", request_id=rid))
        self.assertEqual(again[0], 409, again)

    def test_the_sign_out_leaves_the_old_credential_nowhere(self):
        """The same line the sign-in keeps: Fleet never reads, holds or passes on a credential, and a sign-out is
        the runtime's own command in its own window. Nothing of it is written down here either."""
        self.signed_in()
        lid = self.start(replace=True)[1]["login"]["id"]
        self.machine_report(lid, state="starting", detail="Claude Code is signed out.")
        written = json.dumps([dict(r) for r in hub.q("SELECT * FROM signin_jobs")]) + \
            json.dumps([dict(r) for r in hub.q("SELECT * FROM events WHERE kind='login'")]) + \
            json.dumps([dict(r) for r in hub.q("SELECT * FROM ui_controls")])
        for secret in ("token", "credential", "password", "oauth", "api_key"):
            self.assertNotIn(secret, written.lower(), secret)
        self.assertEqual(hub.LIVE_LOGINS, {})
        self.assertNotIn("logout", json.loads(hub.q1(
            "SELECT extra FROM events WHERE kind='login' ORDER BY id DESC")["extra"]).get("runtime", ""))


class KeepsTheOldAccount(Machines):
    """**A switch of Claude on a helper with `signin_switch` signs nobody out**: the old account stays until the new one
    is in, so an attempt that was given up, refused or not saved changes nothing, and running work refuses none."""

    beside, working = AnotherAccount.beside, AnotherAccount.working

    def setUp(self):
        super().setUp()
        self.reports("solo", claude=True, codex=True)
        self.can("solo")

    def can(self, *agents, features=("signin_relink", "signin_switch")):
        for agent in agents:
            data = json.loads(hub.q1("SELECT data FROM machine_status WHERE agent=?", (agent,))["data"])
            hub.q("UPDATE machine_status SET data=? WHERE agent=?", (json.dumps(dict(data, features=features)), agent))

    keyed = None        # the headers of solo's helper once it has a key, which a machine of several agents asks (beside)

    def key(self):
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('solo',?,?,'owner')",
              (hashlib.sha256(b"a made-up key").hexdigest(), hub.now()))
        self.keyed = {"Content-Type": "application/json", "Authorization": "Bearer a made-up key"}

    def machine_report(self, lid, **fields):
        return self.request(f"/helper/login/solo/{lid}", fields, headers=self.keyed, source="127.0.0.3")

    def sent(self):
        return json.loads(hub.q1("SELECT extra FROM events WHERE agent='solo' AND kind='login' ORDER BY id DESC")["extra"])

    def begun(self, *states):
        """A switch as far as the last of `states`."""
        code, answer = self.start(replace=True)
        self.assertEqual(code, 200, answer)
        lid, fields = answer["login"]["id"], {"needs_owner": {"url": CLAUDE_URL, "wants_code": True, "shows_code": None},
                                              "signing_in": {"phase": "saving"}}
        for state in states:
            code, said = self.machine_report(lid, state=state, **fields[state])
            self.assertEqual(code, 200, said)
        return lid

    def test_a_switch_starts_while_the_agents_of_that_sign_in_work(self):
        self.beside()
        self.can("solo")
        self.working("solo", "ivy")
        code, answer = self.start(replace=True)
        self.assertEqual((code, answer["login"]["state"]), (200, "starting"), answer)
        self.assertEqual({name: self.sent()[name] for name in ("replace", "another", "switch")},
                         {"replace": False, "another": True, "switch": True})

    def test_without_the_feature_and_with_codex_the_sign_out_comes_first_as_before(self):
        for runtime, features in (("claude", ["signin_relink"]), ("codex", ["signin_switch"])):
            with self.subTest(runtime):
                hub.q("DELETE FROM signin_jobs")
                self.can("solo", features=features)
                self.working("solo")
                code, answer = self.start(runtime=runtime, replace=True)
                self.assertEqual(code, 409, answer)
                self.assertIn("Signing out will stop it", answer["error"])
                self.working()
                code, answer = self.start(runtime=runtime, replace=True)
                self.assertEqual((code, answer["login"]["state"]), (200, "signing_out"), answer)
                self.assertEqual((self.sent()["replace"], "switch" in self.sent()), (True, False))
                self.assertIsNone(self.row(answer["login"]["id"])["keeps"])

    def test_the_refusal_names_a_sign_out_only_where_one_comes(self):
        for features, more in ((["signin_switch"], False), ([], True)):
            self.can("solo", features=features)
            code, answer = self.start()
            self.assertEqual(code, 409, answer)
            self.assertIn("is signed in on this server.", answer["error"])
            self.assertEqual("will sign out the current account first" in answer["error"], more)

    def test_the_machine_s_word_signed_in_ends_no_switch(self):
        """It is about the old account at each step, and only the helper's own report names the new one."""
        lid = self.begun()
        for state in ("starting", "needs_owner", "signing_in"):
            with self.subTest(state):
                if state != "starting":
                    self.assertEqual(self.machine_report(lid, state=state, **(
                        {"url": CLAUDE_URL, "wants_code": True, "shows_code": None} if state == "needs_owner" else
                        {"phase": "saving"}))[0], 200)
                hub.q("UPDATE signin_jobs SET updated=updated-60")
                self.assertEqual(self.machine_says(claude=True, features=["signin_switch"])[0], 200)
                self.assertEqual(self.row(lid)["state"], state)
        code, said = self.machine_report(lid, state="done", detail="Claude Code is signed in on this machine.",
                                         account={"email": "2@example.com", "verified": True})
        self.assertEqual(code, 200, said)
        self.assertEqual((self.view()["state"], self.view()["account"]["email"]), ("done", "2@example.com"))
        self.assertIsNone(self.row(lid)["phase"])

    def test_a_switch_that_failed_says_so_and_the_agent_is_still_signed_in(self):
        lid = self.begun("needs_owner", "signing_in")
        code, said = self.machine_report(lid, state="failed", signed_in=True, timed_out=False,
                                         detail="Claude did not take the approval, so nothing changed. Try again.")
        self.assertEqual(code, 200, said)
        self.assertEqual((self.view()["state"], self.row(lid)["phase"]), ("failed", None))
        self.assertIn("nothing changed", self.view()["detail"])
        self.assertIs(hub.signed_in_now("solo", "claude"), True)
        self.assertEqual(self.start(replace=True)[0], 200)

    def test_a_cancel_wins_until_the_machine_has_the_approval(self):
        """Then the hub's no comes back to the machine, which has not used the code yet; after its `saving` a cancel says
        that it comes too late, and nothing sends the switch back."""
        cancel = lambda: self.request("/ui/machines/solo/signin/cancel", self.command())
        lid = self.begun("needs_owner")
        self.assertEqual(cancel()[1]["login"]["state"], "canceled")
        self.assertEqual(self.machine_report(lid, state="signing_in", phase="saving")[0], 409)
        lid = self.begun("needs_owner", "signing_in")
        code, answer = cancel()
        self.assertEqual((code, answer["changed"], answer["detail"]), (200, False, hub.SWITCH_NO_CANCEL))
        for state, fields in (("starting", {}), ("needs_owner", {"url": CLAUDE_URL, "wants_code": True})):
            self.assertEqual(self.machine_report(lid, state=state, **fields)[0], 409)
        self.assertEqual((self.row(lid)["state"], self.row(lid)["phase"]), ("signing_in", "saving"))

    def test_no_session_starts_while_the_new_account_is_saved(self):
        """The helper keeps the sessions of that server account still for this moment (renewal_waits)."""
        self.beside()
        self.can("solo")
        self.key()
        lid = self.begun("needs_owner")
        waits = lambda: [agent for agent in ("solo", "ivy", "nova", "far") if hub.renewal_waits(agent)]
        self.assertEqual(waits(), [])
        self.assertEqual(self.machine_report(lid, state="signing_in", phase="saving")[0], 200)
        self.assertEqual(waits(), ["solo", "ivy"])
        self.assertEqual(self.machine_report(lid, state="done", detail="Signed in.")[0], 200)
        self.assertEqual(waits(), [])

    def test_a_machine_that_went_silent_after_the_approval_ends_it_in_the_ordinary_words(self):
        for states, late in ((("needs_owner",), 1), (("needs_owner", "signing_in"), None)):
            with self.subTest(states=states):
                lid = self.begun(*states)
                hub.expire_logins(hub.now() + hub.LOGIN_LIFE + 1)
                row = self.row(lid)
                self.assertEqual((row["state"], row["phase"], row["timed_out"], row["reason"]), ("failed", None, late, None))
                self.assertIn("was not finished in", row["detail"])

    def test_only_a_switch_has_the_word_saving_and_no_other_word_of_a_renewal(self):
        self.reports("solo", claude=False)
        lid = self.open_one()                                       # an ordinary sign-in
        self.assertEqual(self.machine_report(lid, state="signing_in", phase="saving")[0], 400)
        hub.q("DELETE FROM signin_jobs")
        self.reports("solo", claude=True)
        self.can("solo")
        lid = self.begun("needs_owner")
        for more in ({"phase": "checking"}, {"phase": "saving", "held": True}):
            self.assertEqual(self.machine_report(lid, state="signing_in", **more)[0], 400, more)

    def test_with_no_reading_of_the_sign_in_the_helper_looks_for_itself(self):
        """A helper that was silent for a while: the switch goes to it, and running work refuses it no more."""
        self.beside(stale=("solo",))
        self.can("solo")
        self.working("ivy")
        code, answer = self.start(replace=True)
        self.assertEqual((code, self.sent()["switch"]), (200, True), answer)


class NoCredentialKept(Machines):
    """The absences: nothing of a sign-in is written down. This is the class to read if the terms are ever argued."""

    def test_the_whole_flow_leaves_the_code_nowhere(self):
        lid = self.open_one()
        self.assertEqual(self.send_code()[0], 200)
        self.assertEqual(self.machine_asks(lid)[1]["code"], CODE)
        self.assertEqual(self.machine_report(lid, state="done")[0], 200)
        written = self.everything_written()
        self.assertNotIn(CODE, written, "the code the owner pasted was written down")
        self.assertNotIn(CLAUDE_URL, written, "the provider's link was written down")
        self.assertEqual(hub.LIVE_LOGINS, {}, "the live part of a finished sign-in was kept")

    def test_the_records_table_holds_the_codes_fingerprint_and_not_the_code(self):
        """The owner-command record must still recognise a repeat of the same request_id, so it keeps the SHA-256."""
        self.open_one()
        body = self.command(code=CODE)
        self.assertEqual(self.request("/ui/machines/solo/signin/code", body)[0], 200)
        kept = hub.q1("SELECT * FROM ui_controls WHERE route='machines/solo/signin/code'")
        self.assertNotIn(CODE, kept["body"])
        self.assertIn(hashlib.sha256(CODE.encode()).hexdigest(), kept["body"])
        self.assertNotIn(CODE, kept["result"])
        answer = self.request("/ui/machines/solo/signin/code", body)        # the same request_id, the same answer
        self.assertEqual((answer[0], answer[1]["replayed"]), (200, True))

    def test_no_log_line_carries_a_code_or_a_link(self):
        lid = self.open_one()
        self.send_code()
        self.machine_asks(lid)
        lines = " ".join(r["what"] for r in hub.q("SELECT what FROM log"))
        self.assertNotIn(CODE, lines)
        self.assertNotIn(CLAUDE_URL, lines)
        self.assertIn(f"L-{lid}", lines)        # that it happened is recorded; what it carried is not

    def test_the_event_to_the_machine_carries_no_code(self):
        lid = self.open_one()
        self.send_code()
        extras = " ".join(r["extra"] or "" for r in hub.q("SELECT extra FROM events WHERE agent='solo'"))
        self.assertNotIn(CODE, extras)

    def test_a_code_the_machine_never_came_for_is_forgotten(self):
        lid = self.open_one()
        self.send_code()
        hub.LIVE_LOGINS[lid]["code_at"] = hub.now() - hub.LOGIN_CODE_LIFE - 1
        hub.expire_logins()
        self.assertIsNone(hub.LIVE_LOGINS[lid].get("code"))
        self.assertIsNone(self.machine_asks(lid)[1]["code"])

    def test_a_restart_of_the_hub_drops_every_open_sign_in(self):
        """Nothing of a sign-in outlives the hub's memory: the link and the code go with a restart (HubRestart says
        how the sign-in itself goes on)."""
        lid = self.open_one()
        self.send_code()
        hub.LIVE_LOGINS.clear()             # what a restart does: the rows stay, the live part does not
        seen = self.view()
        self.assertEqual((seen["url"], seen["wants_code"]), (None, False))
        self.assertIsNone(self.machine_asks(lid)[1]["code"])


class SignInUnit(Machines):
    """**One sign-in for each server account** (T-13014): the agents of one OS user on one server keep one sign-in of
    each provider, so the hub keys a sign-in on (server, provider, OS user) and not on the agent whose row the owner
    pressed. Two agents of a Mac share its desktop account and so one sign-in; two agents of a Linux server each have
    an OS user of their own and never share one. An agent whose uid no reading gives yet keeps a unit of its own:
    nothing is shared on a guess."""

    def setUp(self):
        super().setUp()
        hub.TEAM["agents"].update(
            vera={"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"]},
            milo={"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"]})

    def says(self, agent, uid, claude=False, user=None):
        """That agent's helper reports, as the OS user `uid`."""
        hub.q("INSERT OR REPLACE INTO agents(name,last_seen) VALUES(?,?)", (agent, hub.now()))
        data = {"runtimes": {"claude": {"version": "2.1.287", "signed_in": claude},
                             "codex": {"version": "0.160.0", "signed_in": None}},
                "access": {"user": user or ("desk" if uid == 501 else f"fleet-{agent}"), "uid": uid},
                "features": ["status_now", "signin_relink"]}
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)",
              (agent, json.dumps(data), hub.now()))

    def machine(self, agent, lid, **fields):        # that agent's own helper, past the key of its machine
        with hub.LOCK:
            return hub.login_report(agent, lid, hub.login_input(fields))

    def cancel(self, agent="solo", **changes):
        return self.request(f"/ui/machines/{agent}/signin/cancel", self.command(**changes))

    def logins_sent(self):
        return [json.loads(r["extra"]) for r in hub.q("SELECT extra FROM events WHERE kind='login' ORDER BY id")]

    def test_two_agents_of_one_mac_user_share_one_sign_in(self):
        self.says("vera", 501)
        self.says("milo", 501)
        self.assertEqual(hub.sign_in_unit("vera", "claude"), ("box", "claude", 501))
        self.assertEqual(hub.unit_agents(("box", "claude", 501)), ["milo", "vera"])
        code, first = self.start("vera")
        self.assertEqual((code, first["changed"]), (200, True), first)
        lid = first["login"]["id"]
        code, joined = self.start("milo")           # a second start joins the running job of that unit
        self.assertEqual((code, joined["changed"], joined["login"]["id"]), (200, False, lid), joined)
        self.assertEqual(self.count("signin_jobs"), 1)
        sent, = self.logins_sent()                  # one unit, one job, one helper event
        self.assertEqual(sent["unit"], {"server": "box", "provider": "claude", "uid": 501, "os_user": "desk"})
        self.assertIsInstance(sent["sent_at"], int)
        self.assertEqual((self.row(lid)["server"], self.row(lid)["uid"]), ("box", 501))
        # both rows show it, and it names both agents
        self.machine("vera", lid, state="needs_owner", url=CLAUDE_URL, wants_code=True)
        for agent in ("vera", "milo"):
            seen = self.view(agent)
            self.assertEqual((seen["id"], seen["agents"], seen["url"]), (lid, ["milo", "vera"], CLAUDE_URL))
        # the code from the other agent's row reaches the one job
        code, said = self.send_code("milo")
        self.assertEqual((code, self.row(lid)["state"]), (200, "signing_in"), said)
        # its end is the sign-in of both: finished_sign_in by unit, read alone and read for every agent at once
        self.machine("vera", lid, state="done")
        done = self.row(lid)["updated"]
        self.assertEqual([hub.finished_sign_in(n, "claude") for n in ("vera", "milo")], [done, done])
        reads = hub.agent_reads()
        self.assertEqual([hub.finished_sign_in(n, "claude", reads=reads) for n in ("vera", "milo")], [done, done])

    def test_two_linux_agents_with_their_own_os_users_never_share(self):
        self.says("vera", 1001)
        self.says("milo", 1002)
        self.assertNotEqual(hub.sign_in_unit("vera", "claude"), hub.sign_in_unit("milo", "claude"))
        self.assertEqual(hub.unit_agents(hub.sign_in_unit("milo", "claude")), ["milo"])
        code, first = self.start("vera")
        self.assertEqual(code, 200, first)
        code, second = self.start("milo")
        self.assertEqual((code, second["changed"]), (200, True), second)
        self.assertNotEqual(first["login"]["id"], second["login"]["id"])
        self.assertEqual(self.count("signin_jobs"), 2)
        self.assertEqual(self.view("milo")["agents"], ["milo"])
        self.machine("vera", first["login"]["id"], state="done")
        self.assertIsNone(hub.finished_sign_in("milo", "claude"))
        self.assertIsNone(hub.finished_sign_in("milo", "claude", reads=hub.agent_reads()))

    def test_an_agent_with_no_uid_reading_keeps_a_unit_of_its_own(self):
        self.reports("vera")                        # a reading with no access part
        self.says("milo", 501)
        self.assertEqual(hub.sign_in_unit("vera", "claude"), ("box", "claude", "agent:vera"))
        self.assertEqual(hub.unit_agents(("box", "claude", "agent:vera")), ["vera"])
        self.assertNotEqual(self.start("vera")[1]["login"]["id"], self.start("milo")[1]["login"]["id"])

    def test_the_owner_cancels_a_sign_in_and_the_machine_stops_at_its_next_look(self):
        self.says("vera", 501)
        self.says("milo", 501)
        lid = self.start("vera")[1]["login"]["id"]
        code, answer = self.cancel("milo")          # from the other agent's row: the one job of that unit
        self.assertEqual((code, answer["changed"], answer["login"]["state"]), (200, True, "canceled"), answer)
        self.assertEqual(self.row(lid)["state"], "canceled")
        with hub.LOCK:                              # vera's helper at its next look stops
            self.assertEqual(hub.login_for_machine("vera", lid), {"stop": True, "why": "canceled"})
        code, again = self.cancel("milo")           # a second cancel changes nothing, and says so
        self.assertEqual((code, again["changed"]), (200, False), again)
        self.assertIn("no sign-in running", again["detail"])
        # a cancel of a sign-in that finished changes nothing either
        lid = self.start("vera")[1]["login"]["id"]
        self.machine("vera", lid, state="done")
        code, late = self.cancel("vera")
        self.assertEqual((code, late["changed"], self.row(lid)["state"]), (200, False, "done"), late)
        # the manager cannot cancel, join or send a code: the owner's sign-ins are the owner's class
        for path in ("/ui/machines/{}/signin", "/ui/machines/{}/signin/code", "/ui/machines/{}/signin/cancel"):
            self.assertIn(path, hub.MANAGER_OPS["owner"])

    def test_the_expected_account_is_recorded_and_the_verified_one_comes_back(self):
        self.says("vera", 501)
        hub.q("INSERT OR REPLACE INTO agent_usage(name,data) VALUES(?,?)", ("vera", json.dumps({"tokens": None, "limits": {
            "collected_at": hub.now(), "source": "Claude Code /usage cache", "plan": None, "account_key": None,
            "windows": [], "error": None, "account_email": "vera@example.com"}})))
        lid = self.start("vera")[1]["login"]["id"]
        self.assertEqual(self.logins_sent()[-1]["expect"], {"email": "vera@example.com"})
        self.assertEqual(self.view("vera")["account"],
                         {"email": None, "expected": "vera@example.com", "verified": False})
        self.machine("vera", lid, state="done", account={"email": "vera@example.com", "verified": True})
        self.assertEqual(self.view("vera")["account"],
                         {"email": "vera@example.com", "expected": "vera@example.com", "verified": True})
        # the CLI named no account: "account unknown", and never a token read in its place
        hub.q("UPDATE signin_jobs SET updated=updated-600 WHERE id=?", (lid,))     # a later reading: signed out
        self.says("vera", 501)
        lid = self.start("vera")[1]["login"]["id"]
        with self.assertRaises(hub.Refusal):            # with failed an account is of a renewal alone (T-19655)
            self.machine("vera", lid, state="failed", account={"email": None, "verified": False})
        self.machine("vera", lid, state="done", account={"email": None, "verified": False})
        self.assertEqual(self.view("vera")["account"]["email"], None)
        for bad in ({"email": 5, "verified": True}, {"email": "a@example.com"}, {"email": None, "verified": "yes"},
                    {"email": "x" * 400 + "@example.com", "verified": True}):
            with self.subTest(account=bad), self.assertRaises(ValueError):
                hub.login_input({"state": "done", "account": bad})
        with self.assertRaises(ValueError):
            hub.login_input({"state": "signing_in", "account": {"email": None, "verified": False}})

    def test_a_start_of_the_other_provider_never_joins_the_open_sign_in(self):
        self.says("vera", 501)
        self.says("milo", 501)
        lid = self.start("vera", runtime="codex")[1]["login"]["id"]
        for agent in ("milo", "vera"):              # from another row of that account, and from its own
            code, said = self.start(agent, runtime="claude")
            self.assertEqual(code, 409, said)
            self.assertIn("Vera has an open Codex sign-in", said["error"])
        self.assertEqual(self.start("milo", runtime="codex")[1]["login"]["id"], lid)    # the same provider joins
        self.assertEqual(self.count("signin_jobs"), 1)

    def test_a_sign_in_of_an_earlier_os_user_never_counts(self):
        def done():
            return [hub.finished_sign_in("vera", "claude", reads=r) for r in (None, hub.agent_reads())]
        self.says("vera", 501)
        old = self.start("vera")[1]["login"]["id"]
        self.says("vera", 502)                      # its helper now runs as another OS user
        self.assertIsNone(hub.open_login("vera"))
        self.assertIsNone(hub.last_login("vera"))
        new = self.start("vera")[1]
        self.assertEqual((new["changed"], new["login"]["id"] != old), (True, True), new)
        hub.q("UPDATE signin_jobs SET state='failed' WHERE id=?", (new["login"]["id"],))
        self.machine("vera", old, state="done", account={"email": "old@example.com", "verified": True})
        self.assertEqual(done(), [None, None])
        self.assertIsNone(hub.expected_account("vera", "claude"))
        # a row of before units names no account of a server: it stays its agent's own
        hub.q("UPDATE signin_jobs SET unit=NULL, uid=NULL, server=NULL WHERE id=?", (old,))
        self.assertEqual(done(), [self.row(old)["updated"]] * 2)
        self.assertEqual(hub.expected_account("vera", "claude"), "old@example.com")

    def test_a_sign_in_from_before_the_first_uid_reading_stays_the_agents_own(self):
        """A new agent's sign-in can start before its helper has said its OS user. The reading that names it comes while
        the owner is at the provider's page, and the code must still find that sign-in."""
        self.reports("vera")                        # a reading with no access part
        lid = self.start("vera")[1]["login"]["id"]
        self.machine("vera", lid, state="needs_owner", url=CLAUDE_URL, wants_code=True)
        self.says("vera", 501)
        self.says("milo", 501)
        self.assertIsNone(hub.open_login("milo"))   # nothing is shared on a guess
        code, said = self.send_code("vera")
        self.assertEqual((code, self.row(lid)["state"]), (200, "signing_in"), said)
        self.machine("vera", lid, state="done")
        done = self.row(lid)["updated"]
        self.assertEqual([hub.finished_sign_in("vera", "claude", reads=r) for r in (None, hub.agent_reads())],
                         [done, done])

    def test_the_expected_account_is_the_newest_that_the_server_account_named(self):
        def reading(agent, email, at):
            hub.q("INSERT OR REPLACE INTO agent_usage(name,data) VALUES(?,?)", (agent, json.dumps({
                "tokens": None, "limits": {"collected_at": at, "source": "Claude Code /usage cache", "plan": None,
                                           "account_key": None, "windows": [], "error": None,
                                           "account_email": email}})))
        self.says("vera", 501)
        self.says("milo", 501)
        t0 = hub.now()
        reading("vera", "stale@example.com", t0 - 900)
        reading("milo", "peer@example.com", t0 - 600)       # a newer reading of the agent beside it
        self.assertEqual([hub.expected_account(n, "claude") for n in ("vera", "milo")], ["peer@example.com"] * 2)
        lid = self.start("milo")[1]["login"]["id"]
        self.machine("milo", lid, state="done", account={"email": "new@example.com", "verified": True})
        self.assertEqual(hub.expected_account("vera", "claude"), "new@example.com")     # a newer sign-in than both
        reading("vera", "newest@example.com", hub.now() + 60)
        self.assertEqual(hub.expected_account("milo", "claude"), "newest@example.com")

    def test_a_late_done_report_still_names_the_account(self):
        """The machine's status can end the sign-in before its helper's own report comes (end_signed_in_waits), and
        only that report names the account."""
        self.says("vera", 501)
        lid = self.start("vera")[1]["login"]["id"]
        self.machine("vera", lid, state="needs_owner", url=CLAUDE_URL, wants_code=True)
        hub.q("UPDATE signin_jobs SET updated=updated-60 WHERE id=?", (lid,))
        self.says("vera", 501, claude=True)
        hub.end_signed_in_waits("vera")
        ended = self.row(lid)
        self.assertEqual((ended["state"], ended["account_email"]), ("done", None))
        account = {"email": "vera@example.com", "verified": True}
        # another OS user's report names another account
        self.machine("vera", lid, state="done", account=account, unit={"provider": "claude", "uid": 777})
        self.assertIsNone(self.row(lid)["account_email"])
        said = self.machine("vera", lid, state="done", account=account, unit={"provider": "claude", "uid": 501})
        self.assertEqual(said, {"ok": True, "state": "done"})
        self.assertEqual((self.row(lid)["account_email"], self.row(lid)["account_verified"], self.row(lid)["updated"]),
                         ("vera@example.com", 1, ended["updated"]))
        self.machine("vera", lid, state="done", account={"email": None, "verified": False})     # and it stays
        self.assertEqual(self.row(lid)["account_email"], "vera@example.com")

    def test_a_report_from_another_os_user_fails_the_job(self):
        self.says("vera", 501)
        lid = self.start("vera")[1]["login"]["id"]
        said = self.machine("vera", lid, state="needs_owner", url=CLAUDE_URL, wants_code=True,
                            unit={"provider": "claude", "os_user": "other", "uid": 777})
        self.assertEqual((said["state"], self.row(lid)["state"]), ("failed", "failed"))
        self.assertIsNone(hub.LIVE_LOGINS.get(lid))
        lid = self.start("vera")[1]["login"]["id"]      # the same unit goes on as usual
        said = self.machine("vera", lid, state="needs_owner", url=CLAUDE_URL, wants_code=True,
                            unit={"provider": "claude", "os_user": "desk", "uid": 501},
                            timings={"queued": 12, "lock": 3, "probe": 400})
        self.assertEqual(said["state"], "needs_owner")
        for bad in ({f"k{i}": 1 for i in range(13)}, {"queued": -1}, {"queued": 3600001}, {"queued": 1.5},
                    {"queued": True}, {"other": 4}):
            with self.subTest(timings=bad), self.assertRaises(ValueError):
                hub.login_input({"state": "starting", "timings": bad})

    def test_a_sign_out_reports_its_start_and_a_lost_one_ends_as_account_unknown(self):
        self.says("vera", 501, claude=True)
        lid = self.start("vera", replace=True)[1]["login"]["id"]
        self.assertEqual(self.row(lid)["state"], "signing_out")
        said = self.machine("vera", lid, state="signing_out", signout_started=int(time.time() * 1000))
        self.assertEqual((said["state"], self.row(lid)["state"]), ("signing_out", "signing_out"))
        # a sign-out that never reported again: the hub cannot know which account is signed in
        hub.q("UPDATE signin_jobs SET updated=? WHERE id=?", (hub.now() - hub.LOGIN_SIGNOUT_LIFE - 1, lid))
        hub.expire_logins()
        self.assertEqual(self.row(lid)["state"], "failed")
        self.assertIn("not known which account", self.row(lid)["detail"])
        # signing_out only while the job signs out, and a failed report may say whether it is signed in
        lid = self.start("vera", replace=True)[1]["login"]["id"]
        self.machine("vera", lid, state="starting")
        with self.assertRaises(hub.Refusal):
            self.machine("vera", lid, state="signing_out", signout_started=int(time.time() * 1000))
        self.assertEqual(self.machine("vera", lid, state="failed", signed_in=False)["state"], "failed")
        for bad in ({"state": "failed", "signed_in": "no"}, {"state": "done", "signed_in": True},
                    {"state": "signing_out"}, {"state": "starting", "signout_started": 5}):
            with self.subTest(report=bad), self.assertRaises(ValueError):
                hub.login_input(bad)

    def test_the_owners_code_follows_the_machines_strict_rule(self):
        lid = self.start()[1]["login"]["id"]
        self.machine("solo", lid, state="needs_owner", url=CLAUDE_URL, wants_code=True)
        for bad in ("AbCd1234EfGh", "https://claude.ai/x#y", "claude.ai/x#y", "ab cd#ef", "ab#cd#ef", "#abc", "abc#",
                    CODE + "\n", CODE + "\r\n", " " + CODE,      # nothing is trimmed: the apps do that
                    "ab​c#de"):
            with self.subTest(code=bad):
                code, said = self.send_code(code=bad)
                self.assertEqual(code, 400, said)
                self.assertNotIn(bad, json.dumps(said))
        self.assertFalse(hub.sign_in_code_ok("codex", "abc#def"))      # Codex takes no code back
        good = "A" * 60 + "-_." + "#" + "b" * 43
        self.assertTrue(hub.sign_in_code_ok("claude", good))
        self.assertTrue(hub.sign_in_code_ok("claude", "_abc#def"))     # base64url: a part can start with - or _
        if hasattr(fleet, "sign_in_code_ok"):          # the machine's own rule (T-13012): the same answers
            for text in (good, "_abc#def", good + "\n", "AbCd1234EfGh", "https://claude.ai/x#y", "ab cd#ef",
                         "ab#cd#ef", "abc#"):
                self.assertEqual(hub.sign_in_code_ok("claude", text), fleet.sign_in_code_ok("claude", text), text)
        code, said = self.send_code(code=good)
        self.assertEqual(code, 200, said)


class HubRestart(Machines):
    """**A sign-in that waits for the owner outlives a restart of the hub** (helper feature signin_relink). The hub
    restarts each time it takes a release, and on 6 November 2026 the owner's fleet took four in about an hour: two
    sign-ins of Iris that waited for his code ended with "The machine hit an error during the sign-in." (a URLError,
    then a ConnectionResetError), and he had to start again. The provider's window stays open on the machine, so a
    restart takes only what the hub keeps in memory (LIVE_LOGINS), and the machine gives the link back (`send_link`).
    An older helper's sign-in ends with the restart as before: Signin.test_a_sign_in_whose_link_the_hub_lost_is_over."""

    def setUp(self):
        super().setUp()
        self.helper_has("signin_relink")

    def helper_has(self, *features):
        """solo's helper reports these features, and that neither runtime is signed in."""
        helper_reports("solo", *features, runtimes={"claude": {"version": "2.1.287", "signed_in": False},
                                                   "codex": {"version": "0.160.0", "signed_in": False}})

    def until(self, done, what, seconds=30):
        """Wait for done(). what: the words of a failure, or a call that gives them then."""
        end = time.monotonic() + seconds
        while not done():
            if time.monotonic() > end:
                self.fail(f"not in {seconds} seconds: {what() if callable(what) else what}")
            REAL_SLEEP(0.02)

    def restart_hub(self, met):
        """The hub goes away and comes back on the same port, as a release restarts it: its port closes, and what it
        keeps in memory is gone (LIVE_LOGINS). Its rows are in the database, which a restart keeps. It comes back
        once `met` says that the machine met it away."""
        port = self.server.server_port
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        hub.LIVE_LOGINS.clear()
        self.until(met, "the machine met the hub away")
        self.server = ThreadingHTTPServer(("127.0.0.1", port), SourceHandler)
        self.server.socket.settimeout(1)      # as in OwnerAPI.setUp
        self.server.busy, self.server.idle, self.server.machines = 0, threading.Condition(), True
        # a short poll: tearDown's shutdown() waits for the loop's next look, which was up to 0.5 s in each test
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def test_a_sign_in_survives_a_restart_of_the_hub_in_the_middle_of_the_code_wait(self):
        """The whole path, with the helper's own code and real sockets: the machine waits for the owner's code, the
        hub goes away and comes back, the machine gives it the link back, the owner's code reaches the machine and
        the sign-in ends done. The provider's window is taken down only at its end."""
        self.server.machines = True             # a call of solo's helper comes from solo's machine (SourceHandler)
        code, answer = self.start()
        self.assertEqual(code, 200, answer)
        lid = answer["login"]["id"]
        steps, said, typed = [], [], []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf, helper.say = "solo", {"role": "worker"}, said.append
        helper.lifecycle = type("Lifecycle", (), {"report": lambda _self, **_: True,
                                                  "read_models": lambda _self, **_: None,
                                                  "report_soon": lambda _self: None})()
        helper.signed_in = lambda _runtime: bool(typed)             # the runtime signs in with the owner's code

        def type_code(_session, code, *_runtime_and_pid):
            typed.append(code)
            steps.append("typed")

        over, real_http = threading.Event(), fleet.http

        def to_this_hub(*args, **kwargs):
            if over.is_set():           # a test that failed half way: its helper never calls a hub outside it
                raise RuntimeError("the test is over")
            return real_http(*args, **kwargs)

        patches = [patch.object(fleet, "HUB", self.base), patch.object(fleet, "AGENT", None),
                   patch.object(fleet, "http", to_this_hub), patch.object(fleet, "HUB_RETRY", 0.05),
                   patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"),
                   patch.object(fleet, "tmux", lambda *a, **k: steps.append(a[0]) or
                                type("R", (), {"returncode": 0})()),
                   patch.object(fleet, "ensure_session", lambda *a, **k: None),
                   patch.object(fleet, "ready_runtime_config", lambda *a, **k: False),
                   patch.object(fleet, "start_window", lambda *a, **k: steps.append("window")),
                   patch.object(fleet, "login_screen",
                                lambda *a, **k: f"Use the url below to sign in:\n  {CLAUDE_URL}\n"),
                   patch.object(fleet, "type_login_code", type_code),
                   patch.object(fleet, "login_pane_pid", lambda *_: 4242),    # its window's program at the start
                   patch.object(fleet.time, "sleep", lambda seconds: REAL_SLEEP(min(seconds, 0.02)))]
        for one in patches:
            one.start()
            self.addCleanup(one.stop)
        signing = threading.Thread(target=helper.runtime_login, args=({"login": lid, "runtime": "claude"},),
                                   daemon=True)
        signing.start()
        self.addCleanup(lambda: (over.set(), signing.join(10)))     # before the stand-ins end (cleanups run LIFO)
        self.until(lambda: self.view()["url"] == CLAUDE_URL, "the link reached the app")

        heard = len(said)
        self.restart_hub(lambda: len(said) > heard)                 # the machine says what it met
        self.until(lambda: self.view()["state"] != "needs_owner" or self.view()["url"] == CLAUDE_URL,
                   lambda: f"the machine gave the link back; it said {said}")
        self.assertEqual((self.view()["state"], self.view()["url"]), ("needs_owner", CLAUDE_URL), said)
        self.assertEqual(self.send_code()[0], 200)                  # the owner's code, after the restart
        signing.join(30)

        self.assertFalse(signing.is_alive(), "the sign-in did not end")
        self.assertEqual((self.row(lid)["state"], self.row(lid)["timed_out"]), ("done", None))
        self.assertEqual(typed, [CODE])
        self.assertEqual(steps, ["kill-session", "window", "typed", "kill-session"])    # the window stayed open
        self.assertNotIn(lid, hub.LIVE_LOGINS)
        self.assertFalse([line for line in said if "error" in line], said)
        for words in ("the hub is away", "the hub answers again", "the hub restarted, so its link went to the hub"):
            self.assertTrue([line for line in said if words in line], f"{words!r} not in {said}")

    def test_the_sign_in_keeps_its_row_and_the_machine_gives_the_link_back(self):
        lid = self.open_one()
        hub.LIVE_LOGINS.clear()                     # what a restart takes: the rows stay, the live part does not
        seen = self.view()
        self.assertEqual((seen["state"], seen["url"], seen["timed_out"]), ("needs_owner", None, False))
        code, asked = self.machine_asks(lid)
        self.assertEqual((code, asked["stop"], asked["send_link"], asked["code"]), (200, False, True, None))
        self.assertEqual(self.machine_report(lid, state="needs_owner", url=CLAUDE_URL, wants_code=True)[0], 200)
        seen = self.view()
        self.assertEqual((seen["state"], seen["url"], seen["wants_code"]), ("needs_owner", CLAUDE_URL, True))
        self.assertIs(self.machine_asks(lid)[1]["send_link"], False)
        self.assertEqual(self.send_code()[0], 200)
        self.assertEqual(self.machine_asks(lid)[1]["code"], CODE)
        self.assertEqual(self.machine_report(lid, state="done")[0], 200)
        self.assertEqual(self.row(lid)["state"], "done")

    def test_a_code_the_owner_sends_after_the_restart_reaches_the_machine(self):
        """Also in the seconds before the machine gave the link back: whether the sign-in waits for a code is the
        runtime's own, and Codex takes none back."""
        lid = self.open_one()
        hub.LIVE_LOGINS.clear()
        self.assertEqual(self.send_code()[0], 200)
        asked = self.machine_asks(lid)[1]
        self.assertEqual((asked["code"], asked["send_link"], self.row(lid)["state"]), (CODE, False, "signing_in"))
        self.assertEqual(self.machine_report(lid, state="done")[0], 200)
        lid = self.open_one(runtime="codex", url=CODEX_URL, wants=False, shown="WXYZ-1234")
        hub.LIVE_LOGINS.clear()
        self.assertEqual(self.send_code()[0], 409)
        self.assertIs(self.machine_asks(lid)[1]["send_link"], True)

    def test_a_code_that_went_with_the_restart_is_asked_for_again(self):
        """The owner's code was in memory when the hub restarted, or went in an answer that never reached the machine:
        the machine asks for a code it never got, so the sign-in waits for him again."""
        lid = self.open_one()
        self.assertEqual(self.send_code()[0], 200)
        hub.LIVE_LOGINS.clear()
        asked = self.machine_asks(lid)[1]
        self.assertEqual((asked["stop"], asked["code"], asked["state"], asked["send_link"]),
                         (False, None, "needs_owner", True))
        self.assertEqual((self.row(lid)["state"], self.row(lid)["detail"]), ("needs_owner", None))
        self.assertEqual(self.machine_report(lid, state="needs_owner", url=CLAUDE_URL, wants_code=True)[0], 200)
        self.assertEqual(self.send_code()[0], 200)                  # he sends it again
        self.assertEqual(self.machine_asks(lid)[1]["code"], CODE)
        self.assertEqual(self.machine_report(lid, state="done")[0], 200)
        self.assertEqual(self.row(lid)["state"], "done")
        lines = " ".join(r["what"] for r in hub.q("SELECT what FROM log"))
        self.assertIn(f"L-{lid} waits for the owner's code again", lines)
        self.assertNotIn(CODE, lines)

    def test_the_restart_takes_nothing_from_its_time(self):
        """It ends at the hub's own time for a sign-in, as one that waited for the owner, and not before."""
        lid = self.open_one()
        hub.LIVE_LOGINS.clear()
        hub.q("UPDATE signin_jobs SET updated=? WHERE id=?", (hub.now() - hub.LOGIN_LIFE + 60, lid))
        hub.expire_logins()
        self.assertEqual(self.row(lid)["state"], "needs_owner")
        hub.q("UPDATE signin_jobs SET updated=? WHERE id=?", (hub.now() - hub.LOGIN_LIFE - 1, lid))
        self.assertEqual((self.view()["state"], self.view()["timed_out"]), ("failed", True))

    def test_a_report_goes_again_for_as_long_as_the_hub_keeps_the_sign_in(self):
        self.assertEqual(fleet.LOGIN_LIFE, hub.LOGIN_LIFE)


# A machine that keeps no sign-in: what a sign-in job finds when it asks, before it starts (Helper.sign_in_works).
SIGNED_OUT = type("Lifecycle", (), {"runtime": lambda _self, name, stored=False: {"signed_in": False}})()


class HelperSide(unittest.TestCase):
    """The machine's own half, against stand-ins: what it would run, and what it would type."""

    def test_grok_is_refused_on_the_machine_too(self):
        with self.assertRaises(fleet.Refused) as refused:
            fleet.runtime_login_command("grok", "/usr/bin/grok")
        self.assertIn("It runs on your xAI key", str(refused.exception))

    def test_the_commands_are_the_providers_own_flows(self):
        self.assertEqual(fleet.runtime_login_command("claude", "/home/fleet/.local/bin/claude"),
                         "exec /home/fleet/.local/bin/claude /login")
        self.assertEqual(fleet.runtime_login_command("codex", "/home/fleet/.local/bin/codex"),
                         "exec /home/fleet/.local/bin/codex login --device-auth")
        for unknown in ("gemini", "", "llama"):
            with self.assertRaises(fleet.Refused):
                fleet.runtime_login_command(unknown, "/bin/true")

    def test_no_command_asks_a_provider_for_a_lasting_token(self):
        """`claude setup-token` makes a long-lived token, which is exactly what Fleet may never hold."""
        for runtime in ("claude", "codex"):
            command = fleet.runtime_login_command(runtime, "/bin/" + runtime)
            for forbidden in ("setup-token", "--api-key", "token", "ANTHROPIC_API_KEY", "export"):
                self.assertNotIn(forbidden, command, runtime)

    def test_the_link_is_read_from_the_screen_the_provider_drew(self):
        screen = ("  Browser didn't open? Use the url below to sign in:\n"
                  f"  {CLAUDE_URL}\n\n  Paste code here if prompted > ")
        self.assertEqual(fleet.LOGIN_URLS["claude"].search(screen).group(0), CLAUDE_URL)
        self.assertEqual(fleet.LOGIN_URLS["codex"].search(f"open {CODEX_URL} and enter").group(0), CODEX_URL)
        self.assertIsNone(fleet.LOGIN_URLS["claude"].search("https://claude.ai.example.com/login"))

    def test_codexs_own_code_is_read_from_its_screen(self):
        self.assertEqual(fleet.LOGIN_SHOWN_CODE["codex"].search("your code is WXYZ-1234 ok").group(0), "WXYZ-1234")

    def test_only_a_code_is_ever_typed_into_the_window(self):
        """A terminal takes control characters as keys, so anything that is not the provider's code is refused before
        it reaches send-keys."""
        window = Window(before=["  Paste code here if prompted >"])
        with patch.object(fleet, "tmux", window), patch.object(fleet, "time", FleetClock()):
            fleet.type_login_code("fleet-login-solo", CODE, "claude", os.getpid())
        self.assertEqual(window.asked.count("send-keys"), 2)
        for bad in ("a b", "code\nEnter", "C-c", "x;id", "", "a" * 260, "..", "$(id)"):
            asked = []
            with patch.object(fleet, "tmux", lambda *a, **k: asked.append(a)), \
                    self.assertRaises(fleet.Refused, msg=bad):
                fleet.type_login_code("fleet-login-solo", bad, "claude", os.getpid())
            self.assertEqual(asked, [], bad)

    def test_the_helper_takes_a_sign_in_to_the_owner_without_hitting_an_error(self):
        """The whole helper half, driven once with stand-ins: it finds the runtime, starts the provider's flow and
        reports the link the provider printed. Nothing here mocks `runtime_login` itself, so a name that does not
        exist in that path — the first owner's very first step — fails this check instead of the fleet."""
        posts, screen = [], f"Use the url below to sign in:\n  {CLAUDE_URL}\n"
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.lifecycle = "solo", SIGNED_OUT
        helper.await_login_code = lambda *_: False          # the owner has not pasted the code yet

        def post(method, path, data=None, timeout=40):
            posts.append((method, path, data))
            return 200, {}

        with patch.object(fleet, "http", post), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
             patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "start_window", lambda *a, **k: None), \
             patch.object(fleet, "login_screen", lambda *a, **k: screen), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude"})

        self.assertEqual([data["state"] for _m, _p, data in posts], ["needs_owner"])
        self.assertEqual(posts[0][1], "/helper/login/solo/7")
        self.assertEqual(posts[0][2]["url"], CLAUDE_URL)

    def test_a_sign_in_that_worked_sends_the_machines_status_before_it_ends(self):
        """The status is what says that it worked, for the hub and the app: sent at once and before the end of the
        sign-in, and not at the next round of the five-minute report clock (the owner, 25 October 2026)."""
        order = []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf = "solo", {"role": "worker"}
        helper.lifecycle = type("Lifecycle", (), {"report": lambda _self, **_: order.append("status") or True,
                                                  "read_models": lambda _self, **_: None,
                                                  "report_soon": lambda _self: order.append("soon")})()
        helper.say = lambda *_: None
        helper.await_login_code = lambda *_: True           # the owner pasted the code
        looks = [False]                                     # no sign-in before the job starts, and then the runtime
        helper.signed_in = lambda _runtime: looks.pop(0) if looks else True     # says that it is signed in

        def post(method, path, data=None, timeout=40):
            order.append(data["state"])
            return 200, {}

        with patch.object(fleet, "http", post), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
             patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
             patch.object(fleet, "start_window", lambda *a, **k: None), \
             patch.object(fleet, "login_screen", lambda *a, **k: f"Use the url below to sign in:\n  {CLAUDE_URL}\n"), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude"})

        self.assertEqual(order, ["needs_owner", "status", "done", "soon"])     # the model options, after it

    def run_login(self, extra, signed_in, typed, done_wait=None, posts=None,
                  screen=f"Use the url below to sign in:\n  {CLAUDE_URL}\n", look=None, collector=None,
                  conf=None, own="/home/solo/.local/bin/claude", windows=None, status=None):
        """The helper's sign-in against stand-ins, recording the order of its status reports and its sign-in posts.
        posts: a list that gets the body of each sign-in post. look: what the hub says of the sign-in (login_look).
        conf: the agent's settings. own: the runtime's own program on this machine, or None. windows: a list that
        gets (the name, the command) of each window that the sign-in starts, and ("sign-out", the program) of its
        sign-out. status: a list of what the runtime's
        status command says at its next calls; after the last one, and without a list, it says nothing."""
        order, seq = [], list(signed_in)
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf = "solo", conf or {"role": "worker"}
        helper.lifecycle = type("Lifecycle", (), {"report": lambda _self, **_: order.append("status") or True,
                                                  "read_models": lambda _self, **_: None,
                                                  "report_soon": lambda _self: order.append("soon")})()
        if status is not None:
            helper.lifecycle.run = lambda argv, **_: (0, json.dumps(status.pop(0)), "") if status else (1, "", "")
        helper.say = lambda *_: None
        helper.await_login_code = lambda *_: typed
        helper.signed_in = lambda _runtime: seq.pop(0) if seq else False
        if look is not None:
            helper.login_look = look
        if collector is not None:
            helper.collector = collector

        def post(method, path, data=None, timeout=40):
            order.append(data["state"])
            if posts is not None:
                posts.append(data)
            return 200, {}

        patches = [patch.object(fleet, "http", post),
                   patch.object(fleet, "exe", lambda *a, **k: own),
                   patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0})()),
                   patch.object(fleet, "ensure_session", lambda *a, **k: None),
                   patch.object(fleet, "ready_runtime_config", lambda *a, **k: False),
                   patch.object(fleet, "runtime_sign_out", lambda _runtime, program:
                                windows is not None and windows.append(("sign-out", program)) or None),
                   patch.object(fleet, "start_window", lambda _session, name, command, **k:
                                windows is not None and windows.append((name, command))),
                   patch.object(fleet, "login_screen", lambda *a, **k: screen),
                   patch.object(fleet.time, "sleep", lambda *_: None)]
        if done_wait is not None:
            patches.append(patch.object(fleet, "LOGIN_DONE_WAIT", done_wait))
        for one in patches:
            one.start()
        try:
            helper.runtime_login(extra)
        finally:
            for one in patches:
                one.stop()
        return order

    def test_the_end_of_a_claude_sign_in_names_its_account(self):
        """On 28 December 2026 a sign-in of Claude ended "done" and its report named no account, so the hub kept an
        empty one, and nobody could say with which account the agent worked. The end names it now, from the runtime's
        own status command. An answer without a valid email is asked for again, and an account that stays unknown is
        said so. Codex's status command names no account, and its report is as before."""
        named = {"loggedIn": True, "email": "agent@example.com", "orgName": "Example Ventures SL"}
        for says, account in (([named], {"email": "agent@example.com", "verified": True}),
                              ([{"loggedIn": True, "email": ""}, named], {"email": "agent@example.com", "verified": True}),
                              ([{"loggedIn": True, "email": "not an email"}] * 9, {"email": None, "verified": False}),
                              ([], {"email": None, "verified": False})):
            with self.subTest(says=says[:2]):
                posts = []
                order = self.run_login({"login": 7, "runtime": "claude"}, [False, True], typed=True, posts=posts,
                                       status=list(says))
                self.assertEqual(order, ["needs_owner", "status", "done", "soon"])
                self.assertEqual(posts[-1]["account"], account)
                self.assertEqual("did not say with which account" in posts[-1]["detail"], not account["verified"])
        posts = []
        self.run_login({"login": 8, "runtime": "codex"}, [False, True], typed=True, posts=posts, status=[named],
                       own="/opt/homebrew/bin/codex", screen=f"open {CODEX_URL} and enter WXYZ-1234")
        self.assertEqual((posts[-1]["state"], "account" in posts[-1]), ("done", False))

    def test_only_a_sign_in_of_claude_that_was_made_ends_a_hold(self):
        """After a wrong approval of a renewal (test_signin_renew.py) the sessions of a Claude sign-in wait for the
        right account or for the owner's own choice: an ordinary sign-in or "Use another account" that ended done. A
        sign-in of Codex is no such choice, and neither is a press that found this machine signed in already."""
        ended = []

        class Collector:                            # the account read says that the stored sign-in works
            def __init__(self):
                self.polls = 0
            polls_started = lambda self: self.polls
            reads = lambda self, _runtime: (self.polls + 1, self.polls + 1)
            sign_in_ended = lambda self, _runtime: False

            def account_again(self):
                self.polls += 1

        with patch.object(fleet.Helper, "end_hold", lambda _helper: ended.append("claude")):
            self.run_login({"login": 7, "runtime": "claude"}, [False, True], typed=True)
            self.assertEqual(ended, ["claude"])
            self.run_login({"login": 8, "runtime": "claude", "replace": True}, [True, False, False, True], typed=True)
            self.assertEqual(ended, ["claude"] * 2)
            self.run_login({"login": 9, "runtime": "codex"}, [False, True], typed=True, own="/opt/homebrew/bin/codex",
                           screen=f"open {CODEX_URL} and enter WXYZ-1234")
            order = self.run_login({"login": 10, "runtime": "claude"}, [True] * 9, typed=True, collector=Collector())
            self.assertEqual(order, ["status", "done", "soon"])
            self.run_login({"login": 11, "runtime": "claude"}, [], typed=True, done_wait=0)     # never signed in
        self.assertEqual(ended, ["claude"] * 2)

    def test_a_sign_in_while_the_sessions_wait_is_never_signed_in_already(self):
        """After a wrong approval of a renewal the machine is signed in, with the wrong account, and the sessions wait
        (test_signin_renew.py). The owner's ordinary "Sign in" is the way out: that account is signed out, the owner
        signs in, and the end of it ends the hold. "Signed in already" would leave them waiting, and so would a look
        that takes the wrong account for the new one before the owner did anything. The hub takes `starting` only from a
        job that signs out by its own word (`replace`), so none is sent. When the right account is back at the press,
        the hold ends there, and nothing starts."""
        class Collector:
            polls_started = lambda self: 0
            account_again = lambda self: None
            sign_in_ended = lambda self, _runtime: False
            reads = lambda self, _runtime: (1, 1)

        home = tempfile.mkdtemp(prefix="fleet-hold-test-")
        self.addCleanup(shutil.rmtree, home, True)
        org = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
        right, wrong = {"email": "pat@example.com", "org": org}, {"email": "sam@example.com", "org": org}
        for there, looks, names in ((wrong, [True, False, False, True], ["sign-out", "login"]), (right, [True] * 3, [])):
            now = dict(there, signed_in=True, verified=True, ends=None)
            with self.subTest(there=there["email"]), patch.object(fleet, "HOME", home), \
                    patch.object(fleet, "claude_programs", lambda: ([], False)), \
                    patch.object(fleet, "claude_account_now", lambda now=now: dict(now)):
                fleet.hold_change(begin=True, login=7, expect=right, since=0)
                windows, posts = [], []
                self.run_login({"login": 12, "runtime": "claude"}, looks, typed=True, collector=Collector(),
                               windows=windows, posts=posts)
                self.assertEqual([name for name, _ in windows], names)
                self.assertEqual([body["state"] for body in posts if body["state"] != "signing_in"],
                                 ["needs_owner", "done"] if names else ["done"])
                self.assertIsNone(fleet.held_sign_in())

    def test_a_sign_in_that_its_helper_did_not_end_leaves_no_session_waiting(self):
        """The owner's sign-in in a hold signs the wrong account out, and from there each account that appears is the
        owner's choice. So a helper that dies after Claude Code saved it, and before the end of the job, costs no second
        sign-in: the next one ends the hold at its first look, and its reading says so. While nobody is signed in the
        sessions wait. A machine that does not say who is signed in can still have the wrong account: nothing starts,
        and nothing is chosen."""
        class Dies(BaseException):
            pass

        class Collector:
            def sign_in_ended(self, _runtime):
                now.update(third)
                raise Dies()

        home = tempfile.mkdtemp(prefix="fleet-hold-test-")
        self.addCleanup(shutil.rmtree, home, True)
        org = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
        right, wrong, third = ({"email": f"{name}@example.com", "org": org} for name in ("pat", "sam", "kim"))
        now, job, sent = {}, {"login": 12, "runtime": "claude"}, []
        watched = SimpleNamespace(agent="solo", say=lambda *_: None, lifecycle=SimpleNamespace(said_held=True),
                                  send_status=lambda: sent.append(fleet.held_sign_in()))
        once = Mock(wraps=time, sleep=Mock(side_effect=Dies))           # one look of the watch

        def begin():
            now.update(wrong, signed_in=True, verified=True, ends=None)
            fleet.release_hold()
            fleet.hold_change(begin=True, login=7, expect=right, since=0)

        with patch.object(fleet, "HOME", home), patch.object(fleet, "claude_programs", lambda: ([], False)), \
                patch.object(fleet, "claude_account_now", lambda: dict(now)):
            begin()
            with self.assertRaises(Dies):
                self.run_login(job, [True, False, False, True], typed=True, collector=Collector())
            self.assertIsNotNone(fleet.held_sign_in())
            with patch.object(fleet, "time", once), self.assertRaises(Dies):
                fleet.hold_watch(watched)                               # the next helper
            self.assertEqual(sent, [None])                              # one reading, and no hold stands
            begin()
            self.run_login(job, [True, False, False], typed=False)      # the hub ended it: canceled
            now.update(signed_in=False, email=None, org=None, verified=False)
            fleet.hold_look(watched)
            self.assertIs(fleet.held_sign_in()["chosen"], True)
            begin()
            windows, posts = [], []
            self.run_login(job, [None, None, True, True], typed=True, done_wait=0, windows=windows, posts=posts)
            self.assertEqual([name for name, _ in windows] + [body["state"] for body in posts], ["sign-out", "failed"])
            self.assertFalse(fleet.held_sign_in().get("chosen"))

    def test_a_sign_in_waits_for_an_account_read_that_came_after_it(self):
        """The machine's last account read said that the provider ended its sign-in. After the owner's new sign-in
        the status command says signed in, and that read is from before: the job is done only when a new read has
        said so, and each look asks for that read (usage.Collector.sign_in_ended), so it waits seconds and not the
        five minutes of the poll clock. A sign-in that the provider still refuses is never reported as made."""
        class Collector:
            def __init__(self, words):
                self.words, self.asked, self.again = list(words), [], 0

            def sign_in_ended(self, runtime):
                self.asked.append(runtime)
                return self.words.pop(0) if self.words else True

            def account_again(self):
                self.again += 1

            def polls_started(self):
                return self.again

            def reads(self, runtime):
                return self.again, self.again       # each poll that was asked for has started, and its read answered

        collector = Collector([True, True, False])
        order = self.run_login({"login": 7, "runtime": "claude"}, [False, True, True, True], typed=True,
                               collector=collector)
        self.assertEqual(order, ["needs_owner", "status", "done", "soon"])
        self.assertEqual((collector.asked, collector.again), (["claude"] * 3, 1))   # asked only once it is kept
        dead = Collector([])                        # each account read still says that the provider ended it
        order = self.run_login({"login": 8, "runtime": "claude"}, [True] * 50, typed=True, done_wait=0,
                               collector=dead)
        self.assertEqual(order, ["needs_owner", "status", "failed"])
        self.assertEqual(dead.again, 1)             # the one read that the job asks for before it starts

    def test_codex_of_an_agent_on_another_provider_signs_in_and_out_through_its_screen_runtime(self):
        """A Mac with Claude Code and the ChatGPT app has no `codex` of its own, and until 18 November 2026 the
        owner's sign-in of Codex there ended "codex is not installed on this machine." The sign-in and the sign-out
        run the program that the agent's screen tasks run, also beside an own `codex`; an agent whose own provider is
        Codex keeps its own program, and a machine with neither program says so."""
        screen = os.path.join(tempfile.mkdtemp(prefix="fleet-screen-"), "codex")
        self.addCleanup(shutil.rmtree, os.path.dirname(screen), True)
        open(screen, "w").close()
        mac = {"role": "worker", "runtime": "claude", "screen_command": screen}
        login, page = {"login": 7, "runtime": "codex"}, f"open {CODEX_URL} and enter WXYZ-1234"
        with patch.object(lifecycle, "SCREEN_COMMANDS", (screen,)):
            for conf, own, program in ((mac, None, screen), (mac, "/opt/homebrew/bin/codex", screen),
                                       (dict(mac, runtime="codex"), "/opt/homebrew/bin/codex", "/opt/homebrew/bin/codex")):
                with self.subTest(runtime=conf["runtime"], own=own):
                    windows, posts = [], []
                    order = self.run_login(login, [False], typed=False, done_wait=0, screen=page, conf=conf, own=own,
                                           windows=windows, posts=posts)
                    self.assertEqual((order[0], posts[0].get("url")), ("needs_owner", CODEX_URL))
                    self.assertEqual(windows, [("login", f"exec {program} login --device-auth")])
                    windows = []            # "Use another account": the sign-out is that program's too
                    self.run_login(dict(login, replace=True), [True, False, False], typed=False, done_wait=0,
                                   screen=page, conf=conf, own=own, windows=windows)
                    self.assertEqual(windows, [("sign-out", program),
                                               ("login", f"exec {program} login --device-auth")])
            # the screen runtime answers for Codex alone: a sign-in of Claude Code runs Claude Code's own program
            windows = []
            self.run_login({"login": 9, "runtime": "claude"}, [False], typed=False, done_wait=0,
                           conf=dict(mac, runtime="codex"), windows=windows)
            self.assertEqual(windows, [("login", "exec /home/solo/.local/bin/claude /login")])
            os.remove(screen)               # neither the app's copy nor a `codex` of its own
            posts = []
            order = self.run_login(login, [False], typed=False, done_wait=0, screen=page, conf=mac, own=None, posts=posts)
            self.assertEqual((order, posts[0]["detail"]), (["failed"], "codex is not installed on this machine."))

    def test_a_sign_in_of_another_provider_leaves_the_manager_s_session_open(self):
        """A manager whose own provider was signed out sits at that provider's sign-in screen, so the end of its
        sign-in closes the standing session and starts it again (restart_after_login). A sign-in of Codex for the
        screen tasks of a manager on Claude Code changes nothing for that session, and closing it ends a turn that
        runs."""
        closed, manager = [], {"role": "manager", "runtime": "claude"}
        with patch.object(fleet.Helper, "restart_after_login", lambda _helper: closed.append("manager")):
            order = self.run_login({"login": 7, "runtime": "claude"}, [False, True], typed=True, done_wait=0,
                                   conf=manager)
            self.assertEqual((order[-2], closed), ("done", ["manager"]))
            order = self.run_login({"login": 8, "runtime": "codex"}, [False, True], typed=True, done_wait=0,
                                   conf=manager, own="/opt/homebrew/bin/codex",
                                   screen=f"open {CODEX_URL} and enter WXYZ-1234")
            self.assertEqual((order[-2], closed), ("done", ["manager"]))

    def test_a_sign_in_that_this_machine_already_has_is_not_made_again(self):
        """The provider's sign-in removes the stored one at its start, and the agents of one OS user keep one. After
        a sign-in from one agent's row, the helper of a second agent still had the word "the provider ended it" of
        its older account read, so a press on that agent's row signed every agent of that user out again. Before it
        starts anything, the job asks for one account read and waits for an answer that started after it asked."""
        class Collector:
            """The collector, look by look. looks: (ended, answered), the newest polls whose read ended and whose
            read gave an answer, at each look after the job asked (the last one stays); None: no read can answer any
            more. The word is `word` until an answer of a poll after `started` came, then `fresh`."""
            def __init__(self, looks, fresh, started=0, word=True):
                self.looks, self.fresh, self.started, self.word = list(looks), fresh, started, word
                self.now, self.asked, self.seen = (0, 0), 0, 0

            def polls_started(self):
                return self.started

            def account_again(self):
                self.asked += 1

            def reads(self, runtime):
                if self.asked:
                    self.seen += 1
                    if self.looks:
                        self.now = self.looks.pop(0)
                return self.now

            def sign_in_ended(self, runtime):
                return self.fresh if self.now and self.now[1] > self.started else self.word

        def run(lid, collector, signed_in=(True,) * 9, **extra):
            windows = []
            order = self.run_login(dict({"login": lid, "runtime": "codex"}, **extra), signed_in, typed=False,
                                   done_wait=0, collector=collector, windows=windows, own="/opt/homebrew/bin/codex",
                                   screen=f"open {CODEX_URL} and enter WXYZ-1234")
            return order, [name for name, _ in windows]

        done, started = (["status", "done", "soon"], []), ["login"]
        again = Collector([(0, 0), (1, 1)], fresh=False)        # another agent's sign-in made the stored one good
        self.assertEqual(run(7, again), done)
        self.assertEqual(again.asked, 2)                        # the read that the job asked for, and the end's own
        # a poll runs when the job asks: its read answers first, with the older word, and is no answer to the job
        self.assertEqual(run(8, Collector([(1, 1), (1, 1), (2, 2)], fresh=False, started=1)), done)
        dead = Collector([(0, 0), (1, 1)], fresh=True)          # the answer says again that the provider ended it
        order, windows = run(9, dead)
        self.assertEqual((order[0], windows, dead.asked), ("needs_owner", started, 1))
        # The read that the job asked for ends with no answer, and three such reads end the word: nothing says that
        # the sign-in works, so the job goes on, and at once. Taken as "works", a dead sign-in ended "done", and the
        # hub then refused the next press.
        silent = Collector([(0, 0), (1, 0)], fresh=False, word=False)
        self.assertEqual((run(10, silent)[1], silent.seen), (started, 2))
        with patch.object(fleet, "LOGIN_READ_LOOKS", 5):        # no read ends at all: the looks are the limit
            stuck = Collector([(0, 0)], fresh=False, word=False)
            self.assertEqual((run(11, stuck)[1], stuck.seen), (started, 5))
        # the program of that read left the machine during the wait (the ChatGPT app replaced itself): no answer
        self.assertEqual(run(12, Collector([(0, 0), None], fresh=False, word=False))[0][0], "needs_owner")
        self.assertEqual(run(13, None)[1], started)             # and a helper with no collector yet knows nothing
        other = Collector([(0, 0), (1, 1)], fresh=False)        # "Use another account" asks nothing: that sign-in goes
        order, windows = run(14, other, signed_in=[True, False, False], replace=True, another=True)
        self.assertEqual((windows, other.asked), (["sign-out", "login"], 0))
        # also where the hub's reading said signed out, so that no sign-out comes first
        self.assertEqual((run(15, other, another=True)[1], other.asked), (started, 0))
        # a helper whose reads cannot say "the provider ended it" has the status command's word, as its reading has
        asked = []
        none = type("Collector", (), {"reads": lambda _self, _runtime: None,
                                      "sign_in_ended": lambda _self, _runtime: False,
                                      "account_again": lambda _self: asked.append("again")})()
        self.assertEqual(run(16, none, signed_in=[True] * 3), done)
        self.assertEqual(asked, ["again"])                      # the end's own (account_changed): nothing was waited for

    def test_the_helper_asks_what_the_machine_keeps_and_the_account_read_s_word_apart(self):
        """signed_in is the status command's own word, which a sign-out removes; sign_in_ended is the account read's
        word on it, and a helper with no collector yet has none."""
        asked = []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.lifecycle = type("Lifecycle", (), {
            "runtime": lambda _self, name, stored=False: asked.append((name, stored)) or {"signed_in": True}})()
        self.assertIs(fleet.Helper.signed_in(helper, "codex"), True)
        self.assertEqual(asked, [("codex", True)])
        self.assertIs(helper.sign_in_ended("codex"), False)
        helper.collector = type("Collector", (), {"sign_in_ended": lambda _self, runtime: runtime == "codex"})()
        self.assertEqual((helper.sign_in_ended("codex"), helper.sign_in_ended("claude")), (True, False))

    def test_another_account_reports_the_sign_out_before_its_sign_in_starts(self):
        """A reading taken during the sign-out, still signed in, must not arrive after `starting` and close the new
        sign-in: the reading that says signed out goes first."""
        order = self.run_login({"login": 7, "runtime": "claude", "replace": True}, [True, True, False], typed=False)
        self.assertEqual(order[:3], ["status", "starting", "needs_owner"])

    def test_every_end_that_is_not_done_reports_the_machine_then_says_so(self):
        order = self.run_login({"login": 7, "runtime": "claude"}, [], typed=None)           # no code came back
        self.assertEqual(order, ["needs_owner", "status", "failed"])
        order = self.run_login({"login": 7, "runtime": "claude"}, [], typed=False)          # the hub ended it
        self.assertEqual(order, ["needs_owner", "status"])
        order = self.run_login({"login": 7, "runtime": "claude"}, [], typed=True, done_wait=0)     # never signed in
        self.assertEqual(order, ["needs_owner", "status", "failed"])

    def test_only_an_end_that_waited_for_the_owner_says_it_timed_out(self):
        """`timed_out` goes with the ends that waited for the owner and got nothing: no code came back, or a provider
        that takes no code back (Codex) was not signed in on its own page. A code that went and did not sign the
        runtime in is a failure he hears of."""
        def ends(runtime, typed, screen=f"Use the url below to sign in:\n  {CLAUDE_URL}\n"):
            posts = []
            self.run_login({"login": 7, "runtime": runtime}, [], typed=typed, done_wait=0, posts=posts, screen=screen)
            return [(p["state"], p.get("timed_out")) for p in posts if p["state"] != "needs_owner"]
        self.assertEqual(ends("claude", None), [("failed", True)])            # no code came back in 14 minutes
        self.assertEqual(ends("claude", True), [("failed", False)])           # his code did not sign it in
        self.assertEqual(ends("codex", True, f"Open {CODEX_URL}\nEnter WXYZ-1234\n"), [("failed", True)])

    def test_a_codex_sign_in_ends_when_the_hub_stops_it(self):
        """A runtime that takes no code back (Codex) waits on the provider's page for the owner, and its helper looks
        at the hub at each round. Nothing read that look's answer, so a sign-in that the hub ended kept its window and
        its wait for up to 15 minutes. It ends at the hub's stop now, as the wait for a code does: the machine's status,
        and no report of its own."""
        looks = []

        def look(lid, link, until):
            looks.append(lid)
            if len(looks) > 2:                      # a look after the stop: it waited on
                raise RuntimeError("it looked again after the hub stopped the sign-in")
            return (200, {"stop": False, "state": "needs_owner"}) if len(looks) == 1 else \
                (200, {"stop": True, "why": "canceled"})
        order = self.run_login({"login": 7, "runtime": "codex"}, [], typed=True, look=look,
                               screen=f"Open {CODEX_URL}\nEnter WXYZ-1234\n")
        self.assertEqual((looks, order), ([7, 7], ["needs_owner", "status"]))

    def test_a_sign_in_starts_during_a_runtime_round_waits_out_a_fleet_update_and_runs_once(self):
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.outside, helper.outside_lock, helper.logins = 0, threading.Lock(), set()
        helper.lifecycle = type("Lifecycle", (), {"lock": threading.Lock(), "state": None})()
        self.assertTrue(helper.begin_signin(7))         # no session gate: a runtime-update round may hold it
        self.assertEqual(helper.outside, 1)             # and no Fleet update starts until it ends
        self.assertFalse(helper.begin_signin(7))        # the same sign-in handed out again: no second thread
        helper.lifecycle.state = "updating"
        with self.assertRaises(fleet.Updating):         # the event stays pending for the restarted helper
            helper.begin_signin(8)
        self.assertEqual(helper.outside, 1)

    def test_status_now_wakes_the_status_thread_and_is_acknowledged(self):
        calls = []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent = "solo"
        helper.lifecycle = type("Lifecycle", (), {"report_soon": lambda _self: calls.append("soon")})()
        with patch.object(fleet, "http", lambda method, path, data=None, timeout=40: calls.append(path) or (200, {})):
            helper.handle({"id": 5, "kind": "status_now", "extra": {}})
        self.assertEqual(calls, ["soon", "/helper/ack/solo"])

    def gone(self, pid):
        """Whether this process ended, asked for up to ten seconds: a killed one can stand a moment before it goes."""
        for _ in range(100):
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
            if not state or state.startswith("Z"):
                return True
            REAL_SLEEP(0.1)
        return False

    def stand_in(self, name, body):
        """A made-up provider's program in a folder of its own, a shell script that runs `body`: (its path, the folder)."""
        folder = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        program = os.path.join(folder, name)
        Path(program).write_text(f"#!/bin/sh\nhere={shlex.quote(folder)}\n{body}\n")
        os.chmod(program, 0o700)
        return program, folder

    def test_the_sign_out_commands_are_the_providers_own_too(self):
        """One half each, and both the provider's own command: nothing of Fleet touches the credential. Each runs in an
        empty folder with no input, and Claude Code's takes no settings but the fleet's, so no session's map steers it."""
        for runtime, words in (("claude", ["auth", "logout"]), ("codex", ["logout"])):
            with self.subTest(runtime=runtime):
                program, folder = self.stand_in(runtime, 'for w in "$@"; do printf "%s\\n" "$w"; done > "$here/words"\n'
                                                         'ls -A > "$here/around"\ncat > "$here/input"')
                self.assertIsNone(fleet.runtime_sign_out(runtime, program))
                said = Path(folder, "words").read_text().splitlines()
                self.assertEqual(said[-len(words):], words)
                if runtime == "claude":
                    self.assertEqual(said[:3], ["--setting-sources", "", "--settings"])
                    self.assertEqual(json.loads(said[3])["env"]["ANTHROPIC_API_KEY"], "")
                    self.assertEqual(len(said), 6)
                else:
                    self.assertEqual(said, words)
                self.assertEqual((Path(folder, "around").read_text(), Path(folder, "input").read_text()), ("", ""))
        for unknown in ("grok", "gemini", "", "llama"):
            with self.assertRaises(fleet.Refused, msg=unknown):
                fleet.runtime_sign_out(unknown, "/bin/true")

    def helper_of(self, program, said=None):
        """A helper whose readings are the real ones of this made-up program: its own status command, run as it is.
        said: a list that gets each line of its log."""
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf = "solo", {"role": "worker", "runtime": "claude"}
        life = helper.lifecycle = lifecycle.Lifecycle("/kit", None, helper.conf, post=None, busy=lambda: False)
        life.which, life.report = (lambda _name: program), lambda **_: True
        helper.say = (said if said is not None else []).append
        helper.await_login_code = lambda *_: False
        return helper

    def switch_account(self, program, said=None):
        """`Use another account` of Claude Code with this made-up program, a real sign-out and real readings: the
        bodies of its posts."""
        posts, helper = [], self.helper_of(program, said)
        with patch.object(fleet, "http", lambda m, p, d=None, timeout=40: posts.append(d) or (200, {})), \
             patch.object(fleet, "exe", lambda *a, **k: program), \
             patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
             patch.object(fleet, "start_window", lambda *a, **k: None), \
             patch.object(fleet, "login_screen", lambda *a, **k: f"sign in:\n  {CLAUDE_URL}\n"), \
             patch.object(fleet.time, "monotonic", lambda c=iter(range(0, 1_000_000, 20)): next(c)), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude", "replace": True})
        return posts

    # what a made-up Claude Code answers: `account` in its folder is its sign-in
    STATUS = ('if [ -e "$here/account" ]; then echo \'{"loggedIn": true}\'; '
              'else echo \'{"loggedIn": false}\'; exit 1; fi')

    def step(self, command="claude auth logout", terminal=None):
        """The one step that the owner can do, with the user whose sign-in it is."""
        terminal = terminal or ("Terminal" if sys.platform == "darwin" else "a terminal")
        return (f"Open {terminal} on this machine as the user {pwd.getpwuid(os.getuid()).pw_name}, run {command}, then "
                "start the sign-in again.")

    def made_up_claude(self, logout, status=STATUS):
        """A made-up Claude Code that is signed in: `logout` and `status` are what its two commands do, and nothing
        else of it ends well. (its path, the file that is its sign-in)"""
        program, folder = self.stand_in("claude", f'case " $* " in *" auth logout "*) {logout};; '
                                                  f'*" auth status "*) {status};; *) exit 9;; esac')
        account = Path(folder, "account")
        account.write_text("made up")
        return program, account

    def test_a_question_of_the_whole_program_does_not_stop_a_switch(self):
        """On 30 December 2026 a switch stood two minutes in its sign-out and failed, with no word why. One way there,
        seen with Claude Code 2.1.352: `claude /logout` starts the whole program, and at a folder that it does not
        trust, or at its first run, it asks first. So no window of this stand-in ever signs anything out. The provider's
        own `auth logout` asks nothing, and the switch goes on. It does so too when the command ends with an error and
        the account is gone all the same: the status command decides."""
        for logout in ('rm "$here/account"', 'rm "$here/account"; exit 1'):
            with self.subTest(logout=logout):
                program, account = self.made_up_claude(logout)
                self.assertEqual([p["state"] for p in self.switch_account(program)], ["starting", "needs_owner"])
                self.assertFalse(account.exists())

    def test_a_switch_goes_on_only_at_a_clear_word_that_the_old_account_is_gone(self):
        """A status command that says nothing, or nothing of the sign-in, can hide the old account: the hub hears no
        `starting`, and the owner reads that the machine does not know."""
        for status in ("echo '{}'", "exit 1", "echo '[]'", """echo '{"loggedIn": null}'""", """echo '{"loggedIn": "no"}'"""):
            for logout, why in (("exit 0", ""), ("exit 4", "Its sign-out ended with an error (error 4). ")):
                with self.subTest(status=status, logout=logout):
                    posts = self.switch_account(self.made_up_claude(logout, status)[0])
                    self.assertEqual([(p["state"], p["detail"]) for p in posts], [("failed", (
                        "Claude Code did not say whether it signed out on this machine, so the new sign-in did not "
                        f"start. {why}{self.step()}"))])
        # Codex's status has words and no fields: only its "Not logged in" is that word, and an error's words are not
        for said, reading in (("Not logged in", False), ("Logged in using ChatGPT", True),
                              ("Error loading config.toml: expected a value", None), ("", None)):
            with self.subTest(said=said):
                helper = self.helper_of(self.stand_in("codex", f"echo {shlex.quote(said)} >&2; exit 1")[0])
                self.assertIs(helper.signed_in_reading("codex"), reading)

    def test_a_sign_out_that_fails_says_why_and_the_one_step(self):
        """The owner reads at once why the sign-out did not take, and what to do. No word of the provider's program
        leaves the machine or stands in the log, and no program of the sign-out stays behind."""
        secrets = ["123456", "/tmp/demo", "sam@example.com", FAKE_TOKEN, CLAUDE_URL, "Enter code"]
        words = f"Enter code 123456\nFile '/tmp/demo' {secrets[2]} key={FAKE_TOKEN} {FAKE_TOKEN}\n{CLAUDE_URL}\n"
        for body, why in (
                (f"printf %s {shlex.quote(words)}; exit 3", "Its sign-out ended with an error (error 3)."),
                (f"printf %s {shlex.quote(words + 'Credentials may remain in /tmp/demo.')} >&2; exit 1",
                 "It could not remove the account that it keeps (error 1)."),
                (f"printf %s {shlex.quote(words + 'EACCES: permission denied, open /tmp/demo')} >&2; exit 1",
                 "It was not allowed to change its own files (error 1)."),
                (f"printf %s {shlex.quote(words + 'security: User interaction is not allowed.')} >&2; exit 1",
                 "The Keychain of this Mac did not let it remove the account (error 1)."),
                ("exit 0", "Its sign-out reported no error, but it still says that it is signed in."),
                ('sleep 600 & echo $! > "$here/child"; wait', "Its sign-out was still running after 1 seconds.")):
            for system, terminal in (("darwin", "Terminal"), ("linux", "a terminal")):
                with self.subTest(why=why, system=system):
                    program, account = self.made_up_claude(body)
                    said, wait = [], 1 if "sleep" in body else fleet.LOGOUT_WAIT
                    with patch.object(fleet, "LOGOUT_WAIT", wait), patch.object(fleet.sys, "platform", system):
                        posts = self.switch_account(program, said)
                    self.assertEqual([p["state"] for p in posts], ["failed"])
                    detail = posts[0]["detail"]
                    self.assertEqual(detail, "Claude Code did not sign out on this machine, so its account was not "
                                             f"changed. {why} {self.step(terminal=terminal)}")
                    self.assertLessEqual(len(detail), 500)          # hub.login_input
                    self.assertEqual(said[-1], f"sign-in L-7: {detail}")
                    for secret in secrets:
                        self.assertNotIn(secret, json.dumps(posts) + "\n".join(said))
                    child = account.with_name("child")
                    if child.exists():
                        self.assertTrue(self.gone(int(child.read_text())))
        self.assertIn("could not start", fleet.runtime_sign_out("claude", "/nonexistent/claude"))
        program, account = self.made_up_claude('rm "$here/account"')        # an `env` map that nobody can read whole
        os.symlink("/nonexistent", account.with_name(".claude.json"))
        with patch.dict(os.environ, {"HOME": str(account.parent), "CLAUDE_CONFIG_DIR": ""}):
            detail = self.switch_account(program)[0]["detail"]
        self.assertIn("could not read Claude Code's settings file .claude.json, so no sign-out started. Open", detail)
        self.assertNotIn(str(account.parent), detail)
        self.assertTrue(account.exists())

    def test_a_program_that_a_sign_out_leaves_behind_does_not_hold_it(self):
        """One that made a session of its own outlives the sign-out's end and keeps its output open. The sign-out ended,
        so it is not waited for."""
        leave = ("import os, subprocess, sys; "
                 "p = subprocess.Popen(['sleep', '600'], start_new_session=True); "
                 "open(sys.argv[1], 'w').write(str(p.pid))")
        program, folder = self.stand_in("codex", f'{shlex.join([sys.executable, "-c", leave])} "$here/child"')
        begun = time.perf_counter()
        said = fleet.runtime_sign_out("codex", program)
        took, child = time.perf_counter() - begun, int(Path(folder, "child").read_text())
        self.addCleanup(self.gone, child)
        self.addCleanup(os.kill, child, 9)
        self.assertIsNone(said)
        self.assertLess(took, fleet.LOGOUT_WAIT / 2)

    def test_the_sign_out_and_the_status_ask_the_same_folders(self):
        """A sign-out in another folder than the status command's would remove another sign-in, and on a Mac another
        item of the Keychain. Both get the helper's own HOME and the provider's own folder, when one is set."""
        for runtime, name, status in (("claude", "CLAUDE_CONFIG_DIR", "auth status"), ("codex", "CODEX_HOME", "login status")):
            for own in ("/made/up/folder", ""):
                with self.subTest(runtime=runtime, own=own):
                    program, folder = self.stand_in(runtime, f'echo "$HOME|${name}|$*" >> "$here/asked"')
                    helper = self.helper_of(program)
                    with patch.dict(os.environ, {"HOME": folder, name: own}):
                        self.assertIsNone(fleet.runtime_sign_out(runtime, program))
                        helper.signed_in_reading(runtime)
                    asked = [line.split("|", 2) for line in Path(folder, "asked").read_text().splitlines()]
                    self.assertEqual({(home, given) for home, given, _ in asked}, {(folder, own)})
                    self.assertTrue(asked[0][2].endswith("logout"))
                    self.assertIn(status, [words for _, _, words in asked[1:]])

    def test_another_account_signs_out_and_then_in_from_one_job(self):
        """The machine's half of a replace: the runtime's own sign-out first, the hub told when it took, then the
        ordinary sign-in in its window. Nothing mocks `runtime_login`, so the whole path runs."""
        posts, windows, screen = [], [], f"Use the url below to sign in:\n  {CLAUDE_URL}\n"
        signed_in = [True, True, False]          # it says signed in until its own sign-out has run
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.lifecycle = "solo", object()
        helper.signed_in = lambda _runtime: signed_in.pop(0) if signed_in else False
        helper.await_login_code = lambda *_: False

        def post(method, path, data=None, timeout=40):
            posts.append(data)
            return 200, {}

        with patch.object(fleet, "http", post), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
             patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "runtime_sign_out", lambda *a: windows.append(("sign-out", *a))), \
             patch.object(fleet, "start_window", lambda *a, w=windows, **k: w.append(a)), \
             patch.object(fleet, "login_screen", lambda *a, **k: screen), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude", "replace": True})

        self.assertEqual([d["state"] for d in posts], ["starting", "needs_owner"])
        self.assertIn("signed out", posts[0]["detail"])
        self.assertEqual(windows[0], ("sign-out", "claude", "/home/solo/.local/bin/claude"))
        self.assertEqual([w[1] for w in windows[1:]], ["login"], "the sign-out first, then the sign-in")
        self.assertEqual(posts[1]["url"], CLAUDE_URL)

    # ---- the runtime's own first run, which a sign-out puts back
    #
    # Signing Claude Code out does not leave it signed out and ready: it resets it to a fresh install. Driven live
    # on the owner's own manager, 20 October 2026, the sign-in that followed opened behind a theme picker and a
    # "Select login method", saw no link for ninety seconds and gave up — with his manager signed out.

    def test_the_first_run_answers_are_written_after_the_sign_out_and_not_before_it(self):
        """The order is the whole fix: answers written before the sign-out go with the account."""
        order, signed_in = [], [True, True, False]
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.lifecycle = "solo", object()
        helper.say = lambda *_: None
        helper.signed_in = lambda _r: signed_in.pop(0) if signed_in else False
        helper.await_login_code = lambda *_: False

        with patch.object(fleet, "http", lambda *a, **k: (200, {})), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
             patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "ready_runtime_config", lambda *a, **k: order.append("first-run") or True), \
             patch.object(fleet, "runtime_sign_out", lambda *a: order.append("sign-out")), \
             patch.object(fleet, "start_window", lambda _s, name, *a, **k: order.append(name)), \
             patch.object(fleet, "login_screen", lambda *a, **k: f"sign in:\n  {CLAUDE_URL}\n"), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude", "replace": True})

        self.assertEqual(order, ["sign-out", "first-run", "login"])

    def test_a_first_run_question_standing_in_front_of_the_link_is_answered(self):
        """Its own questions, not the provider's. Fleet takes the option the runtime itself has selected, which is
        what a person pressing through its first run would get, and only while one is really waiting."""
        theme = ("Let's get started.\n\nChoose the text style that looks best with your terminal:\n"
                 "\u276f 1. Dark mode\n  2. Light mode\n")
        method = "Select login method:\n\u276f 1. Claude account with subscription\n  2. Anthropic Console account\n"
        screens = [theme, theme, method, f"Use the url below to sign in:\n  {CLAUDE_URL}\n"]
        posts, keys = [], []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.lifecycle = "solo", SIGNED_OUT
        helper.say = lambda *_: None
        helper.await_login_code = lambda *_: False

        def tmux(*args, **_):
            keys.append(args)
            return type("R", (), {"returncode": 0})()

        with patch.object(fleet, "http", lambda m, p, d=None, timeout=40: posts.append(d) or (200, {})), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
             patch.object(fleet, "tmux", tmux), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
             patch.object(fleet, "start_window", lambda *a, **k: None), \
             patch.object(fleet, "login_screen", lambda *a, **k: screens.pop(0) if screens else ""), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude"})

        enters = [a for a in keys if a[:1] == ("send-keys",) and a[-1] == "Enter"]
        self.assertEqual(len(enters), 2, "one for each question, and one for the screen that repeated")
        self.assertEqual([d["state"] for d in posts], ["needs_owner"])
        self.assertEqual(posts[0]["url"], CLAUDE_URL)

    def test_a_screen_that_never_moves_stops_instead_of_being_pressed_for_ninety_seconds(self):
        """A key that changes nothing is not sent again, and the failure says which screen it is stuck on."""
        stuck = "Select login method:\n\u276f 1. Claude account with subscription\n"
        posts, keys, clock = [], [], iter(range(0, 10_000, 30))
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.lifecycle = "solo", SIGNED_OUT
        helper.say = lambda *_: None

        with patch.object(fleet, "http", lambda m, p, d=None, timeout=40: posts.append(d) or (200, {})), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
             patch.object(fleet, "tmux", lambda *a, **k: keys.append(a) or type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
             patch.object(fleet, "start_window", lambda *a, **k: None), \
             patch.object(fleet, "login_screen", lambda *a, **k: stuck), \
             patch.object(fleet.time, "monotonic", lambda c=clock: next(c)), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude"})

        self.assertEqual(len([a for a in keys if a[-1] == "Enter"]), 1, "pressed once, then left alone")
        self.assertEqual([d["state"] for d in posts], ["failed"])
        self.assertIn("Select login method:", posts[0]["detail"])
        self.assertIn("answered 1", posts[0]["detail"])

    def test_a_link_the_runtime_drew_across_lines_is_taken_whole(self):
        """**The owner opened a link that stopped after eighty characters** and the provider answered "Missing
        redirect_uri parameter" (21 October 2026). Claude Code prints its link at the full width of its window and
        breaks it itself, so no line of the capture holds the whole of it and tmux joins nothing: the line that
        runs to the edge is continued by the line under it."""
        link = ("https://claude.com/cai/oauth/authorize?code=true&client_id=" + "a" * 28 +
                "&response_type=code&redirect_uri=https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback"
                "&scope=user%3Aprofile+user%3Ainference&code_challenge=" + "b" * 43 +
                "&code_challenge_method=S256&state=" + "c" * 20)
        drawn = [link[at:at + 80] for at in range(0, len(link), 80)]
        screen = "\n".join(["", "  Browser didn't open? Use the url below to sign in (c to copy)", ""] +
                           drawn + ["", "  Paste code here if prompted:"])
        self.assertGreater(len(drawn), 3)
        self.assertEqual(fleet.whole_link(screen, fleet.LOGIN_URLS["claude"]), link)
        self.assertEqual(len(fleet.LOGIN_URLS["claude"].search(screen).group(0)), 80, "one line holds this much")
        # A window too narrow for any line to reach an edge glues nothing to a link that simply ends.
        self.assertEqual(fleet.whole_link("sign in:\n  https://claude.ai/oauth/x\nEsc\n", fleet.LOGIN_URLS["claude"]),
                         "https://claude.ai/oauth/x")
        self.assertIsNone(fleet.whole_link("Select login method:\n  1. Claude account\n", fleet.LOGIN_URLS["claude"]))

    def test_the_sign_in_window_is_read_as_lines_and_not_as_one(self):
        """**Every sign-in failed on this.** The screen is read for a question and for the cursor standing on one,
        and both are lines; the helper stripped the newlines out with the other control characters, so the window
        came back as one line, no question was ever answered and the link never came. The owner saw the ninety
        seconds and the banner, which was the start of that one line."""
        pane = ("\x1b[2J ▐▛███▛█   Claude Code v2.1.285\r\n"
                "  Select login method:\n"
                "  ❯ 1. Claude account with subscription · Pro, Max, Team, or Enterprise\n"
                "    2. Anthropic Console account · API usage billing\n")
        with patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0, "stdout": pane})()):
            screen = fleet.login_screen("fleet-login-solo")
        self.assertEqual(len(screen.splitlines()), 4, "the window keeps its lines")
        self.assertRegex(screen, fleet.LOGIN_SETUP_CURSOR["claude"], "the cursor stands at the start of a line")
        self.assertEqual(fleet.login_prompt_line(screen), "Select login method:")
        self.assertNotIn("\x1b", screen)                    # and every other control character is still gone
        self.assertNotIn("\r", screen)

    def test_the_words_of_a_stuck_screen_carry_no_link_and_no_code(self):
        """The failure says which screen, and the screen itself never leaves the machine."""
        said = fleet.login_prompt_line(f"Paste code here if prompted:\n  {CLAUDE_URL}\n  {CODE}\n")
        self.assertEqual(said, "Paste code here if prompted:")
        for secret in (CLAUDE_URL, CODEX_URL, CODE, "WXYZ-1234"):
            self.assertNotIn(secret, said)
        self.assertNotIn("claude.ai", fleet.login_prompt_line(f"Open {CLAUDE_URL} now"))
        self.assertEqual(fleet.login_prompt_line(""), "")

    def test_the_link_is_taken_on_every_host_that_provider_signs_in_on(self):
        """Its own `/login` printed `claude.com` on 20 October 2026, and the pattern did not know that host. A console
        account signs in on platform.claude.com, and no build from 2.1.308 to 2.1.332 names console.anthropic.com
        (T-13005 PROBES.md), so that host is no longer read."""
        for host in ("claude.ai", "claude.com", "platform.claude.com"):
            link = f"https://{host}/cai/oauth/authorize?code=1&state=abc"
            self.assertEqual(fleet.LOGIN_URLS["claude"].search(f"  {link}\n").group(0), link, host)
            self.assertTrue(fleet.sign_in_link_ok("claude", link), host)
        self.assertIsNone(fleet.LOGIN_URLS["claude"].search("https://claude.ai.example.com/login"))
        self.assertIsNone(fleet.LOGIN_URLS["claude"].search("https://console.anthropic.com/oauth/authorize?code=1"))

    def test_a_runtime_that_asks_nothing_is_never_pressed(self):
        """Codex prints its link and its code straight away. Nothing may send a key into that window."""
        self.assertNotIn("codex", fleet.LOGIN_SETUP_CURSOR)
        keys, posts = [], []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.lifecycle = "solo", SIGNED_OUT
        helper.say = lambda *_: None
        helper.await_login_code = lambda *_: False
        helper.login_look = lambda *_: (200, {"stop": True, "why": "the test ends it"})     # the hub's word at a look
        screens = ["Starting…\n\u276f 1. Something\n", f"open {CODEX_URL} and enter WXYZ-1234"]

        with patch.object(fleet, "http", lambda m, p, d=None, timeout=40: posts.append(d) or (200, {})), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/codex"), \
             patch.object(fleet, "tmux", lambda *a, **k: keys.append(a) or type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
             patch.object(fleet, "start_window", lambda *a, **k: None), \
             patch.object(fleet, "login_screen", lambda *a, **k: screens.pop(0) if screens else ""), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "codex"})

        self.assertEqual([a for a in keys if a[-1] == "Enter"], [])
        self.assertEqual(posts[0]["shows_code"], "WXYZ-1234")

    def test_a_finished_sign_in_has_this_machine_read_its_account_again(self):
        """**The owner reads the account off the card, and the card is a reading.** A machine card names the
        account of that machine's own last usage reading, which its collector takes every five minutes — so a
        sign-in that worked sat there under the address of the account he had just left, with nothing on the card
        to say which of the two it was showing (the owner, 23 October 2026, on his manager). The sign-in is what
        knows the account changed, so it is what brings that reading forward."""
        posts, again = [], []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf = "solo", {"role": "worker"}
        helper.lifecycle = type("Lifecycle", (), {"report": lambda _self, **_: True, "read_models": lambda _self, **_: None,
                                                  "report_soon": lambda _self: None})()
        helper.say = lambda *_: None
        looks = [False]                                     # no sign-in before the job starts
        helper.signed_in = lambda _runtime: looks.pop(0) if looks else True
        helper.await_login_code = lambda *_: True           # the owner pasted the code
        helper.collector = type("Stand", (), {"account_again": lambda _self: again.append(True),
                                              "sign_in_ended": lambda _self, _runtime: False})()

        with patch.object(fleet, "http", lambda m, p, d=None, timeout=40: posts.append(d) or (200, {})), \
             patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/claude"), \
             patch.object(fleet, "tmux", lambda *a, **k: type("R", (), {"returncode": 0})()), \
             patch.object(fleet, "ensure_session", lambda *a, **k: None), \
             patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
             patch.object(fleet, "start_window", lambda *a, **k: None), \
             patch.object(fleet, "login_screen", lambda *a, **k: f"sign in:\n  {CLAUDE_URL}\n"), \
             patch.object(fleet.time, "sleep", lambda *_: None):
            helper.runtime_login({"login": 7, "runtime": "claude"})

        self.assertEqual([d["state"] for d in posts], ["needs_owner", "done"])
        self.assertEqual(len(again), 1, "the account is read again at the collector's next scan")

    def test_a_sign_out_that_does_not_take_stops_before_the_sign_in(self):
        """The runtime still says it is signed in, so the old account is still there and no second sign-in can
        start. It says so and ends, rather than opening a window that cannot work."""
        posts, windows = [], []
        order = self.run_login({"login": 7, "runtime": "codex", "replace": True}, [True] * 9, typed=True, posts=posts,
                               windows=windows, own="/home/solo/.local/bin/codex")
        self.assertEqual((order, windows), (["failed"], [("sign-out", "/home/solo/.local/bin/codex")]),
                         "no sign-in window was ever opened")
        self.assertIn("Codex did not sign out on this machine", posts[0]["detail"])
        self.assertIn("run codex logout", posts[0]["detail"])
        # a Mac with the ChatGPT app and no `codex` of its own: the step names the program that Terminal can start
        with patch.object(fleet, "screen_codex", lambda *_: lifecycle.CHATGPT_CODEX):
            self.run_login({"login": 8, "runtime": "codex", "replace": True}, [True] * 9, typed=True, posts=posts)
        self.assertIn(self.step(f"{lifecycle.CHATGPT_CODEX} logout"), posts[1]["detail"])

    def test_claudes_own_code_carries_its_state_and_is_still_typed(self):
        """What Claude gives the owner is `<code>#<state>`, about 94 characters. The guard used to allow 41 and no
        `#`, so the one code the owner pasted was refused as "not a sign-in code" (18 October 2026)."""
        real = "VxtFT9Oo890dA8gBxf4CHfcyon3vHUOiMrTMEFWEbqWUhbgT#vq7vbuuIdwu-85gAv8YPcnITodu8Lr734NARYouexJg"
        typed, window = [], Window(before=["  Paste code here if prompted >"])
        with patch.object(fleet, "tmux", lambda *a, **k: typed.append(a) or window(*a)), \
                patch.object(fleet, "time", FleetClock()):
            fleet.type_login_code("fleet-login-solo", real, "claude", os.getpid())
        self.assertIn(("send-keys", "-t", "=fleet-login-solo:=login", "-l", "--", real), typed)

    def test_the_runtimes_own_first_screen_is_answered_before_anybody_waits_at_it(self):
        """Claude Code runs a wizard the first time — a theme, a sign-in method, and the folder it is started in —
        in front of the session and of the sign-in. The manager of a new fleet sat at it for eight hours while the
        app showed the agent online (18 October 2026), and a customer's closed conversation sat at the folder question
        of its own empty folder (28 October 2026)."""
        with tempfile.TemporaryDirectory() as made:
            home = os.path.realpath(made)        # the runtime keeps a folder by its real path
            chats = os.path.join(home, "fleet-chats")       # Claude Code 2.1.308 asks nothing in a subfolder of it
            self.assertTrue(fleet.ready_runtime_config(home, kit=home))
            kept = json.loads(Path(home, ".claude.json").read_text())
            self.assertTrue(kept["hasCompletedOnboarding"])          # the key the wizard really reads
            self.assertTrue(kept["hasCompletedClaudeInChromeOnboarding"])   # the notice of a first `--chrome` session
            self.assertTrue(kept["projects"][home]["hasTrustDialogAccepted"])   # and the folder it is started in
            self.assertTrue(kept["projects"][chats]["hasTrustDialogAccepted"])  # and the one of its conversations
            self.assertGreaterEqual(kept["fullscreenUpsellSeenCount"], 3)       # and the offer that blocks the window
            self.assertTrue(kept["theme"])
            self.assertFalse(fleet.ready_runtime_config(home, kit=home))     # written once, and never again

            answered = {"userID": "abc", "hasCompletedOnboarding": True, "theme": "light",
                        "hasCompletedClaudeInChromeOnboarding": True,
                        "projects": {home: {"hasTrustDialogAccepted": True, "history": ["x"]},
                                     chats: {"hasTrustDialogAccepted": True}}}
            Path(home, ".claude.json").write_text(json.dumps(answered))
            self.assertFalse(fleet.ready_runtime_config(home, kit=home))
            self.assertEqual(json.loads(Path(home, ".claude.json").read_text()), answered)   # its own keys stay

            before = dict(answered, projects={home: answered["projects"][home]})    # a machine answered before 28 Oct
            Path(home, ".claude.json").write_text(json.dumps(before))
            self.assertTrue(fleet.ready_runtime_config(home, kit=home))
            after = json.loads(Path(home, ".claude.json").read_text())
            self.assertEqual(after, dict(answered, fullscreenUpsellSeenCount=3))   # only the conversations' folder

            Path(home, ".claude.json").write_text(json.dumps({"userID": "abc", "theme": "light"}))
            self.assertTrue(fleet.ready_runtime_config(home, kit=home))      # a theme alone is not the answer
            after = json.loads(Path(home, ".claude.json").read_text())
            self.assertEqual((after["userID"], after["theme"], after["hasCompletedOnboarding"]), ("abc", "light", True))
            self.assertTrue(after["projects"][home]["hasTrustDialogAccepted"])

    def test_codex_s_own_folder_question_is_answered_once_and_never_over_the_owner_s_answer(self):
        """Codex 0.158 asked "Trust this folder?" in a Codex agent's checkout, with its parent trusted, and the owner
        chat and the conversation waited at it (live check, 28 October 2026)."""
        import tomllib
        with tempfile.TemporaryDirectory() as made:
            made = os.path.realpath(made)
            home, kit = os.path.join(made, "codex"), os.path.join(made, "fleet-ivy")
            config = Path(home, "config.toml")
            self.assertFalse(fleet.ready_codex_trust("claude", home, kit=kit))     # another runtime's helper:
            self.assertFalse(os.path.exists(home))                                  # nothing in Codex's files
            self.assertTrue(fleet.ready_codex_trust("codex", home, kit=kit))       # no file yet: Codex's own form
            self.assertEqual(tomllib.loads(config.read_text())["projects"][kit], {"trust_level": "trusted"})
            self.assertFalse(fleet.ready_codex_trust("codex", home, kit=kit))      # written once, and never again

            owners = f'model = "gpt-5.6-sol"\n\n[projects."{made}"]\ntrust_level = "trusted"'     # no final line end
            config.write_text(owners)
            self.assertTrue(fleet.ready_codex_trust("codex", home, kit=kit))
            kept = config.read_text()
            self.assertTrue(kept.startswith(owners + "\n"))                 # his own lines stay as they were
            self.assertEqual(tomllib.loads(kept)["projects"],
                             {made: {"trust_level": "trusted"}, kit: {"trust_level": "trusted"}})

            for his in (f'[projects."{kit}"]\ntrust_level = "untrusted"\n'.encode(),     # his answer, whatever it says
                        b'model = "unclosed\n',                                         # a file Codex cannot read
                        b'# caf\xe9\nmodel = "gpt-6"\n',          # nor one that is not UTF-8: the helper starts
                        b'projects = { "/srv/a" = { trust_level = "trusted" } }\n'):     # the block would break it
                with self.subTest(his):
                    config.write_bytes(his)
                    self.assertFalse(fleet.ready_codex_trust("codex", home, kit=kit))
                    self.assertEqual(config.read_bytes(), his)

            robot = os.path.join(made, "fleet-\U0001f916")             # beyond the BMP: no surrogate escapes in TOML
            config.write_text('model = "gpt-6"\n')
            self.assertTrue(fleet.ready_codex_trust("codex", home, kit=robot))
            self.assertEqual(tomllib.loads(config.read_text(encoding="utf-8"))["projects"][robot],
                             {"trust_level": "trusted"})

            odd = os.path.join(made, "fleet-caf\udce9")     # a byte that is not UTF-8: no block, and no crash
            config.write_text('model = "gpt-6"\n')
            self.assertFalse(fleet.ready_codex_trust("codex", home, kit=odd))
            self.assertEqual(config.read_text(), 'model = "gpt-6"\n')

            with patch.dict(sys.modules, {"tomllib": None}):        # a Python before 3.11 reads no TOML
                old = f'[projects."{kit}-old"]\ntrust_level = "trusted"\n'    # another folder's: not this one's
                config.write_text(old)
                self.assertTrue(fleet.ready_codex_trust("codex", home, kit=kit))
                self.assertFalse(fleet.ready_codex_trust("codex", home, kit=kit))      # its own key now: his
                for his in ('projects = { "/srv/a" = { trust_level = "trusted" } }\n',      # no block would parse
                            f"[projects.'{kit}']\ntrust_level = \"untrusted\"\n"):         # his, in single quotes
                    config.write_text(his)
                    self.assertFalse(fleet.ready_codex_trust("codex", home, kit=kit))
                    self.assertEqual(config.read_text(), his)
                config.write_text(old)
                self.assertTrue(fleet.ready_codex_trust("codex", home, kit=kit))
            self.assertEqual(tomllib.loads(config.read_text())["projects"],
                             {f"{kit}-old": {"trust_level": "trusted"}, kit: {"trust_level": "trusted"}})

    def test_the_sign_in_runs_in_a_session_of_its_own(self):
        """Not in the agent's own tmux session: nothing there is disturbed, and the window dies with the sign-in."""
        self.assertEqual(fleet.LOGIN_SESSION % "solo", "fleet-login-solo")
        self.assertNotEqual(fleet.LOGIN_SESSION % "solo", "fleet-solo")

    def against_a_hub(self, answer, runtime="claude", screen=f"Use the url below to sign in:\n  {CLAUDE_URL}\n",
                      signed_in=None, clock=None):
        """The helper's sign-in against a hub whose answer to each call is `answer(method, body)`: a (status, body)
        pair, or an exception that the call raises. signed_in: what the runtime says at each look, else signed in
        once a code was typed. clock: a one-item list that time.monotonic reads and time.sleep moves on, else
        time.sleep only records. Returns (steps, said, typed): the calls, windows, sleeps and typing in order, what
        the helper said, and the codes it typed."""
        steps, said, typed = [], [], []
        looks = [False] + list(signed_in) if signed_in is not None else None    # no sign-in before the job starts
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf, helper.say = "solo", {"role": "worker"}, said.append
        helper.lifecycle = type("Lifecycle", (), {"report": lambda _self, **_: True,
                                                  "read_models": lambda _self, **_: None,
                                                  "report_soon": lambda _self: None})()
        helper.signed_in = (lambda _runtime: looks.pop(0) if looks else False) if looks is not None else \
            (lambda _runtime: bool(typed))

        def call(method, path, data=None, timeout=40):
            self.assertEqual(path, "/helper/login/solo/7")
            steps.append((method, data))
            got = answer(method, data)
            if isinstance(got, BaseException):
                raise got
            return got

        def sleep(seconds):
            steps.append(("sleep", seconds))
            if clock is not None:
                clock[0] += seconds

        def type_code(_session, code, *_runtime_and_pid):
            typed.append(code)
            steps.append(("typed", None))

        patches = [patch.object(fleet, "http", call),
                   patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/" + runtime),
                   patch.object(fleet, "tmux", lambda *a, **k: steps.append(("tmux", a[0])) or
                                type("R", (), {"returncode": 0})()),
                   patch.object(fleet, "ensure_session", lambda *a, **k: None),
                   patch.object(fleet, "ready_runtime_config", lambda *a, **k: False),
                   patch.object(fleet, "start_window", lambda *a, **k: steps.append(("window", None))),
                   patch.object(fleet, "login_screen", lambda *a, **k: screen),
                   patch.object(fleet, "type_login_code", type_code),
                   patch.object(fleet, "login_pane_pid", lambda *_: 4242),    # its window's program at the start
                   patch.object(fleet.time, "sleep", sleep)]
        if clock is not None:
            patches.append(patch.object(fleet.time, "monotonic", lambda: clock[0]))
        for one in patches:
            one.start()
        try:
            helper.runtime_login({"login": 7, "runtime": runtime})
        finally:
            for one in patches:
                one.stop()
        return steps, said, typed

    def test_a_hub_that_is_away_is_waited_for_and_the_sign_in_still_ends_done(self):
        """Each way a call meets a hub that restarts is a wait: no connection, a reset, a closed connection, a
        timeout, an answer cut short and a 5xx. 6 November 2026, Iris on worker-1: a URLError at 08:08:49 UTC and a
        ConnectionResetError at 08:36:35 UTC each ended her sign-in while it waited for the owner's code. Now the
        provider's window stays open, the link goes back to the hub that lost it, the owner's code signs the runtime
        in, and the report of the end waits out the hub too."""
        waiting = (200, {"stop": False, "state": "needs_owner", "code": None, "send_link": False})
        script = iter([(200, {"ok": True}),                     # needs_owner: the link
                       waiting,
                       urllib.error.URLError(ConnectionRefusedError(61, "Connection refused")),   # the hub stops
                       ConnectionResetError(54, "Connection reset by peer"),
                       http.client.RemoteDisconnected("Remote end closed connection without response"),
                       TimeoutError("timed out"),
                       http.client.IncompleteRead(b""),
                       (503, {"error": "the hub is starting"}),
                       (200, {"stop": False, "state": "needs_owner", "code": None, "send_link": True}),  # back
                       (200, {"ok": True}),                     # needs_owner again: the link it lost
                       (200, {"stop": False, "state": "signing_in", "code": CODE, "send_link": False}),
                       ConnectionResetError(54, "Connection reset by peer"),   # and away at the report of the end
                       (200, {"ok": True})])                    # done
        steps, said, typed = self.against_a_hub(lambda _method, _body: next(script))

        self.assertIsNone(next(script, None), "every answer was asked for")
        self.assertEqual(typed, [CODE])
        posts = [body for method, body in steps if method == "POST"]
        self.assertEqual([body["state"] for body in posts], ["needs_owner", "needs_owner", "done", "done"])
        self.assertEqual(posts[1], posts[0], "the same link, as the machine read it")
        self.assertEqual((posts[1]["url"], posts[1]["wants_code"]), (CLAUDE_URL, True))
        windows = [i for i, (kind, what) in enumerate(steps) if kind == "tmux"]
        self.assertEqual(len(windows), 2)                       # taken down before it starts and at the end only
        self.assertEqual(windows[-1], len(steps) - 1)
        self.assertEqual(steps.count(("sleep", fleet.HUB_RETRY)), 7)   # six waits for the code, one for the end
        self.assertEqual(len([line for line in said if "the hub is away" in line]), 2, said)
        self.assertFalse([line for line in said if "error" in line], said)

    def test_only_the_sign_ins_own_deadline_ends_a_wait_for_a_hub_that_stays_away(self):
        """The hub does not come back while the owner's fourteen minutes run: the machine waits for it to the end
        of them, then reports the end as one that waited for him, once the hub answers again."""
        clock = [1000.0]

        def answer(method, body):
            if method == "GET":
                return urllib.error.URLError(ConnectionRefusedError(61, "Connection refused"))
            return 200, {"ok": True}

        steps, said, typed = self.against_a_hub(answer, clock=clock)
        posts = [body for method, body in steps if method == "POST"]
        self.assertEqual([(body["state"], body.get("timed_out")) for body in posts],
                         [("needs_owner", None), ("failed", True)])
        self.assertIn("No code came back in 14 minutes", posts[1]["detail"])
        looks = [method for method, _body in steps if method == "GET"]
        self.assertGreaterEqual(clock[0] - 1000.0, fleet.LOGIN_CODE_WAIT)
        self.assertEqual(len(looks), fleet.LOGIN_CODE_WAIT // fleet.HUB_RETRY + 1)
        self.assertEqual(typed, [])
        self.assertEqual(len([line for line in said if "the hub is away" in line]), 1, said)

    def test_codex_waiting_on_its_own_page_gives_a_restarted_hub_its_link_and_code_back(self):
        """Codex takes no code back, so the owner reads its own code from the app while the machine waits for the
        runtime: a hub that restarted gets that link and that code again."""
        script = iter([(200, {"ok": True}),                     # needs_owner
                       (200, {"stop": False, "state": "needs_owner", "code": None, "send_link": True}),
                       (200, {"ok": True}),                     # needs_owner again
                       (200, {"ok": True})])                    # done
        steps, said, _typed = self.against_a_hub(lambda _method, _body: next(script), runtime="codex",
                                                 screen=f"Open {CODEX_URL}\nEnter WXYZ-1234\n",
                                                 signed_in=[False, True])
        posts = [body for method, body in steps if method == "POST"]
        self.assertEqual([body["state"] for body in posts], ["needs_owner", "needs_owner", "done"])
        self.assertEqual(posts[1], {"state": "needs_owner", "url": CODEX_URL, "shows_code": "WXYZ-1234",
                                    "wants_code": False})
        self.assertIsNone(next(script, None))

    def test_a_codex_sign_in_made_while_the_hub_was_away_still_ends_done(self):
        """The owner signed Codex in on its page while the hub was away, to the end of the wait: the look waited the
        hub out until then, and the runtime is asked once more before the end is reported."""
        clock = [1000.0]

        def answer(method, body):
            if method == "GET":
                return urllib.error.URLError(ConnectionRefusedError(61, "Connection refused"))
            return 200, {"ok": True}

        steps, _said, _typed = self.against_a_hub(answer, runtime="codex", signed_in=[False, True], clock=clock,
                                                  screen=f"Open {CODEX_URL}\nEnter WXYZ-1234\n")
        posts = [body for method, body in steps if method == "POST"]
        self.assertEqual([body["state"] for body in posts], ["needs_owner", "done"])
        self.assertGreaterEqual(clock[0] - 1000.0, fleet.LOGIN_DONE_WAIT)

    # ---- a sign-in that ended on the machine is said at once
    #
    # Claude Code 2.1.339's `/login` ends, or stays open on its own error, after the owner's code (9 December 2026),
    # and the machine read only the status command: the owner waited the hub's whole quarter of an hour for a sign-in
    # that had already failed, and the app refused a new one meanwhile.

    def machine_signs_in(self, window, readings=None, extra=None, runtime="claude", reading=None, collector=None,
                         look=None, await_code=None, done_wait=None):
        """The machine's whole sign-in against `window` (tmux, a Window) and a stand-in hub, on a clock of fleet's own
        (FleetClock): nothing of runtime_login, await_login_code or type_login_code is replaced, unless await_code
        stands in for the wait for the owner's code. readings: a list of what the runtime's status command says at
        each ask, from the question before the job starts (sign_in_works), taken from the list; False after them.
        reading: the status command's whole answer (lifecycle.runtime) for a helper whose own signed_in stays. look:
        the hub's answer at each look (login_look), else the owner's code at once. Returns (order, posts, said, clock):
        the status reports and the states reported in their order, the bodies of the reports, what the helper said,
        and its clock."""
        order, posts, said, seq, clock = [], [], [], [] if readings is None else readings, FleetClock()
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.conf, helper.say = "solo", {"role": "worker"}, said.append
        life = {"report": lambda _self, **_: order.append("status") or True,
                "read_models": lambda _self, **_: None,
                "report_soon": lambda _self: order.append("soon")}
        if reading is None:
            helper.signed_in = lambda _runtime: seq.pop(0) if seq else False
        else:
            life["runtime"] = lambda _self, name, stored=False: dict(reading)
        helper.lifecycle = type("Lifecycle", (), life)()
        helper.login_look = look or (lambda _lid, _link, _until: (200, {"stop": False, "code": CODE}))
        if await_code is not None:
            helper.await_login_code = await_code
        if collector is not None:
            helper.collector = collector

        def post(method, path, data=None, timeout=40):
            order.append(data["state"])
            posts.append(data)
            return 200, {}

        patches = [patch.object(fleet, "http", post), patch.object(fleet, "time", clock),
                   patch.object(fleet, "tmux", window),
                   patch.object(fleet, "exe", lambda *a, **k: "/home/solo/.local/bin/" + runtime),
                   patch.object(fleet, "ensure_session", lambda *a, **k: None),
                   patch.object(fleet, "ready_runtime_config", lambda *a, **k: False),
                   patch.object(fleet, "start_window", lambda *a, **k: None)]
        if done_wait is not None:
            patches.append(patch.object(fleet, "LOGIN_DONE_WAIT", done_wait))
        for one in patches:
            one.start()
        try:
            helper.runtime_login(dict({"login": 7, "runtime": runtime}, **(extra or {})))
        finally:
            for one in patches:
                one.stop()
        return order, posts, said, clock

    def test_each_fast_end_says_a_fixed_sentence_of_fleets_own(self):
        """Six ways a sign-in ends on the machine before the hub's limit, each in seconds, each after the machine's
        status, each a failure the owner hears of (timed_out false), and each in Fleet's own words: no error code of
        the provider's, no text of its screen, and no link, code or credential."""
        ends = {"gone before its link": Window(before=[None]),
                "gone after the code": Window(),
                "a dead pane before the code": Window(panes=(0, "1\n", "")),
                "the service did not answer": Window(after=[RESET_SCREEN]),
                "the code was refused": Window(after=[REFUSED_SCREEN]),
                "another error": Window(after=[ERROR_SCREEN])}
        ran = {what: self.machine_signs_in(window) for what, window in ends.items()}
        self.assertEqual({what: posts[-1]["detail"] for what, (_order, posts, _said, _clock) in ran.items()}, {
            "gone before its link": "Claude Code's sign-in stopped before showing a link. Try again.",
            "gone after the code": "Claude Code's sign-in stopped before finishing. Try again.",
            "a dead pane before the code": "Claude Code's sign-in window did not take the code. Try again.",
            "the service did not answer": "Claude Code's sign-in could not reach the sign-in service. Try again.",
            "the code was refused": "Claude Code did not accept that sign-in code. Try again.",
            "another error": "Claude Code's sign-in reported an error. Try again."})
        for what, (order, posts, said, clock) in ran.items():
            with self.subTest(what):
                failed = posts[-1]
                self.assertEqual((failed["state"], failed["timed_out"]), ("failed", False))
                self.assertEqual(order[-2:], ["status", "failed"])
                self.assertLess(clock.now - clock.start, 5)
                self.assertTrue(failed["detail"].endswith("Try again."))
                for word in ("ETIMEDOUT", "ECONNRESET", "EAI_AGAIN", ": "):
                    self.assertNotIn(word, failed["detail"])
                for secret in (CODE, CLAUDE_URL, FAKE_TOKEN):
                    self.assertNotIn(secret, json.dumps(failed) + "\n".join(said))
        self.assertNotIn("send-keys", ends["a dead pane before the code"].asked, "nothing typed into a dead window")

    def test_a_live_window_s_error_after_the_code_is_one_of_three_sentences(self):
        """Claude Code 2.1.339's own errors after a code, as its window shows them: plain, in Ink's box at eighty
        columns and wrapped there, with a straight or a curly apostrophe. Links and query words (`state=...`) go
        before anything is read, so a link that carries `invalid_grant` or `oauth` matches nothing."""
        reach = "Claude Code's sign-in could not reach the sign-in service. Try again."
        refused = "Claude Code did not accept that sign-in code. Try again."
        error = "Claude Code's sign-in reported an error. Try again."

        def box(*lines):
            return "\n".join(["\u256d" + "\u2500" * 78 + "\u256e"] +
                             [f"\u2502 {line:<76} \u2502" for line in lines] +
                             ["\u2570" + "\u2500" * 78 + "\u256f"])
        for screen, said in (
                (RESET_SCREEN, reach),
                (box("\u2718 OAuth error: Couldn\u2019t get an answer from the sign-in service", "(ETIMEDOUT)",
                     "Press Enter to retry"), reach),
                ("  OAuth error: connect ECONNRESET 192.0.2.10:443\n", reach),
                ("  Couldn't log in: getaddrinfo EAI_AGAIN platform.claude.com\n", reach),
                (REFUSED_SCREEN, refused),
                (box("\u2718 OAuth error: That doesn\u2019t look like the full code. Paste all of it.",
                     "Press Enter to retry"), refused),
                ("  \u2718 OAuth error: Request failed with status code 400 (invalid_grant)\n  Press Enter to retry\n",
                 refused),
                (box("\u2718 OAuth error: That code", "wasn't accepted."), refused),
                (ERROR_SCREEN, error),
                (box("OAuth error: the sign-in did not finish"), error),
                (box("\u2718 OAuth error: Request failed with status code 502. Press Enter to", "retry"), error),
                ("  Press Enter to retry\n", error),
                ("  Couldn't log in: an answer it did not expect\n", error),
                ("  \u00d7 oauth error: something else\n", error)):
            self.assertEqual(fleet.login_screen_error("Claude Code", screen), said, screen)
        for quiet in ("", LINK_SCREEN, FINISHING_SCREEN, FAKE_TOKEN, f"  Paste code here if prompted > {CODE}\n",
                      "  Login successful. Press Enter to continue\u2026\n",
                      "  https://claude.ai/oauth/code/callback?error=invalid_grant&error_description=oauth+error\n",
                      "  state=abcinvalid_grant\n  code=oauth_error:retry\n",
                      box("Browser didn't open? Use the url below to sign in:", CLAUDE_URL)):
            self.assertIsNone(fleet.login_screen_error("Claude Code", quiet), quiet)

    def test_a_second_look_keeps_a_sign_in_that_lands_or_an_error_that_clears(self):
        """A failure is said only after one second and a second look: a credential that lands in that second ends the
        sign-in done, and an error that the window has cleared keeps the wait, which then ends done too."""
        done = ["needs_owner", "status", "done", "soon"]
        for window in (Window(), Window(after=[RESET_SCREEN])):     # its window ended, or showed an error
            readings = [False, False, True]     # before the job, at the first look after the code, at the second
            self.assertEqual(self.machine_signs_in(window, readings)[0], done)
            self.assertEqual(readings, [])
        window = Window(after=[RESET_SCREEN, FINISHING_SCREEN])      # an error for a moment, then it went on
        readings = [False, False, False, False, True]
        self.assertEqual(self.machine_signs_in(window, readings)[0], done)
        self.assertEqual(readings, [])

    def test_a_status_command_that_cannot_answer_fails_no_sign_in_early(self):
        """The helper's own question, with nothing replaced (signed_in_reading): a status command that gives no answer
        (None) says nothing about the sign-in, so the machine waits to the end of the hub's time even when the window
        has ended. Its False is a word, and the same window then ends the sign-in at once."""
        order, posts, _said, clock = self.machine_signs_in(Window(), reading={"signed_in": None})
        self.assertEqual(order, ["needs_owner", "status", "failed"])
        self.assertEqual(posts[-1]["detail"], "Claude Code did not report itself signed in. Try again.")
        self.assertGreaterEqual(clock.now - clock.start, fleet.LOGIN_DONE_WAIT)
        order, posts, _said, clock = self.machine_signs_in(Window(), reading={"signed_in": False})
        self.assertEqual(posts[-1]["detail"], "Claude Code's sign-in stopped before finishing. Try again.")
        self.assertLess(clock.now - clock.start, 5)

    def test_the_status_command_s_word_is_asked_of_the_signed_in_that_the_helper_has(self):
        """signed_in_reading gives the status command's own answer, None included, and asks an overridden signed_in
        instead: a stand-in of one helper, or one of the class (patch.object(fleet.Helper, "signed_in"))."""
        asked = []
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.lifecycle = type("Lifecycle", (), {"runtime": lambda _self, name, stored=False:
                                                  asked.append((name, stored)) or {"signed_in": None}})()
        self.assertIsNone(helper.signed_in_reading("claude"))
        self.assertIs(helper.signed_in("claude"), False)        # the older question says only True or not
        self.assertEqual(asked, [("claude", True), ("claude", True)])
        with patch.object(fleet.Helper, "signed_in", lambda _self, runtime: f"the class's word for {runtime}"):
            self.assertEqual(helper.signed_in_reading("claude"), "the class's word for claude")
        helper.signed_in = lambda _runtime: False
        self.assertIs(helper.signed_in_reading("claude"), False)
        self.assertEqual(len(asked), 2, "an overridden signed_in is the one asked")

    def test_a_slow_sign_in_after_the_code_is_waited_for(self):
        """A window that still works on the sign-in, or one that tmux cannot say anything of, is no failure: the
        machine waits, and the sign-in ends done. So does one whose account read says twice more that the provider
        ended it (sign_in_ended, which reads the account again at each look)."""
        done = ["needs_owner", "status", "done", "soon"]
        for panes in ((0, "0\n", ""), (0, "", ""), (124, "", "timed out"),
                      (1, "", "protocol version mismatch (client 8, server 7)")):
            with self.subTest(panes=panes):
                readings = [False, False, False, False, True]
                self.assertEqual(self.machine_signs_in(Window(after=[FINISHING_SCREEN], panes=panes), readings)[0],
                                 done)

        class Collector:
            def __init__(self, words):
                self.words, self.asked = list(words), 0

            def sign_in_ended(self, runtime):
                self.asked += 1
                return self.words.pop(0) if self.words else False

            def account_again(self):
                pass
        collector = Collector([True, True, False])
        order = self.machine_signs_in(Window(after=[FINISHING_SCREEN]), [False, True, True, True],
                                      collector=collector)[0]
        self.assertEqual((order, collector.asked), (done, 3))

    def test_codex_waits_on_its_own_page_whatever_its_window_does(self):
        """Codex takes no code back: the owner signs in on its page, and the machine waits for that whatever its
        window does after the link. Its window is never asked, and its ends stay its own: the hub's stop, and a wait
        to the end that is no fault of his (timed_out)."""
        looks = []

        def look(lid, link, until):
            looks.append(lid)
            return (200, {"stop": False, "state": "needs_owner"}) if len(looks) == 1 else \
                (200, {"stop": True, "why": "canceled"})
        window = Window(before=[CODEX_PAGE, None])          # its window ended after it printed the link and the code
        order = self.machine_signs_in(window, runtime="codex", look=look)[0]
        self.assertEqual((order, looks), (["needs_owner", "status"], [7, 7]))
        self.assertNotIn("list-panes", window.asked)
        window = Window(before=[CODEX_PAGE, None])
        _order, posts, _said, _clock = self.machine_signs_in(window, runtime="codex", done_wait=0,
                                                             look=lambda *_: (200, {"stop": False}))
        self.assertEqual([(p["state"], p.get("timed_out")) for p in posts], [("needs_owner", None), ("failed", True)])
        self.assertNotIn("list-panes", window.asked)

    def test_a_window_that_cannot_take_the_code_is_never_typed_into(self):
        """type_login_code asks tmux first: a window that is gone, whose pane is dead (a tmux configuration that
        keeps exited panes), that runs another program than the one recorded at its start, or that tmux cannot say
        anything of, gets no key. Only a live pane with the recorded PID gets the code (brief invariant 3: until 20
        December 2026 a tmux that did not answer got the code all the same). Only list-panes is asked: display-message
        answers for a gone window with another pane's values, here a live one with the recorded PID. A dead pane on
        macOS tmux 3.8 has an empty PID, and a window with two panes is not the one that was started."""
        me = os.getpid()
        for answer, refused in (((0, f"1\t{me}\n", ""), True), ((1, "", "can't find window: login"), True),
                                ((1, "", "can't find pane: %3"), True),
                                ((1, "", "can't find session: fleet-login-solo"), True),
                                ((1, "", "no server running on /tmp/tmux-501/default"), True),
                                ((0, "", ""), True), ((124, "", "timed out"), True),
                                ((1, "", "protocol version mismatch (client 8, server 7)"), True),
                                ((0, f"0\t{me + 1}\n", ""), True), ((0, "1\t\n", ""), True), ((0, "0\t\n", ""), True),
                                ((0, f"0\t{me}\n0\t{me}\n", ""), True), ((0, f"0\t{me}\n", ""), False)):
            with self.subTest(answer=answer):
                asked = []

                def tmux(*args, answer=answer, **_):
                    asked.append(args[0])
                    lie = (0, f"0\t{me}\n", "") if args[0] == "display-message" else (0, "", "")
                    return subprocess.CompletedProcess(["tmux", *args], *(answer if args[0] == "list-panes" else lie))
                with patch.object(fleet, "tmux", tmux), patch.object(fleet, "time", FleetClock()):
                    if refused:
                        with self.assertRaises(fleet.Refused):
                            fleet.type_login_code("fleet-login-solo", CODE, "claude", me)
                        self.assertEqual(asked, ["list-panes"])
                    else:
                        fleet.type_login_code("fleet-login-solo", CODE, "claude", me)
                        self.assertEqual(asked, ["list-panes", "send-keys", "list-panes", "send-keys",
                                                 "clear-history"])

    def test_a_window_that_did_not_take_the_code_fails_the_sign_in_at_once(self):
        """The machine's status first, then the failure, in seconds and not at the hub's limit, and done where the
        runtime says it is signed in all the same. "Use another account" asks the runtime nothing there: what it says
        is about the account the owner is leaving, so it is never read as the new sign-in."""
        window = Window(panes=(0, "1\n", ""))
        readings = [False, False, False]        # before the job, and at the two looks of the failure
        order, posts, said, clock = self.machine_signs_in(window, readings)
        self.assertEqual(order, ["needs_owner", "status", "failed"])
        self.assertEqual((posts[-1]["detail"], posts[-1]["timed_out"]),
                         ("Claude Code's sign-in window did not take the code. Try again.", False))
        self.assertEqual(readings, [])
        self.assertLess(clock.now - clock.start, 5)
        self.assertIn("sign-in L-7: the sign-in window did not take the code", said)
        self.assertEqual(self.machine_signs_in(Window(panes=(0, "1\n", "")), [False, True])[0],
                         ["needs_owner", "status", "done", "soon"])

        def refuses(*_):                        # a wait for the code that ended so, whatever ended it
            raise fleet.Refused("the sign-in window did not take the code")
        order, posts, _said, _clock = self.machine_signs_in(Window(), [False, False, False], await_code=refuses)
        self.assertEqual((order, posts[-1]["timed_out"]), (["needs_owner", "status", "failed"], False))
        for extra, readings in (({"another": True}, [True, True]), ({"replace": True}, [False, True, True])):
            with self.subTest(extra=extra):
                order, posts, _said, _clock = self.machine_signs_in(Window(panes=(0, "1\n", "")), readings,
                                                                    extra=extra)
                self.assertEqual(order, ["needs_owner", "status", "failed"])
                self.assertEqual(readings, [True, True], "nothing was asked after the window refused the code")

    def test_a_window_that_ends_before_its_link_fails_the_sign_in_at_once(self):
        """Not after the ninety seconds of a link that never came: nothing more comes from a window that ended. Done
        where the runtime says it is signed in all the same (another agent of this OS user signed it in meanwhile),
        and "Use another account" asks nothing there."""
        readings = [False, False, False]        # before the job, and at the two looks of the failure
        order, posts, _said, clock = self.machine_signs_in(Window(before=[None]), readings)
        self.assertEqual(order, ["status", "failed"])
        self.assertEqual((posts[-1]["detail"], posts[-1]["timed_out"]),
                         ("Claude Code's sign-in stopped before showing a link. Try again.", False))
        self.assertEqual(readings, [])
        self.assertLess(clock.now - clock.start, 5)
        self.assertEqual(self.machine_signs_in(Window(before=[None]), [False, True])[0], ["status", "done", "soon"])
        for extra, readings in (({"another": True}, [True, True]), ({"replace": True}, [False, True, True])):
            with self.subTest(extra=extra):
                order = self.machine_signs_in(Window(before=[None]), readings, extra=extra)[0]
                self.assertEqual(order, ["status", "failed"])
                self.assertEqual(readings, [True, True], "nothing was asked after the window ended")

    # ---- the hardened code entry and link check (setup and relink brief, invariant 3; T-13005 PROBES.md)

    def test_only_claudes_code_and_state_pass_the_code_check(self):
        """One `#` with text on both sides, nothing that a terminal takes as a key, and no web address. Neither part
        has a length or an alphabet rule: the code part is known only from a real sign-in."""
        real = "VxtFT9Oo890dA8gBxf4CHfcyon3vHUOiMrTMEFWEbqWUhbgT#vq7vbuuIdwu-85gAv8YPcnITodu8Lr734NARYouexJg"
        for good in (CODE, "x#y", real, "a" * 300 + "#" + "b" * 300, "c\u00f6de~1#st.ate=2"):
            self.assertTrue(fleet.sign_in_code_ok("claude", good), good)
        for bad in ("", "#", "code#", "#state", "a#b#c", "code##state", "co de#state", "code#sta te", "code#state\n",
                    "\ncode#state", "code\t#state", "code#state\r", "code\x1b[A#state", "code#\x03", "code\u200b#state",
                    "code\u2028#state", "https://claude.ai/oauth/x#state", "http://127.0.0.1:54545/callback?code=1#s",
                    "//claude.ai/x#y", "claude.ai/oauth/code#state", "www.example.com#top", "javascript:alert(1)#x",
                    "data:text/html,x#y", "123456", "1234-5678",
                    # no scheme: an address and port, then a path, and a host of one name with a path (T-13090 F2)
                    "127.0.0.1:54545/callback?code=1#s", "10.0.0.5:80/x#y", "localhost/cb#s", "127.0.0.1:54545#s"):
            self.assertFalse(fleet.sign_in_code_ok("claude", bad), repr(bad))
        for runtime in ("codex", "grok", "", None):         # Codex shows its own code and takes none back
            self.assertFalse(fleet.sign_in_code_ok(runtime, CODE), runtime)
        for not_text in (None, 7, b"code#state", ["code#state"]):
            self.assertFalse(fleet.sign_in_code_ok("claude", not_text), not_text)

    def test_a_password_from_the_clipboard_is_never_typed(self):
        """What a person may have on the clipboard instead of the code: a password, with or without symbols. None of
        it has the `#` of Claude's code, so no key reaches the window and the refusal does not repeat it."""
        for password in ("correct-Horse9!battery", "hunter2", "P@ssw0rd$2026", "Tr0ub4dor&3 staple", "s3cr3t\n"):
            asked = []
            with patch.object(fleet, "tmux", lambda *a, **k: asked.append(a)), \
                    self.assertRaises(fleet.Refused) as refused:
                fleet.type_login_code("fleet-login-solo", password, "claude", os.getpid())
            self.assertEqual(asked, [], "tmux was not even asked")
            self.assertNotIn(password.strip(), str(refused.exception))
        # The whole sign-in: the hub hands such a text on, and the machine fails it in its own words.
        window = Window(after=[FINISHING_SCREEN])
        order, posts, said, _clock = self.machine_signs_in(
            window, [False, False, False], look=lambda *_: (200, {"stop": False, "code": "correct-Horse9!battery"}))
        self.assertEqual(order, ["needs_owner", "status", "failed"])
        self.assertNotIn("send-keys", window.asked)
        self.assertNotIn("correct-Horse9!battery", json.dumps(posts) + "\n".join(said))

    def test_the_link_check_takes_only_the_providers_whole_hosts(self):
        for runtime, good in (("claude", "https://claude.ai/oauth/authorize?Xabc"),
                              ("claude", "https://claude.com/cai/oauth/authorize?code=true&state=abc"),
                              ("claude", "https://platform.claude.com/oauth/authorize?code=true#frag"),
                              ("codex", CODEX_URL), ("codex", "https://auth.openai.com/codex/device")):
            self.assertTrue(fleet.sign_in_link_ok(runtime, good), good)
        for runtime, bad in (("claude", "https://claude.ai.example.com/login"), ("claude", "https://evilclaude.ai/x"),
                             ("claude", "https://claude.ai@evil.example/x"), ("claude", "https://user:pw@claude.ai/x"),
                             ("claude", "https://@claude.ai/x"), ("claude", "https://claude.ai:8443/x"),
                             ("claude", "https://claude.ai:443/x"), ("claude", "http://claude.ai/x"),
                             ("claude", "HTTPS://claude.ai/x"), ("claude", "https://CLAUDE.AI/x"),
                             ("claude", "https://claude.ai./x"), ("claude", "https://www.claude.ai/x"),
                             ("claude", "https://console.anthropic.com/oauth/authorize"),
                             ("claude", "https://cla\u0430ude.ai/x"), ("claude", "https://xn--claude-2ya.ai/x"),
                             ("claude", "https://claude.ai\\@evil.example/x"), ("claude", "https://claude.ai/x y"),
                             ("claude", "https://claude.ai/x\n"), ("claude", "https://claude.ai/\u202ex"),
                             ("claude", "https://[::1]/x"), ("claude", "https://claude.ai:bad/x"),
                             ("claude", "javascript:alert(1)"), ("claude", ""), ("claude", None),
                             ("claude", "https://auth.openai.com/activate"), ("codex", "https://claude.ai/x"),
                             ("codex", "https://auth.openai.com.evil.example/x"), ("grok", "https://claude.ai/x")):
            self.assertFalse(fleet.sign_in_link_ok(runtime, bad), (runtime, bad))

    def test_a_link_on_a_host_the_provider_moved_to_is_not_passed_on(self):
        """Should a provider print its sign-in link on another site, the owner gets a plain failure and no link."""
        screen = "  Browser didn't open? Use the url below to sign in:\n  https://claude.ai.example.com/oauth/x\n"
        with patch.dict(fleet.LOGIN_URLS, {"claude": re.compile(r"https://\S+")}):
            order, posts, said, _clock = self.machine_signs_in(Window(before=[screen]), [False])
        self.assertEqual([p["state"] for p in posts], ["failed"])
        self.assertEqual((posts[0]["detail"], posts[0]["timed_out"]),
                         ("Claude Code showed its sign-in link on a site that Founderizer does not know, so it was not "
                          "passed on. Try again later.", False))
        self.assertNotIn("example.com", json.dumps(posts) + "\n".join(said))

    def test_the_code_goes_only_into_the_program_recorded_at_the_start(self):
        """The pane is alive, its PID is the one recorded at the start, and that process exists, asked right before
        each key. A respawned pane (a new PID), a pane kept after its program ended (the old PID, dead), a process
        that is gone, and no PID recorded all get no key."""
        me = os.getpid()
        gone = subprocess.Popen([sys.executable, "-c", "pass"])
        gone.wait()
        for what, pid, answers, sent in (
                ("the same live program", me, [f"0\t{me}"], 2),
                ("a respawned pane", me, [f"0\t{me + 1}"], 0),
                ("a dead pane that keeps its PID", me, [f"1\t{me}"], 0),
                ("a process that is gone", gone.pid, [f"0\t{gone.pid}"], 0),
                ("no PID recorded at the start", None, [f"0\t{me}"], 0),
                ("a dead pane with an empty PID (macOS tmux 3.8)", me, ["1\t"], 0),
                ("a live pane with an empty PID", me, ["0\t"], 0),
                ("ended between the text and its Enter", me, [f"0\t{me}", f"1\t{me}"], 1)):
            with self.subTest(what):
                calls, left = [], list(answers)

                def tmux(*args, **_):
                    calls.append(args)
                    if args[0] == "list-panes":
                        out = left.pop(0) if len(left) > 1 else left[0]
                        return subprocess.CompletedProcess(["tmux", *args], 0, out + "\n", "")
                    return subprocess.CompletedProcess(["tmux", *args], 0, "", "")
                with patch.object(fleet, "tmux", tmux), patch.object(fleet, "time", FleetClock()):
                    if sent == 2:
                        fleet.type_login_code("fleet-login-solo", CODE, "claude", pid)
                    else:
                        with self.assertRaises(fleet.Refused):
                            fleet.type_login_code("fleet-login-solo", CODE, "claude", pid)
                keys = [c for c in calls if c[0] == "send-keys"]
                self.assertEqual(len(keys), sent)
                for i, call in enumerate(calls):
                    if call[0] == "send-keys":
                        self.assertEqual(calls[i - 1][0], "list-panes", "asked right before each key")
                for call in calls:
                    self.assertNotIn("pane_current_command", " ".join(call), "the program's name is never compared")
                self.assertEqual(bool(calls) and calls[-1][0] == "clear-history", sent == 2,
                                 "scrollback cleared after the code")

    def test_the_pid_of_the_window_is_recorded_at_its_start(self):
        """A whole sign-in whose window is respawned after its link: the code goes nowhere and the sign-in fails at
        once in Fleet's own words."""
        window = Window(after=[FINISHING_SCREEN], pids=[os.getpid(), os.getpid() + 1])
        order, posts, said, _clock = self.machine_signs_in(window, [False, False, False])
        self.assertEqual(order, ["needs_owner", "status", "failed"])
        self.assertEqual(posts[-1]["detail"], "Claude Code's sign-in window did not take the code. Try again.")
        self.assertNotIn("send-keys", window.asked)
        self.assertLess(window.asked.index("list-panes"), window.asked.index("capture-pane"),
                        "the PID is read at the start, before the screen")

    def test_a_window_that_is_gone_is_never_read_as_alive(self):
        """tmux answers a display-message for a window that is gone with exit 0 and another pane's values, a live pane
        and its PID (T-13017 MAC-PANE-PID.md), and list-panes fails with "can't find window". So the PID at the start
        and the check before each key ask list-panes only, and a window that is gone gives no PID and gets no key.
        An empty PID, a dead pane's on macOS tmux 3.8, is no PID either."""
        me, asked = os.getpid(), []

        def tmux(*args, **_):
            asked.append(args[0])
            if args[0] == "display-message":
                return subprocess.CompletedProcess(["tmux", *args], 0, f"0\t{me}\n", "")
            if args[0] == "list-panes":
                return subprocess.CompletedProcess(["tmux", *args], 1, "", "can't find window: login")
            return subprocess.CompletedProcess(["tmux", *args], 0, "", "")
        with patch.object(fleet, "tmux", tmux), patch.object(fleet, "time", FleetClock()):
            self.assertIsNone(fleet.login_pane_pid("fleet-login-solo"))
            self.assertFalse(fleet.login_pane_ready("fleet-login-solo", me))
            with self.assertRaises(fleet.Refused):
                fleet.type_login_code("fleet-login-solo", CODE, "claude", me)
        self.assertNotIn("display-message", asked)
        self.assertNotIn("send-keys", asked)
        for out in ("1\t\n", "0\t\n", "\n", f"0\t{me}\n0\t{me + 1}\n", f"1\t{me}\n"):
            with self.subTest(out=out), patch.object(
                    fleet, "tmux", lambda *a, out=out, **_: subprocess.CompletedProcess(a, 0, out, "")):
                self.assertIsNone(fleet.login_pane_pid("fleet-login-solo"))
                self.assertFalse(fleet.login_pane_ready("fleet-login-solo", me))
        with patch.object(fleet, "tmux", lambda *a, **_: subprocess.CompletedProcess(a, 0, f"0\t{me}\n", "")):
            self.assertEqual(fleet.login_pane_pid("fleet-login-solo"), me)

    def test_a_reading_of_the_window_after_the_code_hides_it(self):
        """The window's input line can still show the code after it went in. A reading of it after the code (the
        error check), and every report and line of the helper, hold neither the code nor a part of it."""
        shown = f"  Paste code here if prompted > {CODE}\n  open https://claude.ai/oauth/x again\n  ab#cd\n"
        with patch.object(fleet, "tmux", lambda *a, **k: subprocess.CompletedProcess(a, 0, shown, "")):
            read = fleet.login_screen("fleet-login-solo", typed=True)
            self.assertIn(CODE, fleet.login_screen("fleet-login-solo"), "the link wait reads the window as it is")
        for part in (CODE, CODE.split("#")[0], CODE.split("#")[1], "claude.ai", "ab#cd"):
            self.assertNotIn(part, read)
        self.assertIn("Paste code here if prompted >", read)
        self.assertEqual(fleet.scrub_login_text("That code wasn't accepted."), "That code wasn't accepted.")
        for window in (Window(after=[REFUSED_SCREEN]), Window(after=[RESET_SCREEN]), Window(after=[None])):
            order, posts, said, _clock = self.machine_signs_in(window, [False, False, False])
            for part in CODE.split("#"):
                self.assertNotIn(part, json.dumps(posts) + "\n".join(said))

    @unittest.skipUnless(shutil.which("tmux"), "tmux is not installed")
    def test_a_real_window_that_ends_or_shows_an_error_after_the_code_fails_at_once(self):
        """The two ends after the code with a real tmux, and a stand-in `claude` that prints the link, reads the code
        from its terminal, and then exits 1, or stays open on Claude Code 2.1.339's error of 9 December 2026. A tmux
        server of this test alone (TMUX_TMPDIR in /tmp: a socket's path has at most 104 bytes on a Mac), which reads
        no configuration of the person who runs the test, stopped by the test and by the guard should the test
        process be killed (leftovers.when_gone)."""
        tmp = removed_when_gone(tempfile.mkdtemp(dir="/tmp", prefix="fz-signin-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        socket = os.path.join(tmp, f"tmux-{os.getuid()}", "default")
        when_gone(["tmux", "-S", socket, "kill-server"])
        environment = patch.dict(os.environ, {"TMUX_TMPDIR": tmp})
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("TMUX", None)            # inside a tmux session, tmux reaches that session's own server
        self.addCleanup(subprocess.run, ["tmux", "-S", socket, "kill-server"], capture_output=True)
        subprocess.run(["tmux", "-f", "/dev/null", "new-session", "-d", "-s", "fz-keep"], check=True,
                       capture_output=True, timeout=15)
        session = fleet.LOGIN_SESSION % "solo"
        link = "\n".join(["Browser didn't open? Use the url below to sign in:", CLAUDE_URL, "",
                          "Paste code here if prompted >"])
        error = "\n".join(["\u2718 OAuth error: Couldn't get an answer from the sign-in service (ECONNRESET)", "",
                           "Press Enter to retry"])
        for then, detail in (("exit 1\n", "Claude Code's sign-in stopped before finishing. Try again."),
                             (f"cat <<'EOF'\n{error}\nEOF\nexec sleep 600\n",
                              "Claude Code's sign-in could not reach the sign-in service. Try again.")):
            with self.subTest(detail=detail):
                program = os.path.join(tmp, "claude")
                with open(program, "w", encoding="utf-8") as f:
                    f.write(f"#!/bin/sh\ncat <<'EOF'\n{link}\nEOF\nIFS= read -r code\n{then}")
                os.chmod(program, 0o755)
                posts, said = [], []
                helper = fleet.Helper.__new__(fleet.Helper)
                helper.agent, helper.conf, helper.say = "solo", {"role": "worker"}, said.append
                helper.lifecycle = type("Lifecycle", (), {"report": lambda _self, **_: True,
                                                          "read_models": lambda _self, **_: None,
                                                          "report_soon": lambda _self: None})()
                helper.signed_in = lambda _runtime: False
                helper.login_look = lambda _lid, _link, _until: (200, {"stop": False, "code": CODE})
                started = time.monotonic()
                with patch.object(fleet, "http", lambda m, p, d=None, timeout=40: posts.append(d) or (200, {})), \
                        patch.object(fleet, "exe", lambda *a, **k: program), \
                        patch.object(fleet, "ready_runtime_config", lambda *a, **k: False), \
                        patch.object(fleet, "time", FastTime()), \
                        patch.multiple(fleet, LOGIN_URL_WAIT=30, LOGIN_CODE_WAIT=30, LOGIN_DONE_WAIT=30):
                    helper.runtime_login({"login": 7, "runtime": "claude"})
                self.assertEqual([p["state"] for p in posts], ["needs_owner", "failed"], said)
                self.assertEqual((posts[-1]["detail"], posts[-1]["timed_out"]), (detail, False))
                self.assertLess(time.monotonic() - started, 25, "not the wait to the end of LOGIN_DONE_WAIT")
                for secret in (CODE, CLAUDE_URL):
                    self.assertNotIn(secret, json.dumps(posts[-1]) + "\n".join(said))
                self.assertNotEqual(subprocess.run(["tmux", "has-session", "-t", f"={session}:"], capture_output=True,
                                                   timeout=15).returncode, 0, "the sign-in's window was taken down")


class NoTokenPath(unittest.TestCase):
    """The feature's own source, read as text: the shortcut that would break the terms is not in it."""

    TEXT = {"hub": hub_source(), **{name: (KIT / name).read_text() for name in ("fleet.py", "lifecycle.py")}}

    def code_of(self, name, first, last):
        """The lines of one region, without its comments: what the program does, not what it says about itself."""
        text = self.TEXT[name]
        start = text.index(first)
        return "\n".join(line for line in text[start:text.index(last, start)].splitlines()
                         if not line.lstrip().startswith("#"))

    def test_the_hub_never_asks_for_a_lasting_token(self):
        region = self.code_of("hub", "LOGIN_RUNTIMES = ", "def machine_rows():")
        for forbidden in ("setup-token", "ANTHROPIC_API_KEY", "refresh_token", "access_token", "CLAUDE_CODE_OAUTH"):
            self.assertNotIn(forbidden, region)

    def test_the_hub_keeps_no_column_for_a_code_or_a_link(self):
        table = self.code_of("hub", "CREATE TABLE IF NOT EXISTS signin_jobs",
                             "CREATE TABLE IF NOT EXISTS owner_devices")
        for forbidden in ("code", "url", "token", "secret"):
            self.assertNotIn(forbidden, table, f"the records keep a {forbidden} of a sign-in")

    def test_grok_is_refused_from_its_own_entry_of_the_runtime_table(self):
        """Neither program names Grok any more: its entry carries the fact (no sign_in) and the reason the owner
        reads, and both the hub and the machine refuse by reading that one entry. So a fourth provider that needs no
        sign-in is an entry too, and not a fifteenth place to name a runtime."""
        entry = lifecycle.RUNTIMES["grok"]
        self.assertIsNone(entry["sign_in"])
        self.assertIn("It runs on your xAI key", entry["no_sign_in"])
        self.assertIn('"grok"', self.TEXT["lifecycle.py"])
        for name in ("hub", "fleet.py"):     # no second home for the fact, in either half
            self.assertNotIn('"grok"', self.TEXT[name])
            self.assertNotIn("'grok'", self.TEXT[name])

    def test_the_machines_half_writes_the_code_to_nothing(self):
        region = self.code_of("fleet.py", "def runtime_login_command", "def do_signin")
        for forbidden in ("open(", "write(", "print(", "self.say(code", "json.dump"):
            self.assertNotIn(forbidden, region, f"the sign-in half uses {forbidden}")


if __name__ == "__main__":
    unittest.main()
