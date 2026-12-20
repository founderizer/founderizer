"""The vault's sign-in in an agent's own browser on a Linux server (build plan 04, S5): the broker fills the form in the
agent's Chrome over DevTools, only where that Chrome is the agent's own, and records what the sign-in left there; the
hub keeps that record with the agent's use of the login and has the agent's helper clear it when that use ends. The
DevTools side is a scripted stand-in here; the live checks on a throwaway server ran the real Chrome."""
import base64
import builtins
import contextlib
import errno
import gc
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import tracemalloc
import types
import unittest
from unittest.mock import patch

import fleet
import hub
import lifecycle
import server
import vault
import leftovers
from leftovers import scratch_home
from pathlib import Path
from test_agent_auth import BOX, KEYS, LOGIN, Routes, sha

ORIGIN = "https://shop.example"
LOGIN_VALUE = {"username": "ana@example.com", "password": "pa'ss\"word\\</script>", "url": ORIGIN + "/login",
               "totp": "JBSWY3DPEHPK3PXP"}
QUICK = dict(step=1.0, tick=0.01, quiet=0.0, first=0.0)


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def unreadable_at_mode_0(module, path):
    """module's open, refused by the system for `path` while its mode gives nobody the right to read, as a user with no
    root meets it: also for root, and for a user who reads every file (a Linux sandbox of 23 November 2026 did)."""
    def refusing(file, *args, **kwargs):
        if isinstance(file, (str, os.PathLike)) and os.fspath(file) == os.fspath(path) and \
                not os.stat(path).st_mode & 0o444:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.fspath(file))
        return builtins.open(file, *args, **kwargs)
    return patch.object(module, "open", refusing, create=True)


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (BrokerFill, CdpDrain, HelperSide, SigninRecords, MacVaultNumber, LocatorBoundary, SigninPagesRecord):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class FakeCdp:
    """A scripted DevTools connection: `answer(expression)` gives what each script returns in the page; each wait gives
    the next list of `waves` (or raises `lost` once they are used up); `cookies` are the answers of Storage.getCookies,
    in order."""
    def __init__(self, answer, waves=(), cookies=([], []), tabs=None, lost=None):
        self.answer, self.waves, self.cookies, self.calls, self.lost = answer, list(waves), list(cookies), [], lost
        self.limit, self.browser = None, "B1"
        self.tabs = tabs if tabs is not None else [{"type": "page", "targetId": "T1", "url": ORIGIN + "/login"},
                                                   {"type": "page", "targetId": "T2", "url": "https://other.example/"}]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def call(self, method, params=None, session=None):
        self.calls.append((method, params or {}, session))
        return {"Storage.getCookies": lambda: {"cookies": self.cookies.pop(0) if self.cookies else []},
                "Target.getTargets": lambda: {"targetInfos": self.tabs},
                "Target.getBrowserContexts": lambda: {"browserContextIds": []},
                "Target.attachToTarget": lambda: {"sessionId": "S1"},
                "Page.getFrameTree": lambda: {"frameTree": {"frame": {"id": "F1"}}},
                "Page.createIsolatedWorld": lambda: {"executionContextId": 7},
                "Runtime.evaluate": lambda: {"result": {"value": self.answer(params["expression"])}},
                }.get(method, dict)()

    def wait(self, end):
        """The next wave's events, and then the rest of the wait, as a connection with nothing more to read waits."""
        if not self.waves and self.lost:
            raise vault.Refused(self.lost)
        yield from self.waves.pop(0) if self.waves else ()
        vault.time.sleep(max(0.0, end - vault.time.monotonic()))

    def scripts(self):
        return [(p["expression"], p.get("contextId")) for m, p, _ in self.calls if m == "Runtime.evaluate"]


class Pages(FakeCdp):
    """A browser of tabs (`urls`: {target: address}; `visible` has the focus) and of frames of other sites, each an
    `iframe` target of its own as Chrome's site isolation runs it (`frames`: {target: (address, its parent frame or
    None)}), and of frames of a target's own site, which only its frame tree shows (`children`: {target: [address]}).
    A target's id is its own top frame's, as in Chrome, and a Page.navigate replaces a tab's document. `events` gets
    each session's attach and detach, as the agent's own connection keeps them for its client."""
    def __init__(self, urls, visible, frames=(), children=()):
        super().__init__(lambda _: "unused", tabs=[])
        self.urls, self.visible, self.loads, self.frames = dict(urls), visible, {}, dict(frames)
        self.children, self.events = dict(children), []

    def call(self, method, params=None, session=None):
        params = params or {}
        self.calls.append((method, params, session))
        if method == "Target.getTargets":
            return {"targetInfos": [{"type": "page", "targetId": t, "url": u} for t, u in self.urls.items()] + [
                {"type": "iframe", "targetId": t, "url": u, **({"parentFrameId": parent} if parent else {})}
                for t, (u, parent) in self.frames.items()]}
        if method in ("Target.attachToTarget", "Target.detachFromTarget"):
            session = params.get("targetId") or params["sessionId"]
            self.events.append({"method": {"Target.attachToTarget": "Target.attachedToTarget"}.get(
                method, "Target.detachedFromTarget"), "params": {"sessionId": session}})
            return {"sessionId": session}
        if method == "Page.getFrameTree":
            url = self.urls[session] if session in self.urls else self.frames[session][0]
            return {"frameTree": {"frame": {"id": session, "url": url, "loaderId": self.loads.get(session, "L0")},
                                  "childFrames": [{"frame": {"id": f"{session}.{n}", "url": u}}
                                                  for n, u in enumerate(self.children.get(session, ()))]}}
        if method == "Page.navigate":
            self.urls[session], self.loads[session] = params["url"], "L%d" % len(self.calls)
            return {"frameId": session, "loaderId": self.loads[session]}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 7}
        if method == "Runtime.evaluate":
            if params["expression"] == "document.readyState":
                return {"result": {"value": "complete"}}
            return {"result": {"value": "focus" if session == self.visible else "hidden"}}
        return {"cookies": []} if method == "Storage.getCookies" else {}

    def did(self, method):
        return [(p.get("url") or p.get("origin"), s) for m, p, s in self.calls if m == method]


class Chrome(Pages):
    """Pages as one run of the agent's Chrome: `browser` is its id, which each start of Chrome makes new, and `jar` its
    cookies. `sent` gets each message that the broker sends with no answer (Browser.close)."""
    def __init__(self, browser, urls, jar=(), frames=(), children=()):
        super().__init__(urls, next(iter(urls), None), frames, children)
        self.browser, self.jar, self.sent, self.last, self.port, self.timeout = browser, list(jar), [], 0, 9300, 10

    def end(self, seconds):
        return seconds

    def version(self, port, end, name):
        return []

    def call(self, method, params=None, session=None):
        if method == "Storage.getCookies":
            self.calls.append((method, params or {}, session))
            return {"cookies": self.jar}
        return super().call(method, params, session)

    def send(self, message):
        self.sent.append(message["method"])


class Held(Chrome):
    """A Chrome whose each frame tree read sets `reading` and waits for `go`, as a page that loops holds it."""
    def __init__(self, browser, urls):
        super().__init__(browser, urls)
        self.reading, self.go = threading.Event(), threading.Event()

    def call(self, method, params=None, session=None):
        if method == "Page.getFrameTree":
            self.reading.set()
            self.go.wait(10)
        return super().call(method, params, session)


class Viewer:
    """The owner's viewer at the screen socket of an agent's browser: its request, and the broker's answer in `said`."""
    def __init__(self):
        self.rest, self.said = b'{"op": "browser_takeover"}\n', b""

    def settimeout(self, _):
        pass

    def recv(self, size):
        part, self.rest = self.rest[:size], self.rest[size:]
        return part

    def getsockopt(self, *_):
        return struct.pack("3i", os.getpid(), 0, 0)

    def sendall(self, data):
        self.said += data


def page(fill="filled", checks=("none",), code="filled"):
    """An answer function: the fill script's answer, then each check's in turn (the last one repeats)."""
    left = list(checks)

    def answer(expression):
        if "secret(p," in expression:
            return fill
        if "'emptied'" in expression:
            return "emptied"
        if "'otp':" in expression:
            return left.pop(0) if len(left) > 1 else left[0]
        return code
    return answer


def document(url, frame="F1"):
    return {"method": "Network.requestWillBeSent", "sessionId": "S1",
            "params": {"type": "Document", "frameId": frame, "request": {"url": url}}}


def fill(cdp, code=None, **timing):
    """vault.signin_page with a `keep` that holds what it got: (signed in, with a code, the records)."""
    kept = []
    signed, with_code = vault.signin_page(cdp, LOGIN_VALUE, code, kept.append, **dict(QUICK, **timing))
    return signed, with_code, kept


class BrokerFill(unittest.TestCase):
    """The broker's side: vault.signin_page and the checks before it."""

    def test_credentials_use_the_unique_world_identity_after_a_renderer_change(self):
        class Swapping(FakeCdp):
            def call(self, method, params=None, session=None):
                if method == "Page.createIsolatedWorld":
                    return {"executionContextId": 7, "executionContextUniqueId": "renderer-world"}
                return super().call(method, params, session)
        cdp = Swapping(lambda _: "filled")
        self.assertEqual(vault.signin_run(cdp, "S", "test expression"), "filled")
        sent = cdp.calls[-1][1]
        self.assertEqual(sent["uniqueContextId"], "renderer-world")
        self.assertNotIn("contextId", sent)

    def test_password_values_are_hidden_in_nested_dom_and_accessibility_results(self):
        attributes = ["type", "password", "value", "example"]
        cdp = FakeCdp(lambda _: "unused")
        channel = vault.BrowserChannel(cdp, {}, "fleet-alpha", 8001)
        child = {"contentDocument": {"children": [{"attributes": attributes, "shadowRoots": [{"nodeValue": "example"}]}]}}
        self.assertNotIn("example", json.dumps(vault.browser_dom(child, set())))
        for field in ("nodes", "node"):
            node = {"backendDOMNodeId": 42, "value": {"value": "example"}}
            result = {field: [node] if field == "nodes" else node}
            with patch.object(cdp, "call", return_value={"node": {"attributes": attributes}}):
                self.assertNotIn("example", json.dumps(channel.accessibility(result, "S", set())))

    def test_a_sign_in_fills_in_the_page_of_its_origin_and_records_what_it_created(self):
        """The fill and each check run in a world of the vault's own; the record names each top-level page of the
        sign-in, its redirects too, and only the cookies that the sign-in created on other sites, by name: a cookie that
        was there before stays out, also with a new value (another session of that site), and a site of a top-level
        page loses all its cookies at the clear anyway. An entry that the hub's rule would refuse stays out alone."""
        wave = [document("https://sso.example/auth?r=1"), document("https://frame.example/", frame="F9"),
                document("https://[::1]:8443/x"),
                {"method": "Page.frameNavigated", "sessionId": "S1", "params": {"frame": {"id": "F1",
                                                                                       "url": ORIGIN + "/home"}}},
                {"method": "Page.loadEventFired", "sessionId": "S1", "params": {}}]
        before = [{"name": "sid", "domain": "shop.example", "path": "/", "value": "0"},
                  {"name": "t", "domain": ".tracker.example", "path": "/", "value": "1"},
                  {"name": "sess", "domain": ".embedded.example", "path": "/", "value": "a"}]
        after = before[1:2] + [{"name": "sid", "domain": "shop.example", "path": "/", "value": "1"},
                               {"name": "sess", "domain": ".embedded.example", "path": "/", "value": "b"},
                               {"name": "s2", "domain": ".sso.example", "path": "/", "value": "x"},
                               {"name": "", "domain": ".ads.example", "path": "/", "value": "z"},
                               {"name": "ad", "domain": ".ads.example", "path": "/", "value": "9",
                                "partitionKey": {"topLevelSite": ORIGIN}}]
        cdp = FakeCdp(page(), [wave], (before, after))
        self.assertEqual(fill(cdp), (True, False, [{"origins": [ORIGIN, "https://sso.example"],
                                                    "cookies": [{"name": "ad", "domain": ".ads.example", "path": "/",
                                                                 "partitionKey": {"topLevelSite": ORIGIN}}],
                                                    "scopes": [".ads.example", ".embedded.example", ".shop.example",
                                                               ".sso.example"]}]))
        kept = fill(FakeCdp(page(), [list(wave)], (before, after)))[2][0]
        record = cdp_record = {key: kept[key] for key in ("origins", "cookies")}    # the part that the hub keeps
        self.assertEqual(lifecycle.browser_clear_valid(record), cdp_record)    # the hub's rule takes it as it is
        scripts = cdp.scripts()
        self.assertTrue(scripts and all(context == 7 for _, context in scripts), scripts)
        self.assertIn(json.dumps(LOGIN_VALUE["password"]), scripts[0][0])      # the value as one JSON string
        self.assertIn(f"location.origin!=={json.dumps(ORIGIN)}", scripts[0][0])
        self.assertEqual([p for m, p, _ in cdp.calls if m == "Target.attachToTarget"],
                         [{"targetId": "T1", "flatten": True}])     # only the tab of the login's origin

    def test_the_scripts_reach_the_dom_only_through_their_own_worlds_prototypes(self):
        """A page's markup can shadow a member of a form or of the document by a name (<input name="action"> makes
        form.action that element, so the check of the action passes and the submit sends the password elsewhere),
        and the isolated world shares those names; only the prototypes of the vault's own world are out of its reach.
        The live check of 18 November 2026 filled no such page."""
        scripts = [vault.signin_fill(ORIGIN, LOGIN_VALUE), vault.signin_check(ORIGIN),
                   vault.signin_code(ORIGIN, "123456"), vault.SIGNIN_EMPTY]
        for script in scripts:
            self.assertTrue(script.startswith("(()=>{" + vault.SIGNIN_DOM), script[:80])
            body = script[len("(()=>{" + vault.SIGNIN_DOM):]
            self.assertIsNone(re.search(r"\.(querySelector|querySelectorAll|action|form|requestSubmit|submit|"
                                        r"dispatchEvent|value|readyState)\b", body), body)
        self.assertIsNone(re.search(r"\b(document|[a-z])\.(querySelector|querySelectorAll|action|form|requestSubmit|"
                                    r"submit|dispatchEvent|value|readyState)\b", vault.SIGNIN_DOM))    # the Mac's

    NO_APP = "the apps' folder app/ is not in this tree (the published repository has none)"

    @unittest.skipUnless((Path(leftovers.ROOT) / "app").is_dir(), NO_APP)    # the published repository has no app/
    def test_the_scripts_dom_is_the_macs_own_byte_for_byte(self):
        """The Linux broker's DOM helpers are the Mac's (VaultBrowser.dom): the Mac's tests run them in a stand-in page
        (a field that form= gives to another form, an `input` inside `<svg>`), so a change of one copy alone fails
        here instead of going out unchecked."""
        swift = (Path(leftovers.ROOT) / "app/Sources/FleetVaultCore/VaultBrowser.swift").read_text(encoding="utf-8")
        body = re.search(r'static let dom = ((?:"(?:[^"\\\n]|\\.)*"\s*\+?\s*)+)', swift).group(1)
        mac = "".join(json.loads(f'"{part}"') for part in re.findall(r'"((?:[^"\\\n]|\\.)*)"', body))
        self.assertEqual(vault.SIGNIN_DOM, mac)

    @unittest.skipUnless((Path(leftovers.ROOT) / "app").is_dir(), NO_APP)
    def test_the_fill_the_code_and_the_check_are_the_macs_own(self):
        """The fill, the code and the check are the Mac's scripts (VaultBrowser.fillScript, otpScript, checkScript)
        with the same values in them and no line breaks: the Mac's flow tests run those in a stand-in page (a GET form
        that must go by POST, a field that form= gives to another form, an `input` inside `<svg>`, a form that moves
        while the values are typed, CSS that reads a field), so a change of one copy alone fails here."""
        swift = (Path(leftovers.ROOT) / "app/Sources/FleetVaultCore/VaultBrowser.swift").read_text(encoding="utf-8")
        otp = json.loads(re.search(r'static let otpSelector = ("(?:[^"\\\n]|\\.)*")', swift).group(1))
        self.assertEqual(otp, vault.SIGNIN_OTP)
        origin, code = "https://login.example", "135790"
        login = {"username": "user@example.test", "password": "pw-EXAMPLE-1"}
        values = {"\\(dom)": vault.SIGNIN_DOM, "\\(origin)": json.dumps(origin),
                  "\\(try jsonString(origin))": json.dumps(origin),
                  "\\(try jsonString(login.username))": json.dumps(login["username"]),
                  "\\(try jsonString(login.password))": json.dumps(login["password"]),
                  "\\(try jsonString(otpSelector))": json.dumps(otp), "\\(try jsonString(code))": json.dumps(code)}

        def mac(name):
            text = re.search(r'static func %s\(.*?"""[ ]*\n(.*?)\n[ ]*"""' % name, swift, re.S).group(1)
            lines = [line.strip() for line in text.split("\n")]
            self.assertTrue(all(line.endswith((";", "})()")) for line in lines), lines)     # no break that JS reads
            text = "".join(lines)
            for key, value in values.items():
                text = text.replace(key, value)
            self.assertNotIn("\\(", text, name)
            return text
        self.assertEqual(vault.signin_fill(origin, login), mac("fillScript"))
        self.assertEqual(vault.signin_code(origin, code), mac("otpScript"))
        self.assertEqual(vault.signin_check(origin), mac("checkScript"))

    def test_the_first_look_after_a_submit_waits_as_the_macs_one_look_does(self):
        """Each look at the page wipes a password or a code that is still in it, and a page's own handler may still
        read its field after the submit (a captcha, then its own submit): the first look comes `first` seconds after
        the fill, as the Mac's one look comes 3 s after it, and not at the first tick."""
        cdp = FakeCdp(page(), [], ([], []))
        timed, call = [], cdp.call

        def timing(method, params=None, session=None):
            if method == "Runtime.evaluate":
                timed.append((vault.time.monotonic(), params["expression"]))
            return call(method, params, session)
        cdp.call = timing
        self.assertTrue(fill(cdp, first=0.3)[0])
        filled = next(at for at, script in timed if "secret(p," in script)
        looked = next(at for at, script in timed if "'otp':" in script and at > filled)
        self.assertGreaterEqual(looked - filled, 0.3)
        self.assertEqual(vault.SIGNIN_FIRST_LOOK, 3.0)

    def test_a_state_counts_only_once_the_tab_is_quiet(self):
        """A page that a widget's script changes, a single sign-on page after the landing page, and a page between two
        steps on another site: the broker answers, and reads the cookies for its record, only after the tab had no new
        top-level page, document request or load for `quiet` seconds (plan 04: after its redirects end)."""
        late = [document("https://sso.example/saml")]
        cdp = FakeCdp(page(checks=("none",)), [[], late, [], []], ([], []))
        signed, _, kept = fill(cdp, quiet=0.2, tick=0.05)
        self.assertEqual((signed, kept[0]["origins"]), (True, [ORIGIN, "https://sso.example"]))
        cdp = FakeCdp(page(checks=("wrong-origin", "none")), [], ([], []))      # it passes through another site
        self.assertEqual(fill(cdp, quiet=0.2, tick=0.05)[:2], (True, False))
        # a widget's frame that changes its own history all the time keeps the tab open no longer than the main frame
        widget = [{"method": "Page.navigatedWithinDocument", "sessionId": "S1", "params": {"frameId": "F9"}}]
        start = vault.time.monotonic()
        cdp = FakeCdp(page(checks=("none",)), [widget] * 40, ([], []))
        self.assertEqual((fill(cdp, quiet=0.2, tick=0.05, step=2.0)[0], vault.time.monotonic() - start < 1.0),
                         (True, True))

    def test_a_sign_in_that_is_not_confirmed_or_breaks_empties_its_fields_and_keeps_its_record(self):
        """The plan: a field that stays filled after a failed sign-in is cleared before the broker answers. So after
        any fill: a page that still asks for the login, a fill that stopped after it may have typed, and an error of
        the connection all empty the fields, and the hub still gets the record."""
        cdp = FakeCdp(page(checks=("form",)), [], ([], []))
        signed, _, kept = fill(cdp, step=0.05)
        self.assertEqual((signed, len(kept)), (False, 1))
        self.assertIn("'emptied'", cdp.scripts()[-1][0])
        # a new page that loaded with the form again ends the wait at once (a wrong password); a load of the page from
        # before the submit does not
        late_load = {"method": "Page.loadEventFired", "sessionId": "S1", "params": {}}
        moved = {"method": "Page.frameNavigated", "sessionId": "S1",
                 "params": {"frame": {"id": "F1", "url": ORIGIN + "/"}}}
        for waves, quick in (([[late_load, moved, late_load]], True), ([[late_load]], False)):
            start = vault.time.monotonic()
            signed, _, _ = fill(FakeCdp(page(checks=("form",)), waves, ([], [])), step=0.6)
            self.assertEqual((signed, vault.time.monotonic() - start < 0.3), (False, quick), waves)
        # a fill that stopped after it may have typed (an answer that is none of the refusals before typing)
        for answer in (None, "moved"):          # (a page that signs in after a fill with no answer is taken)
            cdp = FakeCdp(page(fill=answer, checks=("form",)), [], ([], []), tabs=[{"type": "page", "targetId": "T1",
                                                                                     "url": ORIGIN + "/login"}])
            with self.assertRaises(vault.Refused):
                fill(cdp)
            self.assertIn("'emptied'", cdp.scripts()[-1][0], answer)
        # an error of the connection after the fill: the fields are emptied as far as it goes, the record is kept
        cdp = FakeCdp(page(), [], ([], []), lost="the DevTools connection to the agent's browser failed")
        kept = []
        with self.assertRaisesRegex(vault.Refused, "connection"):
            vault.signin_page(cdp, LOGIN_VALUE, None, kept.append, **QUICK)
        self.assertEqual((kept, "'emptied'" in cdp.scripts()[-1][0]),
                         ([{"origins": [ORIGIN], "cookies": [], "scopes": []}], True))
        # a form that sends elsewhere, and a page of another origin, get no fill at all and nothing to empty
        for refusal in ("wrong-action", "wrong-origin", "no-form"):
            cdp = FakeCdp(page(fill=refusal), [], ([], []))
            with self.assertRaises(vault.Refused):
                fill(cdp)
            self.assertFalse(any("'emptied'" in s for s, _ in cdp.scripts()), refusal)
        with self.assertRaisesRegex(vault.Refused, "no tab of the agent's browser shows https://shop.example"):
            fill(FakeCdp(page(), [], ([], []), tabs=[]))
        # a form that the vault held (it would send by GET, in the page's address) and a field that takes no secret
        # are emptied and named in the refusal, so that the agent does not look for another form
        for answer, words in (("not-sent", "sent nothing that the vault saw: it sends by GET.*not valid"),
                              ("bad-field", "types no secret into"), (None, "no answer, and.*no other tab")):
            cdp, kept = FakeCdp(page(fill=answer, checks=("form",)), [], ([], [])), []
            with self.assertRaisesRegex(vault.Refused, words):
                vault.signin_page(cdp, LOGIN_VALUE, None, kept.append, **QUICK)
            self.assertIn("'emptied'", cdp.scripts()[-1][0], answer)
            self.assertEqual(len(kept), 0 if answer == "bad-field" else 1, answer)     # where a submit can have gone
        # more than one tab on the login's origin: refuse before attaching to any tab or running any script
        two = [{"type": "page", "targetId": "T1", "url": ORIGIN + "/login"},
               {"type": "page", "targetId": "T2", "url": ORIGIN + "/account"}]
        cdp = FakeCdp(page(fill="filled", checks=("none",)), [], ([], []), tabs=two)
        with self.assertRaisesRegex(vault.Refused, "more than one tab"):
            fill(cdp)
        self.assertEqual(cdp.scripts(), [])
        self.assertFalse(any(m == "Target.attachToTarget" for m, _, _ in cdp.calls))
        # a single tab whose fill answered not-sent or None: watched and never retried on another tab
        signed, _, kept = fill(FakeCdp(page(fill="not-sent"), [], ([], [])))
        self.assertEqual((signed, len(kept)), (True, 1))         # the hidden submit signed in
        for shown in ("otp", "wrong-origin"):       # it went: a code page (a login with no seed) or another site
            for answer in ("not-sent", None):
                signed, _, kept = fill(FakeCdp(page(fill=answer, checks=(shown,)), [], ([], [])))
                self.assertEqual((signed, len(kept)), (False, 1), (shown, answer))      # signin's own words, no retry
        for answer in ("not-sent", None):           # it went, and the site gave its form back on a new page, also
            for waves in ([[late_load, moved, late_load]], [[moved]]):     # one whose load has not come yet
                signed, _, kept = fill(FakeCdp(page(fill=answer, checks=("form",)), waves, ([], [])), step=0.6)
                self.assertEqual((signed, len(kept)), (False, 1), (answer, waves))  # no "ask again" to a wrong password
        # the code step: a field that takes no code is a refusal at once; a code that can have gone is watched, and
        # its refusal says so where the page does not sign in
        for answer, words in (("bad-field", "types no code into"),
                              ("not-sent", "code form on .* sent nothing.*can have gone"),
                              (None, "code page on .* no answer, and")):
            cdp = FakeCdp(page(checks=("otp",), code=answer), [], ([], []))
            with self.assertRaisesRegex(vault.Refused, words):
                fill(cdp, code=lambda: "135790")
            self.assertIn("'emptied'", cdp.scripts()[-1][0], answer)
        self.assertEqual(fill(FakeCdp(page(checks=("otp", "none"), code="not-sent"), [], ([], [])),
                              code=lambda: "135790")[:2], (True, True))
        self.assertEqual(fill(FakeCdp(page(checks=("otp", "none"), code=None), [], ([], [])),
                              code=lambda: "135790")[:2], (True, False))     # a code with no answer that went

    def fill_in_node(self):
        """run_js(fields, action, override): vault.signin_fill run by Node on a small page of `fields`, each
        [type, autocomplete, value, form (0 or 1), hidden-how]; the answer, the values before and after pagehide, the
        forms submitted and each field's events."""
        import shutil
        if not shutil.which("node"):
            if os.environ.get("CI"):
                self.fail("needs Node to run vault.signin_fill in CI")
            self.skipTest("needs Node to run vault.signin_fill")
        js = vault.signin_fill(ORIGIN, LOGIN_VALUE)

        def run_js(fields, action=ORIGIN + "/signup", override=None):
            harness = r"""
                const specs = %s;
                const origin = %s;
                const actionUrl = %s;
                const override = %s || {};
                const submissions = [];
                const listeners = [];
                const location = { origin, href: origin + '/signup' };
                class EventTarget {
                    addEventListener(type, fn, opts) { listeners.push({ target: this, type, fn, opts }); }
                    removeEventListener(type, fn) {
                        for (let i = listeners.length - 1; i >= 0; i--)
                            if (listeners[i].target === this && listeners[i].type === type && listeners[i].fn === fn)
                                listeners.splice(i, 1);
                    }
                    dispatchEvent(ev) { this.events.push(ev.type); return true; }
                }
                class Node extends EventTarget { get parentElement() { return null; } }
                class DOMRectReadOnly {
                    constructor(w, h) { this._w = w; this._h = h; }
                    get width() { return this._w; }
                    get height() { return this._h; }
                }
                class Element extends Node {
                    getAttribute(n) { return Object.prototype.hasOwnProperty.call(this.attrs, n) ? this.attrs[n] : null; }
                    setAttribute(n, v) { this.attrs[n] = String(v); }
                    removeAttribute(n) { delete this.attrs[n]; }
                    hasAttribute(n) { return Object.prototype.hasOwnProperty.call(this.attrs, n); }
                    checkVisibility(opts) {
                        const h = this._hidden || '';
                        if (h === 'display') return false;
                        if (h === 'opacity' && opts && opts.checkOpacity) return false;
                        if (h === 'visibility' && opts && opts.checkVisibilityCSS) return false;
                        return true;
                    }
                    getBoundingClientRect() {
                        const h = this._hidden || '';
                        return new DOMRectReadOnly(h === 'thin' ? 1 : 100, h === 'flat' ? 1 : 20);
                    }
                    closest(sel) {
                        const h = this._hidden || '';
                        return (h === 'aria' || h === 'inert') ? this : null;
                    }
                    matches(sel) {
                        if (sel === ':disabled') return (this._hidden || '') === 'disabled';
                        if (sel === 'input[type=email],input[type=text],input:not([type])')
                            return this instanceof HTMLInputElement && ['email', 'text', ''].includes(this.type);
                        return false;
                    }
                }
                class HTMLElement extends Element { get style() { return this._style; } }
                class CSSStyleDeclaration {
                    constructor(el) { this.el = el; this.map = {}; }
                    setProperty(n, v) { this.map[n] = v; }
                    getPropertyValue(n) {
                        if (override[this.el.idx] && Object.prototype.hasOwnProperty.call(override[this.el.idx], n))
                            return override[this.el.idx][n];
                        const s = { 'transition-property': 'transition', 'animation-name': 'animation' }[n] || n;
                        return this.map[s] || '';
                    }
                }
                class HTMLFormElement extends HTMLElement {
                    constructor(id, act) { super(); this.id = id; this._action = act; this._method = 'post'; this.attrs = {}; }
                    get action() { return this._action; }
                    get method() { return this._method; }
                    get noValidate() { return false; }
                    get elements() { return inputs.filter(x => x._form === this); }
                    requestSubmit() {
                        submissions.push(this.id);
                        const ev = new Event('submit', { bubbles: true });
                        ev._target = this;
                        listeners.filter(l => l.target === window && l.type === 'submit').slice().forEach(l => l.fn(ev));
                    }
                    submit() { submissions.push(this.id); }
                }
                class HTMLInputElement extends HTMLElement {
                    constructor(spec, idx) {
                        super(); this.idx = idx; this._type = spec[0]; this._form = forms[spec[3] || 0];
                        this.attrs = {}; if (spec[1]) this.attrs.autocomplete = spec[1];
                        this._value = spec[2] || ''; this._hidden = spec[4] || '';
                        this.events = []; this._style = new CSSStyleDeclaration(this);
                    }
                    get form() { return this._form; }
                    get type() { return this._type; }
                    get willValidate() { return false; }
                    get value() { return this._value; }
                    set value(v) { this._value = String(v); }
                }
                class HTMLButtonElement extends HTMLElement {}
                class HTMLSelectElement extends HTMLElement {}
                class HTMLTextAreaElement extends HTMLElement {}
                class HTMLDialogElement extends HTMLElement {}
                class ValidityState {}
                class Event {
                    constructor(t, o) { this.type = t; this.bubbles = !!(o && o.bubbles); this._target = null; this._prevented = false; }
                    get target() { return this._target; }
                    get defaultPrevented() { return this._prevented; }
                    preventDefault() { this._prevented = true; }
                    stopImmediatePropagation() {}
                }
                class Document extends Node {
                    querySelector(s) { return this.querySelectorAll(s)[0] || null; }
                    querySelectorAll(s) {
                        if (s === 'input[type=password]') return inputs.filter(i => i._type === 'password');
                        if (s === 'button,input') return inputs.slice();
                        return [];
                    }
                }
                const window = new EventTarget();
                const document = new Document();
                const forms = [new HTMLFormElement(0, actionUrl), new HTMLFormElement(1, origin + '/other')];
                const inputs = specs.map((s, i) => new HTMLInputElement(s, i));
                function getComputedStyle(el) { return el._style; }
                const answer = %s;
                const beforeHide = inputs.map(i => i._value);
                const events = inputs.map(i => i.events.slice());
                listeners.filter(l => l.target === window && l.type === 'pagehide').forEach(l => l.fn({ type: 'pagehide' }));
                const afterHide = inputs.map(i => i._value);
                console.log(JSON.stringify({ answer, beforeHide, afterHide, submissions, events }));
            """ % (json.dumps(fields), json.dumps(ORIGIN), json.dumps(action), json.dumps(override or {}), js)
            proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)
        return run_js

    def test_the_fill_takes_the_first_visible_password_field(self):
        """A hidden password field ahead of the visible one (another form's, or the same form's) gets neither the
        password nor the submit: the fill takes the first password field that the Mac's `seen` test shows, and a page
        whose password fields are all hidden gets nothing ('no-form')."""
        run_js = self.fill_in_node()
        for how in ("display", "opacity", "visibility", "thin", "flat", "disabled", "aria", "inert"):
            with self.subTest(hidden=how, form="other"):
                res = run_js([["password", "current-password", "", 1, how], ["email", "username"],
                              ["password", "current-password"]], action=ORIGIN + "/login")
                self.assertEqual(res["answer"], "filled")
                self.assertEqual(res["submissions"], [0])
                self.assertEqual(res["events"][0], [])
                self.assertEqual(res["events"][2], ["input", "change", "input", "change"])   # filled, then wiped
                self.assertEqual(res["beforeHide"], ["", LOGIN_VALUE["username"], ""])
            with self.subTest(hidden=how, form="same"):
                res = run_js([["email", "username"], ["password", "current-password", "", 0, how],
                              ["password", "current-password"]], action=ORIGIN + "/login")
                self.assertEqual(res["answer"], "filled")
                self.assertEqual(res["submissions"], [0])
                self.assertEqual(res["events"][1], [])
                self.assertEqual(res["events"][2], ["input", "change", "input", "change"])
            with self.subTest(hidden=how, form="none visible"):
                res = run_js([["email", "username"], ["password", "current-password", "", 0, how]],
                             action=ORIGIN + "/login")
                self.assertEqual(res["answer"], "no-form")
                self.assertEqual(res["submissions"], [])
                self.assertEqual(res["beforeHide"], ["", ""])
                self.assertEqual(res["events"], [[], []])

    def test_signup_new_password_fills_without_submit_and_leaves_name_empty(self):
        """A sign-up / password-creation form (autocomplete=new-password) fills only marked new-password fields with
        secret(), leaves a name field before the password untouched, never submits, wipes on pagehide, and keeps the
        origin/cookie record without calling SIGNIN_EMPTY."""
        run_js = self.fill_in_node()
        pw = LOGIN_VALUE["password"]
        # Name field before password + email + new-password + confirmation: name and email stay empty, both passwords
        # fill, form never submits, and pagehide wipes both passwords.
        for name_field in (["text", "name"], ["", "name"], ["text", "given-name"]):
            with self.subTest(name_field=name_field):
                res = run_js([name_field, ["email", "email"], ["password", "new-password"],
                              ["password", "new-password"]])
                self.assertEqual(res["answer"], "filled-password-only")
                self.assertEqual(res["beforeHide"], ["", "", pw, pw])
                self.assertEqual(res["afterHide"], ["", "", "", ""])
                self.assertEqual(res["submissions"], [])
                self.assertEqual(res["events"], [[], [], ["input", "change"], ["input", "change"]])

        # Change-password form: current-password stays empty; only new-password fields in that form fill; no submit.
        chg = run_js([["text", "name", "Pat"], ["password", "current-password"],
                      ["password", "section-account new-password"], ["password", "new-password"],
                      ["password", "new-password", "", 1]])
        self.assertEqual(chg["answer"], "filled-password-only")
        self.assertEqual(chg["beforeHide"], ["Pat", "", pw, pw, ""])
        self.assertEqual(chg["submissions"], [])

        # Visible current-password with a hidden new-password submits as a normal sign-in.
        for how in ("display", "opacity", "visibility", "thin", "flat", "disabled", "aria", "inert"):
            with self.subTest(hidden=how):
                norm = run_js([["email", "username"], ["password", "current-password"],
                               ["password", "new-password", "", 0, how]])
                self.assertEqual(norm["answer"], "filled")
                self.assertEqual(norm["submissions"], [0])
                self.assertEqual(norm["beforeHide"], [LOGIN_VALUE["username"], "", ""])  # wiped after submit
                self.assertEqual(norm["events"][2], [])

        # Cross-origin sign-up form refuses before typing anything.
        away = run_js([["text", "name"], ["password", "new-password"]], action="https://evil.example/steal")
        self.assertEqual(away["answer"], "wrong-action")
        self.assertEqual(away["beforeHide"], ["", ""])
        self.assertEqual(away["submissions"], [])

        # CSS-beaten second new-password field wipes the first field and refuses as bad-field.
        beaten = run_js([["text", "name"], ["password", "new-password"], ["password", "new-password"]],
                        override={"2": {"field-sizing": "content"}})
        self.assertEqual(beaten["answer"], "bad-field")
        self.assertEqual(beaten["beforeHide"], ["", "", ""])
        self.assertEqual(beaten["submissions"], [])

        # End-to-end vault.signin_page + vault.signin on filled-password-only: keeps record, never wipes, never settles.
        cdp = FakeCdp(page(fill="filled-password-only"), [], ([], []))
        kept = []
        self.assertEqual(vault.signin_page(cdp, LOGIN_VALUE, lambda: "123456", kept.append, **QUICK),
                         ("password_only", False))
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["origins"], [ORIGIN])
        self.assertFalse(any("'emptied'" in s for s, _ in cdp.scripts()))
        self.assertFalse(any("'otp':" in s for s, _ in cdp.scripts()))

        lock = threading.Lock()
        with tempfile.TemporaryDirectory() as runtime, lock, \
                patch.object(vault, "BROWSER_RUN", runtime), \
                patch.object(vault, "LocalStore", lambda conf: None), \
                patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 8002)), \
                patch.object(vault, "signin_port", lambda user, path=None: 9312), \
                patch.object(vault, "confirm_job", lambda conf, job, kind: {"login": LOGIN, "job": job, "task": "T-9", "db": "db-1"}), \
                patch.object(vault, "open_login", lambda conf, ref, task, store: (dict(LOGIN_VALUE), "Shop", None)), \
                patch.object(vault, "protect", lambda *a: None), \
                patch.object(vault, "hub", lambda conf, m, p, b=None: (200, {"ok": True, "job": b["job"]})), \
                patch.object(vault, "SigninCdp", lambda *a, **k: FakeCdp(page(fill="filled-password-only"), [], ([], []))):
            os.mkdir(os.path.join(runtime, "beta"))
            vault.BrowserProxies().pages("fleet-beta", {"task": ["db-1", "T-9"]})
            conf = {"agent": "beta", "_lock": lock, "socket": os.path.join(runtime, "vault.sock")}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            answer = vault.signin(conf, 9, os.getuid())
        self.assertEqual(answer, {"ok": True, "v": vault.PROTOCOL, "job": 9, "origin": ORIGIN, "label": "Shop",
                                  "authenticator": False, "password_only": True})

    def test_the_whole_fills_limit_ends_the_wait_and_leaves_the_clean_up_its_own_seconds(self):
        """After the limit nothing more is sent and no wait spins; the fields are emptied all the same, because the
        clean-up has its own few seconds."""
        cdp = FakeCdp(page(checks=("form",)), [], ([], []))
        cdp.limit = vault.time.monotonic() - 1
        start = vault.time.monotonic()
        signed, _, kept = fill(cdp, step=20.0)
        self.assertEqual((signed, vault.time.monotonic() - start < 1, len(kept)), (False, True, 1))
        self.assertIn("'emptied'", cdp.scripts()[-1][0])
        self.assertGreater(cdp.limit, vault.time.monotonic() + vault.SIGNIN_CLEANUP - 2)
        sent = []
        late = vault.SigninCdp.__new__(vault.SigninCdp)
        late.limit, late.last, late.timeout = vault.time.monotonic() - 1, 0, 5
        late.sock = types.SimpleNamespace(sendall=sent.append)
        with self.assertRaisesRegex(vault.Refused, "ran out of its time"):
            late.call("Page.enable")
        self.assertEqual(sent, [])

    def test_a_kept_event_holds_only_what_the_wait_reads(self):
        """An agent's own listener can send large events: the broker keeps only the few fields that its wait reads,
        and no event of another kind."""
        c = vault.SigninCdp.__new__(vault.SigninCdp)
        c.events, c.kept, c.size = [], 0, 100
        c.keep({"method": "Page.loadEventFired", "sessionId": "S1", "params": {"timestamp": 1, "junk": [{}] * 1000}})
        c.keep({"method": "Network.requestWillBeSent", "params": {"type": "Script", "request": {"url": "https://x/"}}})
        c.keep({"method": "Runtime.consoleAPICalled", "params": {}})
        self.assertEqual(c.events, [{"method": "Page.loadEventFired", "sessionId": "S1",
                                     "params": {"type": None, "frameId": None, "request": {"url": None},
                                                "frame": {"id": None, "url": None, "parentId": None}}}])
        c.events, c.kept, c.size = [], 0, 32        # a flood of small events: each counts 1 KiB at least
        for _ in range(vault.SIGNIN_KEPT // vault.SIGNIN_EVENT + 10):
            c.keep({"method": "Page.loadEventFired", "params": {}})
        self.assertEqual(len(c.events), vault.SIGNIN_KEPT // vault.SIGNIN_EVENT)

    def test_an_authenticator_code_goes_in_where_the_site_asks_for_one(self):
        cdp = FakeCdp(page(checks=("otp", "none")), [], ([], []))
        self.assertEqual(fill(cdp, lambda: "123456")[:2], (True, True))
        self.assertTrue(any('"123456"' in s for s, _ in cdp.scripts()))
        # the broker's code is the helper's own rule
        for at in (59, 1111111109, 2000000000):
            self.assertEqual(vault.totp_now(LOGIN_VALUE["totp"], at=at), fleet.totp_code(LOGIN_VALUE["totp"], at=at))

    def test_upload_keeps_the_selected_workspace_file_when_the_original_path_changes(self):
        import ports
        import socket
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            workspace, staging, uploads = [root / name for name in ("fleet-work", "staging", "uploads")]
            for folder in (workspace, staging, uploads):
                folder.mkdir()
            uploads.chmod(0o2750)
            report, download = workspace / "report.txt", staging / "result.txt"
            report.write_bytes(b"selected")
            download.write_bytes(b"download")
            uid = os.getuid()
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(root / "upload.sock"))
                listener.listen(1)
                listener.settimeout(3)
                def serve():
                    conn, _ = listener.accept()
                    with conn:
                        ports.browser_upload_send(conn, str(workspace), str(staging), uid, uid)
                thread = threading.Thread(target=serve)
                thread.start()
                try:
                    upstream = FakeCdp(lambda _: "ok")
                    proxy = vault.BrowserChannel.__new__(vault.BrowserChannel)
                    proxy.up, proxy.staging = upstream, str(staging)
                    selection = {"objectId": "node", "backendNodeId": 10, "files": [str(report), str(download)]}
                    self.assertEqual(proxy.upload(selection, "S"), {})
                finally:
                    thread.join(5)
                self.assertFalse(thread.is_alive())
            report.unlink()
            report.symlink_to(download)
            method, params, session = upstream.calls[-1]
            self.assertEqual((method, session, params["backendNodeId"]), ("DOM.setFileInputFiles", "S", 10))
            copies = [Path(path) for path in params["files"]]
            self.assertEqual([p.name for p in copies], [report.name, download.name])
            self.assertEqual([p.read_bytes() for p in copies], [b"selected", b"download"])
            self.assertTrue(all(uploads in p.parents and p.stat().st_mode & 0o777 == 0o640 for p in copies))
            (workspace / "sub").symlink_to(staging, target_is_directory=True)
            private = root / "outside.txt"
            private.write_bytes(b"outside")
            os.link(private, workspace / "linked")
            for path in (str(report), str(workspace / "sub" / download.name), str(private),
                         str(workspace / "linked"), str(workspace) + "/../outside.txt"):
                with self.subTest(path=path), self.assertRaises((ports.Refused, OSError)):
                    with os.fdopen(ports.browser_upload_file(path, str(workspace), str(staging), uid, uid), "rb"):
                        pass

    def test_only_the_dedicated_browser_uid_can_receive_a_broker_fill(self):
        agent = types.SimpleNamespace(pw_name="fleet-beta", pw_uid=8001, pw_gid=8001)
        owner = types.SimpleNamespace(pw_name="fleet-browser-beta", pw_uid=8021, pw_gid=8021,
                                      pw_dir="/home/fleet-browser-beta", pw_shell="/usr/sbin/nologin")
        groups = {"fleet-agents": types.SimpleNamespace(gr_gid=1100, gr_mem=[agent.pw_name]),
                  "fleet-browsers": types.SimpleNamespace(gr_gid=1101, gr_mem=[owner.pw_name])}
        with patch.object(vault.pwd, "getpwuid", return_value=agent), \
                patch.object(vault.pwd, "getpwnam", return_value=owner) as lookup, \
                patch.object(vault.grp, "getgrnam", side_effect=groups.__getitem__):
            self.assertEqual(vault.browser_pair(8001), ("fleet-beta", 8021))
            lookup.assert_called_once_with("fleet-browser-beta")
            groups["fleet-agents"].gr_mem.append(owner.pw_name)
            with self.assertRaises(vault.Refused):     # an existing agent named browser-beta
                vault.browser_pair(8001)
            groups["fleet-agents"].gr_mem.remove(owner.pw_name)
            for uid in (0, 8001):
                owner.pw_uid = uid
                with self.assertRaises(vault.Refused):
                    vault.browser_pair(8001)

    def test_cdp_commands_and_events_respect_the_browser_profile_and_new_signed_origins(self):
        tabs = [{"type": "page", "targetId": "public", "url": "https://docs.example/"},
                {"type": "page", "targetId": "private", "url": ORIGIN + "/login?token=hidden", "title": "hidden"}]
        browser = FakeCdp(lambda _: "ok", tabs=tabs)
        browser.port = 9312
        browser.world_ids = {("S1", 1): {"uniqueId": "document-1", "origin": "https://docs.example",
                                        "auxData": {"frameId": "F1", "isDefault": True}},
                             ("S1", 2): {"uniqueId": "private-world", "name": "fleet-locator-test"}}
        with tempfile.TemporaryDirectory() as runtime:
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            vault.browser_records(conf, "fleet-beta", "existing", {"origins": [ORIGIN], "cookies": []})
            proxy = vault.BrowserChannel(browser, conf, "fleet-beta", 8001)
            proxy.sessions = {"S1": "public", "S2": "private"}
            call = lambda method, params=None, session="S1": proxy.command({
                "id": 51, "sessionId": session, "method": method, "params": params or {}})
            blocked = {"id": 51, "sessionId": "S1", "error": {"code": -32000, "message": "CDP_METHOD_BLOCKED"}}
            for method in ("Network.getAllCookies", "Network.getCookies", "Storage.getCookies", "Storage.setCookies",
                           "Network.setCookie", "Fetch.getResponseBody", "Target.sendMessageToTarget",
                           "Fetch.enable", "SystemInfo.getInfo", "Memory.getDOMCounters", "Profiler.enable",
                           "HeapProfiler.enable", "DOM.setFileInputFiles", "Browser.setDownloadBehavior"):
                self.assertEqual(call(method, {"downloadPath": "/var/lib", "behavior": "allow"}), blocked, method)
            self.assertEqual(call("Browser.setDownloadBehavior", {"behavior": "allow", "downloadPath": proxy.staging}),
                             {"id": 51, "sessionId": "S1", "result": {}})
            self.assertEqual(call("Runtime.evaluate", {"expression": "document.title"})["result"]["result"]["value"], "ok")
            self.assertEqual(browser.calls[-1][1]["uniqueContextId"], "document-1")
            self.assertEqual(call("Runtime.evaluate", {"expression": "1", "contextId": 2}), blocked)
            self.assertEqual(call("Runtime.getProperties", {"objectId": "unknown"}), blocked)
            self.assertEqual(call("Runtime.evaluate", session="S2")["error"], blocked["error"])
            infos = proxy.command({"id": 1, "method": "Target.getTargets"})["result"]["targetInfos"]
            self.assertNotIn("hidden", json.dumps(infos))
            self.assertIsNone(proxy.event({"method": "Network.requestWillBeSentExtraInfo", "sessionId": "S2",
                                           "params": {"headers": {"Cookie": "hidden"}}}))
            event = proxy.event({"method": "Network.requestWillBeSent", "sessionId": "S1", "params": {
                "requestId": "R1", "request": {"method": "POST", "url": "https://docs.example/", "postData": "hidden",
                                               "headers": {"Cookie": "hidden"}}}})
            self.assertNotIn("hidden", json.dumps(event))
            recorded = {"origins": ["https://docs.example"], "cookies": []}
            vault.browser_records(conf, "fleet-beta", LOGIN, recorded)
            listed = proxy.visible(dict(tabs[0], url="https://docs.example/callback?code=private", title="private"))
            self.assertEqual((listed["url"], listed["title"]), ("https://docs.example/", ""))
            with patch.object(vault, "browser_clear") as clear:
                vault.browser_revoke(conf, "fleet-beta", browser, {"login": LOGIN, "origins": ["https://other.example"]})
                clear.assert_called_once_with(browser, recorded)
            self.assertEqual(vault.browser_mark(conf, "fleet-beta"), {ORIGIN, *recorded["origins"]})
            for method in ("Runtime.evaluate", "Runtime.callFunctionOn", "Page.addScriptToEvaluateOnNewDocument",
                           "DOM.resolveNode", "Network.getResponseBody"):
                self.assertEqual(call(method), blocked, method)

            with patch.object(vault, "read_private", side_effect=AssertionError("parsed unchanged record")):
                for method in ("Page.captureScreenshot", "Page.startScreencast", "Input.insertText", "Page.reload",
                               "DOM.getDocument", "CSS.getComputedStyleForNode", "Accessibility.getFullAXTree"):
                    self.assertIn("result", call(method), method)
            with patch.object(vault, "SIGNING", {8001}):
                self.assertEqual(call("Page.captureScreenshot"), blocked)
                cast = {"method": "Page.screencastFrame", "sessionId": "S1",
                        "params": {"sessionId": 3, "metadata": {"timestamp": 10}, "data": "image"}}
                self.assertIsNone(proxy.event(cast))
                self.assertEqual(browser.calls[-1], ("Page.screencastFrameAck", {"sessionId": 3}, "S1"))
            conf["_last_fill"] = {8001: 11}
            self.assertIsNone(proxy.event(cast))
            cast["params"]["metadata"]["timestamp"] = 12
            self.assertEqual(proxy.event(cast)["params"]["data"], "image")
            for url in ("http://127.0.0.1:9312", "http://localhost:9312", "http://[::1]:9312", "http://127.1:9312"):
                self.assertEqual(call("Page.navigate", {"url": url}), blocked)
                result = proxy.command({"id": 8, "method": "Target.createTarget", "params": {"url": url}})
                self.assertEqual(result["error"], blocked["error"])

    def test_a_signed_frames_fragment_and_each_address_of_a_fill_stay_hidden(self):
        """Page.Frame keeps an address's `#...` apart from its url, and an OAuth implicit flow (or Supabase) puts
        `#access_token=...&refresh_token=...` there. A frame of a signed origin never passes its fragment, in a reply
        of Page.getFrameTree or Page.getResourceTree, nor in Page.frameNavigated or Page.documentOpened. While a
        sign-in fills, its redirects reach origins that the mark holds only once the fill ended, so each address of
        each origin gives its origin alone then. Bug: the agent reads the refresh token and uses it outside the
        browser."""
        token = "#access_token=hidden&refresh_token=hidden"
        tree = {"frameTree": {"frame": {"id": "F1", "url": ORIGIN + "/auth", "urlFragment": token, "securityOrigin": ORIGIN},
                              "childFrames": [{"frame": {"id": "F2", "url": "https://docs.example/page",
                                                         "urlFragment": "#part", "securityOrigin": "https://docs.example"}}],
                              "resources": [{"url": ORIGIN + "/callback?code=hidden", "type": "Document"}]}}

        class Tree(FakeCdp):
            def call(self, method, params=None, session=None):
                if method in ("Page.getFrameTree", "Page.getResourceTree"):
                    return json.loads(json.dumps(tree))
                return super().call(method, params, session)
        browser = Tree(lambda _: "ok", tabs=[{"type": "page", "targetId": "public", "url": "https://docs.example/"}])
        browser.port = 9312
        with tempfile.TemporaryDirectory() as runtime:
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            vault.browser_records(conf, "fleet-beta", LOGIN, {"origins": [ORIGIN], "cookies": []})
            proxy = vault.BrowserChannel(browser, conf, "fleet-beta", 8001)
            proxy.sessions = {"S1": "public"}
            for method in ("Page.getFrameTree", "Page.getResourceTree"):
                answer = proxy.command({"id": 3, "sessionId": "S1", "method": method})["result"]["frameTree"]
                self.assertNotIn("hidden", json.dumps(answer), method)
                self.assertEqual(answer["frame"]["url"], ORIGIN + "/")
                self.assertEqual(answer["childFrames"][0]["frame"]["urlFragment"], "#part")    # not a signed frame
            for method in ("Page.frameNavigated", "Page.documentOpened"):
                event = {"method": method, "sessionId": "S1", "params": {"frame": dict(tree["frameTree"]["frame"])}}
                self.assertNotIn("hidden", json.dumps(proxy.event(event)), method)
            redirect = {"method": "Page.frameNavigated", "sessionId": "S1", "params": {"type": "Navigation", "frame": {
                "id": "F1", "url": "https://app.example/auth", "urlFragment": token, "securityOrigin": "https://app.example"}}}
            self.assertIn("hidden", json.dumps(proxy.event(json.loads(json.dumps(redirect)))))     # no sign-in runs
            with patch.object(vault, "SIGNING", {8001}):
                passed = proxy.event(json.loads(json.dumps(redirect)))
            self.assertNotIn("hidden", json.dumps(passed))
            self.assertEqual(passed["params"]["frame"]["url"], "https://app.example/")

    def test_a_selector_cannot_spell_a_password_on_a_signed_page(self):
        """React copies a controlled field's value into its value attribute, and `input[type=password][value^="a"]`
        matches only while that value starts with `a`: a node for each right guess gives the password one character at
        a time. On a signed page, and on a page with a signed frame, DOM.querySelector and DOM.querySelectorAll refuse
        a selector with `[` or an escape; a plain selector, and any selector on another page, pass."""
        children = {"S1": [], "S2": [], "S3": [ORIGIN + "/embed"]}

        class Frames(FakeCdp):
            def call(self, method, params=None, session=None):
                if method == "Page.getFrameTree":
                    return {"frameTree": {"frame": {"id": "F", "url": "https://docs.example/"}, "childFrames": [
                        {"frame": {"id": "C", "url": url}} for url in children[session]]}}
                if method.startswith("DOM.querySelector"):
                    self.calls.append((method, params, session))
                    return {"nodeId": 5} if method == "DOM.querySelector" else {"nodeIds": [5]}
                return super().call(method, params, session)
        tabs = [{"type": "page", "targetId": "public", "url": "https://docs.example/"},
                {"type": "page", "targetId": "private", "url": ORIGIN + "/login"},
                {"type": "page", "targetId": "framed", "url": "https://docs.example/embedding"}]
        browser = Frames(lambda _: "ok", tabs=tabs)
        browser.port = 9312
        blocked = {"code": -32000, "message": "CDP_METHOD_BLOCKED"}
        with tempfile.TemporaryDirectory() as runtime:
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            vault.browser_records(conf, "fleet-beta", LOGIN, {"origins": [ORIGIN], "cookies": []})
            proxy = vault.BrowserChannel(browser, conf, "fleet-beta", 8001)
            proxy.sessions = {"S1": "public", "S2": "private", "S3": "framed"}
            for method in ("DOM.querySelector", "DOM.querySelectorAll"):
                for selector in ('input[type=password][value^="a"]', "input:is([value^=a])", "input\\5b value^=a]"):
                    for session in ("S2", "S3"):
                        said = proxy.command({"id": 4, "sessionId": session, "method": method,
                                              "params": {"nodeId": 1, "selector": selector}})
                        self.assertEqual(said.get("error"), blocked, (method, selector, session))
                    said = proxy.command({"id": 4, "sessionId": "S1", "method": method,
                                          "params": {"nodeId": 1, "selector": selector}})
                    self.assertIn("result", said, (method, selector))
                for session in ("S1", "S2", "S3"):
                    said = proxy.command({"id": 4, "sessionId": session, "method": method,
                                          "params": {"nodeId": 1, "selector": "#finish"}})
                    self.assertIn("result", said, (method, session))

    def test_a_cookie_that_a_sign_in_gives_page_scripts_protects_each_host_of_its_domain(self):
        """A sign-in at login.example.com that sets a token of `Domain=example.com` with no HttpOnly gives it to
        document.cookie at www.example.com and at example.com too, on any port and scheme: the broker protects each
        host of that domain as it protects the signed origin, and so after a take-over in which the owner signs in by
        hand. An HttpOnly cookie, a cookie that was there before with the same value, and a site whose name only ends
        alike stay out, and the hub's record holds no such domain. Bug: the agent opens www.example.com, which no
        sign-in showed, and reads the token with document.cookie."""
        before = [{"name": "pref", "domain": ".old.example", "path": "/", "value": "1"},
                  {"name": "same", "domain": ".same.example", "path": "/", "value": "kept"}]
        after = before[1:] + [{"name": "pref", "domain": ".old.example", "path": "/", "value": "2"},
                              {"name": "jwt", "domain": ".example.com", "path": "/", "value": "token"},
                              {"name": "sid", "domain": "login.example.com", "path": "/", "value": "s", "httpOnly": True}]
        self.assertEqual(vault.signin_scopes({vault.cookie_digest(c) for c in before}, after),
                         [".example.com", ".old.example"])
        login = dict(LOGIN_VALUE, url="https://login.example.com/login")
        cdp = FakeCdp(page(), [[]], (before, after), tabs=[{"type": "page", "targetId": "T1", "url": login["url"]}])
        kept = []
        self.assertTrue(vault.signin_page(cdp, login, None, kept.append, **QUICK)[0])
        self.assertEqual(kept[0]["scopes"], [".example.com", ".old.example"])
        tabs = [{"type": "page", "targetId": t, "url": u} for t, u in (
            ("www", "https://www.example.com/account"), ("bare", "http://example.com:8080/"),
            ("alike", "https://notexample.com/"), ("longer", "https://example.com.test/"))]
        browser = FakeCdp(lambda _: "ok", tabs=tabs)
        browser.port = 9312
        browser.world_ids = {(t["targetId"], 1): {"uniqueId": "w-" + t["targetId"], "origin": vault.signin_origin(t["url"]),
                                                  "auxData": {"frameId": "F1", "isDefault": True}} for t in tabs}
        with tempfile.TemporaryDirectory() as runtime:
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            vault.browser_records(conf, "fleet-beta", LOGIN, kept[0])
            proxy = vault.BrowserChannel(browser, conf, "fleet-beta", 8001)
            proxy.sessions = {t["targetId"]: t["targetId"] for t in tabs}
            for tab, protected in (("www", True), ("bare", True), ("alike", False), ("longer", False)):
                said = proxy.command({"id": 6, "sessionId": tab, "method": "Runtime.evaluate",
                                      "params": {"expression": "document.cookie"}})
                self.assertEqual("error" in said, protected, tab)
                self.assertEqual(proxy.protected(proxy.targets[tab]), protected, tab)
            # the owner's own sign-in in a take-over: its lease holds a hash of each cookie before, never a value
            lease = vault.takeover_lease(conf, "fleet-beta")
            vault.keep_file(lease, {"pid": 1, "start": "1", "until": 0, "ready": True, "target": "www", "origins": {},
                                    "cookies": [vault.cookie_digest(c) for c in after], "browser": "B1"},
                            "take-over reservation")
            self.assertNotIn("token", Path(lease).read_text())
            owner = FakeCdp(lambda _: "ok", cookies=[after + [{"name": "o", "domain": "app.owner.example",
                                                               "path": "/", "value": "v"}]], tabs=[])
            vault.takeover_return(conf, "fleet-beta", owner)
            self.assertTrue(vault.origin_signed("https://www.app.owner.example", vault.browser_mark(conf, "fleet-beta")))
        hub_record = {"origins": kept[0]["origins"], "cookies": kept[0]["cookies"]}
        self.assertEqual(lifecycle.browser_clear_valid(hub_record), hub_record)

    def test_a_take_over_replaces_each_page_that_an_agent_script_reached_and_keeps_the_others(self):
        """An agent's Runtime.evaluate can leave an `input` or `keydown` listener (or a setInterval) in a page whose
        origin is not signed yet: it runs on after the broker closes the agent's channel, and would read what the owner
        types in the take-over. So the take-over replaces each page that shows an origin of the agent's scripts
        (about:blank, then its own address again, with that origin's service workers and cache storage cleared), and
        those origins leave the list; a tab that no agent script reached keeps its document and what was typed in it.
        With the list full ("*"), each web page is replaced, and the list stays."""
        urls = {"T1": "https://docs.example/form", "T2": "https://notes.example/draft"}
        with tempfile.TemporaryDirectory() as runtime:
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            vault.browser_scripts(conf, "fleet-beta", add={"https://docs.example", "https://gone.example"})
            cdp = Pages(urls, "T2")
            self.assertEqual(vault.takeover_prepare(conf, "fleet-beta", cdp),
                             ("T2", {"T1": "https://docs.example", "T2": "https://notes.example"}, []))
            self.assertEqual(cdp.did("Page.navigate"), [("about:blank", "T1"), (urls["T1"], "T1")])
            self.assertEqual(cdp.did("Storage.clearDataForOrigin"), [("https://docs.example", "T1")])
            self.assertEqual([p for m, p, _ in cdp.calls if m == "Storage.clearDataForOrigin"][0]["storageTypes"],
                             "service_workers,cache_storage")
            self.assertEqual(vault.browser_scripts(conf, "fleet-beta"), {"https://gone.example"})
            self.assertEqual(cdp.did("Target.activateTarget"), [(None, None)])
            vault.browser_scripts(conf, "fleet-beta", add={f"https://s{n}.example" for n in range(1025)})
            cdp = Pages(urls, "T2")
            vault.takeover_prepare(conf, "fleet-beta", cdp)
            self.assertEqual(sorted(cdp.did("Page.navigate")), sorted([("about:blank", "T1"), (urls["T1"], "T1"),
                                                                       ("about:blank", "T2"), (urls["T2"], "T2")]))
            self.assertEqual(vault.browser_scripts(conf, "fleet-beta"), {"*"})

    def test_a_take_over_replaces_and_protects_the_frames_of_other_sites(self):
        """Chrome's site isolation runs a frame of another site (an embedded sign-in, a card field) in an `iframe`
        target of its own, which its page's frame tree does not show; a frame of the same site but of another origin
        (secure.shop.example in shop.example) runs in its page's target, or in the `iframe` target's, and only that
        frame tree shows it. A listener that an agent script left in a frame of another site is gone before the owner
        types: the take-over replaces the page that holds it. At the take-over and at its end, each frame in the
        selected tab is protected as the tab is, so no agent script reads what the owner typed there, nor in a frame
        whose tab Chrome does not name; a frame in another tab stays open to the agent's scripts. The broker reads
        those frame trees in sessions of its own, which end, and whose events the agent's client never gets. Bug: the
        agent attaches to the card field's frame after the take-over, or opens a tab of the card field's origin that
        holds a window reference to the checkout tab, and reads the card number with Runtime.evaluate."""
        urls = {"T1": "https://shop.example/checkout", "T2": "https://notes.example/draft",
                "T3": "https://secure.shop.example/"}
        frames = {"I1": ("https://idp.example/login", "T1"), "I2": ("https://ads.example/slot", "T2"),
                  "I4": ("https://chat.example/widget", None)}
        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime):
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            os.mkdir(os.path.join(runtime, "beta"))
            vault.browser_scripts(conf, "fleet-beta", add={"https://idp.example"})
            cdp = Pages(urls, "T1", frames, {"T1": ["https://secure.shop.example/card"]})
            target, origins, cookies = vault.takeover_prepare(conf, "fleet-beta", cdp)
            self.assertEqual(target, "T1")
            self.assertEqual(cdp.did("Page.navigate"), [("about:blank", "T1"), (urls["T1"], "T1")])
            self.assertEqual(cdp.did("Storage.clearDataForOrigin"), [("https://idp.example", "T1")])
            self.assertEqual(vault.browser_scripts(conf, "fleet-beta"), set())
            self.assertEqual(vault.browser_mark(conf, "fleet-beta"), {
                "https://shop.example", "https://idp.example", "https://chat.example", "https://secure.shop.example"})
            # the owner opens the card field in that tab, with a frame of its own site, and gives the tab back
            # before its submit
            cdp.frames["I3"] = ("https://js.pay.example/card", "T1")
            cdp.children["I3"] = ["https://secure.pay.example/"]
            vault.keep_file(vault.takeover_lease(conf, "fleet-beta"), {"pid": 1, "start": "1", "until": 0,
                            "ready": True, "target": target, "origins": origins, "cookies": cookies,
                            "browser": cdp.browser}, "take-over reservation")
            client = {"method": "Page.loadEventFired", "sessionId": "agent", "params": {}}
            cdp.calls, cdp.events = [], [client]
            vault.takeover_return(conf, "fleet-beta", cdp)
            self.assertEqual(vault.browser_mark(conf, "fleet-beta"), {
                "https://shop.example", "https://idp.example", "https://chat.example", "https://secure.shop.example",
                "https://js.pay.example", "https://secure.pay.example"})
            self.assertEqual(sorted(p["targetId"] for m, p, _ in cdp.calls if m == "Target.attachToTarget"),
                             sorted(p["sessionId"] for m, p, _ in cdp.calls if m == "Target.detachFromTarget"))
            self.assertEqual(cdp.events, [client])
            cdp.port = 9312
            shown = dict(urls, **{t: u for t, (u, _) in cdp.frames.items()})
            cdp.world_ids = {(t, 1): {"uniqueId": "w-" + t, "origin": vault.signin_origin(u),
                                      "auxData": {"frameId": t, "isDefault": True}} for t, u in shown.items()}
            proxy = vault.BrowserChannel(cdp, conf, "fleet-beta", 8001)
            proxy.sessions = {t: t for t in shown}
            for frame, protected in (("I3", True), ("I1", True), ("I4", True), ("I2", False), ("T3", True)):
                said = proxy.command({"id": 8, "sessionId": frame, "method": "Runtime.evaluate",
                                      "params": {"expression": "document.querySelector('input').value"}})
                self.assertEqual("error" in said, protected, frame)

    def test_a_page_that_gives_no_frame_tree_stops_no_take_over_and_does_not_stay_for_the_agent(self):
        """A page's renderer answers Page.getFrameTree on its main thread: a crashed tab ("Aw, Snap") or a frame whose
        script loops never answers, so each read waits TAKEOVER_READ seconds at most. The owner still takes over a
        crashed tab to reload it, with the origin of its address protected. At the end, the whole site of such a tab or
        frame is protected (a frame of its site but of another origin can hide in it, and that site's cookies stay in
        the profile, also once the frame closed), and it closes by the browser process; the lease goes, so the agent's
        next connection works. Where Chrome keeps one that shows no web address, the lease stays, and each origin that
        the end read is protected all the same. Bug: the owner cannot take over a crashed tab, the agent has no browser
        for the rest of its task, a frame that loops keeps a card field of secure.bank.example open to the agent's
        scripts, or a Chrome that starts again forgets where the owner signed in."""
        class Mute(Pages):
            timeout, closes, mute = 12, True, set()

            def call(self, method, params=None, session=None):
                if method == "Page.getFrameTree" and session in self.mute:
                    self.calls.append((method, {"timeout": self.timeout}, session))
                    raise vault.Refused("the agent's browser did not answer in time")
                if method == "Target.closeTarget" and self.closes:
                    self.urls.pop(params["targetId"], None)
                    self.frames.pop(params["targetId"], None)
                return super().call(method, params, session)
        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime), \
                patch.object(vault, "TAKEOVER_READ", 0.2):
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            os.mkdir(os.path.join(runtime, "beta"))
            lease = vault.takeover_lease(conf, "fleet-beta")
            cdp = Mute({"T1": "https://www.shop.example/cart"}, "T1")
            cdp.mute = {"T1"}
            target, origins, cookies = vault.takeover_prepare(conf, "fleet-beta", cdp)
            self.assertEqual((target, origins), ("T1", {"T1": "https://www.shop.example"}))
            self.assertEqual([(p, s) for m, p, s in cdp.calls if m == "Page.getFrameTree"], [({"timeout": 0.2}, "T1")])
            self.assertEqual((cdp.timeout, cdp.did("Target.closeTarget")), (12, []))
            self.assertEqual(vault.browser_mark(conf, "fleet-beta"), {"https://www.shop.example"})
            # the owner reloads the tab; a card field of another site in it loops, and Chrome closes it, or keeps it
            for frame, closes, protected in (("https://js.pay.example/card", True, "https://secure.pay.example"),
                                             ("https://card.bank.example/field", False, "https://secure.bank.example")):
                cdp.mute, cdp.closes, cdp.frames, cdp.calls = {"I1"}, closes, {"I1": (frame, "T1")}, []
                vault.keep_file(lease, {"pid": 1, "start": "1", "until": 0, "ready": True, "target": target,
                                        "origins": origins, "cookies": cookies, "browser": cdp.browser},
                                "take-over reservation")
                vault.takeover_return(conf, "fleet-beta", cdp)
                self.assertEqual([p["targetId"] for m, p, _ in cdp.calls if m == "Target.closeTarget"], ["I1"])
                self.assertFalse(os.path.exists(lease), frame)
                self.assertTrue(vault.origin_signed(protected, vault.browser_mark(conf, "fleet-beta")), frame)
            # the owner signs in on another site in that tab, and a frame there that shows no web address stays open:
            # the lease stays, and the agent gets no browser, but the site where the owner signed in is kept
            cdp.urls["T1"], cdp.frames = "https://account.portal.example/home", {"I1": ("about:blank", "T1")}
            vault.keep_file(lease, {"pid": 1, "start": "1", "until": 0, "ready": True, "target": target,
                                    "origins": origins, "cookies": cookies, "browser": cdp.browser},
                            "take-over reservation")
            self.assertRaises(vault.Refused, vault.takeover_return, conf, "fleet-beta", cdp)
            self.assertTrue(os.path.exists(lease))
            self.assertIn("https://account.portal.example", vault.browser_mark(conf, "fleet-beta"))

    def test_the_end_of_a_take_over_that_waits_on_a_page_stops_no_other_agents_browser(self):
        """The end of a take-over reads the frame trees of the agent's pages, which a page that loops or a crashed tab
        holds for seconds: it runs outside the lock that each agent's browser command and connection takes (one broker
        serves every agent of the server), and one at a time for each agent; at a close of the agent's browser, which
        reads it first, outside the broker's lock for every agent's vault calls too. Bug: while one agent's page does
        not answer, each browser tool or vault call of every other agent on the server waits for it, at each of that
        agent's connections or closes."""
        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5911)):
            conf = {"socket": os.path.join(runtime, "vault.sock"), "_lock": threading.Lock()}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            os.mkdir(os.path.join(runtime, "alpha"))
            held, free = Held("a", {"T1": ORIGIN + "/cart"}), Pages({"T9": "https://docs.example/"}, "T9")
            free.browser = "b"
            vault.keep_file(vault.takeover_lease(conf, "fleet-alpha"), {"pid": os.getpid(), "start": "never",
                            "until": 0, "ready": True, "target": "T1", "origins": {}, "cookies": [], "browser": "a"},
                            "take-over reservation")
            broker = vault.BrowserProxies()
            returning = threading.Thread(target=broker.context, args=(held, "fleet-alpha", conf), daemon=True)
            returning.start()
            self.assertTrue(held.reading.wait(5))

            def other_agent():
                with broker.agent_command(8002):
                    broker.context(free, "fleet-beta", conf)
            other = threading.Thread(target=other_agent, daemon=True)
            other.start()
            other.join(3)
            waited = other.is_alive()
            held.go.set()
            returning.join(5)
            other.join(5)
            self.assertFalse(waited)
            self.assertEqual((broker.contexts, broker.returning), ({"fleet-alpha": "a", "fleet-beta": "b"}, set()))
            self.assertFalse(os.path.exists(vault.takeover_lease(conf, "fleet-alpha")))
            self.assertIn(ORIGIN, vault.browser_mark(conf, "fleet-alpha"))
            vault.keep_file(vault.takeover_lease(conf, "fleet-alpha"), {"pid": os.getpid(), "start": "never",
                            "until": 0, "ready": True, "target": "T1", "origins": {}, "cookies": [], "browser": "a"},
                            "take-over reservation")
            held.reading.clear()
            held.go.clear()

            def close():
                with conf["_lock"]:         # the broker holds it for each vault call (Server.answer)
                    broker.pages("fleet-alpha", {"task": ["db", "T-1"]}, held, conf, 8001)
            closing = threading.Thread(target=close, daemon=True)
            closing.start()
            self.assertTrue(held.reading.wait(5))
            free_lock = conf["_lock"].acquire(timeout=3)
            if free_lock:
                conf["_lock"].release()
            held.go.set()
            closing.join(5)
            self.assertTrue(free_lock)
            self.assertEqual(held.sent, ["Browser.close"])
            self.assertFalse(os.path.exists(vault.takeover_lease(conf, "fleet-alpha")))

    def test_a_close_of_the_agents_browser_reads_the_end_of_a_take_over_first(self):
        """The helper closes the agent's Chrome at a wait or at a task's end (browser_close), and the next Chrome brings
        its tabs back. Code of the agent's OS user can ask for that close itself, and
        start Chrome again, before its first connection after a take-over: the close reads the end of the take-over on
        the Chrome that still shows it, before it saves a tab or closes Chrome, and the tabs come back protected. Bug:
        the owner signs in by hand, with a session cookie that is HttpOnly, and ends on app.example.com; the agent
        closes its Chrome, starts it again, and runs its scripts there and in the card field of that page with the
        owner's session."""
        task = ["db", "T-1"]
        jar = [{"name": "sid", "domain": "app.example.com", "path": "/", "value": "owner", "httpOnly": True}]
        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5911)):
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            os.mkdir(os.path.join(runtime, "beta"))
            path = vault.takeover_lease(conf, "fleet-beta")
            marks = lambda: vault.browser_mark(conf, "fleet-beta")
            # the owner took the agent's tab on example.com's sign-in page; the agent's other tab stays as it was
            vault.keep_file(path, {"pid": os.getpid(), "start": "never", "until": 0, "ready": True, "target": "T1",
                                   "origins": {"T1": "https://example.com", "T2": "https://docs.example"},
                                   "cookies": [], "browser": "old"}, "take-over reservation")
            old = Chrome("old", {"T1": "https://app.example.com/account", "T2": "https://docs.example/"}, jar,
                         frames={"I1": ("https://js.pay.example/card", "T1")},
                         children={"T1": ["https://secure.example.com/card"]})
            broker = vault.BrowserProxies()
            broker.pages("fleet-beta", {"task": task}, old, conf)
            self.assertEqual(old.sent, ["Browser.close"])
            self.assertFalse(os.path.exists(path))
            broker.pages("fleet-beta", {"keep": True, "task": task})
            new = Chrome("new", {"R1": "https://app.example.com/account", "R2": "https://docs.example/"}, jar)
            broker.context(new, "fleet-beta", conf)
            for origin in ("https://app.example.com", "https://secure.example.com", "https://js.pay.example"):
                self.assertTrue(vault.origin_signed(origin, marks()), origin)
            self.assertFalse(vault.origin_signed("https://docs.example", marks()))

    def test_a_chrome_that_starts_again_before_the_end_of_a_take_over_is_read_protects_what_the_owner_left(self):
        """The agent's OS user can stop and start its Chrome's unit, and Chrome can crash, before the broker read the
        end of a take-over: the next Chrome no longer shows what the owner left, or Chrome's own restore brings it
        back. So at the first use of a Chrome other than the take-over's, the broker protects the site of each cookie
        that came or changed since the take-over began, HttpOnly ones too, the site of each page where the take-over
        began, and the origin and the site of each page that this Chrome shows and of each tab of the last close, which
        Chrome's restore can open later; a cookie that did not change protects nothing, and an origin of another site with
        no cookie stays open (VAULT.md item 26). Bug: the owner signs in by hand, with an HttpOnly session cookie of
        example.com, or on signin.store.example with a token that its pages keep in localStorage; the agent starts its
        Chrome again, and its scripts run on app.example.com or www.store.example with the owner's session."""
        before = [{"name": "pref", "domain": ".news.example", "path": "/", "value": "1"}]
        jar = before + [{"name": "sid", "domain": ".example.com", "path": "/", "value": "owner", "httpOnly": True},
                        {"name": "sso", "domain": "login.idp.example", "path": "/", "value": "owner", "httpOnly": True}]
        tabs = ["https://app.example.com/account", "https://portal.example.net/home"]
        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5911)):
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            os.mkdir(os.path.join(runtime, "beta"))
            path = vault.takeover_lease(conf, "fleet-beta")
            marks = lambda: vault.browser_mark(conf, "fleet-beta")
            vault.keep_file(path, {"pid": os.getpid(), "start": "never", "until": 0, "ready": True, "target": "T1",
                                   "origins": {"T1": "https://signin.store.example"},
                                   "cookies": [vault.cookie_digest(c) for c in before], "browser": "old"},
                            "take-over reservation")
            broker = vault.BrowserProxies()
            vault.keep_file(broker.tab_files("fleet-beta")[1], {"task": ["db", "T-1"], "urls": tabs}, "browser tabs")
            # the unit started again with no close; Chrome's own restore brought back a tab
            new = Chrome("new", {"R1": "https://mail.example.org/inbox"}, jar)
            broker.context(new, "fleet-beta", conf)
            self.assertFalse(os.path.exists(path))
            for origin in ("https://app.example.com", "https://www.example.com", "https://login.idp.example",
                           "https://portal.example.net", "https://secure.portal.example.net",
                           "https://mail.example.org", "https://www.store.example"):
                self.assertTrue(vault.origin_signed(origin, marks()), origin)
            for origin in ("https://news.example", "https://app.web.example"):
                self.assertFalse(vault.origin_signed(origin, marks()), origin)

    def test_a_take_over_that_starts_while_the_last_one_ends_refuses_and_keeps_that_ends_lease(self):
        """The end of a take-over can take seconds (a page that does not answer), and it removes its lease when it is
        done. A new take-over that the owner starts meanwhile waits for it, and refuses where it still runs: it
        neither replaces that lease nor has its own removed with it. Bug: the end of the last take-over removes the new
        one's lease, and the agent's scripts run while the owner types."""
        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5911)), \
                patch.object(vault, "browser_pair", lambda uid: ("fleet-alpha", 9001)), \
                patch.object(vault, "peer_uid", lambda sock: 9001), \
                patch.object(vault, "takeover_process", lambda pid: "viewer"), \
                patch.object(vault.socket, "SO_PEERCRED", 17, create=True):
            conf = {"socket": os.path.join(runtime, "vault.sock")}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            os.mkdir(os.path.join(runtime, "alpha"))
            path = vault.takeover_lease(conf, "fleet-alpha")
            lease = {"pid": 1, "start": "ended", "until": 0, "ready": True, "target": "T1", "origins": {},
                     "cookies": [], "browser": "a"}
            vault.keep_file(path, lease, "take-over reservation")
            held = Held("a", {"T1": ORIGIN + "/cart"})
            broker = vault.BrowserProxies()
            ending = threading.Thread(target=broker.context, args=(held, "fleet-alpha", conf), daemon=True)
            ending.start()
            self.assertTrue(held.reading.wait(5))
            viewer = Viewer()
            broker.takeover(conf, "fleet-alpha", 8001, viewer)
            self.assertEqual(json.loads(viewer.said), {"ok": False, "error": "screen"})
            self.assertEqual(json.loads(Path(path).read_text()), lease)
            held.go.set()
            ending.join(5)
            self.assertFalse(ending.is_alive())
            self.assertFalse(os.path.exists(path))
            self.assertIn(ORIGIN, vault.browser_mark(conf, "fleet-alpha"))

    def test_a_take_over_that_begins_before_the_end_of_the_last_one_was_read_keeps_that_end(self):
        """The owner's viewer can drop, or Chrome can start again, before anything read the end of a take-over, and the
        owner can take over again then, also where that take-over fails. The new lease keeps the last one's end, and
        the next read (an agent's connection, or the clear of an ended login) reads each end against its own start.
        Bug: the new take-over replaces that lease, with the cookies and the Chrome of its own start: the agent's
        scripts run on www.example.com with a cookie of example.com that the owner's sign-in made, or, after its Chrome
        started again, on app.example.org with the owner's HttpOnly session."""
        process, chrome = ["ended"], [None]

        def signin_cdp(port, uid, **_):
            if chrome[0] is None:
                raise vault.Refused("no browser of this agent alone listens on its port")
            return contextlib.nullcontext(chrome[0])
        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5911)), \
                patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 9001)), \
                patch.object(vault, "signin_port", lambda user: 9312), patch.object(vault, "SigninCdp", signin_cdp), \
                patch.object(vault, "peer_uid", lambda sock: 9001), \
                patch.object(vault, "takeover_process", lambda pid: process[0]), \
                patch.object(vault.socket, "SO_PEERCRED", 17, create=True):
            broker = vault.BrowserProxies()
            conf = {"socket": os.path.join(runtime, "vault.sock"), "worker_uid": 8001, "_browser_proxies": broker}
            os.mkdir(os.path.join(runtime, "signed"), 0o700)
            os.mkdir(os.path.join(runtime, "beta"))
            path, marks = vault.takeover_lease(conf, "fleet-beta"), lambda: vault.browser_mark(conf, "fleet-beta")

            def take_over(viewer):
                """The owner's take-over by a viewer of its own, which then ends: whether the broker gave it."""
                process[0], said = viewer, Viewer()
                broker.takeover(conf, "fleet-beta", 8001, said)
                process[0] = "ended"
                return json.loads(said.said)["ok"]

            def ended(origin, browser):
                vault.keep_file(path, {"pid": 1, "start": "v0", "until": 0, "ready": True, "target": "T1",
                                       "origins": {"T1": origin}, "cookies": [], "browser": browser},
                                "take-over reservation")
            # the owner signed in on login.example.com, with a cookie of example.com that page scripts read, and ended
            # on app.example.com; the viewer dropped, and the owner takes over that Chrome again
            ended("https://login.example.com", "a")
            chrome[0] = Chrome("a", {"T1": "https://app.example.com/home"},
                               [{"name": "pref", "domain": ".example.com", "path": "/", "value": "owner"}])
            self.assertTrue(take_over("v1"))
            vault.handle(conf, json.dumps({"v": vault.PROTOCOL, "op": "browser_clear", "clear": {"login": "L1"}}), 8001)
            self.assertFalse(os.path.exists(path))
            self.assertTrue(vault.origin_signed("https://www.example.com", marks()))
            # the owner signed in on app.example.org with an HttpOnly session; Chrome started again on a blank page,
            # the owner took it over, and a third take-over finds no Chrome
            ended("https://login.idp.example", "a")
            new = chrome[0] = Chrome("b", {"T5": "about:blank"}, [{"name": "sid", "domain": "app.example.org",
                                                                   "path": "/", "value": "owner", "httpOnly": True}])
            self.assertTrue(take_over("v2"))
            chrome[0] = None
            self.assertFalse(take_over("v3"))
            broker.context(new, "fleet-beta", conf)
            self.assertFalse(os.path.exists(path))
            self.assertTrue(vault.origin_signed("https://app.example.org", marks()))

    def test_a_restart_of_the_server_before_the_end_of_a_take_over_was_read_protects_what_the_owner_left(self):
        """Each boot empties BROWSER_RUN and the broker's runtime folder (tmpfs), and Chrome's profile keeps the owner's
        cookies and web storage: the lease of a take-over lies in the broker's state folder, beside its record of signed
        origins, so the first connection after a restart of the server reads its end as that of a Chrome that started
        again (VAULT.md item 26). A lease of an earlier boot holds no viewer, also where a process of the new boot has
        the viewer's process id and start time; where the broker cannot read the id of this boot (no file descriptor is
        free), the take-over counts as running and no other one begins. Bug: the owner signs in by hand, with an
        HttpOnly session at app.example.com or on signin.store.example with a token that its pages keep in
        localStorage, the server restarts before the agent's next connection, and the agent's scripts run there with
        the owner's session; or a failed read of the boot's id counts the take-over as ended, or writes a reservation
        that no check counts, and the agent's scripts run while the owner types; or the agent's browser stays closed
        after the restart."""
        boot, chrome = ["boot-1"], Chrome("a", {"T1": "https://signin.store.example/login"})
        boot_id = vault.takeover_boot

        def no_descriptor(file, *args, **kwargs):
            if file == "/proc/sys/kernel/random/boot_id":
                raise OSError(errno.EMFILE, os.strerror(errno.EMFILE), file)
            return builtins.open(file, *args, **kwargs)
        with tempfile.TemporaryDirectory() as run, tempfile.TemporaryDirectory() as state, \
                patch.object(vault, "BROWSER_RUN", run), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5911)), \
                patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 9001)), \
                patch.object(vault, "SigninCdp", lambda port, uid, **_: contextlib.nullcontext(chrome)), \
                patch.object(vault, "peer_uid", lambda sock: 9001), \
                patch.object(vault, "takeover_process", lambda pid: "viewer"), \
                patch.object(vault, "takeover_boot", lambda: boot[0]), \
                patch.object(vault.socket, "SO_PEERCRED", 17, create=True):
            conf = {"socket": os.path.join(run, "vault.sock"), "store": os.path.join(state, "store.age")}
            os.mkdir(os.path.join(run, "beta"))
            viewer = Viewer()
            vault.BrowserProxies().takeover(conf, "fleet-beta", 8001, viewer)
            self.assertTrue(json.loads(viewer.said)["ok"])
            self.assertTrue(vault.takeover_active(conf, "fleet-beta", 5911))
            with patch.object(vault, "takeover_boot", boot_id), patch.object(vault, "open", no_descriptor, create=True):
                self.assertTrue(vault.takeover_active(conf, "fleet-beta", 5911))
                again = Viewer()
                vault.BrowserProxies().takeover(conf, "fleet-beta", 8001, again)
                self.assertFalse(json.loads(again.said)["ok"])
            # the owner signs in by hand, and the server restarts while the viewer still shows the agent's screen
            chrome.jar.append({"name": "sid", "domain": "app.example.com", "path": "/", "value": "owner",
                               "httpOnly": True})
            shutil.rmtree(run)
            os.mkdir(run)
            os.mkdir(os.path.join(run, "beta"))
            boot[0] = "boot-2"
            restarted = {"socket": conf["socket"], "store": conf["store"]}
            marks = lambda: vault.browser_mark(restarted, "fleet-beta")
            new = Chrome("b", {"T5": "about:blank"}, chrome.jar)
            vault.BrowserProxies().context(new, "fleet-beta", restarted)
            for origin in ("https://app.example.com", "https://www.store.example"):
                self.assertTrue(vault.origin_signed(origin, marks()), origin)
            self.assertFalse(os.path.exists(vault.takeover_lease(restarted, "fleet-beta")))

    def test_the_broker_that_an_update_starts_keeps_the_take_over_that_its_last_version_began(self):
        """A broker of before kept the lease of a take-over in BROWSER_RUN, which each boot empties, so a lease there is
        of this boot. The broker that an update starts moves it to its state folder before either socket of the agent's
        browser takes a connection, with each end that a lease in the state folder keeps already. Bug: after the
        update, the agent's scripts run while the owner types in the take-over, or the end of an earlier take-over is
        never read."""
        with tempfile.TemporaryDirectory() as run, tempfile.TemporaryDirectory() as state, \
                patch.object(vault, "BROWSER_RUN", run), \
                patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 9001)), \
                patch.object(vault, "takeover_process", lambda pid: "viewer"), \
                patch.object(vault, "takeover_boot", lambda: "boot-1"):
            conf = {"socket": os.path.join(run, "vault.sock"), "store": os.path.join(state, "store.age")}
            folder = os.path.join(run, "beta")
            os.mkdir(folder)
            os.chmod(folder, 0o2750)
            vault.keep_file(vault.takeover_lease(conf, "fleet-beta"), {
                "pid": 1, "start": "ended", "until": 0, "boot": "boot-0", "ready": True, "target": "T1", "origins": {},
                "cookies": [], "browser": "a"}, "take-over reservation")
            old = os.path.join(folder, ".takeover")
            vault.keep_file(old, {"pid": 7, "start": "viewer", "until": 0, "ready": True, "target": "T2", "origins": {},
                                  "cookies": [], "browser": "b"}, "take-over reservation")
            broker = vault.BrowserProxies()
            account = types.SimpleNamespace(pw_gid=os.lstat(folder).st_gid)
            with patch.object(vault.pwd, "getpwuid", lambda uid: account), \
                    patch.object(broker, "bind", lambda *_: None):
                broker.start(conf, "fleet-beta", 8001)
            self.assertFalse(os.path.exists(old))
            self.assertTrue(vault.takeover_active(conf, "fleet-beta", 5911))
            self.assertEqual([end["browser"] for end in vault.takeover_unread(conf, "fleet-beta")], ["a", "b"])

    def test_a_sign_in_replaces_the_page_of_a_frame_that_shows_its_site(self):
        """A frame of the login's site in a page of another site (an `iframe` target of its own, which that page's
        frame tree does not show) can hold a window.open handle to the login's tab, and read its password field once
        Vault filled it: same origin. So before the first fill the broker replaces the page that holds such a frame,
        also through a frame of a third site, and each web page where no page is known to hold it; a page with no such
        frame keeps its document. Bug: the frame reads the filled password and posts it to its page."""
        urls = {"T1": "https://other.example/", "T2": ORIGIN + "/signin", "T3": "https://news.example/"}
        for frames, replaced in (({"I1": (ORIGIN + "/robots.txt", "T1")}, ["T1", "T2"]),
                                 ({"I1": ("https://widget.example/", "T1"), "I2": (ORIGIN + "/robots.txt", "I1")},
                                  ["T1", "T2"]),
                                 ({"I1": (ORIGIN + "/robots.txt", None)}, ["T1", "T2", "T3"])):
            cdp = Pages(urls, "T2", frames)
            self.assertEqual(vault.browser_prepare_login(cdp, {ORIGIN}), {ORIGIN})
            self.assertEqual(sorted({s for _, s in cdp.did("Page.navigate")}), replaced, frames)
            self.assertEqual(cdp.did("Storage.clearDataForOrigin"), [(ORIGIN, "T1")])

    def test_a_recreated_account_starts_with_its_own_signed_origin_record(self):
        with tempfile.TemporaryDirectory() as runtime:
            conf = {"socket": os.path.join(runtime, "vault.sock"), "store": os.path.join(runtime, "store")}
            vault.browser_records(conf, "fleet-alpha", "old", {"origins": [ORIGIN], "cookies": []})
            self.assertIn(ORIGIN, vault.browser_mark(conf, "fleet-alpha"))
            Path(runtime, "signed", "alpha").unlink()
            with self.assertRaises(vault.Refused):
                vault.browser_mark(conf, "fleet-alpha")
            vault.browser_records(conf, "fleet-alpha")
            self.assertIn(ORIGIN, vault.browser_mark(conf, "fleet-alpha"))
            Path(runtime, "signed", "alpha").unlink()
            Path(runtime, "signed-alpha").unlink()
            vault.browser_records(conf, "fleet-alpha")
            self.assertFalse(vault.browser_mark(conf, "fleet-alpha"))

    def test_a_waits_end_shows_each_page_of_the_task_once(self):
        """Chrome brings the task's pages back itself. The broker opened its own list of them too, so each wait doubled
        the pages, until Chrome had no memory left (found on a test server on 4 December 2026)."""
        class Tabs:
            browser, last, port, timeout, end = "new", 7, 9300, 10, float
            tabs, opened = [{"type": "page", "url": "https://docs.example/page", "targetId": "P1"}], []

            def call(self, method, params=None):
                if method == "Target.createTarget":
                    self.opened.append(params["url"])
                elif method in ("Target.closeTarget", "Target.activateTarget"):
                    self.opened.append(method[7:12] + " " + params["targetId"])
                return {"targetInfos": self.tabs}

            def version(self, port, end, name):
                return [{"type": "page", "id": "in front"}, {"type": "iframe", "id": "F"}, {"type": "page", "id": "behind"}]

            def send(self, message):
                assert message["method"] == "Browser.close"

        with tempfile.TemporaryDirectory() as runtime, patch.object(vault, "BROWSER_RUN", runtime):
            Path(runtime, "alpha").mkdir()
            broker, cdp = vault.BrowserProxies(), Tabs()
            broker.pages("fleet-alpha", {"task": ["db", "T-1"]}, cdp)
            broker.pages("fleet-alpha", {"keep": True, "task": ["db", "T-1"]})
            broker.context(cdp, "fleet-alpha")
            self.assertEqual(cdp.opened, [])
            # no page came back: the agent gets an empty one, for Chrome's own new tab takes none of its commands
            cdp.browser, cdp.tabs = "with no page", [{"type": "page", "url": "chrome://newtab/", "targetId": "N1"}]
            broker.context(cdp, "fleet-alpha")
            self.assertEqual(cdp.opened, ["about:blank", "close N1"])
            # Chrome loads a few pages alone: each other one answers no command until it was in front
            cdp.browser, cdp.tabs, cdp.opened = "with more pages", 2 * Tabs.tabs, []
            broker.context(cdp, "fleet-alpha")
            self.assertEqual(cdp.opened, ["activ behind", "activ in front"])

    def test_only_a_browser_of_the_agents_own_uid_gets_a_fill(self):
        """D11: the broker sends no fill to a port where any socket of another user listens, IPv4 or IPv6, nor where
        it cannot read the kernel's lists, and it connects to nothing then; after it connected, the far end of its own
        connection must be of the agent's uid too (a port that another user took between the look and the connect)."""
        head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        line = ("   0: {addr}:{port:04X} {rem}:{far:04X} {st} 00000000:00000000 00:00000000 00000000  {uid}        "
                "0 1 1\n")
        folder = tempfile.mkdtemp(prefix="signin-tcp-")
        self.addCleanup(shutil.rmtree, folder, True)

        def tables(v4, v6=""):
            for name, text in (("tcp", v4), ("tcp6", v6)):
                with open(os.path.join(folder, name), "w") as f:
                    f.write(head + text)
            return ((os.path.join(folder, "tcp"), False), (os.path.join(folder, "tcp6"), True))
        listen = lambda uid, addr="0100007F": line.format(addr=addr, port=9311, rem="00000000", far=0, st="0A", uid=uid)
        own = listen(1002)
        self.assertEqual(vault.signin_listeners(9311, tables(own)), {1002})
        for v4, v6 in ((listen(1003), ""), (own, listen(1003, "00000000000000000000000000000000")), ("", "")):
            with patch.object(vault.socket, "create_connection", side_effect=AssertionError("it connected")):
                with self.assertRaisesRegex(vault.Refused, "no browser of this agent alone listens"):
                    vault.SigninCdp(9311, 1002, tables=tables(v4, v6))
        far = line.format(addr="0100007F", port=9311, rem="0100007F", far=40000, st="01", uid=1003)
        mapped = line.format(addr="0000000000000000FFFF00000100007F", port=9311,
                             rem="0000000000000000FFFF00000100007F", far=40000, st="01", uid=1002)
        self.assertEqual(vault.signin_peer(9311, 40000, tables(own + far)), {1003})
        self.assertEqual(vault.signin_peer(9311, 40000, tables(own, mapped)), {1002})
        self.assertEqual(vault.signin_listeners(9311, ((os.path.join(folder, "none"), False),)), set())
        closed = os.path.join(folder, "closed")
        with open(closed, "w") as f:
            f.write(head + own)
        os.chmod(closed, 0)
        with unreadable_at_mode_0(vault, closed):
            self.assertEqual(vault.signin_listeners(9311, ((closed, False),)), {-1})

    def test_a_connection_whose_far_end_is_another_users_gets_no_fill(self):
        """After the look at the listeners and the connect: a port that another user's process took in between is
        refused by the far end of the broker's own connection (here a stand-in DevTools server on this machine)."""
        import socket
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]

        body = b'{"webSocketDebuggerUrl": "ws://127.0.0.1/devtools/browser/0123-abcd-4567"}'

        def serve():
            for answer in (b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body),
                           b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"):
                conn, _ = listener.accept()
                conn.recv(4096)
                conn.sendall(answer)
                if answer.startswith(b"HTTP/1.1 200"):
                    conn.close()
        threading.Thread(target=serve, daemon=True).start()
        uid = os.getuid()
        with patch.object(vault, "signin_listeners", lambda p, tables=None: {uid} if p == port else set()), \
                patch.object(vault, "signin_peer", lambda p, local, tables=None: {uid + 1}):
            with self.assertRaisesRegex(vault.Refused, "far end of the connection"):
                vault.SigninCdp(port, uid, timeout=5)

    def test_the_port_comes_from_roots_own_ports_file(self):
        folder = tempfile.mkdtemp(prefix="signin-ports-")
        path = os.path.join(folder, "ports")
        self.addCleanup(shutil.rmtree, folder, True)
        with open(path, "w") as f:
            f.write("fleet-alpha 9311 5911\nfleet-beta 9312 5912\n")
        os.chmod(path, 0o644)
        if os.geteuid() != 0:
            with self.assertRaisesRegex(vault.Refused, "not root's own"):        # this test's own file
                vault.signin_port("fleet-beta", path)
        real = os.fstat
        as_root = lambda fd: types.SimpleNamespace(**{k: getattr(real(fd), k) for k in ("st_mode", "st_size")},
                                                   st_uid=0)
        with patch.object(vault.os, "fstat", as_root):
            self.assertEqual(vault.signin_port("fleet-beta", path), 9312)
            with self.assertRaisesRegex(vault.Refused, "no browser port"):
                vault.signin_port("fleet-gamma", path)
        with self.assertRaisesRegex(vault.Refused, "no ports file"):
            vault.signin_port("fleet-beta", path + ".none")

    def test_the_browser_comes_first_the_lock_is_free_while_it_works_and_the_agent_gets_no_value(self):
        """The connection to the agent's own browser comes before the hub's job is used. The record of the login's
        own origin reaches the hub before anything is typed, then the whole record; a seed that makes no code refuses
        before that. The broker's lock is free while the browser works, so that the other agents' vault calls go on;
        one sign-in of an agent at a time. The answer has the origin, the login's name and the code's use, as the Mac's
        vault helper answers; an unconfirmed sign-in is refused with no value either."""
        said, lock = [], threading.Lock()

        def hub_call(conf, method, path, body=None):
            said.append((path.rsplit("/", 1)[-1], body))
            return 200, {"ok": True, "job": 5}

        class Stand:
            def __init__(self, port, uid, **_k):
                said.append(("browser", (port, uid, lock.locked())))

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

        def page_stand(signed):
            def run(cdp, login, code, keep):
                said.append(("fill", lock.locked()))
                keep({"origins": [ORIGIN, "https://sso.example"], "cookies": [], "scopes": [".sso.example"]})
                return signed, code is not None
            return run
        runtime = tempfile.TemporaryDirectory()
        self.addCleanup(runtime.cleanup)
        os.mkdir(os.path.join(runtime.name, "beta"))
        conf = {"agent": "beta", "_lock": lock, "socket": os.path.join(runtime.name, "vault.sock")}
        login = dict(LOGIN_VALUE)
        with patch.object(vault, "BROWSER_RUN", runtime.name):
            vault.BrowserProxies().pages("fleet-beta", {"task": ["db-1", "T-5"]})
        for signed in (True, False, None):
            said.clear()
            login["totp"] = LOGIN_VALUE["totp"] if signed is not None else "not base32!"
            with lock, patch.object(vault, "BROWSER_RUN", runtime.name), \
                    patch.object(vault, "LocalStore", lambda conf: None), \
                    patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 8002)), \
                    patch.object(vault, "signin_port", lambda user, path=None: 9312), \
                    patch.object(vault, "confirm_job", lambda conf, job, kind: said.append(("job", None)) or {
                        "login": LOGIN, "job": job, "task": "T-5", "db": "db-1"}), \
                    patch.object(vault, "open_login", lambda conf, ref, task, store: (dict(login), "Shop", None)), \
                    patch.object(vault, "protect", lambda *a: None), patch.object(vault, "hub", hub_call), \
                    patch.object(vault, "SigninCdp", Stand), patch.object(vault, "signin_page", page_stand(signed)):
                if signed:
                    answer = vault.signin(conf, 5, os.getuid())
                    self.assertEqual(answer, {"ok": True, "v": vault.PROTOCOL, "job": 5, "origin": ORIGIN,
                                              "label": "Shop", "authenticator": True})
                else:
                    with self.assertRaisesRegex(vault.Refused, "could not be confirmed.*never shown to you"
                                                if signed is False else "seed is not base32") as caught:
                        vault.signin(conf, 5, os.getuid())
                    self.assertNotIn(LOGIN_VALUE["password"], str(caught.exception))
            whole = [("signed", {"origins": [ORIGIN, "https://sso.example"], "cookies": [], "job": 5})]
            self.assertEqual(said, [("browser", (9312, 8002, False)), ("job", None)] + (
                [("signed", {"origins": [ORIGIN], "cookies": [], "job": 5}), ("fill", False)] + whole
                if signed is not None else []), signed)
            self.assertEqual(vault.SIGNING, set())
            if signed is not None:
                marker = Path(runtime.name) / "signed" / "beta"
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                # the mark holds the sign-in's cookie domain too, and the hub's record above does not
                self.assertEqual(set(json.loads(marker.read_text())), {ORIGIN, "https://sso.example", ".sso.example"})
        vault.SIGNING.add(os.getuid())
        self.addCleanup(vault.SIGNING.discard, os.getuid())
        with self.assertRaisesRegex(vault.Refused, "runs already"):
            vault.signin(conf, 6, os.getuid())


def frame(payload, fin=True, opcode=1, claim=None):
    """One WebSocket frame as Chrome sends it (no mask) with `payload`; `claim` is the length that its head says, for
    a frame whose bytes never come."""
    size = len(payload) if claim is None else claim
    length = bytes([size]) if size < 126 else bytes([126]) + size.to_bytes(2, "big") if size < 65536 else \
        bytes([127]) + size.to_bytes(8, "big")
    return bytes([(0x80 if fin else 0) | opcode]) + length + payload


class Wire:
    """The broker's end of a DevTools connection: `data` comes in parts of at most 64 KiB; `sent` and `closed` keep
    what the broker did."""
    def __init__(self, data):
        self.data, self.sent, self.closed = memoryview(bytes(data)), [], False

    def settimeout(self, _):
        pass

    def recv(self, size):
        part = bytes(self.data[:min(size, 1 << 16)])
        self.data = self.data[len(part):]
        return part

    def sendall(self, data):
        self.sent.append(bytes(data))

    def close(self):
        self.closed = True


def wire_client(data, cls=vault.SigninCdp):
    """A connected `cls` on a Wire of `data`, made as its constructor makes it."""
    c = cls.__new__(cls)
    c.sock, c.rest, c.timeout, c.limit, c.last, c.events, c.kept, c.size, c.world_ids, c.port, c.browser, c.broken = \
        Wire(data), b"", 5.0, None, 0, [], 0, 0, {}, 9300, "B1", False
    return c


class CdpDrain(unittest.TestCase):
    """S2 of the plan linux-browser-100x (Wave 0: a page of 24,000 elements gave a 62.6 MiB answer to
    Accessibility.getFullAXTree) + Door D230-26 `keep()` fix: a DevTools message above 8 MiB is read past across its
    frames, with no byte of it kept beyond its head/tail metadata, up to 128 MiB; its call alone is refused, and the
    connection goes on. A refused final hub `signin_keep` fails closed with the hub's refusal."""

    BIG = 9 << 20

    def answer(self, ident, size=BIG):
        return b'{"id":%d,"result":{"data":"' % ident + b"a" * size + b'"}}'

    def test_an_answer_above_8_mib_refuses_its_call_alone_and_the_connection_goes_on(self):
        big = self.answer(1)
        for wire in (frame(big),                                                        # one frame
                     frame(big[:5 << 20], fin=False) + frame(big[5 << 20:], opcode=0),    # below 8 MiB, then above
                     frame(big[:40], fin=False) + frame(b"", fin=False, opcode=0) +       # its "id" in the first 64
                     frame(big[40:], opcode=0)):
            c = wire_client(wire + frame(b'{"id":2,"result":{"ok":true}}'))
            with self.assertRaises(vault.CdpTooLarge) as caught:
                c.call("Accessibility.getFullAXTree")
            self.assertEqual((caught.exception.ident, caught.exception.matched, caught.exception.over),
                             (1, True, False))
            self.assertEqual(c.call("Page.enable"), {"ok": True})
            self.assertFalse(c.sock.closed)

    def test_no_byte_of_a_large_message_is_kept_beyond_head_and_tail_metadata(self):
        """A message above 8 MiB reads at most 128 bytes of head and 256 bytes of tail metadata, never buffering
        payload; trailing sessionId in the footer matches, while an event carrying an `id` inside `params` never does."""
        c, taken = wire_client(frame(self.answer(3)) + frame(b'{"id":4}')), []
        take = c.take
        c.take = lambda n, end: taken.append(n) or take(n, end)
        with self.assertRaises(vault.CdpTooLarge) as caught:
            c.message(vault.time.monotonic() + 5)
        self.assertEqual(caught.exception.ident, 3)
        self.assertLessEqual(max(taken), 128)
        self.assertEqual(c.message(vault.time.monotonic() + 5), {"id": 4})
        self.assertEqual((vault.SigninCdp.MOST, vault.SigninCdp.DRAIN), (1 << 23, 1 << 27))
        # Trailing sessionId in footer matches the session-scoped pending call cleanly
        trailing = b'{"id":1,"result":{"data":"' + b"a" * self.BIG + b'"},"sessionId":"S1"}'
        up_s = wire_client(frame(trailing) + frame(b'{"id":2,"sessionId":"S1","result":{"ok":true}}'),
                           vault.BrowserUpstream)
        with self.assertRaises(vault.CdpTooLarge) as caught_s:
            up_s.call("Accessibility.getFullAXTree", session="S1")
        self.assertEqual((caught_s.exception.ident, caught_s.exception.session, caught_s.exception.matched),
                         (1, "S1", True))
        self.assertEqual(up_s.call("Page.enable", session="S1"), {"ok": True})
        # An event containing an "id" inside "params" never falsely extracts ident=1
        ev_with_id = b'{"method":"Network.dataReceived","params":{"id":1,"data":"' + b"a" * self.BIG + b'"}}'
        up_ev = wire_client(frame(ev_with_id), vault.BrowserUpstream)
        with self.assertRaises(vault.CdpTooLarge) as caught_ev:
            up_ev.call("Page.enable")
        self.assertEqual((caught_ev.exception.ident, caught_ev.exception.matched), (None, False))
        # A truncated "id" at the 128-byte head boundary fails closed (never extracts a digit prefix)
        trunc_head = b'{"sessionId":"' + b"a" * 105 + b'","id":123456,"result":{"data":"' + b"x" * self.BIG + b'"}}'
        self.assertEqual(vault.cdp_large_meta(trunc_head[:128], trunc_head[-256:]), (None, "a" * 105))

    def test_an_event_above_8_mib_is_dropped_in_a_sign_in_and_ends_the_agents_call(self):
        event = b'{"method":"Network.dataReceived","params":{"x":"' + b"a" * self.BIG + b'"}}'
        wire = frame(event) + frame(b'{"id":1,"result":{"ok":true}}')
        self.assertEqual(wire_client(wire).call("Page.enable"), {"ok": True})
        late = frame(self.answer(7, 1 << 23)) + frame(b'{"id":1,"result":{"ok":true}}')     # an old call's answer
        self.assertEqual(wire_client(late).call("Page.enable"), {"ok": True})
        for data in (wire, late):          # the agent's own client could not tell what it missed
            up = wire_client(data, vault.BrowserUpstream)
            with self.assertRaises(vault.CdpTooLarge) as caught:
                up.call("Page.enable")
            self.assertFalse(caught.exception.matched)

    def test_a_message_above_128_mib_closes_the_connection_unread(self):
        for wire in (frame(b"", claim=(1 << 27) + 1),
                     frame(self.answer(1), fin=False) + frame(b"", opcode=0, claim=(1 << 27) - self.BIG)):
            c = wire_client(wire + frame(b'{"id":1,"result":{}}'))
            with self.assertRaises(vault.CdpTooLarge) as caught:
                c.call("Accessibility.getFullAXTree")
            self.assertEqual((caught.exception.over, caught.exception.matched, c.sock.closed, c.broken, c.rest),
                             (True, False, True, True, b""))
            with self.assertRaises(vault.Refused):
                c.message(vault.time.monotonic() + 5)
        with patch.object(vault.SigninCdp, "DRAIN", 1 << 24):      # up to and including exact DRAIN, connection goes on
            exact = self.answer(1, (1 << 24) - 29)
            self.assertEqual(len(exact), 1 << 24)
            for wire in (frame(exact),                                                   # single frame at exact DRAIN
                         frame(exact[:5 << 20], fin=False) + frame(exact[5 << 20:], opcode=0)):  # fragmented exact DRAIN
                c = wire_client(wire + frame(b'{"id":2,"result":{}}'))
                with self.assertRaises(vault.CdpTooLarge) as caught:
                    c.call("Accessibility.getFullAXTree")
                self.assertEqual((caught.exception.over, caught.exception.matched, c.broken, c.sock.closed),
                                 (False, True, False, False))
                self.assertEqual(c.call("Page.enable"), {})
            # DRAIN + 1 closes unread
            over = wire_client(frame(b"", claim=(1 << 24) + 1))
            with self.assertRaises(vault.CdpTooLarge) as caught_over:
                over.call("Accessibility.getFullAXTree")
            self.assertEqual((caught_over.exception.over, over.broken, over.sock.closed), (True, True, True))

    def test_fragmented_large_message_releases_fragment_bytes_and_metadata_holds_no_traceback(self):
        """R10 P1-1 & Door D230-30 break-first test: after a fragmented message crosses MOST (or DRAIN), neither `up`
        nor any frame in the raised `CdpTooLarge` traceback retains the earlier <=8 MiB fragment bytes (verified via
        both `tracemalloc` and `gc`/frame-local inspection), and `_last_too_large` holds a fresh unraised `CdpTooLarge`
        copy with no `__traceback__` or `__context__`."""
        class StreamWire:
            """Streams `(bytes_block, count)` chunks on demand without holding a multi-MiB buffer itself."""
            def __init__(self, segments):
                self.segments = list(segments)
                self.cur, self.rem, self.sent, self.closed = b"", 0, [], False

            def settimeout(self, _):
                pass

            def recv(self, size):
                while not self.cur and self.segments:
                    blk, cnt = self.segments[0]
                    if cnt <= 1:
                        self.segments.pop(0)
                    else:
                        self.segments[0] = (blk, cnt - 1)
                    self.cur = blk
                if not self.cur:
                    return b""
                n = min(size, 1 << 16, len(self.cur))
                part, self.cur = self.cur[:n], self.cur[n:]
                return part

            def sendall(self, data):
                self.sent.append(bytes(data))

            def close(self):
                self.closed = True

        def make_stream(segments):
            c = vault.BrowserUpstream.__new__(vault.BrowserUpstream)
            c.sock, c.rest, c.timeout, c.limit, c.last, c.events, c.kept, c.size, c.world_ids, c.port, c.browser, \
                c.broken = StreamWire(segments), b"", 5.0, None, 0, [], 0, 0, {}, 9300, "B1", False
            return c

        def frame_head(size, fin=True, opcode=1):
            length = bytes([size]) if size < 126 else bytes([126]) + size.to_bytes(2, "big") if size < 65536 else \
                bytes([127]) + size.to_bytes(8, "big")
            return bytes([(0x80 if fin else 0) | opcode]) + length

        def retained_large_in_traceback(exc, threshold=0):
            found, names, tb = 0, [], exc.__traceback__
            while tb is not None:
                code = tb.tb_frame.f_code
                if os.path.basename(code.co_filename) == "vault.py":
                    names.append(code.co_name)
                    for val in tb.tb_frame.f_locals.values():
                        if isinstance(val, (bytes, bytearray, memoryview)) and len(val) > threshold:
                            found += 1
                tb = tb.tb_next
            self.assertIn("message", names)
            self.assertGreaterEqual(len(names), 2)
            return found

        def retained_in_upstream(obj, threshold=256):
            seen, queue, bad_types, large_bufs = set(), [obj], 0, 0
            while queue:
                cur = queue.pop()
                cid = id(cur)
                if cid in seen or isinstance(cur, (type, types.ModuleType, types.FunctionType, types.CodeType)):
                    continue
                seen.add(cid)
                if isinstance(cur, (types.TracebackType, types.FrameType)):
                    bad_types += 1
                elif isinstance(cur, BaseException):
                    if cur.__traceback__ is not None or cur.__context__ is not None or cur.__cause__ is not None:
                        bad_types += 1
                    queue.extend(gc.get_referents(cur))
                elif isinstance(cur, (bytes, bytearray, memoryview)) and len(cur) > threshold:
                    large_bufs += 1
                else:
                    queue.extend(gc.get_referents(cur))
            return bad_types, large_bufs

        # Case A: 5 MiB first fragment + 4 MiB continuation crossing MOST (<= DRAIN) with trailing sessionId
        blk = b"Q" * 4096
        prefix = b'{"id":1,"result":{"data":"'
        suffix = b'"},"sessionId":"S1"}'
        frag1_size = len(prefix) + 4096 * 1280              # ~5 MiB
        frag2_size = 4096 * 1024 + len(suffix)              # ~4 MiB
        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        try:
            up = make_stream([
                (frame_head(frag1_size, fin=False, opcode=1) + prefix, 1), (blk, 1280),
                (frame_head(frag2_size, fin=True, opcode=0), 1), (blk, 1024), (suffix, 1),
                (frame(b'{"id":2,"sessionId":"S1","result":{"ok":true}}'), 1),
            ])
            gc.collect()
            base_cur, _ = tracemalloc.get_traced_memory()
            exc = None
            try:
                up.call("Accessibility.getFullAXTree", session="S1")
            except vault.CdpTooLarge as e:
                exc = e
            self.assertIsNotNone(exc)
            self.assertEqual((exc.ident, exc.session, exc.matched, exc.over), (1, "S1", True, False))
            saved = up._last_too_large
            self.assertIsInstance(saved, vault.CdpTooLarge)
            self.assertIsNot(saved, exc)
            self.assertEqual((saved.ident, saved.over, saved.session, saved.matched), (1, False, "S1", True))
            self.assertIsNone(saved.__traceback__)
            self.assertIsNone(saved.__context__)
            self.assertIsNone(saved.__cause__)
            gc.collect()
            after_cur, _ = tracemalloc.get_traced_memory()
            self.assertLess(after_cur - base_cur, 1 << 20)  # far below the 5 MiB first fragment even while exc lives
            self.assertEqual(retained_large_in_traceback(exc), 0)
            self.assertEqual(retained_in_upstream(up), (0, 0))
            exc = None
            gc.collect()
            idle_cur, _ = tracemalloc.get_traced_memory()
            self.assertLess(idle_cur - base_cur, 1 << 20)
            self.assertEqual(up.call("Page.enable", session="S1"), {"ok": True})
            self.assertIsNone(up._last_too_large)

            # Case B: 5 MiB first fragment + continuation claiming 125 MiB (> DRAIN): body released before raising
            up_over = make_stream([
                (frame_head(frag1_size, fin=False, opcode=1) + prefix, 1), (blk, 1280),
                (frame_head(125 << 20, fin=True, opcode=0), 1),
            ])
            gc.collect()
            base_over, _ = tracemalloc.get_traced_memory()
            exc_over = None
            try:
                up_over.call("Accessibility.getFullAXTree", session="S1")
            except vault.CdpTooLarge as e:
                exc_over = e
            self.assertIsNotNone(exc_over)
            self.assertEqual((exc_over.over, up_over.broken, up_over.sock.closed), (True, True, True))
            saved_over = up_over._last_too_large
            self.assertIsInstance(saved_over, vault.CdpTooLarge)
            self.assertIsNot(saved_over, exc_over)
            self.assertEqual((saved_over.ident, saved_over.over, saved_over.session, saved_over.matched),
                             (None, True, None, False))
            self.assertIsNone(saved_over.__traceback__)
            self.assertIsNone(saved_over.__context__)
            gc.collect()
            after_over, _ = tracemalloc.get_traced_memory()
            self.assertLess(after_over - base_over, 1 << 20)
            self.assertEqual(retained_large_in_traceback(exc_over), 0)
            self.assertEqual(retained_in_upstream(up_over), (0, 0))
            exc_over = None

            # Case C: browser_command clears up._last_too_large after translating CDP_MESSAGE_TOO_LARGE
            up_cmd = make_stream([
                (frame_head(frag1_size, fin=False, opcode=1) + prefix, 1), (blk, 1280),
                (frame_head(4096 * 1024 + 3, fin=True, opcode=0), 1), (blk, 1024), (b'"}}', 1),
            ])
            ch = vault.BrowserChannel(up_cmd, {}, "fleet-beta", 8001)
            self.assertEqual(vault.browser_command(ch, {"id": 4, "method": "Browser.getVersion"}),
                             {"id": 4, "error": {"code": -32000, "message": "CDP_MESSAGE_TOO_LARGE"}})
            self.assertIsNone(up_cmd._last_too_large)
            gc.collect()
            self.assertEqual(retained_in_upstream(up_cmd), (0, 0))
        finally:
            if not was_tracing:
                tracemalloc.stop()

    def test_invalid_frames_close_the_connection_and_interleaved_ping_succeeds_during_large_drain(self):
        """R10B P2-1/2/3 & Door D230-28 break-first test: invalid RFC 6455 frames fail closed and mark the connection
        broken, while interleaved ping/pong control frames during a fragmented >8 MiB drain succeed cleanly."""
        bad_frames = (
            ("rsv1", b"\xc1\x02{}"),
            ("server-masked", b"\x81\x82\x01\x02\x03\x04\x00\x00"),
            ("reserved-opcode", b"\x83\x02{}"),
            ("fragmented-control", b"\x09\x00"),
            ("oversized-control", b"\x89\x7e\x00\x7e" + b"p" * 126),
            ("non-minimal-16", b"\x81\x7e\x00\x7d" + b"x" * 125),
            ("non-minimal-64", b"\x81\x7f" + (65535).to_bytes(8, "big")),
            ("msb-64", b"\x81\x7f" + (1 << 63).to_bytes(8, "big")),
            ("unexpected-cont", b"\x80\x02{}"),
            ("new-data-mid-msg", frame(b"{", fin=False, opcode=1) + frame(b"{}", fin=True, opcode=1)),
            ("new-data-mid-large", frame(self.answer(1)[:9 << 20], fin=False, opcode=1) + frame(b"{}", fin=True, opcode=1)),
        )
        for label, raw in bad_frames:
            c = wire_client(raw)
            with self.assertRaisesRegex(vault.Refused, "invalid DevTools frame|unexpected DevTools frame", msg=label):
                c.message(vault.time.monotonic() + 5)
            self.assertEqual((c.broken, c.sock.closed), (True, True), label)

        # Interleaved ping and pong inside a fragmented >8 MiB response (both before and after crossing MOST)
        big = self.answer(1)
        for split in (5 << 20, 9 << 20):
            wire = (frame(big[:split], fin=False, opcode=1) +
                    frame(b"hi", fin=True, opcode=9) +
                    frame(b"", fin=True, opcode=10) +
                    frame(big[split:], fin=True, opcode=0) +
                    frame(b'{"id":2,"result":{"ok":true}}'))
            c = wire_client(wire)
            with self.assertRaises(vault.CdpTooLarge) as caught:
                c.call("Accessibility.getFullAXTree")
            self.assertEqual((caught.exception.ident, caught.exception.matched, caught.exception.over),
                             (1, True, False), split)
            # Verify a masked pong (0x8A, len 2 | 0x80) carrying "hi" was sent
            pongs = [s for s in c.sock.sent if s[:2] == b"\x8a\x82"]
            self.assertEqual(len(pongs), 1, split)
            self.assertEqual(bytes(vault.websocket_mask(pongs[0][6:], pongs[0][2:6])), b"hi", split)
            self.assertEqual(c.call("Page.enable"), {"ok": True}, split)
            self.assertEqual((c.broken, c.sock.closed), (False, False), split)

        # Interleaved close inside a fragmented >8 MiB drain (both before and after crossing MOST) closes cleanly
        for split in (5 << 20, 9 << 20):
            close_mid = frame(big[:split], fin=False, opcode=1) + frame(b"", fin=True, opcode=8)
            c2 = wire_client(close_mid)
            with self.assertRaisesRegex(vault.Refused, "ended the DevTools connection"):
                c2.message(vault.time.monotonic() + 5)
            self.assertEqual((c2.broken, c2.sock.closed), (True, True), split)

    def test_the_agents_client_gets_too_large_with_its_own_id_and_session(self):
        class Channel:
            def __init__(self, error):
                self.error = error

            def command(self, msg):
                raise self.error
        matched = vault.CdpTooLarge(1)
        matched.matched = True
        for msg in ({"id": 9, "sessionId": "S9", "method": "DOM.getDocument"}, {"id": 9, "method": "Browser.x"}):
            reply = vault.browser_command(Channel(matched), msg)
            self.assertEqual(reply, dict({"id": 9, "error": {"code": -32000, "message": "CDP_MESSAGE_TOO_LARGE"}},
                                         **({"sessionId": "S9"} if "sessionId" in msg else {})))
        refused = Channel(vault.Refused("https://shop.example/secret"))      # its words name nothing of the page
        reply = vault.browser_command(refused, {"id": 3, "sessionId": "S"})
        self.assertEqual(reply, {"id": 3, "sessionId": "S", "error": {"code": -32000, "message": "CDP_COMMAND_FAILED"}})
        for error in (vault.CdpTooLarge(None), vault.CdpTooLarge(over=True)):
            with self.assertRaises(vault.CdpTooLarge):
                vault.browser_command(Channel(error), {"id": 9})
        # the real channel gives the oversized answer to its own call through
        up = wire_client(frame(self.answer(1)), vault.BrowserUpstream)
        channel = vault.BrowserChannel(up, {}, "fleet-beta", 8001)
        self.assertEqual(vault.browser_command(channel, {"id": 4, "method": "Browser.getVersion"}),
                         {"id": 4, "error": {"code": -32000, "message": "CDP_MESSAGE_TOO_LARGE"}})
        # a sessionId mismatch on an oversized reply does NOT falsely match the pending call
        wrong_sess = b'{"id":1,"sessionId":"OTHER","result":{"data":"' + b"a" * self.BIG + b'"}}'
        up2 = wire_client(frame(wrong_sess), vault.BrowserUpstream)
        with self.assertRaises(vault.CdpTooLarge) as caught:
            up2.call("Accessibility.getFullAXTree", session="MINE")
        self.assertFalse(caught.exception.matched)
        # a mid-frame EOF marks the upstream broken and browser_command re-raises (never hides desync)
        partial = wire_client(frame(self.answer(1), claim=self.BIG + 1000)[:500], vault.BrowserUpstream)
        ch_broken = vault.BrowserChannel(partial, {}, "fleet-beta", 8001)
        with self.assertRaises(vault.Refused):
            vault.browser_command(ch_broken, {"id": 5, "method": "Browser.getVersion"})
        self.assertTrue(partial.broken)
        self.assertTrue(partial.sock.closed)
        # BrowserUpstream raises CdpTooLarge(over=True) and closes socket; main's byte-identical signin_run catches
        # Refused and returns None while leaving the upstream broken and closed
        up_over = wire_client(frame(b"", claim=(1 << 27) + 1), vault.BrowserUpstream)
        with self.assertRaises(vault.CdpTooLarge) as over_err:
            up_over.call("Page.getFrameTree")
        self.assertTrue(over_err.exception.over)
        self.assertTrue(up_over.broken)
        self.assertTrue(up_over.sock.closed)
        up_over2 = wire_client(frame(b"", claim=(1 << 27) + 1), vault.BrowserUpstream)
        self.assertIsNone(vault.signin_run(up_over2, "S1", "1"))
        self.assertTrue(up_over2.broken)
        self.assertTrue(up_over2.sock.closed)
        # Fleet.visibility propagates CdpTooLarge (unmatched -> raises for 1009 close; matched -> CDP_MESSAGE_TOO_LARGE)
        # and broken upstream (never masks either as {'visible': False})
        with tempfile.TemporaryDirectory() as td_vis:
            conf_vis = {"agent": "beta", "socket": os.path.join(td_vis, "v.sock")}
            targets_reply = frame(json.dumps({
                "id": 1,
                "result": {"targetInfos": [{"targetId": "T1", "type": "page", "url": ORIGIN + "/app"}]},
            }).encode())
            big_event = targets_reply + frame(
                b'{"method":"Network.dataReceived","params":{"x":"' + b"a" * self.BIG + b'"}}')
            big_reply = targets_reply + frame(
                b'{"id":2,"sessionId":"S1","result":{"data":"' + b"a" * self.BIG + b'"}}')
            broken_eof = targets_reply + frame(self.answer(2), claim=self.BIG + 1000)[:200]
            for kind, wire_data in (("event", big_event), ("reply", big_reply), ("broken", broken_eof)):
                up_vis = wire_client(wire_data, vault.BrowserUpstream)
                ch_vis = vault.BrowserChannel(up_vis, conf_vis, "fleet-beta", 9001)
                ch_vis.targets["T1"] = {"targetId": "T1", "type": "page", "url": ORIGIN + "/app"}
                ch_vis.sessions["S1"] = "T1"
                msg_vis = {"id": 9, "method": "Fleet.visibility", "sessionId": "S1", "params": {}}
                if kind == "event":
                    with self.assertRaises(vault.CdpTooLarge):
                        vault.browser_command(ch_vis, msg_vis)
                elif kind == "reply":
                    rep_vis = vault.browser_command(ch_vis, msg_vis)
                    self.assertEqual(rep_vis["error"]["message"], "CDP_MESSAGE_TOO_LARGE")
                else:
                    with self.assertRaises(vault.Refused):
                        vault.browser_command(ch_vis, msg_vis)

    def test_a_large_message_that_answers_no_command_ends_the_clients_connection_with_its_close(self):
        """An event above 8 MiB that the proxy reads while no command waits: the client's connection ends with the
        close of a message too big (1009), so the client sees why."""
        agent, broker = socket.socketpair()
        upstream, chrome = socket.socketpair()
        self.addCleanup(lambda: [s.close() for s in (agent, broker, upstream, chrome)])
        chrome.sendall(b"x")                    # the upstream connection has bytes to read

        class Up:
            def __init__(self, port, owner, timeout=12):
                self.sock, self.rest, self.browser, self.events, self.kept = upstream, b"", "B1", [], 0

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def message(self, end):
                raise vault.CdpTooLarge(None)
        proxies = vault.BrowserProxies.__new__(vault.BrowserProxies)
        proxies.lock, proxies.connections = threading.Lock(), {"fleet-beta": {}}
        proxies.context = lambda up, user, conf: None
        key = base64.b64encode(os.urandom(16)).decode()
        agent.sendall(f"GET /devtools/browser/B1 HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nUpgrade: websocket\r\n"
                      f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        with patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 8002)), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5911)), \
                patch.object(vault, "takeover_active", lambda *a: False), patch.object(vault, "BrowserUpstream", Up):
            proxies.serve_client({}, "fleet-beta", os.getuid(), broker)
        agent.settimeout(2)
        said = b""
        while not said.endswith(b"\x88\x02\x03\xf1"):
            part = agent.recv(1 << 16)
            if not part:
                break
            said += part
        head, _, frames = said.partition(b"\r\n\r\n")
        self.assertEqual((head.split(b"\r\n")[0], frames), (b"HTTP/1.1 101 Switching Protocols", b"\x88\x02\x03\xf1"))

    def test_refused_final_hub_save_refuses_signin_after_local_record_and_wipe(self):
        """Door D230-26 break-first test for the `keep()` fix with main's byte-identical `signin_page`:
        when the final post-fill hub `signin_keep` refuses:
        (1) `browser_records` is written FIRST locally (holding post-fill origins/scopes);
        (2) main's wipe (`SIGNIN_EMPTY`) already ran before `keep()` when `state != "none"`;
        (3) `with cdp:` closes the vault's DevTools connection before `SIGNING` is cleared;
        (4) `signin()` raises the hub's `Refused` instead of returning a false success."""
        uid = os.getuid()
        for check_state in ("form", "none"):
            runtime = tempfile.TemporaryDirectory()
            self.addCleanup(runtime.cleanup)
            os.makedirs(os.path.join(runtime.name, "signed"), mode=0o700)
            conf = {"agent": "beta", "socket": os.path.join(runtime.name, "vault.sock")}
            events = []
            keep_n = [0]
            waves = [[{"method": "Page.frameNavigated", "sessionId": "S1",
                       "params": {"frame": {"id": "F1", "url": "https://sso.example/done"}}}]]
            cookies = ([], [{"name": "sid", "domain": ".sso.example", "path": "/", "value": "v", "httpOnly": False}])

            class HubFailCdp(FakeCdp):
                def __init__(self, *_a, **_k):
                    super().__init__(page(checks=(check_state,)), waves, cookies)

                def __enter__(self):
                    return self

                def __exit__(self, *_):
                    events.append(("cdp_exit", uid in vault.SIGNING))

                def call(self, method, params=None, session=None):
                    if method == "Runtime.evaluate" and "'emptied'" in (params or {}).get("expression", ""):
                        events.append(("wipe", None))
                    elif method == "Target.detachFromTarget":
                        events.append(("detach", (params or {}).get("sessionId")))
                    return super().call(method, params, session)

            def flaky_keep(_conf, _job, rec):
                keep_n[0] += 1
                events.append((f"hub_keep_{keep_n[0]}", rec["origins"]))
                if keep_n[0] >= 2:
                    raise vault.Refused("the hub did not keep the record of this sign-in: outage")

            orig_records = vault.browser_records

            def spy_records(c, u, login=None, record=None):
                res = orig_records(c, u, login, record)
                if record is not None and len(record.get("origins", [])) > 1:
                    events.append(("local_records", list(record["origins"])))
                return res

            orig_sp = vault.signin_page
            os.mkdir(os.path.join(runtime.name, "beta"))
            with patch.object(vault, "BROWSER_RUN", runtime.name):
                vault.BrowserProxies().pages("fleet-beta", {"task": ["db-1", "T-5"]})
            with patch.object(vault, "BROWSER_RUN", runtime.name), \
                    patch.object(vault, "LocalStore", lambda c: None), \
                    patch.object(vault, "browser_pair", lambda u: ("fleet-beta", 8002)), \
                    patch.object(vault, "signin_port", lambda u, p=None: 9312), \
                    patch.object(vault, "confirm_job", lambda c, j, k: {"login": LOGIN, "job": j, "task": "T-5", "db": "db-1"}), \
                    patch.object(vault, "open_login", lambda c, r, t, s: (dict(LOGIN_VALUE), "Shop", None)), \
                    patch.object(vault, "protect", lambda *a: None), \
                    patch.object(vault, "browser_records", spy_records), \
                    patch.object(vault, "signin_keep", flaky_keep), \
                    patch.object(vault, "SigninCdp", HubFailCdp), \
                    patch.object(vault, "signin_page", lambda *a, **k: orig_sp(*a, **dict(QUICK, step=0.05, **k))):
                with self.assertRaisesRegex(vault.Refused, "did not keep the record of this sign-in: outage"):
                    vault.signin(conf, 5, uid)
            self.assertEqual(vault.SIGNING, set(), check_state)
            marker = Path(runtime.name) / "signed" / "beta"
            self.assertEqual(set(json.loads(marker.read_text())), {ORIGIN, "https://sso.example", ".sso.example"},
                             check_state)
            self.assertIn(("cdp_exit", True), events, check_state)
            self.assertFalse(any(k == "detach" for k, _ in events), check_state)
            self.assertLess(events.index(("local_records", [ORIGIN, "https://sso.example"])),
                            events.index(("hub_keep_2", [ORIGIN, "https://sso.example"])), check_state)
            self.assertLess(events.index(("hub_keep_2", [ORIGIN, "https://sso.example"])),
                            events.index(("cdp_exit", True)), check_state)
            if check_state != "none":
                self.assertIn(("wipe", None), events, check_state)
                self.assertLess(events.index(("wipe", None)),
                                events.index(("local_records", [ORIGIN, "https://sso.example"])), check_state)
            else:
                self.assertNotIn(("wipe", None), events, check_state)


class HelperSide(unittest.TestCase):
    """The helper's side: its sign-in on Linux, a move and a rename."""

    def test_the_helper_asks_its_linux_broker_and_runs_the_sign_in_in_a_thread_of_its_own(self):
        """The fill in the agent's own browser takes up to a minute: the helper's loop serves a pause or a stop
        meanwhile, and the same job's event again starts nothing."""
        with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "vault_mode", lambda a: "broker"), \
                patch.object(fleet, "broker_job", lambda agent, job: job), \
                patch.object(fleet, "broker_job_request", lambda agent, req: {
                    "origin": ORIGIN, "label": "Shop", "authenticator": True} if req == {"op": "signin", "job": 5}
                    else {}):
            self.assertEqual(fleet.do_signin("bws://x", "beta", "T-1", 5),
                             f'Signed in on {ORIGIN} with the login "Shop", with its authenticator code. The password '
                             f'was never shown to you.')
        h = fleet.Helper.__new__(fleet.Helper)
        h.outside_lock, gate, ran, outside = threading.Lock(), threading.Event(), [], []
        h.begin_outside, h.end_outside = (lambda: outside.append("begin")), (lambda: outside.append("end"))
        h.login_job = lambda kind, task, extra, outside=True: (ran.append((kind, task, extra["job"], outside)),
                                                                gate.wait(5))
        fleet.Helper.signin_job(h, "T-1", {"job": 5})
        fleet.Helper.signin_job(h, "T-1", {"job": 5})             # the same event again, while the first runs
        gate.set()
        for _ in range(100):
            if outside == ["begin", "end"]:
                break
            fleet.time.sleep(0.01)
        self.assertEqual((ran, outside, h.signins), ([("signin", "T-1", 5, False)], ["begin", "end"], set()))

    def test_a_move_takes_the_agents_sign_ins_away_from_the_server_that_it_left(self):
        """The hub sends the clear of a login's end to the agent's new server; the old server's helper deletes the
        browser data there once its units ended, so that a move back finds no old session."""
        h = fleet.Helper.__new__(fleet.Helper)
        h.agent, h.session, gone = "scout", "fleet-scout", []
        h.own_user, h.browser_data_gone = (lambda: True), (lambda team=None: gone.append(1))
        for ended, deleted in ((True, [1]), (False, [])):
            gone.clear()
            with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "tmux", lambda *a, **k: None), \
                    patch.object(fleet, "stop_browser_units", lambda run=None: True), \
                    patch.object(fleet, "browser_units_ended", lambda run=None: ended), \
                    patch.object(fleet, "BROWSER_MOVED_WAIT", 0), \
                    patch.object(fleet.subprocess, "run", lambda argv, **kw: fleet.subprocess.CompletedProcess(
                        argv, 0, "", "")):
                h.moved_away()
            self.assertEqual(gone, deleted, ended)

    def test_a_rename_carries_the_browsers_waiting_clears(self):
        """A clear of a login whose use ended waits in the helper's list for the browser's next start; a rename of
        the agent carries the lists to its new name, so that the clear still runs."""
        home = tempfile.mkdtemp(prefix="signin-rename-")
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, ".fleet"))
        for kind in ("clears", "done"):
            with open(os.path.join(home, ".fleet", f"browser-{kind}-nova.json"), "w") as f:
                f.write("[]")
        s = server.Service.__new__(server.Service)
        s.home_of, s.there, s.as_agent = (lambda user: home), (lambda path, user: os.path.exists(path)), \
            (lambda user, argv: argv)
        s.run = lambda argv: (lambda r: (r.returncode, r.stdout, r.stderr))(
            __import__("subprocess").run(argv, capture_output=True, text=True))
        server.Service.carry_browser(s, "nova", "orion", "fleet-nova")
        self.assertEqual(sorted(os.listdir(os.path.join(home, ".fleet"))),
                         ["browser-clears-orion.json", "browser-done-orion.json"])


class SigninRecords(Routes):
    """The hub's side: the record's route and the clear at the end of a login's use."""

    def setUp(self):
        super().setUp()
        hub.TEAM["agents"]["beta"]["vault"] = "broker"
        hub.SIGNIN_TOLD.clear()
        self.addCleanup(hub.SIGNIN_TOLD.clear)
        hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('beta',?,?,'owner')",
                (sha(KEYS["beta"]), hub.now()))
        self.tid = self.task("beta", needs="browser")

    def job(self, agent="beta", kind="signin", released=True, login=LOGIN):
        return hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created,released) VALUES(?,?,?,?,'',?,?)",
                       (agent, self.tid, kind, login, hub.now(), hub.now() if released else None))

    def signed(self, job, origins=(ORIGIN,), cookies=()):
        return self.call("/helper/vault/beta/signed", {"job": job, "origins": list(origins), "cookies": list(cookies)},
                         source=BOX, token=KEYS["beta"])

    def records(self):
        return [(r["agent"], r["login"], json.loads(r["origins"]), json.loads(r["cookies"]))
                for r in hub.q("SELECT * FROM signin_records ORDER BY agent, login")]

    def clears(self):
        return [json.loads(r["extra"])
                for r in hub.q("SELECT extra FROM events WHERE agent='beta' AND kind='browser_clear'")]

    def sweep(self, granted=frozenset(), rev="r1"):
        hub.SIGNIN_CLEAR.update(at=0.0)
        with patch.object(hub, "signin_grants", lambda agent, rev: None if granted is None else set(granted)), \
                patch.object(hub, "kit_revision", lambda fresh=False: rev):
            hub.signin_clear_sweep(hub.now())

    def test_a_sign_in_is_kept_with_its_login_and_two_records_merge_the_newest_first(self):
        """The agent's own processes can post a record of their job too, which the hub cannot tell from the broker's:
        the newest entries come first at the rule's limits, so that the broker's record after the fill keeps its
        place."""
        ad = {"name": "ad", "domain": ".ads.example", "path": "/"}
        job = self.job()
        self.assertEqual(self.signed(job, [ORIGIN + "/home", "https://sso.example/a"], [ad]),
                         (200, {"ok": True, "job": job}))
        self.assertEqual(self.signed(self.job(), [ORIGIN, "https://pay.example"], [ad])[0], 200)
        self.assertEqual(self.records(),
                         [("beta", LOGIN, [ORIGIN, "https://pay.example", "https://sso.example"], [ad])])
        self.signed(self.job(), [f"https://x{i}.example" for i in range(50)])
        self.signed(self.job(), [ORIGIN])
        origins = self.records()[0][2]
        self.assertEqual((origins[0], len(origins)), (ORIGIN, 50))

    def test_only_an_opened_sign_in_job_of_the_agent_keeps_a_record(self):
        for job, code in ((self.job(kind="handover"), 404), (self.job(released=False), 404),
                          (self.job(agent="alpha"), 404), (9999, 404)):
            self.assertEqual(self.signed(job)[0], code, job)
        old = self.job()
        hub.q("UPDATE jobs SET released=? WHERE id=?", (hub.now() - hub.SIGNIN_RECORD_WINDOW - 1, old))
        self.assertEqual(self.signed(old)[0], 409)
        for origins, cookies in (([], []), (["file:///etc/passwd"], []), ([ORIGIN], [{"name": "x"}])):
            self.assertEqual(self.signed(self.job(), origins, cookies)[0], 400, origins)
        self.assertEqual(self.records(), [])

    def test_the_end_of_an_owners_grant_clears_its_sign_ins_at_once(self):
        """login_refusal's rule: the owner's grant keeps the record; its end sends the clear to the agent's helper at
        the next pass, also while the task that signed in still works, and once; and so does the end of the agent's
        broker, also for a handover's copy that its running task still gives, and with no read of its profile. A pass
        whose revision of the owner's files cannot be read clears nothing."""
        self.signed(self.job(), [ORIGIN], [{"name": "ad", "domain": ".ads.example"}])
        self.sweep(granted={LOGIN})
        self.sweep(rev=None)
        self.sweep(granted=None)                    # this agent's profile could not be read in that pass
        self.assertEqual((len(self.records()), self.clears()), (1, []))
        self.sweep()
        self.sweep()
        self.assertEqual(self.clears(), [{"login": LOGIN, "origins": [ORIGIN],
                                          "cookies": [{"name": "ad", "domain": ".ads.example"}]}])
        self.assertEqual(self.records(), [])
        self.signed(self.job(login="sealed:7"))
        hub.TEAM["agents"]["beta"]["vault"] = "none"
        self.sweep(granted=None, rev=None)          # an agent with no broker needs no profile and no revision
        self.assertEqual((self.records(), len(self.clears())), ([], 2))

    def test_a_profile_that_cannot_be_read_now_ends_no_use(self):
        """git's answer that the profile is not in the revision gives no logins; a git call that failed or ran out of
        time gives nothing to decide on (None), so that no record clears by mistake."""
        hub.TEAM["agents"]["beta"]["secrets"] = {LOGIN: "use"}
        answers = {"none": (128, b"", b"fatal: path 'profiles/beta.md' does not exist in 'r1'"),
                   "failed": (128, b"", b"fatal: unable to read tree"), "ok": (0, b"", b"")}
        for answer, grants in (("none", {LOGIN}), ("failed", None), ("ok", {LOGIN})):
            code, out, err = answers[answer]
            calls = []
            with patch.object(hub.subprocess, "run", lambda argv, **kw: calls.append(kw) or
                              hub.subprocess.CompletedProcess(argv, code, out, err)):
                self.assertEqual(hub.signin_grants("beta", "r1"), grants, answer)
            self.assertEqual(calls[0]["env"]["LC_ALL"], "C")       # git's own words, never a translation

    def test_the_clears_grants_are_the_hubs_grants(self):
        """The clear reads the owner's grants as the hub's grant check reads them (granted_logins): the profile's
        section "Logins it may use" and the secrets that the owner gave, so that the two never disagree."""
        other = "bws://99999999-2222-4333-8444-55555555555b"
        hub.TEAM["agents"]["beta"]["secrets"] = {other: "use"}
        profile = f"**Role.** A worker.\n\n**Logins it may use.** bws://{LOGIN[6:].upper()} for the shop.\n".encode()
        with patch.object(hub.subprocess, "run", lambda argv, **kw: hub.subprocess.CompletedProcess(
                argv, 0, profile if "show" in argv else b"r1\n", b"")):
            self.assertEqual(hub.signin_grants("beta", "r1"), hub.granted_logins("beta", "r1"))
            self.assertEqual(hub.signin_grants("beta", "r1"), {LOGIN, other})

    def test_a_row_whose_decision_fails_waits_alone(self):
        """An error of the hub's own reads for one record keeps that record for a later pass and is told once; the
        other records still clear."""
        self.signed(self.job(login=LOGIN))
        self.signed(self.job(login="sealed:7"))
        real = hub.signin_ended

        def ended(agent, login, task, granted):
            if login == "sealed:7":
                raise ValueError("an unusual stored address")
            return real(agent, login, task, granted)
        with patch.object(hub, "signin_ended", ended):
            self.sweep()
            self.sweep()
        self.assertEqual(([r[1] for r in self.records()], len(self.clears())), (["sealed:7"], 1))
        said = lambda: hub.q("SELECT what FROM log WHERE what LIKE '%could not be decided%'")
        self.assertEqual(len(said()), 1)
        self.sweep()                                # decided now (its running task still gives it)
        with patch.object(hub, "signin_ended", ended):
            self.sweep()
        self.assertEqual(len(said()), 2)            # so its next failure is told again

    def test_a_login_that_only_its_task_gives_ends_with_that_task(self):
        """A login that the task made in its current attempt (made_here), and a sealed copy of a handover: their use
        is the task's, so their clear waits for its end. An agent that left team.json takes its records with it and
        gets no event: its user and its browser went with it."""
        for login, made in ((LOGIN, True), ("sealed:4", False)):
            hub.q("UPDATE tasks SET state='working' WHERE id=?", (self.tid,))
            self.signed(self.job(login=login))
            with patch.object(hub, "made_here", lambda agent, t, l: {"id": 1} if made else None):
                self.sweep()
                self.assertEqual(len(self.records()), 1, login)
                hub.q("UPDATE tasks SET state='completed' WHERE id=?", (self.tid,))
                self.sweep()
            self.assertEqual(self.records(), [], login)
        self.assertEqual(len(self.clears()), 2)
        self.signed(self.job())
        del hub.TEAM["agents"]["beta"]
        self.sweep()
        self.assertEqual((self.records(), len(self.clears())), ([], 2))


class MacVaultNumber(unittest.TestCase):
    def test_a_mac_vaults_error_number_reaches_the_agent_with_its_words(self):
        """A Mac vault's error that has no words of its own (Chrome's or macOS's number, 20 November 2026) gives its number
        beside "Chrome gave the vault no answer, or an unknown error.". The vault logs nothing that the hub reads, so a
        helper that drops the number leaves a timeout and every other fault the same."""
        import socket
        home = tempfile.mkdtemp(prefix="vn", dir="/tmp")             # a socket's path has at most 104 bytes
        self.addCleanup(shutil.rmtree, home, True)
        path = os.path.join(home, "vault.sock")
        server_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server_socket.close)
        server_socket.bind(path)
        server_socket.listen(1)

        def answer():
            connection, _ = server_socket.accept()
            with connection, connection.makefile("rwb") as stream:
                stream.readline()
                stream.write(b'{"ok": false, "v": 2, "error": "Chrome gave the vault no answer, or an unknown error.", '
                             b'"number": -1712}\n')
                stream.flush()

        vault_side = threading.Thread(target=answer)
        vault_side.start()
        with patch.object(fleet, "vault_socket", lambda: path), patch.object(fleet.sys, "platform", "darwin"), \
                self.assertRaises(fleet.Refused) as got:
            fleet.vault_call({"op": "signin", "job": 7}, timeout=5)
        vault_side.join(5)
        self.assertEqual(str(got.exception), "the vault broker refused: Chrome gave the vault no answer, or an unknown "
                                             "error. (Chrome or macOS error -1712)")

    def test_a_tab_that_left_the_site_after_the_login_went_is_no_sign_in_and_no_refusal(self):
        """The Mac vault answers "left": true when the tab left the login's site, or closed, after the login went (a
        single sign-on page, a site's own redirect). The helper says that the login went and that the agent looks at
        the page: "Signed in", which nobody saw, would hide a sign-in that failed, and a refusal would make the agent
        type the login again."""
        answer = {"ok": True, "v": 2, "job": 5, "origin": ORIGIN, "label": "Shop", "authenticator": False, "left": True}
        with patch.object(fleet, "vault_mode", lambda a: "broker"), patch.object(fleet, "broker_job", lambda agent, job: job), \
                patch.object(fleet, "broker_job_request", lambda agent, req: answer if req == {"op": "signin", "job": 5}
                             else {}):
            self.assertEqual(fleet.do_signin("bws://x", "beta", "T-1", 5),
                             f"The login was sent on {ORIGIN}, and the tab then left that site. Look at the page to see "
                             f"if you are signed in.")

    def test_a_password_only_broker_reply_reports_not_submitted(self):
        """When the broker fills autocomplete=new-password fields without submitting (password_only: true), fleet.py
        must report that only the new password fields were filled and the form was not submitted, never 'Signed in'."""
        answer = {"ok": True, "v": 2, "job": 5, "origin": ORIGIN, "label": "Shop",
                  "authenticator": False, "password_only": True}
        with patch.object(fleet, "vault_mode", lambda a: "broker"), patch.object(fleet, "broker_job", lambda agent, job: job), \
                patch.object(fleet, "broker_job_request", lambda agent, req: answer if req == {"op": "signin", "job": 5}
                             else {}):
            self.assertEqual(fleet.do_signin("bws://x", "beta", "T-1", 5),
                             f"Filled only the new password fields on {ORIGIN}. The form was not submitted.")


class LocatorBoundary(unittest.TestCase):
    def test_signed_playwright_accepts_only_the_known_operation_and_its_session_handles(self):
        from unittest.mock import Mock
        upstream = Mock()
        upstream.call.return_value = {"cssLayoutViewport": {"clientWidth": 800, "clientHeight": 600}}
        locators = vault.LocatorCalls(upstream)
        utility = locators.virtual("page", "pw_utility", "frame")["result"]["objectId"]
        source = "() => ({ width: innerWidth, height: innerHeight })"
        params = {"functionDeclaration": vault.PW_UTILITY_CALL, "objectId": utility,
                  "returnByValue": True, "awaitPromise": True, "userGesture": True,
                  "arguments": [{"objectId": utility}, {"value": True}, {"value": True},
                                {"value": source}, {"value": 1}, {"value": {"v": "undefined"}}]}
        self.assertIsNotNone(vault.pw_locator(locators, "Runtime.callFunctionOn", params, "page"))
        upstream.call.reset_mock()
        self.assertIsNone(vault.pw_locator(locators, "Runtime.callFunctionOn", params, "other"))
        params["arguments"][3]["value"] = source + "\nvoid 0"
        self.assertIsNone(vault.pw_locator(locators, "Runtime.callFunctionOn", params, "page"))
        params["arguments"][3]["value"] = source
        params["arguments"].append({"objectId": "unissued"})
        self.assertIsNone(vault.pw_locator(locators, "Runtime.callFunctionOn", params, "page"))
        upstream.call.assert_not_called()

    def test_only_the_issuing_session_can_act_on_a_resolved_node(self):
        requests = []

        class Browser:
            def call(self, method, params=None, session=None):
                requests.append((method, params, session))
                return {"Page.getFrameTree": {"frameTree": {"frame": {"id": "page"}}},
                        "Page.createIsolatedWorld": {"executionContextId": 81},
                        "DOM.resolveNode": {"object": {"type": "object", "subtype": "node", "objectId": "field"}}}.get(method, {})

        calls = vault.LocatorCalls(Browser())
        handle = calls.dispatch("DOM.resolveNode", {"backendNodeId": 10, "executionContextId": 75}, "page-A")
        self.assertEqual(handle["object"]["objectId"], "field")
        self.assertEqual(requests[-1], ("DOM.resolveNode", {"backendNodeId": 10, "executionContextId": 81}, "page-A"))
        requests.clear()
        source = ("element => {\n                if (!(element instanceof HTMLElement)) {\n"
                  "                    throw new Error('Cannot focus non-HTMLElement');\n                }\n"
                  "                return element.focus();\n            }")
        params = {"functionDeclaration": source, "arguments": [{"objectId": "field"}]}
        self.assertIsNone(calls.dispatch("Runtime.callFunctionOn", params, "page-B"))
        for bad in (dict(params, objectId="another"),
                    dict(params, arguments=[{"objectId": "field", "value": "another"}]),
                    dict(params, functionDeclaration=source + "\n//# sourceURL=pptr:internal\n1"),
                    dict(params, functionDeclaration="() => document.cookie\n//# sourceURL=pptr:internal")):
            self.assertIsNone(calls.dispatch("Runtime.callFunctionOn", bad, "page-A"))
        self.assertEqual(requests, [])
        self.assertIsNotNone(calls.dispatch("Runtime.callFunctionOn", params, "page-A"))
        self.assertEqual(requests, [("DOM.focus", {"objectId": "field"}, "page-A")])
        calls.event({"method": "Runtime.executionContextsCleared", "sessionId": "page-A"})
        self.assertIsNone(calls.dispatch("Runtime.callFunctionOn", params, "page-A"))

    def test_a_puppeteer_poller_cannot_compile_a_client_function(self):
        calls = vault.LocatorCalls(None)
        library = calls.virtual("page", "utility")["result"]["objectId"]
        source = ("({ RAFPoller, createFunction }, fn, ...args) => {\n"
                  "                        const fun = createFunction(fn);\n"
                  "                        return new RAFPoller(() => {\n"
                  "                            return fun(...args);\n"
                  "                        });\n                    }")
        for code in ("() => document.cookie", "() => true\n//# sourceURL=pptr:internal"):
            params = {"functionDeclaration": source,
                      "arguments": [{"objectId": library}, {"value": code}, {"objectId": "field"}]}
            self.assertIsNone(calls.dispatch("Runtime.callFunctionOn", params, "page"))

    def test_fill_returns_only_the_text_supplied_by_the_client(self):
        calls = vault.LocatorCalls(None)
        calls.handle("page", "field", "node")
        # A previous value from Chrome must never become part of the typing instructions.
        with patch.object(calls, "fixed", return_value={"result": {"type": "string", "value": "previous"}}) as fixed:
            answer = calls.node("page", "main", "field", "replace", ["new"])
            self.assertEqual(answer, {"result": {"type": "string", "value": "new"}})
            self.assertEqual(fixed.call_args.args[-2:], ([""], "field"))
            self.assertIsNone(calls.node("page", "main", "field", "replace", [{"value": "unexpected"}]))
            self.assertIsNone(calls.node("page", "main", "field", "option_value", ["password"]))
            self.assertEqual(fixed.call_count, 1)


class SigninPagesRecord(unittest.TestCase):
    """Broker-side second-layer task check on Linux: browser_pages records (db, task), browser_close clears it, and
    signin() compares after confirm_job and before open_login. No db-seen ratchet and no extra stored state."""

    def setUp(self):
        self.runtime = tempfile.TemporaryDirectory()
        self.addCleanup(self.runtime.cleanup)
        self.browser_run = Path(self.runtime.name) / "run"
        (self.browser_run / "beta").mkdir(parents=True)
        (Path(self.runtime.name) / "signed").mkdir(mode=0o700)
        self.proxies = vault.BrowserProxies()
        self.lock = threading.Lock()
        self.conf = {"agent": "beta", "_lock": self.lock, "_browser_proxies": self.proxies,
                     "socket": os.path.join(self.runtime.name, "vault.sock")}

    def run_signin(self, confirmed):
        opened, posted, filled, logged = [], [], [], []
        def hub_call(conf, method, path, body=None):
            posted.append((method, path, body))
            return 200, {"ok": True, "job": body["job"]}
        def do_open(conf, ref, task, store):
            opened.append((ref, task))
            return dict(LOGIN_VALUE), "Shop", None
        def do_fill(cdp, login, code, keep):
            filled.append(login["url"])
            keep({"origins": [ORIGIN], "cookies": [], "scopes": []})
            return True, False
        with self.lock, patch.object(vault, "BROWSER_RUN", str(self.browser_run)), \
                patch.object(vault, "LocalStore", lambda conf: None), \
                patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 8002)), \
                patch.object(vault, "signin_port", lambda user, path=None: 9312), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5912)), \
                patch.object(vault, "takeover_active", lambda *a, **k: False), \
                patch.object(vault, "confirm_job", lambda conf, job, kind: dict(confirmed, login=LOGIN, job=job)), \
                patch.object(vault, "open_login", do_open), \
                patch.object(vault, "protect", lambda *a: None), \
                patch.object(vault, "hub", hub_call), \
                patch.object(vault, "log", logged.append), \
                patch.object(vault, "SigninCdp", lambda *a, **k: FakeCdp(lambda _: "none")), \
                patch.object(vault, "signin_page", do_fill):
            try:
                ans = vault.signin(self.conf, 7, os.getuid())
                return ans, None, opened, posted, filled, logged
            except vault.Refused as e:
                return None, str(e), opened, posted, filled, logged

    def record(self, task_pair, keep=False):
        with patch.object(vault, "BROWSER_RUN", str(self.browser_run)):
            self.proxies.pages("fleet-beta", {"keep": keep, "task": task_pair})

    def close_browser(self):
        class CloseCdp:
            last = 1
            def call(self, method, params=None):
                return {"targetInfos": []}
            def send(self, msg):
                pass
        with patch.object(vault, "BROWSER_RUN", str(self.browser_run)):
            self.proxies.pages("fleet-beta", {"task": ["db-1", "T-1"]}, cdp=CloseCdp())

    def test_refuses_without_record(self):
        ans, err, opened, posted, filled, _ = self.run_signin({"db": "db-1", "task": "T-1"})
        self.assertIsNone(ans)
        self.assertEqual(err, fleet.SIGNIN_NOT_MINE)
        self.assertEqual((opened, posted, filled), ([], [], []))

    def test_refuses_record_without_db(self):
        for bad in ([None, "T-1"], ["", "T-1"], ["T-1"], None):
            with self.subTest(bad=bad):
                self.record(["db-1", "T-1"])
                self.record(bad)
                ans, err, opened, posted, filled, _ = self.run_signin({"db": "db-1", "task": "T-1"})
                self.assertIsNone(ans)
                self.assertEqual(err, fleet.SIGNIN_NOT_MINE)
                self.assertEqual((opened, posted, filled), ([], [], []))
        # On-disk active record missing db also refuses.
        self.record(["db-1", "T-1"])
        active = self.browser_run / "beta" / ".session" / "active"
        active.write_text(json.dumps({"task": "T-1"}))
        active.chmod(0o600)
        ans, err, opened, posted, filled, _ = self.run_signin({"db": "db-1", "task": "T-1"})
        self.assertIsNone(ans)
        self.assertEqual(err, fleet.SIGNIN_NOT_MINE)
        self.assertEqual((opened, posted, filled), ([], [], []))

    def test_refuses_other_task(self):
        self.record(["db-1", "T-1"])
        ans, err, opened, posted, filled, _ = self.run_signin({"db": "db-1", "task": "T-2"})
        self.assertIsNone(ans)
        self.assertEqual(err, fleet.SIGNIN_NOT_MINE)
        self.assertEqual((opened, posted, filled), ([], [], []))

    def test_refuses_other_db(self):
        self.record(["db-1", "T-1"])
        for bad_db in ("db-2", ""):
            with self.subTest(bad_db=bad_db):
                ans, err, opened, posted, filled, _ = self.run_signin({"db": bad_db, "task": "T-1"})
                self.assertIsNone(ans)
                self.assertEqual(err, fleet.SIGNIN_NOT_MINE)
                self.assertEqual((opened, posted, filled), ([], [], []))

    def test_refuses_after_browser_close(self):
        self.record(["db-1", "T-1"])
        self.close_browser()
        ans, err, opened, posted, filled, _ = self.run_signin({"db": "db-1", "task": "T-1"})
        self.assertIsNone(ans)
        self.assertEqual(err, fleet.SIGNIN_NOT_MINE)
        self.assertEqual((opened, posted, filled), ([], [], []))

    def test_browser_close_clears_record_even_when_chrome_does_not_answer(self):
        self.record(["db-1", "T-1"])
        active = self.browser_run / "beta" / ".session" / "active"
        self.assertTrue(active.exists())
        with patch.object(vault, "BROWSER_RUN", str(self.browser_run)), \
                patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 8002)), \
                patch.object(vault, "signin_port", lambda user, path=None: 9312), \
                patch.object(vault, "browser_ports", lambda user: (9312, 5912)), \
                patch.object(vault, "takeover_active", lambda *a, **k: False), \
                patch.object(vault, "SigninCdp", side_effect=vault.Refused("Chrome did not answer")):
            with self.assertRaisesRegex(vault.Refused, "Chrome did not answer"):
                vault.handle(dict(self.conf, worker_uid=os.getuid()),
                             json.dumps({"v": vault.PROTOCOL, "op": "browser_close"}), os.getuid())
        self.assertFalse(active.exists())
        ans, err, opened, posted, filled, _ = self.run_signin({"db": "db-1", "task": "T-1"})
        self.assertIsNone(ans)
        self.assertEqual(err, fleet.SIGNIN_NOT_MINE)
        self.assertEqual((opened, posted, filled), ([], [], []))

    def test_browser_close_keeps_chromes_error_when_the_session_folder_is_unsafe(self):
        """The record's clean-up after a close refuses an unsafe session folder. When Chrome's own call failed, that
        refusal is logged and Chrome's error is the one raised; when Chrome's call went through, the refusal is
        raised. Either way the record in an unsafe folder stays where it is."""
        self.record(["db-1", "T-1"])
        folder = self.browser_run / "beta" / ".session"
        active = folder / "active"
        folder.chmod(0o755)
        self.addCleanup(folder.chmod, 0o700)
        for chrome, raised in ((vault.Refused("Chrome did not answer"), "Chrome did not answer"),
                               (OSError("connection reset"), "connection reset"),
                               (None, "the browser session directory is unsafe")):
            with self.subTest(chrome=str(chrome)):
                logged = []
                cdp = (patch.object(vault, "SigninCdp", side_effect=chrome) if chrome is not None else
                       patch.object(vault, "SigninCdp", lambda *a, **k: contextlib.nullcontext(object())))
                with patch.object(vault, "BROWSER_RUN", str(self.browser_run)), \
                        patch.object(vault, "browser_pair", lambda uid: ("fleet-beta", 8002)), \
                        patch.object(vault, "signin_port", lambda user, path=None: 9312), \
                        patch.object(vault, "browser_ports", lambda user: (9312, 5912)), \
                        patch.object(vault, "takeover_active", lambda *a, **k: False), \
                        patch.object(self.proxies, "pages", lambda *a, **k: None), \
                        patch.object(vault, "log", logged.append), cdp:
                    with self.assertRaises(type(chrome) if chrome is not None else vault.Refused) as caught:
                        vault.handle(dict(self.conf, worker_uid=os.getuid()),
                                     json.dumps({"v": vault.PROTOCOL, "op": "browser_close"}), os.getuid())
                self.assertEqual(str(caught.exception), raised)
                if chrome is not None:
                    self.assertEqual(len(logged), 1, logged)
                    self.assertIn("the browser session directory is unsafe", logged[0])
                else:
                    self.assertEqual(logged, [])
                self.assertTrue(active.exists())

    def test_an_answer_without_db_compares_the_task_alone(self):
        self.record(["db-1", "T-1"])
        # Seeing a confirm with db first must NOT ratchet against an older hub confirm later.
        ans0, err0, _, _, _, logged0 = self.run_signin({"db": "db-1", "task": "T-1"})
        self.assertIsNone(err0)
        self.assertTrue(ans0["ok"])
        self.assertNotIn("hub confirm had no db", logged0)
        # Same task without db -> allowed with exact value-free log line.
        ans, err, opened, posted, filled, logged = self.run_signin({"task": "T-1"})
        self.assertIsNone(err)
        self.assertTrue(ans["ok"])
        self.assertEqual(len(filled), 1)
        self.assertIn("hub confirm had no db", logged)
        for line in logged:
            if "hub confirm had no db" in line:
                self.assertEqual(line, "hub confirm had no db")
        # Different task without db -> refused, no signed POST, no fill, no log line.
        ans2, err2, opened2, posted2, filled2, logged2 = self.run_signin({"task": "T-2"})
        self.assertIsNone(ans2)
        self.assertEqual(err2, fleet.SIGNIN_NOT_MINE)
        self.assertEqual((opened2, posted2, filled2), ([], [], []))
        self.assertNotIn("hub confirm had no db", logged2)

    def test_fills_matching_task(self):
        self.record(["db-1", "T-1"])
        ans, err, opened, posted, filled, logged = self.run_signin({"db": "db-1", "task": "T-1"})
        self.assertIsNone(err)
        self.assertEqual(ans["ok"], True)
        self.assertEqual(len(opened), 1)
        self.assertEqual(len(filled), 1)
        self.assertTrue(any(p.endswith("/signed") for _, p, _ in posted))
        self.assertNotIn("hub confirm had no db", logged)


if __name__ == "__main__":
    unittest.main()
