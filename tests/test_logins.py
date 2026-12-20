"""The helper's own login steps. File mode is gone (11 November 2026): it read a Bitwarden token of this user, and
Founderizer has no Bitwarden backend any more, so no helper opens a saved login. Only a machine's vault broker does.
Dummy data; no network, no account and no real token."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import fleet
import hub
from leftovers import scratch_home
from test_agent_auth import BOX, KEYS, Routes, SOLO, sha


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (HelperLogins, SigninTabOwner, SignupFill, SigninConfirmBrowserTask):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


SECRET_ID = "11111111-1111-4111-8111-111111111111"
REF = "bws://" + SECRET_ID
LOGIN = {"username": "pilot-a", "password": "DummyOnlyPassword123456789", "url": "https://example.com/login"}
TOKEN = "dummy-token-never-use"


class HelperLogins(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        for p in (patch.object(fleet, "HOME", self.folder.name),
                  # vps and studio still say "file", the mode that the pilot started with
                  patch.object(fleet, "TEAM", {"agents": {n: {"vault": "file"} for n in ("vps", "studio")}})):
            p.start()
            self.addCleanup(p.stop)

    def test_file_mode_is_gone_and_no_helper_opens_a_saved_login(self):
        """A team.json entry that still says "file" is no credential access, also with a token file of the pilot
        in ~/.fleet and a Bitwarden program on the PATH: nothing is read and nothing runs."""
        token = Path(self.folder.name) / "bws-token"
        token.write_text(TOKEN)
        token.chmod(0o600)
        self.assertEqual([fleet.vault_mode(a) for a in ("vps", "studio", None, "nobody")], ["none"] * 4)
        for ref in (REF, "sealed:9", "op://fleet-pilot/pilot-site-a"):
            with self.subTest(ref), patch.object(fleet.shutil, "which", return_value="/dummy/bws"), \
                    patch.object(fleet.subprocess, "run", side_effect=AssertionError("a program ran")), \
                    patch.object(fleet, "http", side_effect=AssertionError("the hub was asked")), \
                    self.assertRaises(fleet.Refused) as refused:
                fleet.read_login(ref, "vps")
            self.assertEqual(str(refused.exception), fleet.NO_CREDENTIALS)
        for name in ("bws_token", "bws_get", "bws_item", "read_values", "probe_one", "cmd_register"):
            self.assertFalse(hasattr(fleet, name), name)
        self.assertNotIn("bws.toml", fleet.PROTECTED)
        with patch.object(sys, "argv", ["fleet.py", "register", REF]), self.assertRaises(SystemExit) as stopped, \
                contextlib.redirect_stderr(io.StringIO()) as said:
            fleet.main()
        self.assertEqual(stopped.exception.code, 2)                             # argparse: no such command
        self.assertIn("invalid choice: 'register'", said.getvalue())

    def test_a_saved_item_is_read_strictly_and_without_disclosing_data(self):
        """login_from_item: the shape of a saved login, {username, password, url[, totp]} in the value of an item
        with its name. Every other shape is refused, and no refusal repeats a value."""
        def item(**changes):
            return dict({"id": SECRET_ID, "key": "pilot-site-a", "value": json.dumps(LOGIN)}, **changes)
        self.assertEqual(fleet.login_from_item(item(), SECRET_ID), dict(LOGIN, label="pilot-site-a"))
        self.assertEqual(fleet.login_from_item(item(id=SECRET_ID.upper()), SECRET_ID)["label"], "pilot-site-a")
        for bad in (item(id="22222222-2222-4222-8222-222222222222"), item(id=3), item(value=LOGIN["password"]),
                    item(value="[]"), item(value=json.dumps({"password": LOGIN["password"]})),
                    item(value=json.dumps(dict(LOGIN, password=123))),
                    item(value=json.dumps(dict(LOGIN, url="file:///etc/passwd"))),
                    item(value=json.dumps(dict(LOGIN, url="https://user:pass@example.com"))),
                    item(value=json.dumps(dict(LOGIN, totp="not base32!"))), item(key=None), [], None):
            with self.assertRaises(fleet.Refused) as raised:
                fleet.login_from_item(bad, SECRET_ID)
            self.assertNotIn(LOGIN["password"], str(raised.exception))
            self.assertNotIn("not base32", str(raised.exception))
        for ref in ("bws://name", REF + "/", REF + "?x=1", "bws://--help", "bws://../token"):
            with self.assertRaises(fleet.Refused) as raised:
                fleet.split_ref(ref)
            self.assertIn("UUID in the fleet's vault", str(raised.exception))
        self.assertEqual(fleet.split_ref(REF), SECRET_ID)

    # The steps below come after a login is in hand. Only file mode had one in the helper, so each test gives it one.
    def test_signin_fills_only_a_login_that_it_has_and_refuses_if_the_tab_cannot_confirm_success(self):
        with patch.object(fleet, "vault_mode", return_value="file"), patch.object(fleet.sys, "platform", "darwin"), \
                patch.object(fleet, "read_login", return_value=dict(LOGIN, label="pilot-site-a")), \
                patch.object(fleet, "chrome_tab", side_effect=[42, 42]) as chrome, patch.object(fleet.time, "sleep"):
            result = fleet.do_signin(REF, "studio")
        self.assertEqual(chrome.call_args_list[0].args[0], "https://example.com")
        self.assertIn(LOGIN["password"], chrome.call_args_list[0].args[1])
        self.assertEqual(chrome.call_args_list[1].kwargs, {"tab_id": 42})
        self.assertEqual(chrome.call_args_list[1].args[2], "none")
        self.assertNotIn(LOGIN["password"], result)
        with patch.object(fleet, "vault_mode", return_value="file"), patch.object(fleet.sys, "platform", "darwin"), \
                patch.object(fleet, "read_login", side_effect=fleet.Refused("no login")), \
                patch.object(fleet, "chrome_tab") as chrome:
            with self.assertRaises(fleet.Refused):
                fleet.do_signin(REF, "studio")
            chrome.assert_not_called()
        for checked in (0, 99):
            with patch.object(fleet, "vault_mode", return_value="file"), patch.object(fleet.sys, "platform", "darwin"), \
                    patch.object(fleet, "read_login", return_value=dict(LOGIN, label="dummy")), \
                    patch.object(fleet, "chrome_tab", side_effect=[42, checked]), patch.object(fleet.time, "sleep"):
                with self.assertRaises(fleet.Refused):
                    fleet.do_signin(REF, "studio")

    def test_chrome_selects_one_tab_and_does_not_echo_script_errors(self):
        with patch.object(fleet.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "42\n", "")) as run:
            self.assertEqual(fleet.chrome_tab("https://example.com", "dummyScript", "none", tab_id=42), 42)
        script = run.call_args.kwargs["input"]
        self.assertIn('if "42" is "0" or (id of t as text) is "42" then', script)
        self.assertIn('if r is "none" then return id of t', script)
        with patch.object(fleet.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", LOGIN["password"])):
            with self.assertRaises(fleet.Refused) as raised:
                fleet.chrome_tab("https://example.com", LOGIN["password"], "filled")
        self.assertNotIn(LOGIN["password"], str(raised.exception))

    def test_handover_and_sealed_read_keep_existing_protocol(self):
        encrypted = "-----BEGIN AGE ENCRYPTED FILE-----\ndummy\n-----END AGE ENCRYPTED FILE-----"
        with patch.object(fleet, "vault_mode", return_value="file"), \
                patch.object(fleet, "read_login", return_value=dict(LOGIN, label="pilot-site-a")), \
                patch.object(fleet.shutil, "which", return_value="/dummy/age"), \
                patch.object(fleet.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, encrypted, "")) as run, \
                patch.object(fleet, "http", side_effect=[(200, {"pubkey": "age1dummy"}), (200, {"ref": "sealed:9"})]) as request:
            result = fleet.do_handover(REF, "vps", "studio", "T-99")
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), LOGIN)
        self.assertEqual(request.call_args.args[2]["ciphertext"], encrypted)
        self.assertNotIn(LOGIN["password"], str(request.call_args_list) + result)
        with patch.object(fleet, "vault_mode", return_value="file"), \
                patch.object(fleet.shutil, "which", return_value="/dummy/age"), \
                patch.object(fleet.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(LOGIN), "")) as run, \
                patch.object(fleet, "http", return_value=(200, {"ciphertext": encrypted, "label": "pilot-site-a"})):
            self.assertEqual(fleet.read_login("sealed:9", "studio"), dict(LOGIN, label="pilot-site-a"))
        self.assertEqual(run.call_args.args[0][0], "age")


class SigninTabOwner(unittest.TestCase):
    """Helper-side check on Linux: the helper lets sign_in proceed only while the agent's own Chrome holds the asking
    task's pages from the current browser unit start (Helper.signin_tab_refusal), and never for another task."""

    def job(self, pages, task="T-5", platform="linux", db="db-1", mark="1:2"):
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.jobs_held, helper.report_waits, helper.poll_db = "studio", {}, {}, db
        posted = []
        with patch.object(fleet.sys, "platform", platform), patch.object(fleet, "vault_mode", return_value="broker"), \
                patch.object(fleet, "browser_pages_read", return_value=pages), \
                patch.object(fleet, "screen_key_mark", return_value=mark), \
                patch.object(fleet, "do_signin", return_value="Signed in on https://example.com") as signin, \
                patch.object(fleet, "http", side_effect=lambda *a, **k: posted.append(a) or (200, {})), \
                patch.object(helper, "begin_outside", create=True), patch.object(helper, "end_outside", create=True), \
                patch.object(helper, "say", create=True):
            helper.login_job("signin", task, {"job": 7, "login": REF})
        return signin, posted

    def test_fills_the_asking_tasks_own_browser(self):
        signin, posted = self.job(("db-1", "T-5", "chrome-1", "1:2"))
        signin.assert_called_once_with(REF, "studio", "T-5", 7)
        self.assertEqual(posted, [("POST", "/helper/job/studio/7",
                                   {"ok": True, "text": "Signed in on https://example.com"})])

    def test_refuses_the_browser_of_another_task_or_of_nobody(self):
        for pages, db, mark in (
            (("db-1", "T-6", "chrome-1", "1:2"), "db-1", "1:2"),        # another task's pages
            (("db-0", "T-5", "chrome-1", "1:2"), "db-1", "1:2"),        # the same number, another hub database
            (("db-1", "T-5", "chrome-1", "1:2"), "db-1", "9:9"),        # stale browser unit start
            (("db-1", "T-5", "chrome-1", "1:2"), "db-1", None),         # no screen key mark
            (("db-1", "T-5", "chrome-1", "1:2"), None, "1:2"),          # no poll yet: no database to compare
            (None, "db-1", "1:2"), ((), "db-1", "1:2"),                 # no Chrome, or a name of nobody
        ):
            with self.subTest(pages=pages, db=db, mark=mark):
                signin, posted = self.job(pages, db=db, mark=mark)
                signin.assert_not_called()
                self.assertEqual(posted, [("POST", "/helper/job/studio/7",
                                           {"ok": False, "text": fleet.SIGNIN_NOT_MINE})])

    def test_a_mac_vault_picks_its_own_tab(self):
        """On a Mac the vault fills the owner's Chrome: the agent's Linux browser record says nothing there."""
        signin, _ = self.job(None, platform="darwin")
        signin.assert_called_once()

    def test_without_broker_mode_sign_in_refuses_no_credentials(self):
        """Sam review (#207): when vault_mode is 'none', login_job does not run the browser helper check and fails with
        NO_CREDENTIALS."""
        for mode in ("none",):
            with self.subTest(vault_mode=mode):
                helper = fleet.Helper.__new__(fleet.Helper)
                helper.agent, helper.jobs_held, helper.report_waits, helper.poll_db = "studio", {}, {}, "db-1"
                posted = []
                with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "vault_mode", return_value=mode), \
                        patch.object(fleet, "browser_pages_read", return_value=None), \
                        patch.object(fleet, "http", side_effect=lambda *a, **k: posted.append(a) or (200, {})), \
                        patch.object(helper, "begin_outside", create=True), patch.object(helper, "end_outside", create=True), \
                        patch.object(helper, "say", create=True):
                    helper.login_job("signin", "T-5", {"job": 7, "login": REF})
                self.assertEqual(posted, [("POST", "/helper/job/studio/7",
                                           {"ok": False, "text": fleet.NO_CREDENTIALS})])

    def test_a_handover_needs_no_browser(self):
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent, helper.jobs_held, helper.report_waits, helper.poll_db = "studio", {}, {}, "db-1"
        with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "vault_mode", return_value="broker"), \
                patch.object(fleet, "browser_pages_read", return_value=None), \
                patch.object(fleet, "do_handover", return_value="sealed:9 is the name") as handover, \
                patch.object(fleet, "http", return_value=(200, {})), \
                patch.object(helper, "begin_outside", create=True), patch.object(helper, "end_outside", create=True), \
                patch.object(helper, "say", create=True):
            helper.login_job("handover", "T-5", {"job": 7, "login": REF, "to": "vps"})
        handover.assert_called_once()


class SignupFill(unittest.TestCase):
    def fill(self, *fields):
        """Each field gives its type and optionally its autocomplete, initial value and form number."""
        if not shutil.which("node"):
            if os.environ.get("CI"):
                self.fail("needs Node to run the fill script in CI")
            self.skipTest("needs Node to run the fill script")
        js = fleet.FILL_JS % (json.dumps("user@example.com"), json.dumps("example-password"))
        script = """
            const submissions = [];
            const forms = [0, 1].map(id => ({
                querySelector(selector) {
                    if (selector !== 'input[type=email],input[type=text],input:not([type])') throw Error(selector);
                    return inputs.find(i => i.form === this && ['email', 'text', ''].includes(i.type));
                },
                requestSubmit() { submissions.push(id); },
                submit() { submissions.push(id); }
            }));
            class HTMLInputElement {
                constructor([type, autocomplete = '', value = '', form = 0]) {
                    this.type = type; this.autocomplete = autocomplete; this.form = forms[form];
                    this.text = value; this.events = [];
                }
                set value(v) { this.text = v; }
                dispatchEvent(e) { if (e.bubbles) this.events.push(e.type); }
            }
            const window = {HTMLInputElement};
            const inputs = %s.map(field => new HTMLInputElement(field));
            const document = {
                querySelector(selector) { return this.querySelectorAll(selector)[0]; },
                querySelectorAll(selector) {
                    if (selector !== 'input[type=password]') throw Error(selector);
                    return inputs.filter(i => i.type === 'password');
                }
            };
            const status = %s;
            console.log(JSON.stringify([inputs.map(i => i.text), submissions, status, inputs.map(i => i.events)]));
        """ % (json.dumps(fields), js)
        run = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def test_login_still_fills_and_submits_once(self):
        for kind in ("email", "text", ""):
            with self.subTest(kind=kind):
                self.assertEqual(self.fill([kind], ["password", "current-password"]),
                                 [["user@example.com", "example-password"], [0], "filled",
                                  [["input", "change"], ["input", "change"]]])

    def test_signup_preserves_name_and_email_and_does_not_submit(self):
        for count in (1, 2):
            with self.subTest(passwords=count):
                fields = [["password", "new-password"]] * count
                self.assertEqual(self.fill(["text", "name", "Pat"], ["email"], *fields),
                                 [["Pat", ""] + ["example-password"] * count, [], "filled-password-only",
                                  [[], []] + [["input", "change"]] * count])

    def test_confirmation_and_new_password_only_in_the_same_form(self):
        self.assertEqual(self.fill(["text", "name", "Pat"], ["password", "current-password"],
                                   ["password", "section-account new-password"], ["password", "new-password"],
                                   ["password"], ["password", "new-password", "", 1]),
                         [["Pat", "", "example-password", "example-password", "", ""], [], "filled-password-only",
                          [[], [], ["input", "change"], ["input", "change"], [], []]])

    def test_signup_in_another_form_does_not_change_login(self):
        self.assertEqual(self.fill(["email"], ["password"], ["password", "new-password", "", 1]),
                         [["user@example.com", "example-password", ""], [0], "filled",
                          [["input", "change"], ["input", "change"], []]])

    def test_signup_with_a_name_field_before_the_password_fills_only_the_new_password(self):
        """A sign-up form whose empty name field comes first, then the email, then the new password and its
        confirmation: the name is not taken for the user field, the email is the person's to type, both new password
        fields get the password, and the form is not submitted."""
        for name in (["text", "name"], ["", "name"], ["text", "given-name"]):
            with self.subTest(name=name):
                self.assertEqual(self.fill(name, ["email", "email"], ["password", "new-password"],
                                           ["password", "new-password"]),
                                 [["", "", "example-password", "example-password"], [], "filled-password-only",
                                  [[], [], ["input", "change"], ["input", "change"]]])

    def test_no_password_leaves_the_form_alone(self):
        self.assertEqual(self.fill(["text", "name", "Pat"]), [["Pat"], [], "no-form", [[]]])

    def test_password_only_stops_at_one_tab_without_checking_signin_or_typing_a_code(self):
        login = dict(url="https://example.com/setup", username="pilot", password="example-password", totp="unused")
        answer = subprocess.CompletedProcess([], 0, "filled-password-only\n", "")
        with patch.object(fleet, "vault_mode", return_value="file"), \
                patch.object(fleet, "read_login", return_value=login), patch.object(fleet.time, "sleep") as wait, \
                patch.object(fleet.subprocess, "run", return_value=answer) as run:
            result = fleet.do_signin("bws://x", "studio")
        run.assert_called_once()
        wait.assert_not_called()
        script = run.call_args.kwargs["input"]
        self.assertIn('if (URL of t) starts with "https://example.com/" then', script)
        self.assertIn('if r is "filled-password-only" then return r', script)
        self.assertIn("not submitted", result)
        self.assertNotIn(login["password"], result)


class SigninConfirmBrowserTask(Routes):
    """Hub-side confirm checks for signin jobs: Linux checks browser_active(agent); every non-Linux agent (Mac,
    Windows, or unknown server) checks open/owned task, needs in (browser, screen), window in agents.alive, and fresh
    alive_ts; all check task attempt match and return db."""

    NOT_HOLDER = "this task does not hold the agent's browser now, so sign_in typed nothing"

    def setUp(self):
        super().setUp()
        hub.TEAM["servers"] = {"box": {"kind": "linux"}, "solo": {"kind": "mac"}}
        for agent, can in (("beta", ["shell", "browser"]), ("solo", ["shell", "browser", "screen"])):
            hub.TEAM["agents"][agent]["vault"] = "broker"
            hub.TEAM["agents"][agent]["can"] = list(can)
            hub.TEAM["agents"][agent]["secrets"] = {REF: "use"}
            hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'owner')",
                    (agent, sha(KEYS[agent]), hub.now()))

    def signin_job(self, agent, tid, attempt=1):
        return hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created,attempt) VALUES(?,?,'signin',?,'',?,?)",
                       (agent, tid, REF, hub.now(), attempt))

    def set_alive(self, agent, *tids, age=0.0):
        alive = ",".join(f"T-{tid}" for tid in tids)
        ts = None if age is None else hub.now() - age
        hub.q("INSERT OR REPLACE INTO agents(name,last_seen,alive,alive_ts) VALUES(?,?,?,?)",
              (agent, hub.now(), alive, ts))

    def confirm(self, agent, job, source=BOX):
        return self.call(f"/helper/vault/{agent}", {"job": job, "kind": "signin"}, source=source, token=KEYS[agent])

    def test_refuses_job_of_task_without_browser(self):
        active = self.task("beta", needs="browser")
        plain = self.task("beta", needs="none")
        second_browser = self.task("beta", needs="browser")
        self.set_alive("beta", active, plain, second_browser)
        for tid in (plain, second_browser):
            with self.subTest(tid=tid):
                job = self.signin_job("beta", tid)
                code, data = self.confirm("beta", job)
                self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))
                self.assertIsNone(hub.q1("SELECT released FROM jobs WHERE id=?", (job,))["released"])

    def test_refuses_with_no_open_browser_task(self):
        plain = self.task("beta", needs="none")
        closed = self.task("beta", needs="browser", state="completed")
        self.set_alive("beta", plain, closed)
        job = self.signin_job("beta", plain)
        code, data = self.confirm("beta", job)
        self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))
        self.assertIsNone(hub.q1("SELECT released FROM jobs WHERE id=?", (job,))["released"])

    def test_confirms_browser_active_task_and_sends_db(self):
        tid = self.task("beta", needs="browser", attempt=2)
        self.set_alive("beta", tid)
        hub.CFG["job_wait"] = 0.05
        text, error = hub.call_tool("beta", "sign_in", {"login": REF}, ("test-generation", f"T-{tid}", 2))
        self.assertTrue(error, text)
        row = hub.q1("SELECT * FROM jobs WHERE agent='beta' AND kind='signin' ORDER BY id DESC LIMIT 1")
        self.assertEqual(row["attempt"], 2)
        # Re-open a fresh job row to confirm (the previous timed out after job_wait).
        job = self.signin_job("beta", tid, attempt=2)
        code, data = self.confirm("beta", job)
        self.assertEqual(code, 200, data)
        self.assertEqual(data["db"], hub.kv_get("db_id"))
        self.assertEqual(data["task"], f"T-{tid}")
        # Attempt mismatch refuses on Linux too.
        stale_attempt = self.signin_job("beta", tid, attempt=1)
        code, data = self.confirm("beta", stale_attempt)
        self.assertEqual(code, 409)
        self.assertIn("attempt", data.get("error", ""))

    def test_mac_second_browser_task_and_screen_task_pass(self):
        first = self.task("solo", needs="browser")
        second = self.task("solo", needs="browser")
        screen = self.task("solo", needs="screen")
        self.set_alive("solo", first, second, screen)
        for tid in (first, second, screen):
            with self.subTest(tid=tid):
                code, data = self.confirm("solo", self.signin_job("solo", tid), source=SOLO)
                self.assertEqual(code, 200, data)
                self.assertEqual(data["db"], hub.kv_get("db_id"))
                self.assertEqual(data["task"], f"T-{tid}")

    def test_non_linux_refuses_wrong_needs_stale_alive_missing_window_and_wrong_attempt(self):
        plain = self.task("solo", needs="none")
        browser = self.task("solo", needs="browser", attempt=2)
        # needs=none refused even when window is alive and fresh
        self.set_alive("solo", plain, browser)
        code, data = self.confirm("solo", self.signin_job("solo", plain), source=SOLO)
        self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))
        # stale alive_ts refused
        self.set_alive("solo", browser, age=hub.CFG.get("offline_after", 90) + 1)
        code, data = self.confirm("solo", self.signin_job("solo", browser, attempt=2), source=SOLO)
        self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))
        # missing alive_ts refused
        self.set_alive("solo", browser, age=None)
        code, data = self.confirm("solo", self.signin_job("solo", browser, attempt=2), source=SOLO)
        self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))
        # window absent from agents.alive refused
        self.set_alive("solo", plain)
        code, data = self.confirm("solo", self.signin_job("solo", browser, attempt=2), source=SOLO)
        self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))
        # wrong attempt refused even when alive & fresh
        self.set_alive("solo", browser)
        code, data = self.confirm("solo", self.signin_job("solo", browser, attempt=1), source=SOLO)
        self.assertEqual(code, 409)
        self.assertIn("attempt", data.get("error", ""))
        # unknown server and Windows server follow the exact same non-Linux rule
        for kind in (None, "windows"):
            with self.subTest(server_kind=kind):
                if kind is None:
                    hub.TEAM["servers"].pop("solo", None)
                else:
                    hub.TEAM["servers"]["solo"] = {"kind": kind}
                self.set_alive("solo", browser)
                code, data = self.confirm("solo", self.signin_job("solo", browser, attempt=2), source=SOLO)
                self.assertEqual(code, 200, data)
                self.assertEqual(data["db"], hub.kv_get("db_id"))
                code, data = self.confirm("solo", self.signin_job("solo", plain), source=SOLO)
                self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))
                self.set_alive("solo", browser, age=hub.CFG.get("offline_after", 90) + 1)
                code, data = self.confirm("solo", self.signin_job("solo", browser, attempt=2), source=SOLO)
                self.assertEqual((code, data.get("error")), (409, self.NOT_HOLDER))


if __name__ == "__main__":
    unittest.main()
