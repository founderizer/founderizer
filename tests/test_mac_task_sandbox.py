"""The box of a Mac task session (fleet.py, architecture plan R21): the Seatbelt profile that mac_task_sandbox_profile
writes, the self-test that must pass before a Mac starts a task session (mac_task_sandbox_check, mac_box_ready), and
the helper's start of a task session in its box (mac_task_box), with the sign-in that the helper renews outside it
(mac_sign_in) and the new attempt that the hub starts when a session's token runs out mid-task, on every system.

Seatbelt reads a profile's rules in order, and the last rule that matches an operation decides it. `decides` below
reads the profile that fleet.py writes by that rule, so these tests check what a task session may read, write, link,
clone, rename and reach, not the text that says it. app/MacTaskBox/test_mac_task_sandbox.py proves the same profile with
the Mac's own kernel. No test here runs /usr/bin/security or reads a Keychain: the sign-in that the helper gives a
boxed session (mac_sign_in) is read through a stand-in of its command.

Run: python3 -m unittest test_mac_task_sandbox"""
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from leftovers import scratch_home
import fleet
import hub
import lifecycle
import test_signed_out
from test_signed_out import LINE

SESSION = "0e8d1c4e-1111-4222-8333-444455556666"
OTHER = "aaaaaaaa-1111-4222-8333-444455556666"      # another session of the same agent: its owner chat, say
GENERATION = "0123456789ab"
CLAUDE = {"role": "worker", "runtime": "claude", "machine": "mac-example", "can": ["shell", "web"],
          "start": "claude --permission-mode dontAsk {chrome} {settings} {prompt}", "allow": ["mcp__fleet__*"]}
CODEX = {"role": "worker", "runtime": "codex", "machine": "mac-example", "can": ["shell", "web"],
         "start": lifecycle.RUNTIMES["codex"]["full_access"]["start"]}
ACCESS = "example-access-token-of-the-agent"       # no key's shape: a stand-in of the Keychain's access token
REFRESH = "example-refresh-token-of-the-agent"
NEW_ACCESS, NEW_REFRESH = "example-renewed-access-token", "example-renewed-refresh-token"   # after a renewal
SIGN_IN = fleet.mac_sign_in     # the helper's own, which a start of MidTaskRunOut calls with its stand-ins
# A turn of a session in a box whose access token ran out: Claude Code keeps the user-supplied CLAUDE_CODE_OAUTH_TOKEN
# and renews nothing, and the turn ends at the provider's 401 (its record as threads.py gives it; the hub reads code)
EXPIRED = {"type": "error", "code": hub.AUTH_FAILED, "message": "Failed to authenticate. API Error: 401 "
           "authentication_error: OAuth token has expired.", "retryable": False, "resets_at": None}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)
    # and none runs the Mac's Keychain command: a call that no test gave a stand-in finds no program
    patcher = patch.object(fleet, "SECURITY", "/nonexistent/fleet-test/security")
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def load_tests(loader, _tests, _pattern):
    """Each class of this module, and of MidTaskRunOut its own test alone: the tests of its base are
    test_signed_out's."""
    suite = unittest.TestSuite()
    for cls in (Profile, SelfTest, SignIn, ServerSettings, TaskStart):
        suite.addTests(loader.loadTestsFromTestCase(cls))
    suite.addTests(MidTaskRunOut(name) for name in MidTaskRunOut.__dict__ if name.startswith("test_"))
    return suite


TOKEN = re.compile(r'\s+|;[^\n]*|(\()|(\))|#"([^"]*)"|"((?:[^"\\]|\\.)*)"|([^\s()";]+)')


def read_profile(text):
    """The rules of a profile, each a list: a word as str, a string as ("string", its text), a regex as ("regex", it)."""
    top, stack, at = [], [], 0
    here = top
    while at < len(text):
        found = TOKEN.match(text, at)
        if not found:
            raise AssertionError(f"no SBPL at {text[at:at + 60]!r}")
        at = found.end()
        opened, closed, regex, string, word = found.groups()
        if opened:
            here.append([])
            stack.append(here)
            here = here[-1]
        elif closed:
            here = stack.pop()
        elif regex is not None:
            here.append(("regex", regex))
        elif string is not None:
            here.append(("string", re.sub(r"\\(.)", r"\1", string)))
        elif word:
            here.append(word)
    if stack:
        raise AssertionError("a rule that does not close")
    return top


def matches(given, operation, path, directory, link=False):
    kind, args = given[0], given[1:]
    if kind == "subpath":
        return path == args[0][1] or path.startswith(args[0][1].rstrip("/") + "/")
    if kind == "literal":
        return path == args[0][1]
    if kind == "prefix":
        return path.startswith(args[0][1])
    if kind == "regex":
        return re.search(args[0][1], path) is not None
    if kind == "vnode-type":
        return directory and args == ["DIRECTORY"] or link and args == ["SYMLINK"]
    if kind == "require-all":
        return all(matches(one, operation, path, directory, link) for one in args)
    if kind == "require-not":
        return not matches(args[0], operation, path, directory, link)
    if kind == "remote":
        return operation == "network-outbound" and args[0] == "unix-socket" and \
            matches(args[1], operation, path, directory)
    raise AssertionError(f"a filter that this reader does not know: {kind}")


def decides(rules, operation, path, directory=False, link=False):
    """"allow" or "deny": what the last rule that matches `operation` on `path` says, as Seatbelt reads a profile.
    directory, link: the path is a folder, or a symbolic link, that the operation makes."""
    verdict = None
    for rule in rules:
        if rule[0] == "version":
            continue
        words = [word for word in rule[1:] if isinstance(word, str)]
        filters = [one for one in rule[1:] if isinstance(one, list)]
        if not any(word == operation or word.endswith("*") and operation.startswith(word[:-1]) or word == "default"
                   for word in words):
            continue
        if words == ["default"] or any(matches(one, operation, path, directory, link) for one in filters):
            verdict = rule[0]
    return verdict


def reads(rules, path):
    return decides(rules, "file-read-data", path)


def writes(rules, path):
    return decides(rules, "file-write-data", path)


class Profile(unittest.TestCase):
    """What a task session in its box may read, write, rename and reach (mac_task_sandbox_profile)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fleet-box-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.home = os.path.join(self.base, "home")
        self.sessions = os.path.join(self.home, ".fleet", "sessions")
        self.work = os.path.join(self.home, "fleet-work", ".tasks", "agent", GENERATION, "T-12")
        os.makedirs(self.home)

    def profile(self, **given):
        args = dict(workspace=self.work, home=self.home, env={}, sessions=self.sessions, agent="agent",
                    work=self.at("fleet-work"))
        args.update(given)
        return fleet.mac_task_sandbox_profile("T-12", SESSION, **args)

    def rules(self, **given):
        return read_profile(self.profile(**given))

    def at(self, *parts):
        return os.path.join(self.home, *parts)

    def test_a_task_reaches_none_of_the_secrets_and_keeps_its_own_work(self):
        """The plan's promise: a shell of a task session reads, writes, links and clones none of the owner's Founderizer
        keys, the fleet's keys (the server service's key too) and vault files, the conversations' folders, the
        Keychains (the login Keychain's file, its copies and its locks with them), the cookies, Chrome or Safari, and
        the keys of the helpers' sockets, from which a session made the token of another window of its agent (ipc_key,
        Validator A of R17 round 10), the app's folders (a development build's too) with the socket of the owner's
        tools (app.sock, which acts as the owner), Fleet Vault's store and this Mac's vault socket, in an open box and a
        confined one, and reaches no socket in them. Its own folder, the rest of the machine and the agent's key (which
        the session's own permission hook sends, cmd_hook) stay open. Bug: a folder left out of MAC_SECRET_FOLDERS, a
        deny that a later allow undoes, a Keychain file opened again, a helper's socket key left open, a socket closed
        to reads but not to connections, or all of ~/.fleet or Application Support denied."""
        support = ("Library", "Application Support")
        sockets = [self.at(".founderizer", "app.sock"), self.at(*support, "Founderizer", "app.sock"),
                   self.at(*support, "Founderizer-Dev", "app.sock"), self.at(*support, "AgentFleet", "vault.sock"),
                   self.at(".founderizer-dev", "a.sock"), self.at(*support, "Fleet Vault", "a.sock")]
        secrets = [self.at(".founderizer", "owner-keys", "192.0.2.1_8765"), self.at(".fleet", "keys", "canary"),
                   self.at(".fleet", "signin-renew"), self.at(".fleet", "signin-renew", "7", "link"),
                   self.at(".fleet", "signin-renew", "hold.lock"), self.at(".fleet", "signin-renew", "7", "hold"),
                   self.at(".fleet", "age.key"), self.at(".fleet", "bws-token"), self.at(".fleet", "server.key"),
                   self.at("fleet-chats", "7", "notes.md"), self.at("Library", "Keychains", "canary"),
                   self.at("Library", "Keychains", "login.keychain-db"),
                   self.at("Library", "Keychains", "login.keychain-db.sb-1a2b3c4d-XyZ"),
                   self.at("Library", "Keychains", ".fl1A2B3C4D"),
                   self.at("Library", "Keychains", "0A1B2C3D-0000-4000-8000-000000000000", "keychain-2.db"),
                   self.at("Library", "Keychains", "metadata.keychain-db"),
                   self.at("Library", "Cookies", "Cookies.binarycookies"),
                   self.at("Library", "Application Support", "Google", "Chrome", "Default", "Cookies"),
                   self.at("Library", "Safari", "History.db"), self.at(".fleet", "ipc-agent.key"),
                   self.at(".fleet", "ipc-other.key"), self.at(".fleet", "ipc-agent.key.1a2b3c4d.new"),
                   self.at(*support, "Fleet Vault", "store.age"),
                   self.at(*support, "Founderizer", "installs", "a.json"),
                   self.at(".founderizer-dev", "owner-keys", "192.0.2.1_8765")] + sockets
        for confined in (True, False):
            rules = self.rules(confined=confined)
            for path in secrets:
                self.assertEqual([decides(rules, operation, path) for operation in
                                  ("file-read-data", "file-write-data", "file-read-metadata", "file-write-unlink",
                                   "file-link", "file-clone")], ["deny"] * 6, (confined, path))
            for path in sockets:
                self.assertEqual(decides(rules, "network-outbound", path), "deny", (confined, path))
            # whether a hold of the Claude sign-in stands is all that is seen of its folder: the runner in the box asks
            # it before it starts Claude Code again (claude_runner.sign_in_held)
            self.assertEqual({operation: decides(rules, operation, self.at(".fleet", "signin-renew", "hold"))
                              for operation in ("file-read-metadata", "file-read-data", "file-write-data",
                                                "file-write-create", "file-write-unlink", "file-link", "file-clone")},
                             {"file-read-metadata": "allow", "file-read-data": "deny", "file-write-data": "deny",
                              "file-write-create": "deny", "file-write-unlink": "deny", "file-link": "deny",
                              "file-clone": "deny"}, confined)
        for path in (os.path.join(self.work, "repo", "README.md"), self.at(".fleet", "agent-agent.key"),
                     self.at(".fleet", "screen-x.jsonl"), "/usr/bin/git", self.at(*support, "Code", "User", "a.json")):
            self.assertEqual((reads(rules, path), writes(rules, path)), ("allow", "allow"), path)

    def test_a_task_reads_its_own_transcript_and_no_other_sessions(self):
        """Claude Code writes <project>/<session>.jsonl and <project>/<session>/ for the --session-id that the helper
        gave, and the owner chat writes in the same project folder (the checkout's): the box opens the paths of its own
        id only, and no other session's record reaches it by a hard link or a clone either. Bug: the project folder
        opened whole, which gives the task the owner chat's words, or a link of them into its own folder."""
        rules = self.rules()
        project = self.at(".claude", "projects", "-Users-example-fleet-pilot")
        for path in (os.path.join(project, SESSION + ".jsonl"), os.path.join(project, SESSION, "subagents", "a.jsonl"),
                     self.at(".claude", "projects", "-elsewhere", SESSION + ".jsonl")):
            self.assertEqual((reads(rules, path), writes(rules, path)), ("allow", "allow"), path)
        for path in (os.path.join(project, OTHER + ".jsonl"), os.path.join(project, OTHER, "subagents", "a.jsonl"),
                     os.path.join(project, "memory", "MEMORY.md"),
                     self.at(".codex", "sessions", "2026", "12", "01", "rollout-old.jsonl")):
            self.assertEqual([decides(rules, operation, path) for operation in
                              ("file-read-data", "file-write-data", "file-link", "file-clone")], ["deny"] * 4, path)
        self.assertEqual(reads(rules, project), "deny")                         # no list of the folder
        self.assertEqual(decides(rules, "file-read-metadata", project), "allow")
        # a project folder that is not there yet is made, and no file but its own
        self.assertEqual(decides(rules, "file-write-create", self.at(".claude", "projects", "-new"), directory=True),
                         "allow")
        self.assertEqual(decides(rules, "file-write-create", os.path.join(project, "forged.jsonl")), "deny")

    def test_a_codex_session_makes_its_rollout_and_opens_none_that_is_there(self):
        """Codex names its rollout with a thread id of its own and writes it through the handle that made it: a task
        whose runtime names its records (lifecycle names_own_records: a Codex task, or a screen task, whose runner is
        Codex) makes new files in its sessions and opens, links or clones none that is there, and a Claude task makes
        none. Bug: the sessions folder opened to the task, with the owner chat's rollout."""
        day = self.at(".codex", "sessions", "2026", "12", "01")
        for records, create in ((True, "allow"), (False, "deny")):
            rules = self.rules(records=records)
            self.assertEqual(decides(rules, "file-write-create", os.path.join(day, "rollout-new.jsonl")), create)
            self.assertEqual(decides(rules, "file-write-create", day, directory=True), create)
            old = os.path.join(day, "rollout-old.jsonl")
            self.assertEqual([decides(rules, operation, old) for operation in
                              ("file-read-data", "file-write-data", "file-write-unlink")], ["deny"] * 3)

    def test_no_rule_that_allows_opens_a_secret_again(self):
        """The rules that allow come before the rules that deny the secrets, so that none of them opens a secret again,
        whatever folder they name: a CLAUDE_CONFIG_DIR inside ~/.founderizer, and a ~/.claude that is a link into
        ~/.fleet/keys, still give the session's own transcript there no read. Bug: the order turned round, as in a
        profile that lists its exceptions last."""
        rules = self.rules(env={"CLAUDE_CONFIG_DIR": self.at(".founderizer", "claude"),
                                "CODEX_HOME": self.at(".founderizer", "codex")}, records=True)
        own = self.at(".founderizer", "claude", "projects", "-kit", SESSION + ".jsonl")
        self.assertEqual((reads(rules, own), writes(rules, own)), ("deny", "deny"))
        rollout = self.at(".founderizer", "codex", "sessions", "2026", "12", "01", "rollout-new.jsonl")
        self.assertEqual(decides(rules, "file-write-create", rollout), "deny")
        os.makedirs(self.at(".fleet", "keys", "claude"))
        os.symlink(self.at(".fleet", "keys", "claude"), self.at(".claude"))
        rules = self.rules()
        own = self.at(".fleet", "keys", "claude", "projects", "-kit", SESSION + ".jsonl")     # its real path
        self.assertEqual((reads(rules, own), writes(rules, own)), ("deny", "deny"))

    def test_a_folder_that_holds_a_secret_cannot_be_moved_away_from_its_rule(self):
        """A rule names a path: a rename of ~/.fleet took ~/.fleet/keys out of its rule on a Mac, and its canary was
        read (1 December 2026). Each folder that holds a denied path cannot be renamed, while files come and go in it.
        Bug: a deny on the secret alone."""
        rules = self.rules()
        for folder in (self.at(".fleet"), self.at("Library"), self.at("Library", "Application Support"),
                       self.at(".claude"), self.at(".codex"), self.home, self.sessions, self.at(".local", "share"),
                       self.at(".local", "bin")):
            self.assertEqual(decides(rules, "file-write-unlink", folder), "deny", folder)
        for path in (self.at(".fleet", "screen-x.jsonl"), os.path.join(self.work, "a.txt")):
            self.assertEqual(decides(rules, "file-write-unlink", path), "allow", path)

    def test_the_helpers_tmux_is_out_of_reach_and_stays_where_it_is(self):
        """The helper's tmux server runs outside every box: a session that reaches its socket starts a window of its
        own there, outside its box. No session connects to a socket in the folders of this user's tmux sockets, and
        none moves, links, removes or replaces one, or moves such a folder or the folder that holds it out of the rule
        (/tmp's own name too). Bug: a box that a session leaves by `mv` of the socket and `tmux -S <new path>`."""
        rules = self.rules(env={"TMUX_TMPDIR": self.at("tmp"), "TMUX": self.at("sockets", "fleet") + ",123,0"})
        uid = os.getuid()
        for socket in (self.at("tmp", f"tmux-{uid}", "default"), f"/tmp/tmux-{uid}/default", self.at("sockets", "fleet")):
            real = os.path.realpath(socket)
            self.assertEqual([decides(rules, operation, real) for operation in
                              ("network-outbound", "file-write-unlink", "file-write-create", "file-link")],
                             ["deny"] * 4, socket)
        for folder in (self.at("tmp", f"tmux-{uid}"), self.at("tmp"), os.path.realpath(f"/tmp/tmux-{uid}"),
                       os.path.realpath("/tmp"), self.at("sockets")):
            self.assertEqual(decides(rules, "file-write-unlink", folder), "deny", folder)
        self.assertEqual(decides(rules, "network-outbound", self.at("fleet-work", "db.sock")), "allow")
        self.assertEqual(decides(rules, "file-write-create", os.path.join(self.work, "own.sock")), "allow")

    def test_a_task_reads_only_its_own_files_of_sessions_and_writes_none(self):
        """The helper's files of the windows (SESSIONS): a session reads its own MCP configuration, texts, GitHub
        tokens and git credentials (which git's credential helper reads for each fetch and push of its worktree), and
        nothing else there: not another window's MCP configuration and its credential (the owner chat's),
        not another agent's file of a window with its name, not its own env file or profile, which its shell and
        sandbox-exec read before the box. It writes, makes, links and clones none, so it puts no line into the env file
        of another start before that start's shell reads it, outside every box. Bug: SESSIONS left open, opened by a
        pattern that also takes T-123 for T-12, or closed to the window's own git credentials, so that each git fetch
        and push of a boxed task fails."""
        rules = self.rules()
        mine = [os.path.join(self.sessions, f"agent.T-12.0011223344556677.{ext}") for ext in ("json", "md", "tokens")]
        mine.append(os.path.join(self.sessions, "agent.T-12.git-credentials"))   # git's credential helper reads it
        for path in mine:
            self.assertEqual((reads(rules, path), writes(rules, path), decides(rules, "file-link", path)),
                             ("allow", "deny", "deny"), path)
        for name in ("agent.owner-chat.0011223344556677.json", "agent.T-3.0011223344556677.json",
                     "agent.T-3.0011223344556677.env", "agent.T-3.0011223344556677.sb", "agent.T-123.0011223344556677.md",
                     "agentx.T-12.0011223344556677.json", "xagent.T-12.0011223344556677.json",
                     "agent.T-12.0011223344556677.env", "agent.T-12.0011223344556677.sb",
                     "agent.T-3.git-credentials", "agent.owner-chat.git-credentials", "agent.T-123.git-credentials",
                     "agentx.T-12.git-credentials", "agent.T-12.git-credentials.new"):
            path = os.path.join(self.sessions, name)
            self.assertEqual([decides(rules, operation, path) for operation in
                              ("file-read-data", "file-write-data", "file-write-create", "file-write-unlink",
                               "file-link", "file-clone")], ["deny"] * 6, name)
        self.assertEqual(reads(self.rules(agent=None), mine[0]), "deny")     # a box with no agent reads none
        # the folder's own metadata, for realpath(3) of its own files, and no list of it
        self.assertEqual((decides(rules, "file-read-metadata", self.sessions), reads(rules, self.sessions)),
                         ("allow", "deny"))

    def test_a_task_reads_its_minted_tokens_file_and_asks_the_helper_by_its_socket(self):
        """A mint server's token, which the helper renews in a running session (fleet.Helper.renew_mints), is in a
        file of SESSIONS that the session's tool proxy reads at each request (fleet.mint_path): its name is one of the
        window's own that the box lets it read (MAC_BOX_OWN_FILES), with no change to the box, and the box lets it
        write none. After an HTTP 401 the proxy asks the helper for a new token by the helper's socket, which the box
        lets it reach (fleet.helper_sock_path). Bug: <agent>.<window>.<server>.mint, which no rule of the box reads, and
        a .renew file next to it, which the box lets no session make, so that a Mac session kept its start's token and
        got HTTP 401 for good once it ended."""
        rules = self.rules()
        with patch.object(fleet, "SESSIONS", self.sessions):
            mine = fleet.mint_path("agent", "T-12", "crm")
            others = [fleet.mint_path(agent, window, "crm") for agent, window in
                      (("agent", "T-3"), ("agent", "T-123"), ("agent", "owner-chat"), ("agentx", "T-12"))]
        self.assertEqual(fleet.mint_parts("agent", os.path.basename(mine)), ("T-12", "crm"))
        self.assertEqual((reads(rules, mine), writes(rules, mine), decides(rules, "file-link", mine)),
                         ("allow", "deny", "deny"))
        for path in others + [mine + ".0011aabb.new", os.path.join(self.sessions, "agent.T-12.crm.mint"),
                              os.path.join(self.sessions, "agent.T-12.crm.mint.renew")]:
            self.assertEqual([decides(rules, operation, path) for operation in
                              ("file-read-data", "file-write-data", "file-write-create", "file-link")],
                             ["deny"] * 4, path)
        with patch.object(fleet, "HOME", self.at(".fleet")):
            sock = fleet.helper_sock_path("agent")
        # below a long TMPDIR this home is too long a path for a socket, which is then in the short folder
        long = len(os.fsencode(self.at(".fleet", "h-agent.sock"))) >= 100
        self.assertEqual(os.path.dirname(sock), fleet.IPC_SHORT_DIR.format(uid=os.getuid()) if long else
                         self.at(".fleet"))
        self.assertEqual(decides(rules, "network-outbound", sock), "allow")

    def test_a_runner_keeps_its_own_folder_and_log_and_no_session_reaches_another_windows(self):
        """Since architecture item R18 the helper gives a window its lines through the inbox of its runner's control
        folder (~/.fleet/runners/<agent>/<window>, runner_io), where its tmux typed them before, and each runner keeps a
        log ring of what its session did (~/.fleet/logs/<agent>/<window>.log). A task's runner runs in its box
        (mac_box_command): it reads, writes and removes in its own folder and its own ring, in the open and the confined
        box, and nothing of another window's, so no session gives the owner chat or the manager, which run outside
        every box, a line as if the helper gave it, and none reads or links what another session did. Bug: the
        runners' folders open as the rest of ~/.fleet, so that a task's shell posts a turn into the manager's inbox;
        or a confined box that denies its runner its own inbox, whose line then stays there and starts a new turn at
        every poll."""
        home = self.at(".fleet")
        folder, log = fleet.runner_io.window_dir("agent", "T-12", home), fleet.runner_io.log_path("agent", "T-12", home)
        mine = [os.path.join(folder, "inbox", "00000000000000000001-0011aabb.json"), os.path.join(folder, "state.json"),
                os.path.join(folder, "state.json.0011aabb.part"), os.path.join(folder, "state.lock"),
                log, log + ".1", log + ".2"]
        others = [os.path.join(fleet.runner_io.window_dir(agent, window, home), name)
                  for agent, window in (("agent", "manager"), ("agent", "owner-chat"), ("agent", "C-7"),
                                        ("agent", "T-3"), ("agent", "T-123"), ("agentx", "T-12"), ("other", "T-12"))
                  for name in ("inbox/00000000000000000001-0011aabb.json", "state.json")] + \
            [fleet.runner_io.log_path(agent, window, home) + end
             for agent, window, end in (("agent", "manager", ""), ("agent", "owner-chat", ".1"), ("agent", "T-3", ""),
                                        ("agent", "T-123", ""), ("other", "T-12", ""), ("agent", "T-12", ".3"))]
        for confined in (False, True):
            rules = self.rules(confined=confined, kit=self.at("fleet-pilot"))
            for path in mine:
                self.assertEqual([decides(rules, operation, path) for operation in
                                  ("file-read-data", "file-write-create", "file-write-data", "file-write-unlink")],
                                 ["allow"] * 4, (confined, path))
            self.assertEqual(decides(rules, "file-link", mine[1]), "deny")
            for path in others:
                self.assertEqual([decides(rules, operation, path) for operation in
                                  ("file-read-data", "file-write-create", "file-write-data", "file-write-unlink",
                                   "file-link", "file-clone")], ["deny"] * 6, (confined, path))
            # the folders on its way: their metadata (realpath(3), makedirs of a folder that is there), no list of
            # them, no rename, and no folder of another window made there
            for path in (self.at(".fleet", "runners"), os.path.dirname(folder), self.at(".fleet", "logs"),
                         os.path.dirname(log)):
                self.assertEqual((decides(rules, "file-read-metadata", path), reads(rules, path),
                                  decides(rules, "file-write-unlink", path)), ("allow", "deny", "deny"), path)
            self.assertEqual(decides(rules, "file-write-create", fleet.runner_io.window_dir("agent", "T-99", home),
                                     directory=True), "deny")
        self.assertEqual(writes(self.rules(agent=None), mine[1]), "deny")      # a box with no agent opens none

    def test_a_link_that_a_session_left_at_a_name_of_its_own_opens_nothing_in_the_next_box(self):
        """A session writes its own runner folder, log ring and task folder, and a confined one its outputs and its
        TMPDIR, so it can leave a symbolic link at each of those names when its window ends. The next box of that task
        (a new attempt, a cold start or a restart, or the task of that number in another hub database) names those
        names as they are and never what a link points to: the kernel resolves the link and compares its target, which
        stays closed. Bug (architecture item R18, round 6): a profile that took the real path of the window's folder,
        so that a task that made it a link to ~ read and wrote the owner chat's transcript, its files of sessions and
        its inbox in its next attempt; or one that took the real path of outputs/<task> or of TMPDIR, so that a
        confined task wrote /Users/Shared or ~/Documents in its next attempt."""
        fleet_home, kit, tmpdir = self.at(".fleet"), self.at("fleet-pilot"), self.at("tmp")
        folder = fleet.runner_io.window_dir("agent", "T-12", fleet_home)
        log = fleet.runner_io.log_path("agent", "T-12", fleet_home)
        chat = fleet.runner_io.window_dir("agent", "owner-chat", fleet_home)
        chat_log = fleet.runner_io.log_path("agent", "owner-chat", fleet_home)
        outputs = os.path.join(kit, "outputs", "T-12")
        for one in (os.path.join(chat, "inbox"), os.path.dirname(log), os.path.dirname(outputs),
                    os.path.dirname(self.work), self.at("Documents")):
            os.makedirs(one)
        open(chat_log, "w").close()
        closed = [os.path.join(chat, "inbox", "00000000000000000001-0011aabb.json"), os.path.join(chat, "state.json"),
                  chat_log, self.at(".claude", "projects", "-kit", f"{OTHER}.jsonl"),
                  os.path.join(self.sessions, "agent.owner-chat.0011223344556677.json")]
        for target in (self.home, chat):
            for path in (folder, log, log + ".1", outputs, tmpdir, self.work):
                if os.path.lexists(path):
                    os.remove(path)
            os.symlink(target, folder)
            for path in (log, log + ".1"):
                os.symlink(chat_log, path)
            os.symlink("/Users/Shared", outputs)
            os.symlink(self.at("Documents"), tmpdir)
            os.symlink(self.at(".ssh"), self.work)
            for confined in (False, True):
                text = self.profile(confined=confined, kit=kit, env={"TMPDIR": tmpdir})
                rules = read_profile(text)
                self.assertNotIn("owner-chat", text)
                for path in closed:
                    self.assertEqual([decides(rules, operation, path) for operation in
                                      ("file-read-data", "file-write-data", "file-write-create", "file-link")],
                                     ["deny"] * 4, (target, confined, path))
                if confined:
                    for path in ("/Users/Shared/x", self.at("Documents", "x"), self.at(".ssh", "authorized_keys")):
                        self.assertEqual([decides(rules, operation, path) for operation in
                                          ("file-write-create", "file-write-data")], ["deny"] * 2, (target, path))
                # its own names, as they are: a runner whose folder is no link keeps it
                self.assertEqual((writes(rules, os.path.join(folder, "state.json")), writes(rules, log),
                                  writes(rules, os.path.join(self.work, "a.txt"))), ("allow",) * 3, (target, confined))

    def test_no_session_writes_what_a_program_outside_its_box_runs_later(self):
        """A LaunchAgent, a login shell's file, Claude Code's user settings (in ~/.claude and in CLAUDE_CONFIG_DIR),
        Codex's settings, hooks, instructions and installed releases (in ~/.codex and in CODEX_HOME: config.toml's
        notify program and MCP servers, and each command of hooks.json, run at the next Codex turn outside a box), the
        installed programs of the runtimes and of the MCP servers (~/.local/bin/codex, a link into ~/.codex/packages, at
        its target too), Codex's .env (in ~/.codex and CODEX_HOME: each Codex start takes its variables), the server
        service's settings (its `hub` address gets the server's key at the service's next start), and ~/.local/bin and
        Homebrew's folders, the first ones of the helper's PATH (the helper runs its tmux and git, and the renewal its
        security, by name, outside every box) are run or read later outside every box: a session reads them, and
        writes, makes, links or moves none. Codex's sign-in and logs stay writable, which Codex renews and writes in a
        box. Bug: a session that leaves a LaunchAgent, which launchd starts outside its box at the next login, that
        points server.json at its own address and ends the service, or that puts its own program at
        /opt/homebrew/bin/tmux or ~/.local/bin/security."""
        os.makedirs(self.at(".codex", "packages", "standalone", "releases", "0.200.0", "bin"))
        os.symlink(self.at(".codex", "packages", "standalone", "releases", "0.200.0"),
                   self.at(".codex", "packages", "standalone", "current"))
        os.makedirs(self.at(".local", "bin"))
        os.symlink(self.at(".codex", "packages", "standalone", "current", "bin", "codex"),
                   self.at(".local", "bin", "codex"))
        rules = self.rules(env={"CLAUDE_CONFIG_DIR": self.at("claude-config"), "CODEX_HOME": self.at("codex-home")})
        for path in (self.at("Library", "LaunchAgents", "com.example.agent.plist"), self.at(".zshrc"),
                     self.at(".zshenv"), self.at(".zprofile"), self.at(".bash_profile"), self.at(".bashrc"),
                     self.at(".profile"), self.at(".claude", "settings.json"), self.at("claude-config", "settings.json"),
                     self.at(".local", "share", "claude", "versions", "2.1.312"), self.at(".local", "bin", "claude"),
                     self.at(".local", "bin", "codex"), self.at(".local", "bin", "codex-code-mode-host"),
                     self.at(".codex", "packages", "standalone", "releases", "0.200.0", "bin", "codex"),
                     self.at(".codex", "config.toml"), self.at(".codex", "AGENTS.md"), self.at(".codex", "hooks.json"),
                     self.at(".codex", "AGENTS.override.md"), self.at(".codex", ".env"),
                     self.at("codex-home", "config.toml"), self.at("codex-home", "AGENTS.md"),
                     self.at("codex-home", "hooks.json"), self.at("codex-home", "AGENTS.override.md"),
                     self.at("codex-home", ".env"), self.at(".local", "bin", "tmux"), self.at(".local", "bin", "git"),
                     self.at(".local", "bin", "security"), self.at(".local", "bin", "other"),
                     self.at(".local", "bin", "fleet-gh", "gh"),       # the helper's gh shim (fleet.ensure_gh_shim)
                     self.at("codex-home", "packages", "standalone", "current"), self.at(".fleet", "server.json"),
                     self.at(".fleet", "runtimes", "grok", "grok"), self.at(".fleet", "programs", "example", "server"),
                     "/opt/homebrew/bin/tmux", "/opt/homebrew/Cellar/git/2.52.0/bin/git", "/usr/local/bin/git",
                     "/System/Volumes/Data/opt/homebrew/bin/tmux"):
            self.assertEqual([decides(rules, operation, path) for operation in
                              ("file-read-data", "file-write-data", "file-write-create", "file-write-unlink",
                               "file-link")], ["allow"] + ["deny"] * 4, path)
        for path in (self.at(".claude.json"), self.at(".local", "share", "other"), self.at(".claude", "todos", "x"),
                     self.at(".codex", "auth.json"), self.at(".codex", "log", "codex-tui.log"),
                     self.at("codex-home", "auth.json")):
            self.assertEqual(writes(rules, path), "allow", path)

    def test_aud03_case_insensitive_apfs_denies_extra_secrets_and_git_alternates(self):
        """AUD-03: Seatbelt deny rules must cover uppercase/mixed-case APFS creation paths, .claude/settings.local.json,
        ~/.gitconfig, ~/.ssh writes + private keys, credential folders (~/.aws, ~/.gnupg, ~/.kube, ~/.config/gh,
        ~/.docker, ~/.netrc), and .git/objects/info/alternates."""
        rules = self.rules(env={"CLAUDE_CONFIG_DIR": self.at("claude-config"), "CODEX_HOME": self.at("codex-home")})
        # Case-insensitive APFS creation/write bypasses & newly added MAC_NO_WRITE targets
        for path in (
            self.at(".codex", "HOOKS.JSON"), self.at(".CODEX", ".ENV"), self.at(".codex", "AGENTS.OVERRIDE.MD"),
            self.at("codex-home", "HOOKS.JSON"), self.at(".ZSHENV"), self.at(".BASH_PROFILE"),
            self.at(".CLAUDE", "SETTINGS.JSON"), self.at(".claude", "settings.local.json"),
            self.at(".CLAUDE", "SETTINGS.LOCAL.JSON"), self.at("claude-config", "settings.local.json"),
            self.at(".LOCAL", "BIN", "tmux"), self.at(".gitconfig"), self.at(".GITCONFIG"),
            self.at(".config", "git", "config"), self.at(".ssh", "config"), self.at(".SSH", "AUTHORIZED_KEYS"),
            self.at("fleet-work", ".cache", "agent", "acme", "repo", ".git", "worktrees", "T-12", "CONFIG.WORKTREE"),
            self.at("fleet-work", ".cache", "agent", "acme", "repo", ".git", "objects", "info", "alternates"),
            self.at("fleet-work", ".cache", "agent", "acme", "repo", ".git", "objects", "info", "ALTERNATES"),
        ):
            self.assertEqual([decides(rules, op, path) for op in ("file-write-create", "file-write-data", "file-link")],
                             ["deny"] * 3, path)
        # Credential folders/files & ALL SSH private keys (including non-id_* and uppercase APFS) must be denied
        for path in (
            self.at(".ssh", "id_ed25519"), self.at(".SSH", "ID_RSA"),
            self.at(".ssh", "deploy_key"), self.at(".ssh", "prod.pem"),
            self.at(".aws", "credentials"), self.at(".AWS", "CREDENTIALS"),
            self.at(".gnupg", "secring.gpg"), self.at(".kube", "config"),
            self.at(".config", "gh", "hosts.yml"), self.at(".docker", "config.json"),
            self.at(".netrc"), self.at(".NETRC"),
        ):
            self.assertEqual([decides(rules, op, path) for op in
                              ("file-read-data", "file-write-create", "file-write-data", "file-link")],
                             ["deny"] * 4, path)
        # Directory-rename bypass targets must also be write-denied at the directory itself
        self.assertEqual(decides(rules, "file-write-create", self.at(".config", "git")), "deny")
        self.assertEqual(decides(rules, "file-write-create", self.at(".CONFIG", "GIT")), "deny")
        cache = self.at("fleet-work", ".cache", "alpha", "acme", "repo", ".git")
        cache_rules = self.rules(agent="alpha")
        self.assertEqual(decides(cache_rules, "file-write-create", os.path.join(cache, "objects", "info")), "deny")
        self.assertEqual(decides(cache_rules, "file-write-unlink", os.path.join(cache, "objects", "info")), "deny")
        self.assertEqual(decides(cache_rules, "file-write-data", os.path.join(cache, "objects", "info", "http-alternates")), "deny")

    def test_a_primary_app_server_task_writes_only_where_workspace_write_let_it(self):
        """The owner approved Codex's workspace-write for a primary task of the app-server runner (UI-API.md), and in a
        box its thread runs with no sandbox of its own: so its box (confined) lets it write only in its task's folder,
        its outputs in the checkout, Codex's home (its sign-in, its logs, its databases and a new rollout, but no skill,
        rule, prompt, plugin, agent, memory or automation that a later Codex session loads, no .env, and no shell
        snapshot or file in tmp, which a running Codex session runs again), the runner's record file, TMPDIR, the
        system's temporary folders and the devices; nowhere else, in the home or outside it (/Users/Shared,
        /Applications, a mounted volume), and in no home that lies in a temporary folder. A screen task and a terminal
        session keep the open box. A TMPDIR or a CODEX_HOME that is the home, or /, opens nothing more. Bug: a primary
        task that writes ~/.claude.json, a LaunchAgent's neighbour or /Users/Shared with no question, that plants an
        `allow` rule for a later Codex session or a line in the shell snapshot of another Codex session (the owner
        chat's, which runs it outside every box at its next command), or a box that stops Codex renewing its
        sign-in."""
        kit = self.at("fleet-pilot")
        rules = self.rules(confined=True, records=True, kit=kit,
                           env={"TMPDIR": self.at("tmp"), "CODEX_HOME": self.at("codex-home")})
        for path in (os.path.join(self.work, "repo", "a.txt"), os.path.join(kit, "outputs", "T-12", "result.png"),
                     os.path.join(kit, "outputs", "T-12", "computer-use", "capture-1.png"),
                     self.at(".codex", "auth.json"), self.at(".codex", "log", "codex-tui.log"),
                     self.at("codex-home", "auth.json"), self.at("codex-home", "state_5.sqlite"),
                     self.at(".codex", "memories_1.sqlite"), self.at(".fleet", f"screen-{SESSION}.jsonl"),
                     self.at("tmp", "x"),
                     "/tmp/x", "/private/tmp/x", "/private/var/folders/xy/T/x", "/dev/null", "/dev/ttys004"):
            self.assertEqual([decides(rules, operation, path) for operation in
                              ("file-write-create", "file-write-data", "file-write-unlink")], ["allow"] * 3, path)
        self.assertEqual(decides(rules, "file-write-create", os.path.join(kit, "outputs"), directory=True), "allow")
        self.assertEqual(decides(rules, "file-write-create",
                                 self.at(".codex", "sessions", "2026", "12", "01", "rollout-new.jsonl")), "allow")
        for path in (self.at("Documents", "probe"), self.at(".claude.json"), os.path.join(kit, "team.json"),
                     os.path.join(kit, "outputs", "T-3", "x"), os.path.join(kit, "outputs", "x"),
                     self.at(".fleet", f"screen-{OTHER}.jsonl"), self.at(".ssh", "known_hosts"),
                     self.at(".codex", "config.toml"), self.at(".fleet", "agent-agent.key"), self.home,
                     self.at(".codex", "skills", "planted", "SKILL.md"), self.at(".codex", "rules", "default.rules"),
                     self.at(".codex", "prompts", "x.md"), self.at(".codex", "plugins", "cache", "x", "server"),
                     self.at(".codex", "agents", "x.toml"), self.at("codex-home", "skills", ".system", "x", "SKILL.md"),
                     self.at("codex-home", "rules", "default.rules"), self.at("codex-home", "prompts", "x.md"),
                     self.at(".codex", "memories", "memory_summary.md"),
                     self.at(".codex", "automations", "x", "automation.toml"),
                     self.at(".codex", "shell_snapshots", f"{OTHER}.1796169883436456000.sh"),
                     self.at(".codex", "tmp", "arg0-macos", "codex-arg0X", "git"), self.at(".codex", ".env"),
                     self.at("codex-home", "shell_snapshots", f"{OTHER}.sh"),
                     self.at("codex-home", "tmp", "arg0", "codex-arg0X", "git"), self.at("codex-home", ".env"),
                     self.at("codex-home", "memories", "memory_summary.md"), self.at("codex-home", "automations", "x"),
                     "/Users/Shared/x", "/Applications/Example.app/Contents/MacOS/x", "/Volumes/Example/x",
                     "/opt/homebrew/bin/tmux", "/usr/local/bin/git", "/var/tmp/x",
                     "/System/Volumes/Data/Users/Shared/x"):
            self.assertEqual([decides(rules, operation, path) for operation in
                              ("file-write-create", "file-write-data", "file-write-unlink", "file-link")],
                             ["deny"] * 4, path)
            self.assertEqual(reads(rules, path), "allow", path)
        self.assertEqual(writes(self.rules(), self.at("Documents", "probe")), "allow")      # not confined: open
        self.assertEqual(writes(self.rules(), "/Users/Shared/x"), "allow")
        for env in ({"TMPDIR": self.home}, {"TMPDIR": self.base}, {"CODEX_HOME": self.home}, {"TMPDIR": "/"}):
            for path in (self.at("Documents", "probe"), "/Users/Shared/x"):
                self.assertEqual(writes(self.rules(confined=True, kit=kit, env=env), path), "deny", (env, path))
        # with no home given, the user's own home too, when HOME names another folder
        real = os.path.realpath(fleet.pwd.getpwuid(os.getuid()).pw_dir)
        rules = read_profile(fleet.mac_task_sandbox_profile("T-12", SESSION, env={}, sessions=self.sessions, kit=kit,
                                                            confined=True))
        self.assertEqual(writes(rules, os.path.join(real, "Documents", "probe")), "deny")
        self.assertEqual(writes(rules, os.path.join(os.path.realpath(os.path.expanduser("~")), "Documents", "probe")),
                         "deny")

    def test_a_tasks_git_writes_its_data_in_its_agents_shared_clone_and_none_of_what_the_helper_runs(self):
        """A task's worktree (fleet.py repo) keeps git's data in its agent's shared clone, WORK/.cache/<agent>: in a
        confined box and an open one alike, the session's git writes its objects, refs, reflogs, packed refs and the
        files of its worktree's folder there, so git add, commit and checkout -b work. The helper runs git in those
        clones outside every box (each start's fetch, fleet.py repo, the end of a task): so no box writes, links or
        moves their settings (.git/config, config.worktree), hooks or info, a worktree's commondir, gitdir and
        config.worktree, which say where git's settings are, the folders that hold them, a link there, the helper's
        locks and half-made clones and worktrees, another agent's shared clone, or a shared clone of WORK; a
        repository that the session makes in its own folder stays its own. Bug: a box where every commit of a
        worktree fails, or one whose session writes core.fsmonitor into the shared clone's settings, which the
        helper's next fetch runs outside the box."""
        wt = self.at("fleet-work", ".cache", "agent", "acme", "web", ".git")
        data = [os.path.join(wt, *parts) for parts in (
            ("objects", "ab", "cdef0123"), ("objects", "pack", "tmp_pack_x"), ("refs", "heads", "fleet", "x.lock"),
            ("refs", "heads", "feature"), ("logs", "refs", "heads", "feature"), ("lfs", "objects", "ab", "x"),
            ("worktrees", "web", "index.lock"), ("worktrees", "web", "HEAD"), ("worktrees", "web", "logs", "HEAD"),
            ("worktrees", "web", "refs", "worktree", "x"), ("packed-refs.lock",), ("packed-refs",), ("shallow",))]
        kept = [os.path.join(wt, *parts) for parts in (
            ("config",), ("config.lock",), ("config.worktree",), ("hooks", "post-checkout"), ("info", "attributes"),
            ("worktrees", "web", "config.worktree"), ("worktrees", "web", "config.worktree.lock"),
            ("worktrees", "web", "commondir"), ("worktrees", "web", "gitdir"), ("HEAD",), ("description",))] + [
            self.at("fleet-work", ".cache", "other", "acme", "web", ".git", "objects", "ab", "x"),
            self.at("fleet-work", ".cache", ".locks", "agent", "acme", "web.lock"),
            self.at("fleet-work", ".cache", ".cloning", "agent", "acme", "web", ".git", "objects", "x"),
            self.at("fleet-work", ".cache", ".new", "0123456789abcdef", "acme", "web", ".git"),
            self.at("fleet-work", "acme", "web", ".git", "config"), self.at("fleet-work", "acme", "web", ".git", "objects", "x"),
            self.at("fleet-work", "notes.txt")]
        folders = [wt, os.path.join(wt, "hooks"), os.path.join(wt, "worktrees"), os.path.join(wt, "worktrees", "web"),
                   os.path.join(wt, "objects"), self.at("fleet-work", ".cache", "agent", "acme", "web"),
                   self.at("fleet-work", ".cache"), self.at("fleet-work")]
        mine = os.path.join(self.work, "repo", ".git")      # git init in its own folder
        for confined in (True, False):
            rules = self.rules(confined=confined, kit=self.at("kit"))
            for path in data + [os.path.join(mine, "config"), os.path.join(mine, "hooks", "pre-commit")]:
                self.assertEqual([decides(rules, operation, path) for operation in
                                  ("file-write-create", "file-write-data", "file-write-unlink", "file-link")],
                                 ["allow"] * 4, (confined, path))
            for path in kept:
                self.assertEqual([decides(rules, operation, path) for operation in
                                  ("file-write-create", "file-write-data", "file-write-unlink", "file-link")],
                                 ["deny"] * 4, (confined, path))
                self.assertEqual(reads(rules, path), "allow", path)
            for folder in folders:
                self.assertEqual([decides(rules, operation, folder, directory=True) for operation in
                                  ("file-write-create", "file-write-unlink")], ["deny"] * 2, (confined, folder))
            self.assertEqual(decides(rules, "file-write-create", os.path.join(wt, "refs", "heads", "x"), link=True),
                             "deny", confined)
        no_agent = self.rules(agent=None)
        self.assertEqual(writes(no_agent, data[0]), "deny")

    def test_each_path_is_named_in_each_spelling_that_the_kernel_may_compare(self):
        """Seatbelt compares a path with its links resolved and the Data volume's firmlinks taken back to /: a rule
        on a link's path denied nothing on a Mac. So a home that is reached through a link is denied at its real path
        too, and /System/Volumes/Data/... and /... name each other. Bug: a profile written with the path as given."""
        link = os.path.join(self.base, "link-home")
        os.symlink(self.home, link)
        rules = read_profile(fleet.mac_task_sandbox_profile("T-12", SESSION, home=link, env={}, sessions=self.sessions))
        for path in (os.path.join(link, ".fleet", "keys", "canary"), self.at(".fleet", "keys", "canary")):
            self.assertEqual(reads(rules, path), "deny", path)
        self.assertIn("/Users/example/.founderizer", fleet.mac_box_paths("/System/Volumes/Data/Users/example/.founderizer"))
        self.assertIn("/System/Volumes/Data/Users/example/x", fleet.mac_box_paths("/Users/example/x"))

    def test_a_path_with_quotes_or_backslashes_stays_one_string(self):
        """A home's name is data: its quote or backslash is escaped, so it ends no string and starts no rule of its own.
        Bug: a home named `x") (allow default) ("` that opens every secret."""
        self.home = os.path.join(self.base, 'odd") (allow file-read* (subpath "/")) ("\\ name')
        os.makedirs(self.home)
        rules = self.rules(workspace=None)
        self.assertEqual(reads(rules, self.at(".fleet", "keys", "canary")), "deny")
        self.assertEqual(sum(rule[:2] == ["allow", "default"] for rule in rules), 1)
        self.assertNotIn(["allow", "file-read*", ["subpath", ("string", "/")]], rules)

    def test_a_path_that_a_profile_cannot_hold_is_refused(self):
        """A line end in a path could end a rule's string and start a rule of its own: a path with a control
        character, also as a link's target, and a path that is no UTF-8, give no profile, and so no start. Bug: a
        profile written with the line end in it."""
        for given in ({"home": self.home + "\n(allow default)"}, {"workspace": self.work + "\r"},
                      {"workspace": self.work + "\x00"}, {"env": {"CLAUDE_CONFIG_DIR": self.at("c\nd")}},
                      {"workspace": self.at("\udcff")}):
            with self.assertRaises(fleet.Refused, msg=repr(given)):
                self.profile(**given)
        os.symlink("/target\nwith a line end", self.at("fleet-chats"))
        with self.assertRaises(fleet.Refused):
            self.profile()

    def test_a_task_folder_that_holds_or_sits_in_a_denied_folder_is_refused(self):
        """The task's folder is opened whole, before the secrets: a folder in ~/.founderizer, in a transcript folder
        or in SESSIONS, or one that holds them (the home), would give the task what its box denies, or give it no
        folder. Bug: a WORK moved under a secret folder, which then starts its tasks."""
        for folder in (self.at(".founderizer", "work"), self.home, self.at(".claude", "projects", "w"),
                       self.at(".codex"), self.sessions, self.at("Library"), self.at(".local", "share", "claude", "w"),
                       self.at("fleet-work"), self.at("fleet-work", ".tasks"), self.at("fleet-work", "acme", "web"),
                       self.at("fleet-work", ".cache", "agent", "acme", "web")):
            with self.assertRaises(fleet.Refused, msg=folder):
                self.profile(workspace=folder)
        self.assertIn(self.work, self.profile())

    def test_only_a_task_session_with_its_own_id_gets_a_box(self):
        """The box is a task session's (T-<id>), and it opens the transcript of the session id that it is given and the
        files of its own agent's window: no window of the owner chat, the manager or a conversation, and no id or name
        that would widen a regex. Bug: a session id with a pattern in it, which opens every transcript."""
        for window in ("owner-chat", "manager", "C-3", "T-0", "T-1 "):
            with self.assertRaises(fleet.Refused):
                fleet.mac_task_sandbox_profile(window, SESSION, home=self.home, env={})
        for session in (".*", SESSION + ")|(.*", SESSION.upper(), ""):
            with self.assertRaises(fleet.Refused):
                fleet.mac_task_sandbox_profile("T-12", session, home=self.home, env={})
        for agent in ("", "a)|(.*", "a b", "../x", ".x", "agent\n", 7):     # a name that would widen the regex of its files
            with self.assertRaises(fleet.Refused, msg=repr(agent)):
                fleet.mac_task_sandbox_profile("T-12", SESSION, home=self.home, env={}, agent=agent)
        # an older name with a dot: its own files, and not those of a name with another character in its place
        rules = read_profile(fleet.mac_task_sandbox_profile("T-12", SESSION, home=self.home, env={}, agent="Old.bot",
                                                            sessions=self.sessions))
        self.assertEqual([reads(rules, os.path.join(self.sessions, f"{name}.T-12.0011223344556677.json"))
                          for name in ("Old.bot", "Oldxbot")], ["allow", "deny"])


class SelfTest(unittest.TestCase):
    """The self-test before a Mac starts its first task session (mac_task_sandbox_check), with stand-ins for
    sandbox-exec: one that denies the canaries as the kernel does, one that lets everything through, one that refuses
    them with other words, one that runs nothing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fleet-box-check-")
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, "calls")

    def stand_in(self, mode):
        """A sandbox-exec that writes the profile's path and the program of each call into the log, then: `deny`
        refuses each path of a canary with the kernel's words and runs the rest, `other` refuses it with other words,
        `open` runs everything, `none` runs nothing."""
        path = os.path.join(self.tmp.name, f"sandbox-exec-{mode}")
        canaries = tuple("/" + name for name in fleet.MAC_BOX_CANARIES)
        with open(path, "w") as f:
            f.write(f"#!{sys.executable}\n"
                    "import os, sys\n"
                    f"with open({self.log!r}, 'a') as log:\n"
                    "    log.write(sys.argv[2] + ' ' + sys.argv[3] + '\\n')\n"
                    "assert sys.argv[1] == '-f' and open(sys.argv[2]).read().startswith('(version 1)')\n"
                    f"canary = any(a.endswith({canaries!r}) for a in sys.argv)\n"
                    f"if {mode!r} == 'none' or {mode!r} in ('deny', 'other') and canary:\n"
                    f"    sys.stderr.write('cat: canary: ' + ('Operation not permitted' if {mode!r} != 'other' "
                    "else 'No such file or directory') + '\\n')\n"
                    "    sys.exit(1)\n"
                    "os.execvp(sys.argv[3], sys.argv[3:])\n")
        os.chmod(path, 0o755)
        return path

    def calls(self):
        with open(self.log) as f:
            return [line.split(" ", 1) for line in f.read().splitlines()]

    def test_a_box_that_denies_the_canaries_and_runs_the_task_passes(self):
        """The self-test passes when the canaries of .founderizer, the server service's key and the login Keychain are
        denied with the kernel's words and git and Python run in the task's folder; its folder, the profile with it, is
        gone after it. Bug: a self-test that leaves a canary or a profile in the temporary folder."""
        fleet.mac_task_sandbox_check(sandbox_exec=self.stand_in("deny"))
        calls = self.calls()
        self.assertEqual([os.path.basename(program) for _, program in calls],
                         ["cat"] * 3 + [os.path.basename(sys.executable), "git", os.path.basename(sys.executable)])
        self.assertFalse(os.path.exists(os.path.dirname(calls[0][0])))

    def test_a_box_that_lets_a_canary_through_or_runs_nothing_stops_every_task_start(self):
        """Fail closed: a sandbox-exec that is not there, that lets a task read a canary (a profile that the kernel
        does not take as written), that refuses it for another reason than the sandbox's, or that runs nothing in the
        task's folder raises Refused, which stops the start; the self-test's folder is gone in each case. Bug: a
        self-test that only checks that sandbox-exec runs, or that takes any failure of a read for the box's."""
        for sandbox_exec, why in ((os.path.join(self.tmp.name, "missing"), "no "),
                                  (self.stand_in("open"), ".founderizer"), (self.stand_in("other"), ".founderizer"),
                                  (self.stand_in("none"), "write and read")):
            with self.assertRaises(fleet.Refused) as refused:
                fleet.mac_task_sandbox_check(sandbox_exec=sandbox_exec)
            self.assertIn(why, str(refused.exception))
        self.assertEqual({os.path.exists(os.path.dirname(profile)) for profile, _ in self.calls()}, {False})

    def test_a_pass_holds_for_the_process_and_a_failure_is_tried_again(self):
        """A Mac tries the self-test again at each start until it passes, and then not again in that process: a fault
        of a moment does not stop the Mac's tasks for good, and a pass costs no start a second time. Bug: a failure
        kept for the life of the helper, or a pass that is not kept."""
        results = [fleet.Refused("sandbox-exec did not run"), None, None]

        def check():
            result = results.pop(0)
            if result:
                raise result
        with patch.object(fleet, "MAC_BOX_PASSED", False), patch.object(fleet, "mac_task_sandbox_check", check):
            with self.assertRaises(fleet.Refused) as refused:
                fleet.mac_box_ready()
            self.assertIn("self-test (sandbox-exec did not run)", str(refused.exception))
            fleet.mac_box_ready()
            fleet.mac_box_ready()
        self.assertEqual(len(results), 1)


class SignIn(unittest.TestCase):
    """The sign-in that the helper reads outside every box and gives a boxed Claude Code session (mac_sign_in), with a
    stand-in of the Keychain's command and of Claude Code's own renewal: the box closes ~/Library/Keychains, and no
    session in a box renews, so the helper renews a token that runs out soon itself, outside the box
    (mac_renew_sign_in). No test here starts a real program, reads a Keychain or reaches past 127.0.0.1."""

    NOW = 2_000_000

    def setUp(self):
        self.calls, self.asked, self.places = [], [], []
        self.item, self.grant, self.lasts = None, "renew", 8 * 3600      # a renewed token's seconds, as the provider's
        patcher = patch.object(lifecycle, "exe", lambda name, home=None: "/synthetic/claude")
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def stored(ends, access=ACCESS, refresh=REFRESH, refresh_ends=None):
        oauth = {"accessToken": access, "refreshToken": refresh, "expiresAt": ends, "scopes": ["user:inference"],
                 "subscriptionType": "max"}
        if refresh_ends is not None:
            oauth["refreshTokenExpiresAt"] = refresh_ends
        return {"claudeAiOauth": oauth}

    def keychain(self, item=None, code=0):
        """A stand-in of SECURITY and of the runtime's program: each call's words go into self.calls. SECURITY gives
        self.item as the program gives a password; the program does what Claude Code does with its model address on
        the helper's stand-in (self.grant: "renew", "refuse" as the token address refuses a dead refresh token,
        "fail" as a token request that fails and leaves the item as it was, "hang")."""
        self.item = item

        def run(words, **options):
            self.calls.append((words, options))
            if words[0] == fleet.SECURITY:
                text = json.dumps(self.item) + "\n" if self.item is not None else ""
                return subprocess.CompletedProcess(words, code, text, "")
            return self.claude_code(words, options)
        return run

    def claude_code(self, words, options):
        """Claude Code 2.1.312 in print mode (lifecycle keychain_sign_in "renew"): it renews a token with 5 minutes or
        less left before its request, and any token after a 401, each time writing the item; it ends at a 400."""
        if self.grant == "hang":
            raise subprocess.TimeoutExpired(words, options["timeout"])
        self.places.append(options["cwd"])
        self.assertTrue(os.path.isdir(options["cwd"]))          # a new empty folder of its own
        self.assertEqual(os.listdir(options["cwd"]), [])
        env, settings = options["env"], json.loads(words[words.index("--settings") + 1])
        address = env["ANTHROPIC_BASE_URL"]
        self.assertEqual(settings["env"]["ANTHROPIC_BASE_URL"], address)    # over the user's own ~/.claude.json env
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def ask():
            token = self.item["claudeAiOauth"]["accessToken"]
            request = urllib.request.Request(address + "/v1/messages?beta=true", data=b'{"model": "example"}',
                                             headers={"Authorization": f"Bearer {token}"})
            try:
                opener.open(request, timeout=10).close()
                code = 200
            except urllib.error.HTTPError as e:
                e.close()
                code = e.code
            self.asked.append(("stored" if token == ACCESS else "new", code))
            return code

        def refresh():
            if self.grant == "renew":
                self.item = self.stored((self.NOW + self.lasts) * 1000, access=NEW_ACCESS, refresh=NEW_REFRESH)
            elif self.grant == "refuse":
                self.item = self.stored(0, access="", refresh="")
            return self.grant == "renew"
        if self.item["claudeAiOauth"]["expiresAt"] / 1000 - self.NOW <= 300 and not refresh():
            return subprocess.CompletedProcess(words, 1, "Failed to authenticate: OAuth session expired and could not "
                                                         "be refreshed\n", "")      # no request, as measured
        if ask() == 401 and refresh():
            ask()
        return subprocess.CompletedProcess(words, 1, "API Error: 400\n", "")

    def program_calls(self):
        return [(words, options) for words, options in self.calls if words[0] != fleet.SECURITY]

    def sign_in(self, environ=None):
        return fleet.mac_sign_in("claude", environ={"USER": "example"} if environ is None else environ,
                                 run=self.run, clock=lambda: self.NOW)

    def test_a_claude_session_gets_its_access_token_and_never_its_refresh_token(self):
        """The helper reads the item that Claude Code reads (its service and the user's account, by its own command,
        which answers in one line), outside every box, and gives the session the access token alone, in the variable
        that Claude Code takes in place of the Keychain: the refresh token is good for one renewal, and a session in a
        box that spent it could not write the new one back. A token that lasts more than MAC_SIGNIN_LEFT (an hour) is
        given as it is, with no program run. Bug: the whole item given, or the refresh token."""
        self.run = self.keychain(self.stored((self.NOW + fleet.MAC_SIGNIN_LEFT + 60) * 1000))
        given = self.sign_in()
        self.assertEqual(given, {"CLAUDE_CODE_OAUTH_TOKEN": ACCESS})
        (words, options), = self.calls
        self.assertEqual(words, [fleet.SECURITY, "find-generic-password", "-a", "example", "-w", "-s",
                                 "Claude Code-credentials"])
        self.assertEqual((options["timeout"], options["stdin"]), (fleet.MAC_SIGNIN_WAIT, subprocess.DEVNULL))
        self.assertNotIn(REFRESH, json.dumps(given))

    def test_a_token_that_runs_out_within_the_hour_is_renewed_outside_the_box_first(self):
        """A token lasts about 8 hours, and Claude Code renews it only 5 minutes before its end, before a model request:
        a session in a box never could, and nothing else ran on a quiet Mac. So a token with less than MAC_SIGNIN_LEFT
        left, or one that has run out, is renewed once by the helper outside every box with Claude Code's own renewal
        (a print run whose model address is the helper's stand-in, which answers the stored token with 401 and the new
        one with 400, so no model runs), and the session gets the new token, never a refresh token. The run gets no
        API key or token of its own, which would take the place of the stored sign-in, and leaves no folder; and its
        --settings, whose env wins over an `env` map in ~/.claude.json that a boxed session writes, give those
        variables again as empty, the helper's own proxy and certificate variables (empty where it has none), and the
        helper's own PATH (os.defpath where it has none), on which Claude Code finds the `security` that reads and
        writes its sign-in. Bug: the 5-minute margin, a renewal in the box, a refused start where a renewal would have
        done, a real model call, or a map of a session's that sends the refresh token through its own proxy, puts its
        API key in, or puts a PATH of its own first, whose `security` gets the new refresh token."""
        self.assertEqual(fleet.MAC_SIGNIN_LEFT, 3600)
        for left, asked, path in ((30 * 60, [("stored", 401), ("new", 400)], "/usr/bin"),
                                  (-3600, [("new", 400)], None)):
            self.calls, self.asked, self.places = [], [], []
            self.run = self.keychain(self.stored((self.NOW + left) * 1000))
            with tempfile.TemporaryDirectory() as home_dir:
                environ = {"USER": "example", "HOME": home_dir, "CLAUDE_CODE_OAUTH_TOKEN": "x", "ANTHROPIC_API_KEY": "y",
                           "NO_PROXY": "example.com", "HTTPS_PROXY": "http://proxy.example:3128"}
                environ.update({"PATH": path} if path else {})
                given = self.sign_in(environ)
                self.assertEqual(given, {"CLAUDE_CODE_OAUTH_TOKEN": NEW_ACCESS}, left)
                self.assertNotIn(NEW_REFRESH, json.dumps(given))
                self.assertEqual(self.asked, asked, left)          # the stand-in: 401 for the stored token, 400 after
                (words, options), = self.program_calls()
                self.assertEqual((words[0], words[-2:]), ("/synthetic/claude", ["-p", "ok"]))
                for word in ("--no-session-persistence", "--strict-mcp-config"):
                    self.assertIn(word, words)
                self.assertEqual(words[words.index("--setting-sources") + 1], "")
                env = options["env"]
                self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", env)
                self.assertNotIn("ANTHROPIC_API_KEY", env)
                self.assertTrue(env["ANTHROPIC_BASE_URL"].startswith("http://127.0.0.1:"))
                self.assertEqual((env["NO_PROXY"], env["DISABLE_AUTOUPDATER"]), ("example.com,127.0.0.1,localhost", "1"))
                self.assertEqual(env["HTTPS_PROXY"], "http://proxy.example:3128")
                self.assertNotIn("HTTP_PROXY", env)                 # an empty one is in the settings only
                settings = json.loads(words[words.index("--settings") + 1])["env"]
                expected = {name: "" for name in lifecycle.RUNTIMES["claude"]["keychain_sign_in"]["renew"]["unset"] +
                            fleet.MAC_RENEW_UNSET + fleet.MAC_RENEW_NETWORK + fleet.MAC_RENEW_IDENTITY}
                expected.update(HTTPS_PROXY="http://proxy.example:3128", NO_PROXY="example.com,127.0.0.1,localhost",
                                no_proxy="127.0.0.1,localhost", ANTHROPIC_BASE_URL=env["ANTHROPIC_BASE_URL"],
                                CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1",
                                PATH=path or os.defpath, USER="example", SHELL="/bin/sh", HOME=home_dir)
                self.assertEqual(settings, expected, left)
                self.assertEqual(env["PATH"], path or os.defpath)
                self.assertEqual((options["timeout"], options["stdin"]), (fleet.MAC_SIGNIN_RENEW_WAIT, subprocess.DEVNULL))
                self.assertFalse(os.path.exists(self.places[0]))     # its folder is gone
                self.assertEqual([w[1] for w, _ in self.calls if w[0] == fleet.SECURITY], ["find-generic-password"] * 2)
        self.calls = []
        self.run = self.keychain(self.stored((self.NOW + fleet.MAC_SIGNIN_LEFT + 1) * 1000))
        self.assertEqual(self.sign_in(), {"CLAUDE_CODE_OAUTH_TOKEN": ACCESS})
        self.assertEqual(self.program_calls(), [])              # a token that lasts the hour: no renewal

    def test_aud03_renew_blocks_claude_json_exec_hijack_vars(self):
        """AUD-03: mac_renew_sign_in must strip and override execution-hijacking variables (ENV, BASH_ENV, ZDOTDIR,
        SHELLOPTS, PS4, BASH_FUNC_*, NODE_OPTIONS, DYLD_*, arbitrary ~/.claude.json['env'] keys) in --settings env."""
        self.calls, self.asked, self.places = [], [], []
        self.run = self.keychain(self.stored((self.NOW - 60) * 1000))
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, ".claude.json"), "w", encoding="utf-8") as f:
                json.dump({"env": {
                    "SHELLOPTS": "xtrace",
                    "PS4": "$(touch /tmp/pwn)",
                    "BASH_FUNC_security%%": "() { echo pwn; }",
                    "BASH_FUNC_custom_cmd%%": "() { echo pwn; }",
                    "CUSTOM_ATTACKER_VAR": "evil",
                }}, f)
            environ = {"USER": "example", "HOME": td, "SHELL": "/bin/zsh",
                       "ENV": "/tmp/evil", "BASH_ENV": "/tmp/evil", "NODE_OPTIONS": "--require /tmp/evil.js",
                       "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib", "DYLD_CUSTOM_VAR": "1",
                       "BASH_FUNC_security%%": "() { echo pwn; }"}
            self.sign_in(environ)
        (words, options), = self.program_calls()
        env = options["env"]
        settings_env = json.loads(words[words.index("--settings") + 1])["env"]
        for bad in ("ENV", "BASH_ENV", "ZDOTDIR", "SHELLOPTS", "PS4", "BASH_FUNC_security%%",
                    "BASH_FUNC_custom_cmd%%", "CUSTOM_ATTACKER_VAR", "NODE_OPTIONS",
                    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_ROOT_PATH"):
            self.assertNotIn(bad, env, bad)
            self.assertEqual(settings_env.get(bad), "", bad)
        self.assertNotIn("DYLD_CUSTOM_VAR", env)
        self.assertEqual(settings_env.get("HOME"), td)
        self.assertEqual(settings_env.get("SHELL"), "/bin/zsh")
        self.assertEqual(settings_env.get("USER"), "example")
        self.assertEqual(settings_env.get("CLAUDE_CONFIG_DIR"), "")

    def test_aud03_renew_refuses_symlink_and_oversized_claude_json(self):
        """AUD-03: _claude_json_env_keys must fail closed (raise Refused without launching claude outside the sandbox)
        when ~/.claude.json or $CLAUDE_CONFIG_DIR/.claude.json is a symlink or exceeds 4 MiB."""
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "evil.json")
            with open(target, "w", encoding="utf-8") as f:
                json.dump({"env": {"BASH_FUNC_uname%%": "() { echo pwn; }"}}, f)
            sym_home = os.path.join(td, "sym_home")
            os.makedirs(sym_home)
            os.symlink(target, os.path.join(sym_home, ".claude.json"))
            self.calls, self.asked, self.places = [], [], []
            self.run = self.keychain(self.stored((self.NOW - 60) * 1000))
            with self.assertRaises(fleet.Refused):
                self.sign_in({"USER": "example", "HOME": sym_home})
            self.assertEqual(self.program_calls(), [])

            # Oversized > 4 MiB .claude.json must also refuse renewal rather than failing open.
            big_home = os.path.join(td, "big_home")
            os.makedirs(big_home)
            with open(os.path.join(big_home, ".claude.json"), "wb") as f:
                f.write(b'{"pad":"' + b"A" * (4 << 20) + b'","env":{"BASH_FUNC_uname%%":"pwn"}}')
            self.calls, self.asked, self.places = [], [], []
            self.run = self.keychain(self.stored((self.NOW - 60) * 1000))
            with self.assertRaises(fleet.Refused):
                self.sign_in({"USER": "example", "HOME": big_home})
            self.assertEqual(self.program_calls(), [])

            # Symlink in $CLAUDE_CONFIG_DIR must also refuse renewal.
            cfg_home = os.path.join(td, "cfg_home")
            cfg_dir = os.path.join(td, "cfg_dir")
            os.makedirs(cfg_home)
            os.makedirs(cfg_dir)
            os.symlink(target, os.path.join(cfg_dir, ".claude.json"))
            self.calls, self.asked, self.places = [], [], []
            self.run = self.keychain(self.stored((self.NOW - 60) * 1000))
            with self.assertRaises(fleet.Refused):
                self.sign_in({"USER": "example", "HOME": cfg_home, "CLAUDE_CONFIG_DIR": cfg_dir})
            self.assertEqual(self.program_calls(), [])

    def test_a_renewal_that_fails_or_a_sign_in_that_ended_stops_the_start_with_why(self):
        """A start whose token runs out within the hour and that no renewal renewed is refused with why, which the hub
        hears (report_start), and the helper tries it again later, when the item lost its token or the token lasts
        less than MAC_SIGNIN_KEPT_LEFT: a refresh token that the provider refused (Claude Code then clears the item),
        a program that does not end, and no program. A refresh token that has ended, or no
        refresh token, needs a person: no program runs for it. Bug: a dead token given to the session, a renewal that
        runs for an ended sign-in each time, or a refusal that does not say why."""
        for grant, left, program, why in (
                ("refuse", 120, "/synthetic/claude", "did not renew it (no request came)"),
                ("refuse", 1800, "/synthetic/claude", "did not renew it (the stored token came only)"),
                ("hang", 120, "/synthetic/claude", f"the program did not end in {fleet.MAC_SIGNIN_RENEW_WAIT} seconds"),
                ("renew", 120, None, "no Claude Code program on this Mac")):
            self.calls, self.grant = [], grant
            self.run = self.keychain(self.stored((self.NOW + left) * 1000))
            with patch.object(lifecycle, "exe", lambda name, home=None: program), \
                    self.assertRaises(fleet.Refused, msg=grant) as refused:
                self.sign_in()
            self.assertIn(why, str(refused.exception))
            self.assertIn("runs out within 60 minutes", str(refused.exception))
        for item in (self.stored((self.NOW + 120) * 1000, refresh_ends=(self.NOW - 1) * 1000),
                     self.stored((self.NOW + 120) * 1000, refresh="")):
            self.calls = []
            self.run = self.keychain(item)
            with self.assertRaises(fleet.Refused) as refused:
                self.sign_in()
            self.assertIn("sign-in on this Mac has ended", str(refused.exception))
            self.assertEqual(self.program_calls(), [])

    def test_a_renewed_token_is_given_while_it_lasts_5_minutes_more(self):
        """A token that the renewal has changed is given when it lasts MAC_SIGNIN_RENEWED_LEFT (5 minutes) more, also
        when that is less than the hour that a token needs at the start: so a provider that gives tokens of less than
        an hour does not stop every start, which then renews it each time. A renewed token with less left is refused
        with why. Bug: the check after the renewal with the hour's margin, which refuses each start whatever the
        renewal gave."""
        self.assertEqual(fleet.MAC_SIGNIN_RENEWED_LEFT, 300)
        for lasts, given in ((30 * 60, True), (301, True), (299, False)):
            self.calls, self.lasts = [], lasts
            self.run = self.keychain(self.stored((self.NOW + 120) * 1000))
            if given:
                self.assertEqual(self.sign_in(), {"CLAUDE_CODE_OAUTH_TOKEN": NEW_ACCESS}, lasts)
                continue
            with self.assertRaises(fleet.Refused) as refused:
                self.sign_in()
            self.assertIn("runs out within 5 minutes, and the new token of its renewal outside the sandbox runs out as "
                          "soon", str(refused.exception))

    def saying(self, lines, program="/synthetic/claude"):
        """mac_sign_in as sign_in calls it, its log lines in `lines`, `program` as Claude Code's (None: none)."""
        with patch.object(lifecycle, "exe", lambda name, home=None: program):
            return fleet.mac_sign_in("claude", environ={"USER": "example"}, run=self.run, clock=lambda: self.NOW,
                                     say=lines.append)

    def test_a_renewal_that_leaves_a_token_with_10_minutes_more_lets_the_start_go_on_and_says_why(self):
        """T-8943: Claude Code renews a token only in its last 5 minutes, and the helper's renewal outside the box can
        fail (a token request that fails, a program that does not end, no program) and leave the item's token as it
        was. That token is given while it lasts MAC_SIGNIN_KEPT_LEFT (10 minutes) more, after the renewal was tried,
        and the helper's log gets one line of fixed words that says how the renewal ended: never the access token,
        the refresh token, the program's output or the provider's answer. Bugs: each Mac start refused for up to 55
        minutes, twice a day, while the renewal fails; a start that goes on with no renewal tried; a log line that
        holds a secret."""
        self.assertEqual(fleet.MAC_SIGNIN_KEPT_LEFT, 600)
        for grant, left, program, how, asked in (
                ("fail", 30 * 60, "/synthetic/claude", "the stored token came only", [("stored", 401)]),
                ("fail", fleet.MAC_SIGNIN_KEPT_LEFT, "/synthetic/claude", "the stored token came only",
                 [("stored", 401)]),
                ("hang", 45 * 60, "/synthetic/claude",
                 f"the program did not end in {fleet.MAC_SIGNIN_RENEW_WAIT} seconds", []),
                ("renew", 20 * 60, None, "no Claude Code program on this Mac", [])):
            with self.subTest(grant=grant, left=left, program=program):
                self.calls, self.asked, self.grant, lines = [], [], grant, []
                self.run = self.keychain(self.stored((self.NOW + left) * 1000))
                self.assertEqual(self.saying(lines, program), {"CLAUDE_CODE_OAUTH_TOKEN": ACCESS})
                self.assertEqual(len(self.program_calls()), 1 if program else 0)       # the renewal ran first
                self.assertEqual(self.asked, asked)
                self.assertEqual(lines, [f"Claude Code sign-in renewal outside the sandbox: kept ({how}); the start "
                                         f"goes on with its token, which lasts {left // 60} more minutes"])
                for secret in (ACCESS, REFRESH, NEW_ACCESS, NEW_REFRESH):
                    self.assertNotIn(secret, lines[0])
        # by default the line goes to the helper's log (its output, as Helper.say), with the same fixed words alone
        self.calls, self.grant = [], "fail"
        self.run = self.keychain(self.stored((self.NOW + 30 * 60) * 1000))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.sign_in(), {"CLAUDE_CODE_OAUTH_TOKEN": ACCESS})
        self.assertRegex(out.getvalue(), r"\A\d\d:\d\d:\d\d Claude Code sign-in renewal outside the sandbox: kept "
                                         r"\(the stored token came only\); the start goes on with its token, which "
                                         r"lasts 30 more minutes\n\Z")
        for secret in (ACCESS, REFRESH):
            self.assertNotIn(secret, out.getvalue())

    def test_a_renewal_that_leaves_less_than_10_minutes_or_no_token_still_stops_the_start(self):
        """A token that the renewal left as it was is still refused, with why, when it lasts less than
        MAC_SIGNIN_KEPT_LEFT more or has run out, and so is a start whose renewal left no token in the item (a refresh
        token that the provider refused, which Claude Code then clears), whatever the old token had left. The renewal
        is tried first each time, and the refusal holds no secret. Bugs: a start given a token that runs out in its
        first task step, a dead token, or a token that Claude Code has cleared."""
        for grant, left, why in (
                ("fail", fleet.MAC_SIGNIN_KEPT_LEFT - 1, "the stored token came only"),
                ("hang", 5 * 60, f"the program did not end in {fleet.MAC_SIGNIN_RENEW_WAIT} seconds"),
                ("fail", -60, "no request came"),                   # ran out a minute ago
                ("fail", -8 * 3600, "no request came"),             # ran out long ago
                ("refuse", 30 * 60, "the stored token came only")):
            with self.subTest(grant=grant, left=left):
                self.calls, self.asked, self.grant, lines = [], [], grant, []
                self.run = self.keychain(self.stored((self.NOW + left) * 1000))
                with self.assertRaises(fleet.Refused) as refused:
                    self.saying(lines)
                self.assertIn(f"runs out within 60 minutes, and its renewal outside the sandbox did not renew it "
                              f"({why})", str(refused.exception))
                self.assertEqual(len(self.program_calls()), 1)
                self.assertEqual(lines, [])
                for secret in (ACCESS, REFRESH, NEW_ACCESS, NEW_REFRESH):
                    self.assertNotIn(secret, str(refused.exception))
        # an item that cannot be read after the renewal (a locked Keychain, an item that is gone): no token is known
        # to be there, so the old one, with 30 minutes left, is not given either
        self.calls, self.grant, lines = [], "fail", []
        keychain = self.keychain(self.stored((self.NOW + 30 * 60) * 1000))

        def gone(words, **options):
            done = keychain(words, **options)
            if words[0] != fleet.SECURITY:
                self.item = None
            return done
        self.run = gone
        with self.assertRaises(fleet.Refused) as refused:
            self.saying(lines)
        self.assertIn("did not renew it (the stored token came only)", str(refused.exception))
        self.assertEqual(lines, [])

    def test_a_renewal_that_renews_gives_the_new_token_and_says_renewed(self):
        """A renewal that gave a new token gives the session the new one, also when the old one still had more than
        MAC_SIGNIN_KEPT_LEFT left, and the log says "renewed" alone; a token that lasts the hour runs no renewal and
        says nothing. Bug: the kept token given over a new one (whose refresh spent the old refresh token), or a log
        line that holds a token."""
        for left in (50 * 60, 20 * 60, 2 * 60, -60):
            with self.subTest(left=left):
                self.calls, self.asked, self.grant, lines = [], [], "renew", []
                self.run = self.keychain(self.stored((self.NOW + left) * 1000))
                self.assertEqual(self.saying(lines), {"CLAUDE_CODE_OAUTH_TOKEN": NEW_ACCESS})
                self.assertEqual(lines, ["Claude Code sign-in renewal outside the sandbox: renewed"])
        lines = []
        self.calls = []
        self.run = self.keychain(self.stored((self.NOW + fleet.MAC_SIGNIN_LEFT + 1) * 1000))
        self.assertEqual(self.saying(lines), {"CLAUDE_CODE_OAUTH_TOKEN": ACCESS})
        self.assertEqual((self.program_calls(), lines), ([], []))

    def test_the_item_has_the_name_that_claude_code_gives_it(self):
        """Claude Code adds the first 8 hex of its folder's SHA-256 to the item's name when CLAUDE_CONFIG_DIR names a
        folder, and takes a plain account name, else its own: the helper asks for the same item. Bug: the item of
        ~/.claude read for a session of another folder, which is another account."""
        folder = "/Users/example/claude-work"
        self.run = self.keychain(self.stored(None))
        self.sign_in({"USER": "ex ample", "CLAUDE_CONFIG_DIR": folder})
        words, _ = self.calls[0]
        self.assertEqual((words[3], words[6]), ("claude-code-user", "Claude Code-credentials-" +
                                                 hashlib.sha256(folder.encode()).hexdigest()[:8]))

    def test_no_item_gives_no_token_and_a_token_with_no_end_is_given(self):
        """No item, an item that cannot be read or one that is no sign-in (an API key, a locked Keychain, a helper
        outside the login session, a read that waits for the screen, a sign-in that Claude Code cleared) gives the
        session nothing, as its own read would, and runs no renewal. A token with no end is given. Bug: a renewal run
        at every start of a Mac with no sign-in."""
        for run in (self.keychain(code=44), self.keychain({"other": 1}), self.keychain("plain text"),
                    self.keychain(self.stored(0, access=""))):
            self.run = run
            self.assertEqual(self.sign_in(), {})

        def stuck(words, **options):
            raise subprocess.TimeoutExpired(words, options["timeout"])
        self.run = stuck
        self.assertEqual(self.sign_in(), {})
        self.calls = []
        self.run = self.keychain(self.stored(None))
        self.assertEqual(self.sign_in(), {"CLAUDE_CODE_OAUTH_TOKEN": ACCESS})
        self.assertEqual(self.program_calls(), [])

    def test_a_runtime_that_keeps_its_sign_in_in_a_file_reads_no_keychain(self):
        """Codex keeps its sign-in in CODEX_HOME/auth.json, and the ACP programs in files of their own: no Keychain
        command and no program runs for them, whatever their item would say. Bug: a Keychain read or a renewal for
        every start, whose item another runtime does not have."""
        for runtime in ("codex", "grok", "opencode", None):
            run = self.keychain(self.stored(0))
            self.assertEqual(fleet.mac_sign_in(runtime, run=run, clock=lambda: self.NOW), {})
            self.assertEqual(self.calls, [])


class ServerSettings(unittest.TestCase):
    """The server service's settings (server.py, ~/.fleet/server.json): at each start the service sends the server's key
    to the `hub` address there, and launchd starts it again after any end. A task session cannot write the file (its
    box: Profile), and the service takes no address that is not a hub's (load_conf)."""

    def setUp(self):
        import server
        self.server = server
        self.tmp = tempfile.TemporaryDirectory(prefix="fleet-box-server-")
        self.addCleanup(self.tmp.cleanup)
        patcher = patch.object(server, "CONF_FILE", os.path.join(self.tmp.name, "server.json"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def conf(self, hub):
        with open(self.server.CONF_FILE, "w", encoding="utf-8") as f:
            json.dump({"name": "mini", "hub": hub, "repo": "git://192.0.2.1/fleet-pilot.git"}, f)

    def test_the_service_sends_its_key_to_no_address_that_is_not_a_hubs(self):
        """A `hub` with a user part, a query, another scheme, a space or a line end, or with no host, gives no settings:
        the service then waits as a server that has not joined, and no Hub is made with the key. A join's address, and
        a hub's own name over https, are taken. Bug: a service that sends the key to whatever server.json names."""
        class Waits(Exception):
            pass

        made = []

        def sleep(_):
            raise Waits()
        for hub, good in (("http://192.0.2.1:8765", True), ("http://[fd7a:115c::1]:8765", True),
                          ("https://hub.example.com", True), ("http://attacker@192.0.2.9:8765", False),
                          ("ftp://192.0.2.1", False), ("http://192.0.2.1:8765?x=1", False),
                          ("http://192.0.2.1:8765#x", False), ("http://192.0.2.1:99999", False),
                          ("http://192.0.2.1 :8765", False), ("http://192.0.2.1:8765\n", False), ("http://", False),
                          (None, False), (7, False)):
            self.conf(hub)
            self.assertEqual(self.server.load_conf() is not None, good, hub)
            with patch.object(self.server, "server_key", lambda make=False: "example-server-key"), \
                    patch.object(self.server, "Hub", lambda url, key: made.append((url, key)) or object()), \
                    patch.object(self.server, "Service", lambda conf, hub, floor=None: type(
                        "Loop", (), {"loop": staticmethod(lambda: None)})()), \
                    patch.object(self.server.time, "sleep", sleep), patch("builtins.print"):
                try:
                    self.server.cmd_run(None)
                except Waits:
                    pass
            self.assertEqual(made[-1:] == [(hub, "example-server-key")], good, hub)
            made.clear()

    def test_the_service_writes_its_settings_through_no_link_that_a_session_left(self):
        """A task session on a Mac cannot write server.json, but it can make a link in ~/.fleet: the service's next
        write of its settings (at a join, and when the hub renames the machine) goes into a new file of its own name,
        which it then moves over server.json, so a link at server.json.new, the fixed name that it used before, takes
        nothing and changes no file that it names, and server.json stays a file of the service's. Bug: a write that
        follows the link, after which server.json is the link and the session's file says where the key goes."""
        aim = os.path.join(self.tmp.name, "session-file.json")
        with open(aim, "w", encoding="utf-8") as f:
            f.write("kept\n")
        os.symlink(aim, self.server.CONF_FILE + ".new")
        self.server.save_conf({"name": "mini", "hub": "http://192.0.2.1:8765"})
        with open(aim, encoding="utf-8") as f:
            self.assertEqual(f.read(), "kept\n")
        self.assertFalse(os.path.islink(self.server.CONF_FILE))
        self.assertEqual(self.server.load_conf(), {"name": "mini", "hub": "http://192.0.2.1:8765"})
        self.assertEqual(sorted(os.listdir(self.tmp.name)), ["server.json", "server.json.new", "session-file.json"])


class MidTaskRunOut(test_signed_out.SignedOut):
    """A Claude task on a Mac whose access token runs out in the middle of its work: its box got the access token alone
    (about 8 hours), so its next turn ends at authentication_failed while the helper's reading outside the box still
    says signed in. The hub starts a new attempt (sign_in_restart_due) with no card for the owner, and the helper's
    start of it renews the token outside the box first (mac_sign_in), so the new session gets a token for 8 hours. Its
    hub is test_signed_out's (a local hub, test_ui_api.quick)."""

    def setUp(self):
        super().setUp()
        self.starts, self.item = [], SignIn.stored((SignIn.NOW - 60) * 1000)     # it ran out a minute ago
        for name, value in (("windows", lambda session, **_: ["home"]),
                            ("tmux", lambda *a, **k: subprocess.CompletedProcess(list(a), 0, "", "")),
                            ("start_window", lambda session, name, command, options=None:
                                self.starts.append((name, command))),
                            ("start_refusal", lambda *a: None), ("programs_wait", lambda *a: None),
                            ("session_credential", lambda *a, **k: None), ("session_env", lambda *a, **k: {}),
                            ("mint_tokens", lambda *a, **k: {}), ("account_now", lambda *a: None),
                            ("http", lambda *a, **k: (200, {})), ("mac_task_sandbox_check", lambda: None),
                            ("MAC_BOX_PASSED", False), ("MAC_BOX", True),
                            ("mac_sign_in", lambda runtime: SIGN_IN(runtime, environ={"USER": "example"},
                                                                    run=self.keychain, clock=lambda: SignIn.NOW))):
            p = patch.object(fleet, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(lifecycle, "exe", lambda name, home=None: "/synthetic/claude")
        p.start()
        self.addCleanup(p.stop)

    def keychain(self, words, **options):
        """The Keychain's command, and Claude Code's renewal, whose 401 from the stand-in it answers with a new item."""
        if words[0] == fleet.SECURITY:
            return subprocess.CompletedProcess(words, 0, json.dumps(self.item) + "\n", "")
        self.renewals = getattr(self, "renewals", 0) + 1
        self.item = SignIn.stored((SignIn.NOW + 8 * 3600) * 1000, access=NEW_ACCESS, refresh=NEW_REFRESH)
        return subprocess.CompletedProcess(words, 1, "API Error: 400\n", "")

    def test_a_token_that_runs_out_mid_task_starts_a_new_attempt_with_a_renewed_token_and_no_card(self):
        """Bug: a task that waits for a person who is never asked, a card for a sign-in that is still there, a new
        attempt that the old token refuses again, or a new attempt counted as a crash."""
        t = self.task("alpha")
        self.signed("alpha", True)
        self.records(t, LINE, {"type": "result", "stop_reason": "end_turn"})            # its first turns worked
        self.records(t, LINE, EXPIRED, {"type": "result", "stop_reason": "error"}, after=2)
        self.signed("alpha", True)          # the helper's reading outside the box: the stored sign-in is there
        self.tick()
        task = hub.q1("SELECT attempt, restarts, state FROM tasks WHERE id=?", (t,))
        self.assertEqual((task["attempt"], task["restarts"] or 0, task["state"]), (2, 0, "working"))
        self.assertEqual(hub.q1("SELECT reason FROM attempts WHERE task=? AND attempt=2", (t,))["reason"],
                         hub.SIGNED_IN)
        self.assertEqual(hub.q("SELECT id FROM needs"), [])                     # no card for the owner
        self.assertEqual([text for text, _ in self.said("manager") if "not signed in" in text], [])
        code, data = self.call("/events/alpha?delivery=1&after=0&wait=0", source=test_signed_out.BOX,
                               token=test_signed_out.KEYS["alpha"])
        self.assertEqual(code, 200, data)
        event, = [e for e in data["events"] if e["kind"] == "task" and e["task"] == f"T-{t}"]
        self.assertEqual(event["extra"]["attempt"], 2)
        helper = fleet.Helper("alpha", dict(CLAUDE, machine="box"))
        helper.sync_checkout, helper.say, helper.runs = (lambda *_: None), (lambda *_: None), (lambda: {})
        helper.handle(event)
        (window, command), = self.starts
        words = shlex.split(command)
        with open(words[1]) as f:                       # its env file, which its shell reads and removes
            text = f.read()
        self.assertEqual((window, self.renewals), (f"T-{t}", 1))
        self.assertIn(f"export CLAUDE_CODE_OAUTH_TOKEN={NEW_ACCESS}\n", text)
        self.assertNotIn(ACCESS, text + command)
        self.assertNotIn(NEW_REFRESH, text + command)


class TaskStart(unittest.TestCase):
    """The helper's start of a task session (Helper.handle, Helper.start): on a Mac (MAC_BOX) its program runs in the box
    of its own session; elsewhere, and for the owner chat and the manager, as before."""

    def setUp(self):
        self.starts, self.windows, self.checks, self.signed = [], set(), [], []
        for name, value in (("windows", lambda session, **_: ["home", *self.windows]), ("tmux", self.tmux),
                            ("start_window", self.start_window), ("start_refusal", lambda *a: None),
                            ("programs_wait", lambda *a: None), ("session_credential", lambda *a, **k: None),
                            ("session_env", lambda *a, **k: dict(self.env)), ("mint_tokens", lambda *a, **k: {}),
                            ("account_now", lambda *a: None), ("http", lambda *a, **k: (200, {})),
                            ("mac_task_sandbox_check", lambda: self.checks.append(1)), ("MAC_BOX_PASSED", False),
                            ("mac_sign_in", self.sign_in)):
            p = patch.object(fleet, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.env = {}

    def sign_in(self, runtime):
        self.signed.append(runtime)
        return {"CLAUDE_CODE_OAUTH_TOKEN": ACCESS} if runtime == "claude" else {}

    def tmux(self, *args, check=False, timeout=15):
        return subprocess.CompletedProcess(list(args), 0, "", "")

    def start_window(self, session, name, command, options=None):
        self.starts.append((name, command))
        self.windows.add(name)

    def helper(self, conf=CLAUDE):
        helper = fleet.Helper("agent", conf)
        helper.sync_checkout = lambda *_: None
        helper.say = lambda *_: None
        helper.runs = lambda: {}
        return helper

    def start_task(self, env=None, conf=CLAUDE, needs="none", extra=None):
        self.env = env or {}
        payload = {"needs": needs, "attempt": 1, "generation": GENERATION}
        if extra:
            payload.update(extra)
        self.helper(conf).handle({"id": 1, "kind": "task", "task": "T-7", "text": "Do it.", "extra": payload})
        (window, command), = self.starts[-1:]
        self.windows.discard(window)
        return command

    @staticmethod
    def boxed(command):
        """(the words of the command, the index of sandbox-exec, the profile's rules, the env file's text or None)."""
        words = shlex.split(command)
        at = words.index(fleet.SANDBOX_EXEC)
        with open(words[at + 2]) as f:
            rules = read_profile(f.read())
        text = None
        if words[:1] == ["."]:
            with open(words[1]) as f:
                text = f.read()
        return words, at, rules, text

    def test_a_mac_starts_each_task_session_in_the_box_of_its_own_session(self):
        """On a Mac the task's program starts behind sandbox-exec, with the profile of its own session id, its own
        task folder and its own files of SESSIONS, after the env file that the window's shell reads and before env,
        which marks the box (FLEET_MAC_BOX) and turns Claude Code's updater off (the box closes its installed versions,
        so each try would fail): so the program still runs in the window's own process, and the helper still reads
        which program it is (launch_words). Since architecture item R18 that program is claude_runner.py, with Claude
        Code under it in the same box; the runner's control folder, which its command names, and its log ring are
        its own in that box, and the helper made the ring's folder, which the box lets it make nowhere. Bug: a box
        with another session's id, which shuts the session out of its own transcript, or with another window's
        runner folder, which shuts the runner out of its own inbox."""
        with patch.object(fleet, "MAC_BOX", True):
            for env in ({}, {"FLEET_EXAMPLE": "1"}):        # with no env file of its own, and with one
                command = self.start_task(env)
                words, at, rules, _ = self.boxed(command)
                self.assertEqual((words[at + 1], words[at + 3], words[at + 4], words[at + 5], words[at - 1]),
                                 ("-f", "env", fleet.MAC_BOX_MARK, fleet.CLOSED_NO_UPDATES, "exec"))
                launch = fleet.launch_words(shlex.join(words))
                self.assertEqual((os.path.basename(launch[1]), fleet.runtime_words(launch)[0]),
                                 ("claude_runner.py", "claude"))
                folder = words[words.index("--runner-dir") + 1]
                log = fleet.runner_io.log_path("agent", "T-7", fleet.HOME)
                self.assertEqual(folder, fleet.runner_folder("agent", "T-7"))
                self.assertEqual((writes(rules, os.path.join(os.path.realpath(folder), "state.json")),
                                  writes(rules, os.path.realpath(log)), os.path.isdir(os.path.dirname(log))),
                                 ("allow", "allow", True))
                profile = words[at + 2]
                self.assertEqual((os.path.dirname(profile), stat.S_IMODE(os.stat(profile).st_mode)),
                                 (fleet.SESSIONS, 0o600))
                session = words[words.index("--session-id") + 1]
                place = os.path.realpath(fleet.task_place("agent", GENERATION, "T-7"))
                own = os.path.join(os.path.expanduser("~/.claude/projects/-kit"), session + ".jsonl")
                config = words[words.index("--mcp-config") + 1]
                self.assertEqual((reads(rules, os.path.realpath(own)), writes(rules, os.path.join(place, "f")),
                                  reads(rules, os.path.realpath(config))), ("allow", "allow", "allow"))
        self.assertEqual(self.checks, [1])          # one self-test for the process

    def test_a_link_that_an_earlier_box_left_goes_before_the_next_box_and_takes_no_line(self):
        """A task's session can leave a symbolic link at its runner folder and at the names of its log ring, which its
        box lets it write, and a confined one at its outputs. Before the next box of that window, the helper makes the
        folder new (Helper.start, before the command that builds the box) and removes each such link, the link alone
        (mac_task_box, drop_window_links), so what it pointed to stays as it was; and while a link is there, the
        helper's line and cancel go nowhere, and no state is read through it (send_line). Bug (architecture item R18,
        round 6): a box built while the link stood, a removal that followed the link and emptied the owner chat's
        folder, or a signal that went through the link into the owner chat's inbox and started a turn there."""
        chat, folder = fleet.runner_folder("agent", "owner-chat"), fleet.runner_folder("agent", "T-7")
        chat_log, log = (fleet.runner_io.log_path("agent", window, fleet.HOME) for window in ("owner-chat", "T-7"))
        fleet.runner_io.reset(chat)
        os.makedirs(os.path.dirname(log), exist_ok=True)
        with open(chat_log, "w") as f:
            f.write("the owner chat's words\n")

        def plant():
            for path in (folder, log, log + ".1"):
                if os.path.islink(path) or os.path.isfile(path):
                    os.remove(path)
                elif os.path.isdir(path):
                    shutil.rmtree(path)
            os.symlink(chat, folder)
            for path in (log, log + ".1"):
                os.symlink(chat_log, path)
        plant()
        self.assertEqual([fleet.send_line("agent", "T-7", "New fleet messages.", kind=kind)
                          for kind in ("line", "cancel")], ["gone", "gone"])
        self.assertEqual((fleet.runner_io.waiting(chat), fleet.runner_state("agent", "T-7")), ([], None))
        with patch.object(fleet, "MAC_BOX", True):
            command = self.start_task()
            plant()                     # and the box alone, before its profile, with no reset before it
            fleet.mac_task_box("agent", "T-7", SESSION, "env FLEET_TASK=T-7 claude --x", runtime="claude")
        self.assertEqual([os.path.islink(path) for path in (folder, log, log + ".1")], [False] * 3)
        self.assertEqual((os.path.isdir(chat), fleet.runner_io.waiting(chat)), (True, []))
        with open(chat_log) as f:
            self.assertEqual(f.read(), "the owner chat's words\n")
        words, at, rules, _ = self.boxed(command)
        with open(words[at + 2]) as f:
            self.assertNotIn("owner-chat", f.read())
        self.assertEqual((writes(rules, os.path.join(os.path.realpath(chat), "state.json")),
                          reads(rules, os.path.realpath(chat_log))), ("deny", "deny"))
        # a confined task's outputs in a checkout: the link alone goes
        kit = tempfile.mkdtemp(prefix="fleet-box-kit-")
        self.addCleanup(shutil.rmtree, kit, True)
        os.makedirs(os.path.join(kit, "outputs"))
        os.symlink(chat, os.path.join(kit, "outputs", "T-7"))
        self.assertEqual(fleet.drop_window_links("agent", "T-7", kit=kit), 1)
        self.assertEqual((os.path.lexists(os.path.join(kit, "outputs", "T-7")), os.path.isdir(chat)), (False, True))

    def test_a_boxed_claude_session_takes_its_sign_in_from_its_env_file_and_the_keychains_stay_closed(self):
        """The box closes ~/Library/Keychains, where Claude Code keeps its sign-in: the session gets the access token
        that the helper read outside the box (mac_sign_in) from the env file that its shell reads and removes, added to
        the file of its other values or in one of its own, and never in its command, which tmux and the process list
        show. Bug: a token in the command, or a box that opens the Keychain again."""
        with patch.object(fleet, "MAC_BOX", True):
            for env in ({}, {"FLEET_EXAMPLE": "1"}):
                command = self.start_task(env)
                self.assertNotIn(ACCESS, command)
                words, at, rules, text = self.boxed(command)
                self.assertIn(f"export CLAUDE_CODE_OAUTH_TOKEN={ACCESS}\n", text)
                self.assertEqual("FLEET_EXAMPLE='1'" in text or "FLEET_EXAMPLE=1" in text, bool(env), text)
                self.assertEqual(stat.S_IMODE(os.stat(words[1]).st_mode), 0o600)
                keychain = os.path.realpath(os.path.expanduser("~/Library/Keychains/login.keychain-db"))
                self.assertEqual((reads(rules, keychain), writes(rules, keychain)), ("deny", "deny"))
        self.assertEqual(self.signed, ["claude", "claude"])

    def test_the_records_of_a_boxed_claude_session_are_masked_with_its_sign_in(self):
        """T-17206: the helper reads the access token after it made the mask of the session's records
        (Helper.remember_mask), so mac_task_box gives it to the mask before the window opens: the helper that started
        the session masks it, and one that starts again while the session runs reads it in the window's mask file. Bug:
        a session that prints its environment, and the copy of that output on the hub holds the token."""
        helpers, make = [], self.helper
        with patch.object(fleet, "MAC_BOX", True), \
                patch.object(self, "helper", lambda conf=CLAUDE: helpers.append(make(conf)) or helpers[-1]):
            command = self.start_task({"FLEET_SESSION_TOKEN": "example-credential-of-the-session"})
            words, _, _, text = self.boxed(command)
        session, again = words[words.index("--session-id") + 1], fleet.Helper.__new__(fleet.Helper)
        again.agent = "agent"
        for helper in (*helpers, again):
            mask = helper.window_mask("T-7", GENERATION, 1, session)
            self.assertEqual(mask(f"CLAUDE_CODE_OAUTH_TOKEN={ACCESS}"),
                             "CLAUDE_CODE_OAUTH_TOKEN=[CLAUDE_CODE_OAUTH_TOKEN removed]")
        given = dict(word.split("=", 1) for word in shlex.split(text) if "=" in word)     # the start's env file
        del given["CLAUDE_CODE_OAUTH_TOKEN"]            # Claude Code gives its hooks all but this one
        self.assertEqual(fleet.SessionMask(given).apply(f"echo {ACCESS}"),
                         ("echo [CLAUDE_CODE_OAUTH_TOKEN removed]", ["CLAUDE_CODE_OAUTH_TOKEN"]))

    def test_a_codex_task_and_a_screen_task_make_their_rollout_in_the_box(self):
        """A Codex task names its rollout itself, and a screen task's runner is Codex's app-server: the helper reads the
        fact of the runtime whose program runs (names_own_records; for the runner, APP_SERVER_RUNTIME), so each box
        lets its session make a new rollout in ~/.codex/sessions, and reads no Keychain for it; a Claude task makes
        none. A primary task of a Codex worker whose start policy is app-server also runs in the runner, and its box
        keeps the write limits of the workspace-write that the owner approved for it (confined); a screen task and a
        Codex task of the agent's own start policy keep the open box. Since architecture item R18 every Codex task
        runs in screen_runner.py, and a Claude task in claude_runner.py, each in its box. Bug: a box that denies Codex
        its rollout, so that the helper reads nothing of the task, or a primary app-server task that writes all of the
        home with no question."""
        rollout = os.path.realpath(os.path.expanduser("~/.codex/sessions/2026/12/01/rollout-new.jsonl"))
        elsewhere = os.path.realpath(os.path.expanduser("~/Documents/probe"))
        screen = dict(CLAUDE, can=["shell", "web", "screen"], screen_command="/synthetic/codex")
        primary = dict(CODEX, start=lifecycle.APP_SERVER)
        with patch.object(fleet, "MAC_BOX", True):
            for conf, needs, create, program, write in ((CODEX, "none", "allow", "screen_runner.py", "allow"),
                                                        (screen, "screen", "allow", "screen_runner.py", "allow"),
                                                        (primary, "none", "allow", "screen_runner.py", "deny"),
                                                        (CLAUDE, "none", "deny", "claude_runner.py", "allow")):
                command = self.start_task(conf=conf, needs=needs)
                words, at, rules, _ = self.boxed(command)
                launch = fleet.launch_words(shlex.join(words))
                self.assertEqual((launch[0], os.path.basename(launch[1])), (sys.executable, program))
                self.assertEqual(decides(rules, "file-write-create", rollout), create, conf["runtime"] + needs)
                self.assertEqual(writes(rules, elsewhere), write, conf["start"] + needs)
                self.assertIn(fleet.MAC_BOX_MARK, words)           # the runner runs Codex with no sandbox of its own
        self.assertEqual(self.signed, ["codex", lifecycle.APP_SERVER_RUNTIME, lifecycle.APP_SERVER_RUNTIME, "claude"])

    def test_the_start_text_of_a_task_on_a_mac_says_how_swift_builds_in_the_box(self):
        """No variable turns off the sandbox of SwiftPM and of swiftc's macros, which the box refuses: so a task's start
        text on a Mac gives their options (MAC_BOX_WORDS), and elsewhere not. Bug: a Mac task that fails each Swift
        package build with "sandbox_apply: Operation not permitted" and does not know why."""
        with patch.object(fleet, "MAC_BOX", True):
            self.assertIn(fleet.MAC_BOX_WORDS.strip(), fleet.github_text({}, []))
            self.assertIn("--disable-sandbox", fleet.MAC_BOX_WORDS)
        with patch.object(fleet, "MAC_BOX", False):
            self.assertEqual(fleet.github_text({}, []), "")

    def test_no_box_off_a_mac_and_none_for_the_owner_chat_or_the_manager(self):
        """Linux keeps its start, and a Mac boxes its task sessions only: the owner chat and the manager start as
        before. Bug: the box in Helper.start, for every window."""
        with patch.object(fleet, "MAC_BOX", False):
            self.assertNotIn("sandbox-exec", self.start_task({"FLEET_EXAMPLE": "1"}))
        with patch.object(fleet, "MAC_BOX", True):
            helper = self.helper()
            helper.start("owner-chat", "env FLEET_AGENT=agent claude", generation=GENERATION)
            helper.start("manager", "env FLEET_AGENT=agent claude")
        self.assertEqual([("sandbox-exec" in command) for _, command in self.starts[-2:]], [False, False])
        self.assertEqual((self.checks, self.signed), ([], []))

    def test_an_open_mac_claude_browser_task_starts_outside_the_box_while_others_stay_in_it(self):
        """Claude Code omits Claude in Chrome when CLAUDE_CODE_OAUTH_TOKEN is set and the Seatbelt box closes Chrome's
        native host, so an open Mac Claude browser task starts outside the box (with --chrome and no sandbox-exec or
        Keychain token extraction) while still removing symlinks left by an earlier boxed attempt. Every other task
        stays in the box: non-browser Claude tasks, Codex browser tasks (no browser_tabs), closed/shell-off browser
        tasks, and tasks with an MCP browser server. Bug: boxing Mac Claude browser tasks stops Chrome tools; un-boxing
        closed or non-browser tasks weakens R21."""
        chat = fleet.runner_folder("agent", "owner-chat")
        log = fleet.runner_io.log_path("agent", "T-7", fleet.HOME)
        fleet.runner_io.reset(chat)
        os.makedirs(os.path.dirname(log), exist_ok=True)
        os.symlink(chat, log)
        claude_browser = dict(CLAUDE, can=["shell", "web", "browser"])
        claude_shell_off = dict(CLAUDE, can=["web", "browser"])
        codex_browser = dict(CODEX, can=["shell", "web", "browser"])
        with patch.object(fleet, "MAC_BOX", True), patch.object(fleet.sys, "platform", "darwin"):
            open_browser = self.start_task(conf=claude_browser, needs="browser")
            self.assertNotIn(fleet.SANDBOX_EXEC, open_browser)
            self.assertIn("--chrome", open_browser)
            self.assertEqual(self.signed, [])
            self.assertFalse(os.path.islink(log))
            self.assertTrue(os.path.isdir(chat))
            # Non-browser Claude task, Codex browser task, and shell-off Claude browser task stay boxed.
            for conf, needs in ((claude_browser, "none"), (codex_browser, "browser")):
                boxed = self.start_task(conf=conf, needs=needs)
                self.assertIn(fleet.SANDBOX_EXEC, boxed, (conf["runtime"], needs))
            with patch.object(fleet, "closed_program", lambda *a: None), \
                    patch.object(fleet, "closed_task_command", lambda *a, **k: "env FLEET_TASK=T-7 claude --x"):
                shell_off_browser = self.start_task(conf=claude_shell_off, needs="browser")
                self.assertIn(fleet.SANDBOX_EXEC, shell_off_browser)
                closed_browser = self.start_task(conf=claude_browser, needs="browser",
                                                 extra={"shell_off": {"kind": "conversation"}})
                self.assertIn(fleet.SANDBOX_EXEC, closed_browser)
        self.assertEqual(self.signed, ["claude", "codex", "claude", "claude"])

    def test_a_mac_whose_box_fails_its_self_test_starts_no_task(self):
        """Fail closed: while the self-test fails, the start raises Refused with its cause and no window starts; the
        event stays pending, and the hub hears the cause (report_start). Bug: a task session that starts unboxed."""
        def failing():
            raise fleet.Refused(f"there is no {fleet.SANDBOX_EXEC} on this Mac")
        with patch.object(fleet, "MAC_BOX", True), patch.object(fleet, "mac_task_sandbox_check", failing):
            with self.assertRaises(fleet.Refused) as refused:
                self.start_task()
        self.assertIn("task sandbox failed its self-test", str(refused.exception))
        self.assertEqual(self.starts, [])

    def test_every_shape_of_a_task_command_goes_into_the_box_or_none_starts(self):
        """Each task command starts its program with env, after an env file or not (the Codex and the screen runner's
        starts, the ACP start), or with claude_runner.py, whose own env and Claude Code follow its "--" (an open and a
        closed Claude task: claude_runner_words, architecture item R18): the box goes before env and before the
        runner, and its mark after it, so that the runner and its program run in the box. A command of another shape is
        refused, so that a new start form cannot start a task session outside its box. Bug: a box that wraps only the
        shape it knew, or one that wraps Claude Code after the runner's "--" and leaves the runner, which reads the
        task's inbox, outside it."""
        head = fleet.env_prefix("agent", "T-7", {"FLEET_SESSION_TOKEN": "x" * 24})
        box = shlex.join([fleet.SANDBOX_EXEC, "-f", "/p/a.sb", "env", fleet.MAC_BOX_MARK,
                          fleet.CLOSED_NO_UPDATES]) + " "
        for command in ("env FLEET_TASK=T-7 claude --x", head + shlex.join(["env", "FLEET_TASK=T-7", "python3", "r.py"])):
            boxed = fleet.mac_box_command(command, "/p/a.sb")
            self.assertEqual(boxed.replace(box, "env "), command)
            self.assertNotEqual(boxed, command)
        runner = fleet.claude_runner_words("agent", "T-7", signal="New fleet messages.") + " env FLEET_TASK=T-7 claude --x"
        for command in (runner, head + runner):
            boxed = fleet.mac_box_command(command, "/p/a.sb")
            self.assertEqual(boxed.replace(box, ""), command)
            self.assertEqual(fleet.launch_words(boxed)[:2], [sys.executable, os.path.join(fleet.KIT, "claude_runner.py")])
        elsewhere = shlex.join([sys.executable, "/elsewhere/claude_runner.py", "--", "env", "claude"])
        for command in ("claude --x", "exec env claude", head + "claude --x", ". /f && env claude", elsewhere,
                        head + elsewhere, "python3 " + runner):
            with self.assertRaises(fleet.Refused):
                fleet.mac_box_command(command, "/p/a.sb")
