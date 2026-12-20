"""Every window command that the helper builds stays far under what tmux takes, whatever the size of the data that the
session gets. tmux 3.6 refuses a command over about 16 KiB with "command too long": on 16 November 2026 the hub's brief
made the standing session's start command 16,419 bytes, and every start of it failed for 44 minutes (e749f6071 gave
that brief its own file). Each other part of a command that grows with the fleet comes from a mode-600 file now: a
task's text with the list of its repositories, a runner's first prompt and instructions, a Codex session's MCP servers,
an owner chat's profile and recap, a closed session's settings with its host list.

Each session runs in its runner (architecture item R18): Claude Code in claude_runner.py, Codex in screen_runner.py.
Each test builds one command with data of several times 16 KiB, with quotes, $, backticks and $(...), and checks that
the command stays under 8 KiB. Then each shell that tmux may run it in (sh, bash, dash and zsh, as this machine has
them) runs it: a Claude command in the real claude_runner.py with a stand-in Claude Code, and a Codex command with a
stand-in for the runner's Python, each of which keeps the arguments it was given. The program gets the data whole, the
shell ran no word of it, and each file that the shell or the runner reads and removes is gone. A first prompt longer
than one argument of a program reaches its runner whole, from its file: no argument holds it, and nothing of it is
cut. And only the file of a session credential counts as one (fleet.holds_credential). No AI, no network, no tmux."""
import contextlib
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
from pathlib import Path
from unittest.mock import patch

import claude_runner
import fleet
import lifecycle
import screen_runner
from leftovers import ROOT, removed_when_gone, scratch_home

AGENT = "dev-lead"
SESSION = "11111111-2222-4333-8444-555555555555"
TOKEN = "session-credential-for-tests-" + "t" * 16
LIMIT = 8192            # bytes of a window command here: half of what tmux takes
DATA = 3 * 16384        # bytes of each text that grows with the fleet
CLAUDE = {"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell", "browser", "web"],
          "start": "claude --permission-mode dontAsk {chrome} {settings} {prompt}", "allow": ["mcp__fleet__*"]}
CODEX = {"role": "worker", "runtime": "codex", "machine": "box", "can": ["shell"],
         "start": "codex --no-daemon --sandbox danger-full-access --ask-for-approval never {prompt}"}
RUNNER = dict(CODEX, start=lifecycle.APP_SERVER)        # its tasks run in screen_runner.py
MANAGER = dict(CLAUDE, role="manager", start="claude --permission-mode bypassPermissions --tools default {settings} "
                                              "{prompt}")
CODEX_MANAGER = dict(CODEX, role="manager")
# The most catalog servers that team.json holds, each with the longest name, and the most plain settings of the most
# characters that a program server takes: no $ and no control character (lifecycle.plain_value), and every other
# character that a shell reads in its own way
SETTING = "\"quoted\" 'single' `true` ; exit 3 && (x) | y < z > w \\ * ? ~ # ! "
SERVERS = {f"server-{i:02d}-" + "x" * 21: {
    "title": f"Example server {i}", "command": "example-mcp",
    "settings": {f"EXAMPLE_SETTING_{j:02d}": (SETTING * 9)[:lifecycle.MCP_SETTING_MOST - 2] + f"{j:02d}"
                 for j in range(lifecycle.MCP_SETTINGS_MOST)}} for i in range(lifecycle.MCP_LIMIT)}
# 500 repositories, the most that one agent holds (hub.REPOS_MOST), with names of 100 characters
REPOS = " ".join(f"acme/repository-{i:03d}-" + "r" * 81 + ":" + ("write", "read", "deploy")[i % 3] for i in range(500))
# What claude_runner.py adds to Claude Code's command when it starts it (headless, its prompts over stdin)
HEADLESS = claude_runner.HEADLESS + claude_runner.PROMPT_TOOL
# More than one argument of a program takes on Linux with pages of 4 KiB (32 pages, its closing NUL included), which a
# first prompt was until architecture item R18
ONE_ARGUMENT = 32 * 4096 - 1
# Each shell that tmux may run a window's command in: the login shell, zsh on a Mac and bash or dash on a server
SHELLS = [found for found in map(shutil.which, ("sh", "bash", "dash", "zsh")) if found]
STANDIN = """#!{python}
import json, os, sys
with open(os.environ["STANDIN_GIVEN"], "w", encoding="utf-8") as f:
    json.dump({{"argv": sys.argv[1:], "env": {{k: v for k, v in os.environ.items() if k.startswith("FLEET_")}}}}, f)
"""


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real home folder (leftovers.scratch_home)


class Sizes(unittest.TestCase):
    def setUp(self):
        # In /tmp, as leftovers.tmux_socket is: the checkout's path is in each rule of a Claude session's own settings
        # (fleet.settings_arg), so the size of a command depends on it, and no TMPDIR may decide that.
        self.root = Path(removed_when_gone(tempfile.mkdtemp(prefix="ws-", dir="/tmp")))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.ran = self.root / "ran"        # a word of the data that a shell ran makes this file
        self.kit, self.sessions, self.bin = self.root / "kit", self.root / "sessions", self.root / "bin"
        (self.kit / "profiles").mkdir(parents=True)
        self.bin.mkdir()
        (self.kit / "RULES.md").write_text("# Rules\n\nFLEET-RULES-MARKER\n")
        (self.kit / "profiles" / f"{AGENT}.md").write_text("# Profile\n\n" + self.tricky("Profile"))
        self.given = self.root / "given.json"
        kept = self.root / "kept"
        kept.mkdir()
        for program in (self.bin / "claude", self.bin / "codex", self.bin / "python", kept / "claude-2.1.312"):
            program.write_text(STANDIN.format(python=sys.executable))
            program.chmod(0o755)
        # the checkout's own Claude runner and its contract with the helper, which a Claude command runs from it
        for name in ("claude_runner.py", "runner_io.py"):
            shutil.copy(os.path.join(ROOT, name), self.kit / name)
        team = {"agents": {AGENT: CLAUDE}, "mcp": SERVERS}
        self.catalog = lifecycle.tool_catalog(team)
        self.assertEqual(sorted(SERVERS), sorted(n for n in self.catalog if n in SERVERS))     # all of them taken
        for p in (patch.object(fleet, "SESSIONS", str(self.sessions)), patch.object(fleet, "HUB", "http://hub.test:8765"),
                  patch.object(fleet, "KIT", str(self.kit)), patch.object(fleet, "KEPT_RUNTIMES", str(kept)),
                  patch.object(fleet, "CLAUDE_VERSIONS", str(self.root / "versions")),
                  patch.object(fleet, "CLAUDE_USER_SETTINGS", str(self.root / "no-user" / "settings.json")),
                  patch.object(fleet, "team_catalog", lambda: lifecycle.tool_catalog(team))):
            p.start()
            self.addCleanup(p.stop)

    def tricky(self, head):
        """DATA bytes of text in which each line has quotes, $, backticks and $(...): the first line would make
        self.ran if a shell ran it, and the others have a fixed size, so the text's size does not depend on the
        folder of the test."""
        line = f"{head}: T-7 \"quoted\" 'single' $HOME `true` $(true) \\ ; exit 3 && @/etc/hosts\n"
        return f"{head} `touch {self.ran}` $(touch {self.ran}) \"$(touch {self.ran})\"\n" + line * (DATA // len(line))

    def env(self, **more):
        return dict({"FLEET_REPOS": REPOS, "FLEET_TOOLS": " ".join(SERVERS)}, **more)

    def small(self, command):
        """The command as tmux gets it: under LIMIT, and no line of the data in it."""
        self.assertLess(len(fleet.in_checkout(command).encode()), LIMIT)
        for word in ("quoted", "acme/repository-", "EXAMPLE_SETTING_"):
            self.assertNotIn(word, command)
        return shlex.split(command)

    def run_window(self, command):
        """What the program of the window's command got (argv, and FLEET_ variables), through each shell of SHELLS,
        which must all give it the same. The files that a shell reads and removes come back before the next shell."""
        kept, given = {path: path.read_bytes() for path in self.shell_files(command)}, None
        self.assertTrue(SHELLS)
        for shell in SHELLS:
            for path, data in kept.items():
                if not path.exists():
                    path.write_bytes(data)
                    path.chmod(0o600)
            self.given.unlink(missing_ok=True)
            subprocess.run([shell, "-c", fleet.in_checkout(command)], check=True, timeout=60,
                           env={"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": str(self.root),
                                "STANDIN_GIVEN": str(self.given)})
            self.assertFalse(self.ran.exists(), shell)              # no word of the data ran
            self.assertEqual([path for path in kept if path.exists()], [], shell)     # read and removed
            this = json.loads(self.given.read_text())
            given = this if given is None else given
            self.assertEqual(this, given, shell)
        return given

    def private(self, path):
        """A file that the program reads itself: in SESSIONS, mode 600, there after its start."""
        path = Path(path)
        self.assertEqual((path.parent, stat.S_IMODE(path.stat().st_mode)), (self.sessions, 0o600))
        return path.read_text()

    def shell_files(self, command):
        """The files of a command that its window reads and removes: its env file, which its shell reads, and a Claude
        runner's first prompt, which claude_runner.py reads (a Codex command's runner is a stand-in here)."""
        words = shlex.split(command)
        found = [w for w in words if w.startswith(str(self.sessions)) and w.endswith(".env")]
        if any(os.path.basename(w) == "claude_runner.py" for w in words) and "--prompt-file" in words:
            found.append(words[words.index("--prompt-file") + 1])
        return [Path(w) for w in dict.fromkeys(found)]

    def stand_in_python(self):
        """sys.executable as the stand-in, for a Codex command: screen_runner.py's own start is its test's."""
        python = patch.object(sys, "executable", str(self.bin / "python"))
        python.start()
        self.addCleanup(python.stop)

    def rules_and(self, text):
        """The appended system prompt of a Claude start without its stable text: the rules, then the text, as Claude
        Code joined its --append-system-prompt-file and --append-system-prompt."""
        return "# Rules\n\nFLEET-RULES-MARKER\n\n" + text

    # ---------------------------------------------------------------- the commands

    def test_a_claude_task_without_its_stable_text_reads_its_text_from_a_file(self):
        """An older hub's task gives no rules: its text, with the list of 500 repositories, was one word of the command
        (--append-system-prompt). It is the file of its appended system prompt now, after the rules that
        --append-system-prompt-file gave before, and its MCP configuration names the most servers, from its file."""
        prompt, env = self.tricky("Task"), self.env()
        command = fleet.session_command(AGENT, CLAUDE, prompt, task="T-7", needs="browser", attempt=2,
                                        generation="g1", session=SESSION, token=TOKEN, env=env)
        words = self.small(command)
        self.assertNotIn("--append-system-prompt", words)
        self.assertEqual(words.count("--append-system-prompt-file"), 1)    # Claude Code takes one
        system = words[words.index("--append-system-prompt-file") + 1]
        servers = [*SERVERS, fleet.WEB_SERVER]
        self.assertEqual(self.private(system), self.rules_and(prompt + fleet.github_text(env, servers)))
        config = json.loads(self.private(words[words.index("--mcp-config") + 1]))
        self.assertEqual(sorted(config["mcpServers"]), sorted(["fleet", *servers]))
        settings = json.loads(Path(words[words.index("--settings") + 1]).read_text())  # bounded: one rule for each server
        self.assertEqual(settings["permissions"]["allow"][1:1 + len(SERVERS)], [f"mcp__{t}__*" for t in SERVERS])
        self.assertIn("WebFetch", settings["permissions"]["deny"])
        self.assertNotIn(fleet.WEB_TOOL, settings["permissions"]["allow"])
        given = self.run_window(command)
        # Claude Code got its command whole from its runner, headless, and its env words
        self.assertEqual(given["argv"], words[words.index("claude") + 1:] + HEADLESS)
        self.assertEqual(self.private(system), self.rules_and(prompt + fleet.github_text(env, servers)))
        self.assertEqual(given["env"]["FLEET_TASK"], "T-7")
        # without a credential (an agent before its key) the configuration is a file too, and no credential
        words = shlex.split(fleet.session_command(AGENT, CLAUDE, prompt, task="T-7", generation="g1", session=SESSION,
                                                  env=env))
        config = json.loads(self.private(words[words.index("--mcp-config") + 1]))
        self.assertEqual((sorted(config["mcpServers"]), config["mcpServers"]["fleet"]),
                         (sorted(["fleet", *servers]), {"type": "http", "url": "http://hub.test:8765/mcp/dev-lead/g1/T-7/1"}))

    def test_a_codex_task_reads_its_prompt_its_rules_and_its_mcp_servers_from_files(self):
        """A Codex task runs in screen_runner.py, and its prompt, its rules and its catalog servers grow with the fleet:
        its developer instructions are all of RULES.md (fleet.codex_instructions), and each of the most servers with
        the most settings is thousands of characters. The runner reads the prompt and the instructions from their files
        (--prompt-file, --instructions-file), and the window's shell reads the servers' -c options from its env file,
        as the positional parameters that "$@" gives the runner, after its "--", for its app-server's process start."""
        self.stand_in_python()
        prompt, env = self.tricky("Task"), self.env(EXAMPLE_API_KEY="example-value")
        command = fleet.session_command(AGENT, CODEX, prompt, task="T-7", attempt=2, generation="g1", session=SESSION,
                                        token=TOKEN, env=env)
        words = self.small(command)
        files = self.shell_files(command)
        self.assertEqual(len(files), 1)                             # its env file
        given = self.run_window(command)
        self.assertEqual(given["argv"][0], os.path.join(str(self.kit), "screen_runner.py"))
        options = [w for t in SERVERS for w in shlex.split(fleet.codex_server(t, self.catalog))] + \
            fleet.codex_env(env) + fleet.CODEX_NOTICES     # the runner turns asking and memory off itself (program_argv)
        end = given["argv"].index("--")
        self.assertEqual(given["argv"][end + 1:], options)          # where "$@" stood, whole
        self.assertEqual(given["argv"][:end], words[words.index("$@") - 1 - end:words.index("$@") - 1])
        option = lambda name: given["argv"][given["argv"].index(name) + 1]
        self.assertEqual(self.private(option("--instructions-file")), "# Rules\n\nFLEET-RULES-MARKER")
        self.assertEqual(self.private(option("--prompt-file")), prompt + fleet.github_text(env, list(SERVERS)))
        self.assertEqual(given["env"].get("FLEET_SESSION_TOKEN"), TOKEN)
        self.assertFalse([f for f in files if f.exists()])         # read and removed before the runner ran

    def test_a_codex_session_s_rules_with_every_part_reach_its_runner_whole_from_a_file(self):
        """A Codex session's developer instructions are all of this checkout's RULES.md and of the parts of rules/ that
        the hub names (about 92 KB for a manager with every part on 20 November 2026). Until architecture item R18 they
        were one argument of Codex, which Linux takes up to 131,071 bytes, so rules that grew past it would have ended
        every Codex start on Linux. They are the runner's instructions file now, which no argument limit reaches, with
        each part after RULES.md, and the command stays small."""
        with patch.object(fleet, "KIT", ROOT):
            command = fleet.session_command(AGENT, CODEX, "Do T-7.", task="T-7", generation="g1", session=SESSION,
                                            token=TOKEN, rules=list(fleet.RULES_PARTS))
            whole, core = fleet.codex_instructions(list(fleet.RULES_PARTS)), fleet.codex_instructions()
        words = self.small(command)
        self.assertEqual(self.private(words[words.index("--instructions-file") + 1]), whole)
        self.assertGreater(len(whole), len(core))                       # each part is in this checkout
        self.assertTrue(whole.startswith(core))

    def test_a_runner_task_reads_its_prompt_from_a_file_that_it_removes(self):
        """A task in the runner (screen_runner.py) had its prompt, with the list of its repositories, as one word of
        the command (--prompt). It names the prompt's file now, which the runner reads and removes at its start. Its
        parts of the rules are their names alone (FLEET_RULES), every part here: the runner reads their texts from the
        checkout and gives them to Codex on its standard input, where no argument limit applies."""
        prompt, env = self.tricky("Task"), self.env()
        with patch.object(sys, "executable", str(self.bin / "python")):     # its program, and the repository command
            command = fleet.session_command(AGENT, RUNNER, prompt, task="T-7", attempt=2, generation="g1",
                                            session=SESSION, token=TOKEN, env=env, rules=list(fleet.RULES_PARTS))
            whole = prompt + fleet.github_text(env, [])         # no marker: the runner names its thread itself
        words = self.small(command)
        given = self.run_window(command)
        argv = given["argv"]
        option = lambda name: argv[argv.index(name) + 1]
        self.assertEqual(argv[0], os.path.join(str(self.kit), "screen_runner.py"))
        self.assertEqual(argv[1:3], ["--needs", "none"])
        self.assertEqual(sorted(argv[3::2]), ["--prompt-file", "--runner-dir"])    # nothing else of the data
        self.assertEqual(option("--runner-dir"), fleet.runner_folder(AGENT, "T-7"))
        self.assertEqual(given["env"].get("FLEET_RULES"), ",".join(fleet.RULES_PARTS))
        path = Path(option("--prompt-file"))
        self.assertEqual(self.private(path), whole)
        self.assertEqual(given["env"]["FLEET_SESSION_TOKEN"], TOKEN)
        self.assertNotIn(str(path), [str(f) for f in self.shell_files(command)])
        # the runner's own start: it takes the prompt whole from the file and removes the file
        fixed = {"FLEET_AGENT": AGENT, "FLEET_TASK": "T-7", "FLEET_ATTEMPT": "2", "FLEET_GENERATION": "g1",
                 "FLEET_SESSION": SESSION}
        start = next(i for i, w in enumerate(words) if w.endswith("screen_runner.py"))
        at = words.index("--prompt-file")
        before = words[start:at] + ["--prompt", "Do T-61."] + words[at + 2:]    # and as a helper of before gave it
        for argv in (words[start:], before):
            with self.subTest("then" if argv is before else "now"), patch.object(fleet, "agent_conf", return_value=RUNNER), \
                    patch.object(fleet, "AGENT", None), patch.object(lifecycle, "exe", return_value="/opt/example/codex"), \
                    patch.object(screen_runner, "Runner") as runner, patch.dict(os.environ, fixed), \
                    patch.object(sys, "argv", argv):
                runner.return_value.run.return_value = 0
                self.assertEqual(screen_runner.main(), 0)
                self.assertEqual(runner.call_args.args[4], whole if argv is not before else "Do T-61.")
        self.assertFalse(path.exists())

    def test_an_owner_chat_without_its_stable_text_reads_its_profile_and_recap_from_a_file(self):
        """An owner chat that the hub gives no rules had its instructions and the agent's profile in its command, and
        cut only the hub's recap to fit (chat_fit), so a long profile alone stopped the chat. Its whole start text
        comes from a file now, on each runtime, with the recap whole."""
        recap = "This session has no memory of this chat.\n" + "\n".join(
            f"The owner: m{i} `touch {self.ran}` $(touch {self.ran}) \"quoted\" " + "x" * 760 for i in range(20))
        expected = fleet.chat_instructions(AGENT, CLAUDE) + " Your profile follows:\n" + \
            (self.kit / "profiles" / f"{AGENT}.md").read_text() + "\n\n" + recap
        self.assertGreater(len(expected.encode()), DATA + 16000)
        command = fleet.chat_command(AGENT, CLAUDE, "g1", token=TOKEN, marker=SESSION, recap=recap)
        words = self.small(command)
        self.assertNotIn("--append-system-prompt", words)
        system = words[words.index("--append-system-prompt-file") + 1]
        self.assertEqual(self.private(system), self.rules_and(expected))
        given = self.run_window(command)
        self.assertEqual(given["argv"], words[words.index("claude") + 1:] + HEADLESS)
        self.assertEqual(self.private(system), self.rules_and(expected))
        marker = "22222222-3333-4444-8555-666666666666"
        self.stand_in_python()
        command = fleet.chat_command(AGENT, CODEX, "g1", token=TOKEN, marker=marker, recap=recap,
                                     env={"EXAMPLE_API_KEY": "example-value"})
        self.small(command)
        files = self.shell_files(command)
        given = self.run_window(command)
        # its runner's first prompt, whole, with no marker: the runner names its thread itself
        self.assertEqual(self.private(given["argv"][given["argv"].index("--prompt-file") + 1]),
                         fleet.chat_instructions(AGENT, CODEX) + " Your profile follows:\n" +
                         (self.kit / "profiles" / f"{AGENT}.md").read_text() + "\n\n" + recap)
        self.assertEqual(given["env"]["FLEET_SESSION"], marker)    # the name of its runner's record file
        self.assertEqual((len(files), [f for f in files if f.exists()]), (1, []))

    def test_a_closed_task_reads_its_settings_from_a_file(self):
        """A task session whose Shell box is off had its settings in its command: one rule for each host of its list
        and for each catalog server, and the hook of the host list names each host again. They come from a file now,
        as its MCP configuration and its start text do."""
        hosts = [("*." if i % 2 else "") + f"h{i:02d}-" + "d" * 58 + ".example.com" for i in range(lifecycle.WEB_HOSTS_MOST)]
        closed = {"runtime": "claude", "version": "2.1.312", "built_ins": ["WebSearch", "WebFetch"],
                  "web_hosts": hosts, "servers": list(SERVERS)}
        command = fleet.session_command(AGENT, dict(CLAUDE, can=["web"]), self.tricky("Task"), task="T-7",
                                        attempt=2, generation="g1", session=SESSION, token=TOKEN, env=self.env(),
                                        opening="read", rules=[], closed=closed)
        words = self.small(command)
        for host in hosts:
            self.assertNotIn(host, command)
        settings = json.loads(self.private(words[words.index("--settings") + 1]))
        # its servers, its web search, the runtime's task list at a version that has it, and the rules of its hosts
        plan = list(fleet.CLOSED_PLAN_TOOLS) if closed["version"] in lifecycle.PLAN_LIST_VERSIONS else []
        self.assertEqual(settings["permissions"]["allow"], ["mcp__fleet__*"] + [f"mcp__{t}__*" for t in SERVERS] +
                         ["WebSearch"] + plan + [fleet.WEB_TOOL])
        servers = json.loads(self.private(words[words.index("--mcp-config") + 1]))["mcpServers"]
        self.assertEqual(servers[fleet.WEB_SERVER]["args"][-1].split(","), hosts)
        given = self.run_window(command)
        self.assertEqual(given["argv"], words[words.index(str(self.root / "kept" / "claude-2.1.312")) + 1:] + HEADLESS)
        self.assertEqual(json.loads(self.private(given["argv"][given["argv"].index("--settings") + 1])), settings)

    def test_a_first_prompt_longer_than_one_argument_reaches_its_runner_whole(self):
        """Until architecture item R18 a first prompt was one argument of its program, of at most ONE_ARGUMENT bytes on
        Linux, and a longer one lost its middle (fit_argument), its stable text and its profile too when they were
        long. Now each runner reads its first prompt from its file and gives it to its program over a pipe: one a third
        longer than an argument reaches the runner's file whole, for each standing and task session, with what comes
        first (its stable text, a chat's instructions and profile) and its own start and end, and no line in place of
        a middle. The command stays small, no word of the text runs, and a Claude runner reads and removes the file."""
        head = f"Your task, first: `touch {self.ran}` $(touch {self.ran})\n"
        last = "Then call read_messages: its read is the receipt."
        long = head + "".join(f"{i:06d} " + "\u00e9" * 40 + " \"q\" `true` $(true) $HOME\n"
                              for i in range(ONE_ARGUMENT // 80)) + last
        self.assertGreater(len(long.encode()), ONE_ARGUMENT * 6 // 5)
        profile = (self.kit / "profiles" / f"{AGENT}.md").read_text().strip()
        keys = {"EXAMPLE_API_KEY": "example-value"}
        # 50 repositories in a stable text, whose end they are
        some = dict(self.env(**keys), FLEET_REPOS=" ".join(REPOS.split()[:50]))
        repos = ("acme/repository-000-", "acme/repository-049-")
        for name, start, ends, whole in (
                ("claude manager", lambda: fleet.session_command(AGENT, MANAGER, long, session=SESSION, token=TOKEN,
                                                                 env=keys), last, ()),
                ("codex manager", lambda: fleet.session_command(AGENT, CODEX_MANAGER, long, session=SESSION,
                                                                token=TOKEN, env=keys), last, ()),
                # a Codex task's text without its stable text ends with its repositories and catalog servers
                ("codex task", lambda: fleet.session_command(AGENT, CODEX, long, task="T-7", generation="g1",
                                                             session=SESSION, token=TOKEN, env=self.env(**keys)),
                 "Their tools are mcp__<server>__*.", ()),
                ("codex chat", lambda: fleet.chat_command(AGENT, CODEX, "g1", token=TOKEN, marker=SESSION, env=keys,
                                                          recap=long), last, (profile,)),
                ("codex manager, stable", lambda: fleet.session_command(AGENT, CODEX_MANAGER, long, session=SESSION,
                                                                        token=TOKEN, env=keys, rules=[]),
                 last, (profile,)),
                ("codex task, stable", lambda: fleet.session_command(
                    AGENT, CODEX, long, task="T-7", generation="g1", session=SESSION, token=TOKEN, env=some,
                    opening="prompt", rules=[]), last, (profile,) + repos),
                ("codex chat, stable", lambda: fleet.chat_command(AGENT, CODEX, "g1", token=TOKEN, marker=SESSION,
                                                                  env=keys, recap=long, rules=[]),
                 last, (profile,))):
            with self.subTest(name):
                log = io.StringIO()
                with contextlib.redirect_stdout(log):
                    command = start()
                words = self.small(command)
                self.assertEqual(log.getvalue(), "")                # nothing is left out, so nothing to say
                text = self.private(words[words.index("--prompt-file") + 1])
                self.assertGreater(len(text.encode()), ONE_ARGUMENT)
                self.assertNotIn("of the middle of this text are not here", text)
                self.assertEqual(text.count(head), 1)
                self.assertEqual(text.count("\n" + last), 1)
                self.assertTrue(text.endswith(ends), text[-200:])
                self.assertIn(long, text)                           # every line, in its order
                for part in whole:                                  # what comes first, before the session's own part
                    self.assertIn(part, text[:text.index(head)])
                # the stable subtests take the stable path, whose text says that the profile is in the context
                self.assertEqual("do not read them again" in text, name.endswith("stable"))
                if name == "claude manager":                        # its runner reads the file and removes it
                    given = self.run_window(command)
                    self.assertEqual(given["argv"], words[words.index("claude") + 1:] + HEADLESS)
                self.assertFalse(self.ran.exists())

    # ---------------------------------------------------------------- which window holds its credential

    def test_only_the_file_of_a_credential_counts_as_one(self):
        """legacy_windows names each window that started without a session credential, so that the helper closes the
        standing session and the owner chat among them once it has the agent's key, and the hub places no agent with
        one. Until 16 November 2026 any file of ~/.fleet/sessions in a command counted as a credential, and a standing
        session without one reads its first prompt from such a file since e749f6071: its window counted as one that has
        a credential, and stayed without one. Real commands of each kind, with and without a credential."""
        brief, keys = "Where the fleet stands: nothing new.", {"EXAMPLE_API_KEY": "example-value"}
        listing = {
            "manager": fleet.session_command(AGENT, MANAGER, brief, session=SESSION),
            "manager-keyed": fleet.session_command(AGENT, MANAGER, brief, session=SESSION, token=TOKEN),
            "manager-stable": fleet.session_command(AGENT, MANAGER, brief, session=SESSION, rules=[]),
            "codex-manager": fleet.session_command(AGENT, CODEX_MANAGER, brief, session=SESSION, env=keys),
            "codex-manager-keyed": fleet.session_command(AGENT, CODEX_MANAGER, brief, session=SESSION, token=TOKEN,
                                                         env=keys),
            "owner-chat": fleet.chat_command(AGENT, CLAUDE, "g1", marker=SESSION),
            "owner-chat-keyed": fleet.chat_command(AGENT, CLAUDE, "g1", token=TOKEN, marker=SESSION),
            "codex-chat": fleet.chat_command(AGENT, CODEX, "g1", marker=SESSION, env=keys),
            "codex-chat-keyed": fleet.chat_command(AGENT, CODEX, "g1", token=TOKEN, marker=SESSION, env=keys),
            "T-1": fleet.session_command(AGENT, CLAUDE, "Do T-1.", task="T-1", generation="g1", session=SESSION,
                                         token=TOKEN, env=self.env()),
            "T-2": fleet.session_command(AGENT, CODEX, "Do T-2.", task="T-2", generation="g1", session=SESSION,
                                         token=TOKEN, env=self.env()),
            "T-3": fleet.session_command(AGENT, RUNNER, "Do T-3.", task="T-3", generation="g1", session=SESSION,
                                         token=TOKEN, env=self.env()),
            "T-4": fleet.session_command(AGENT, dict(CLAUDE, can=["web"]), "Do T-4.", task="T-4", generation="g1",
                                         session=SESSION, token=TOKEN, env=self.env(), opening="read", rules=[],
                                         closed={"version": "2.1.312"}),
            "T-5": fleet.session_command(AGENT, CLAUDE, "Do T-5.", task="T-5", generation="g1", session=SESSION,
                                         env=self.env()),
        }
        for name in ("manager", "manager-stable", "codex-manager", "codex-chat", "T-5"):
            self.assertIn(str(self.sessions), listing[name], name)    # a file of that folder, and no credential
        # as tmux 3.6a shows each start command in #{pane_start_command}: in double quotes, with " and \ escaped and
        # $ as it is (read on this Mac, 16 November 2026); and one as the command itself
        shown = {name: '"' + re.sub(r'(["\\])', r'\\\1', fleet.in_checkout(command)) + '"'
                 for name, command in listing.items()}
        shown["T-1"] = fleet.in_checkout(listing["T-1"])
        answer = subprocess.CompletedProcess([], 0, "".join(f"{n}\t{c}\n" for n, c in shown.items()), "")
        helper = fleet.Helper(AGENT, CLAUDE)
        with patch.object(fleet, "tmux", return_value=answer):
            self.assertEqual(helper.legacy_windows(), ["T-5", "codex-chat", "codex-manager", "manager",
                                                       "manager-stable", "owner-chat"])
        # a configuration file that is gone, or that names no credential, is none
        config = shlex.split(listing["manager-keyed"])
        config = Path(config[config.index("--mcp-config") + 1])
        self.assertTrue(fleet.holds_credential(listing["manager-keyed"]))
        config.unlink()
        self.assertFalse(fleet.holds_credential(listing["manager-keyed"]))
        # A runtime that the runtime table adds takes its credential from its env file, as a runner does, and as each
        # such window counted before; Claude and Codex count only as above.
        env_file = self.sessions / f"{AGENT}.T-9.0123456789abcdef.env"
        fourth = f"cd {self.kit} && . {env_file} && rm -f {env_file} && exec env FLEET_TASK=T-9 fourth --wide-open"
        self.assertTrue(fleet.holds_credential(fourth))
        self.assertFalse(fleet.holds_credential(fourth.replace("fourth --wide-open", "claude --tools ''")))
        codex = "codex -c 'mcp_servers.fleet.url=\"http://hub.test:8765/mcp/dev-lead\"' --no-daemon"
        self.assertFalse(fleet.holds_credential(fourth.replace("fourth --wide-open", codex)))
        self.assertTrue(fleet.holds_credential(fourth.replace("fourth --wide-open", codex.replace(
            " --no-daemon", " " + fleet.CODEX_BEARER.strip() + " --no-daemon"))))
        self.assertFalse(fleet.holds_credential(fourth.replace(str(self.sessions), str(self.root))))   # not its folder


if __name__ == "__main__":
    unittest.main()
