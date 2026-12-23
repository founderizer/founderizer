"""Each agent's session runs as its own OS user (PRODUCT.md 4.1 and "What the move to per-agent users decided").

Three things are proved here, and none of them makes a user on this machine: every command of the root helper goes
to a stub that records it, so the helper's own refusals and its lines are measured; the sudoers file is measured as
text; and the names that three programs share (`fleet-<agent>`, the helper's path, the group) are pinned to the one
place they come from, because a second copy of a name is how two programs come to disagree.

The per-user readings of `fleet.py verify` are in test_verify.AgentUsers, and the agent-add path is in
test_servers.ServerService. A real Ubuntu with systemd is the only place the users themselves are made; the lane's
note says what that run proved.
"""
import ast
import contextlib
import fcntl
import inspect
import io
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import hub
import hubsetup
import ports
import vault
import server
import verify
from leftovers import ROOT

KIT = Path(ROOT)
REPO = "git://100.80.1.2/fleet-pilot.git"       # the configuration ref as the hub serves it to a machine
# Everything the helper runs: a stub for each, so the script can be run here without making anything.
TOOLS = ("id", "useradd", "passwd", "groupadd", "usermod", "chown", "chmod", "gpasswd", "loginctl")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite([*(Helper(n) for n in Helper.__dict__ if n.startswith("test_")),
                               *(Sudoers(n) for n in Sudoers.__dict__ if n.startswith("test_")),
                               *(InPlace(n) for n in InPlace.__dict__ if n.startswith("test_")),
                               *(OneName(n) for n in OneName.__dict__ if n.startswith("test_"))])



def bounded(call, fifo=None, seconds=5):
    """`call()` with a time limit: an open of a FIFO that waits for a writer fails the test, and never hangs it. The
    open that waits is set free by a writer that opens the FIFO and goes."""
    out = {}

    def run():
        try:
            out["value"] = call()
        except BaseException as e:      # handed to the test below
            out["error"] = e
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        if fifo is not None:
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            thread.join(seconds)
        raise AssertionError(f"it waited more than {seconds} seconds (an open of a FIFO with no O_NONBLOCK)")
    if "error" in out:
        raise out["error"]
    return out.get("value")

class Helper(unittest.TestCase):
    """`/usr/local/sbin/fleet-agent-user <fleet-agent>`: the one root command of a machine, which the server service
    may run because it has no root of its own."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-agent-helper-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.tmp)])
        self.script = self.tmp / "fleet-agent-user"
        self.script.write_text(hubsetup.helper_script())
        self.script.chmod(0o755)
        self.log, self.there, self.members = self.tmp / "ran", self.tmp / "users", self.tmp / "members"
        self.stubs = self.tmp / "bin"
        self.stubs.mkdir()
        for tool in TOOLS:
            body = ""
            if tool == "id":        # `id -u` alone answers 0, so the script's own root check passes here
                body = (f'if [ "$#" = 1 ] && [ "$1" = -u ]; then echo 0; exit 0; fi\n'
                        f'if [ "$1" = -u ]; then grep -qx "$2" {self.there} 2>/dev/null || exit 1; echo 4001; fi\n'
                        f'if [ "$1" = -nG ]; then printf "%s" "$2"; grep -qx "$2" {self.members} 2>/dev/null && '
                        f'printf " {hubsetup.AGENT_GROUP}"; echo; fi\n')
            if tool == "useradd":   # the user exists from here on, as it does on a real machine
                body = f'for a in "$@"; do u=$a; done; printf "%s\\n" "$u" >> {self.there}\n'
            if tool == "usermod":   # and is in the agents' group once usermod put it there
                body = f'for a in "$@"; do u=$a; done; printf "%s\\n" "$u" >> {self.members}\n'
            one = self.stubs / tool
            one.write_text(f'#!/bin/sh\nprintf "%s\\n" "{tool} $*" >> {self.log}\n{body}exit 0\n')
            one.chmod(0o755)

    def not_root(self):
        """A stub `id` that answers a uid which is not 0, so the script's own root check is measured here whether
        or not the test itself runs as root."""
        folder = self.tmp / "notroot"
        folder.mkdir(exist_ok=True)
        (folder / "id").write_text('#!/bin/sh\nif [ "$#" = 1 ] && [ "$1" = -u ]; then echo 1000; exit 0; fi\nexit 1\n')
        (folder / "id").chmod(0o755)
        return folder

    def run_helper(self, *args, root=True):
        tools = [str(self.stubs)] if root else [str(self.not_root()), str(self.stubs)]
        done = subprocess.run(["sh", str(self.script), *args], capture_output=True, text=True,
                              env=dict(os.environ, PATH=os.pathsep.join(tools + [os.environ["PATH"]])))
        return done.returncode, done.stdout + done.stderr

    def lines(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def changes(self):
        """What it ran that changes this machine: a reading of the password database changes nothing."""
        return [line for line in self.lines() if not line.startswith("id ")]

    def test_the_script_is_valid_shell(self):
        subprocess.run(["sh", "-n", str(self.script)], check=True, capture_output=True)

    def test_it_makes_the_user_of_one_agent(self):
        code, said = self.run_helper("fleet-writer")
        self.assertEqual(code, 0, said)
        self.assertIn("fleet-writer is the OS user of that agent", said)
        ran = "\n".join(self.lines())
        for wanted in ("useradd --create-home --shell /bin/bash --user-group fleet-writer",
                       "passwd -l fleet-writer", "groupadd -f " + hubsetup.AGENT_GROUP,
                       "usermod -aG %s fleet-writer" % hubsetup.AGENT_GROUP,
                       "chown fleet-writer:fleet-writer /home/fleet-writer", "chmod 700 /home/fleet-writer",
                       "loginctl enable-linger fleet-writer"):
            self.assertIn(wanted, ran)
        for group in ("sudo", "admin", "wheel"):
            self.assertIn(f"gpasswd -d fleet-writer {group}", ran)

    def test_the_sub_id_repair_hears_whether_useradd_made_the_user_in_this_run(self):
        """R06: useradd gives a user that it makes its own pick of sub-ids, the lowest free gap, which can be a range
        that root's record holds for another agent this boot, so the repair checks the lines of a user that this run
        made as a new range (vault.subid_repaired) and keeps those of an agent user that was there before. Believable
        bugs: the script never says that it made the user, and two agents share host UIDs; or it says so on each
        run, and an agent with running processes moves."""
        repair, subuid = self.tmp / "repair", self.tmp / "subuid"
        repair.write_text(f'#!/bin/sh\nprintf "%s\\n" "repair $*" >> {self.log}\n')
        repair.chmod(0o755)
        subuid.write_text("")
        python = "/usr/bin/python3 -I -c " + shlex.quote(hubsetup._SUBID_REPAIR_PY)
        text = hubsetup.helper_script()
        self.assertEqual(text.count(python), 2)         # the agent user's, and its browser user's (the next test)
        self.script.write_text(text.replace(python, str(repair)).replace("[ -w /etc/subuid ]", f"[ -w {subuid} ]"))
        for _ in range(2):
            code, said = self.run_helper("fleet-writer")
            self.assertEqual(code, 0, said)
        self.assertEqual([line for line in self.lines() if line.startswith(("useradd", "repair"))],
                         ["useradd --create-home --shell /bin/bash --user-group fleet-writer",
                          f"repair fleet-writer {hubsetup.AGENT_GROUP} made",
                          f"repair fleet-writer {hubsetup.AGENT_GROUP}"])

    def browser_branch(self, browsers):
        """The helper's `--browser=` branch, with each of its paths in self.tmp: browser-setup and the sub-id repair
        write what they get to the log, git gives "blob" for each file of the release, and the floor is all zeros."""
        repair, setup, subuid, rows, floor = (self.tmp / name for name in ("repair", "setup", "subuid", "rows", "floor"))
        repair.write_text(f'#!/bin/sh\nprintf "%s\\n" "repair $*" >> {self.log}\n')
        cases = "".join(f'  {agent}) printf "%s\\n" {browser} >> {self.there};;\n' for agent, browser in browsers.items())
        setup.write_text(f'#!/bin/sh\nprintf "%s\\n" "setup $*" >> {self.log}\ncase "$1" in\n{cases}esac\n')  # useradd
        for name in ("git", "flock", "install", "systemctl"):
            (self.stubs / name).write_text('#!/bin/sh\n[ "$1" != -d ] || mkdir -p "$4"\n'
                                           '[ "$1" != -o ] || cp "$7" "$8"\n[ "$1" != -C ] || echo blob\n')
        for one in (repair, setup, *(self.stubs / name for name in ("git", "flock", "install", "systemctl"))):
            one.chmod(0o755)
        (self.stubs / "flock").write_text(f'#!/bin/sh\nprintf "%s\\n" "flock $*" >> {self.log}\n')    # its words
        # root's install lock: in ports.BROWSER_LOCKS, the folder made 0700 before the lock's file is opened in it
        shell = hubsetup.helper_script()
        self.assertEqual(len(re.findall(re.escape(ports.BROWSER_LOCKS) + r"/install\.lock", shell)), 4)
        self.assertEqual(len(re.findall(r"chmod 0700 /run/fleet-browser-guard\n *exec 8>>/run/fleet-browser-guard/"
                                        r"install\.lock\n", shell)), 2)
        subuid.write_text("")
        rows.write_text("".join(f"{agent} 93{n:02d} 59{n + 10}\n" for n, agent in enumerate(browsers)))
        floor.write_text("0" * 40 + "\n")
        text = hubsetup.helper_script()
        for old, new in (("PATH=/usr/sbin:", f"PATH={self.stubs}:/usr/sbin:"),     # the branch's own PATH
                         ("/usr/bin/python3 -I -c " + shlex.quote(hubsetup._SUBID_REPAIR_PY), repair),
                         ("/usr/bin/python3 -I /usr/local/lib/fleet-vault/browser-ports.py browser-setup", setup),
                         ("[ -w /etc/subuid ]", f"[ -w {subuid} ]"), ("/etc/fleet-browser/ports", rows),
                         ("/usr/local/lib/fleet-vault/release-floor", floor),
                         ("/run/fleet-browser-guard", self.tmp / "locks"),
                         ("/usr/local/lib/fleet-browser-releases", self.tmp / "releases"),
                         ("/usr/local/lib/fleet-browser", self.tmp / "lib"),
                         ("/usr/local/lib/fleet-vault/browser-ports.py", self.tmp / "admin.py")):
            self.assertIn(old, text)
            text = text.replace(old, str(new))
        self.script.write_text(text)

    def test_the_browser_user_that_browser_setup_made_gets_the_sub_id_repair_of_an_agent_user(self):
        """R05 with R06: browser-setup's useradd makes the agent's browser user (ports.browser_account:
        `fleet-browser-<agent>`, `fbr-<agent>` past 32 bytes) with useradd's own pick of sub-ids, the lowest free gap,
        which can be a range that root's record holds for another agent this boot. So after browser-setup the helper
        runs the repair of an agent user for it, with `made` in the run that made it. Believable bugs: no repair, and
        the browser user shares host UIDs with a moved agent's user namespace; a repair of the agent's user or of the
        short name of a long agent's browser user; or `made` on each run, which checks a kept range again."""
        long = "fleet-" + "a" * 26                      # the longest agent user that the helper takes
        browsers = {agent: ports.browser_account(agent) for agent in ("fleet-writer", long)}
        self.assertEqual(browsers[long], "fbr-" + "a" * 26)
        self.browser_branch(browsers)
        for agent in ("fleet-writer", "fleet-writer", long):
            code, said = self.run_helper("--browser=" + agent)
            self.assertEqual(code, 0, said)
        self.assertEqual([line for line in self.lines() if line.startswith(("setup", "repair", "useradd"))],
                         ["setup fleet-writer", "repair fleet-browser-writer fleet-browsers made",
                          "setup fleet-writer", "repair fleet-browser-writer fleet-browsers",
                          f"setup {long}", f"repair fbr-{'a' * 26} fleet-browsers made"])
        # the install lock is root's alone (Door's lock fix of 3 December 2026: the old 0644 file let any user hold
        # every install for ever), and a wait for it ends with words before anything changes
        locks = self.tmp / "locks"                     # chmod is a stub here: the script's own calls are measured
        self.assertTrue({f"chmod 0700 {locks}", f"chmod 0600 {locks / 'install.lock'}", "flock -w 90 -x 8"}
                        <= set(self.lines()))
        self.assertTrue((locks / "install.lock").is_file())             # the lock that it opened is this one
        (self.stubs / "flock").write_text(f'#!/bin/sh\nprintf "%s\\n" "flock $*" >> {self.log}\nexit 1\n')
        admin = self.tmp / "admin.py"                   # the vault's removal of a browser user, under the lock
        admin.write_text(f"import sys\nopen({str(self.log)!r}, 'a').write('admin ' + ' '.join(sys.argv[1:]) + '\\n')\n")
        for argument, words in (("--browser=fleet-writer", "for 90 s: nothing was changed"),
                                ("--remove-browser=fleet-writer", "for 90 s: nothing was changed"),
                                ("--remove=fleet-writer", "for 90 s: fleet-writer is not removed")):
            before = self.lines()
            code, said = self.run_helper(argument)
            added = self.lines()[len(before):]          # only the lock's own folder and file modes, before the wait
            self.assertEqual((code, [line for line in added if not line.startswith(("id ", "chmod ", "flock "))]),
                             (75, []), said)
            self.assertIn(words, said)
            self.assertIn("flock -w 90 -x 8", added)
        (self.stubs / "flock").write_text(f'#!/bin/sh\nprintf "%s\\n" "flock $*" >> {self.log}\n')
        before = self.lines()
        code, said = self.run_helper("--remove=fleet-writer")
        added = self.lines()[len(before):]
        self.assertEqual(code, 0, said)
        self.assertLess(added.index("flock -w 90 -x 8"), added.index("admin browser-remove fleet-writer"))

    def test_the_browser_copy_of_a_release_before_runner_io_installs_and_a_folder_of_another_list_is_made_again(self):
        """A release before R18 (1 December 2026) has no runner_io.py, and its fleet.py imports none; a release before
        the move of the MCP address rules (4 December 2026) has no remote_mcp.py, and its lifecycle.py imports none:
        its copy is made without them, and the install goes on. A folder of another list (`.files`), as an earlier
        helper made it before a root step replaced that helper, is made again, never kept because it is there; a folder
        of this list stays, and no folder of a run is left. Believable bugs: runner_io.py or remote_mcp.py asked of
        every release, so the install of such a floor stops (the helper runs with `set -eu`), or not copied where the
        release has it, or the one file's presence read for the other (a release of 1 to 4 December 2026 has
        runner_io.py and no remote_mcp.py); a folder kept because it is there, or because it has a list, so the
        browser's units of that floor stop at import until the floor moves again; a folder made again at each install,
        whose copy is gone for a moment each time."""
        self.browser_branch({"fleet-writer": "fleet-browser-writer"})
        git, releases = self.stubs / "git", self.tmp / "releases"
        folder = releases / ("0" * 40)
        git.write_text('#!/bin/sh\ncase "$*" in *ls-tree*) exit 0;; *:runner_io.py|*:remote_mcp.py) exit 1;; esac\n'
                       'echo blob\n')                                                    # the release has neither
        code, said = self.run_helper("--browser=fleet-writer")
        self.assertEqual(code, 0, said)
        self.assertEqual((folder / "fleet.py").read_text(), "blob\n")
        self.assertFalse((folder / "runner_io.py").exists())
        self.assertFalse((folder / "remote_mcp.py").exists())
        listed = (folder / ".files").read_text()
        (folder / ".files").write_text(listed.replace(" runner_io.py", ""))     # an earlier helper's list
        git.write_text('#!/bin/sh\ncase "$*" in *ls-tree*runner_io.py*) echo runner_io.py;; *ls-tree*) exit 0;;\n'
                       '*:remote_mcp.py) exit 1;; esac\necho blob\n')        # a release of 1 to 4 December 2026
        code, said = self.run_helper("--browser=fleet-writer")
        self.assertEqual(code, 0, said)
        self.assertEqual((folder / "runner_io.py").read_text(), "blob\n")
        self.assertFalse((folder / "remote_mcp.py").exists())
        (folder / ".files").write_text(listed.replace(" remote_mcp.py", ""))    # the list of a helper of that time
        git.write_text('#!/bin/sh\necho blob\n')                                # the floor's release has both
        code, said = self.run_helper("--browser=fleet-writer")
        self.assertEqual(code, 0, said)
        self.assertEqual((folder / "runner_io.py").read_text(), "blob\n")
        self.assertEqual((folder / "remote_mcp.py").read_text(), "blob\n")
        (folder / "kept").write_text("")
        code, said = self.run_helper("--browser=fleet-writer")
        self.assertEqual(code, 0, said)
        self.assertTrue((folder / "kept").exists())
        self.assertEqual(os.listdir(releases), ["0" * 40])
        self.assertEqual(os.readlink(self.tmp / "lib"), str(folder))

    def test_the_browser_copy_holds_every_module_that_its_fleet_py_imports_at_start(self):
        """The browser install copies a fixed list of the release's files (`files=`, browser_runtime_script), and the
        agent's browser units and browser-control run fleet.py from that copy. A module that fleet.py, or a file that
        it imports, imports at its start and that the list leaves out stops each of them at import: no browser and no
        screen for any agent of that server. Believable bug: a new import at the top of one of them and no word in
        the list (R18's runner_io, until 3 December 2026). One module is left out on purpose: gh_command, whose import
        in fleet.py is guarded, because the browser runs no gh and a change of the root helper needs a root step on
        each server. That the copy loads without it is test_remote_mcp.OldBrowserCopy's."""
        left_out = {"gh_command.py"}
        listed = re.search(r'\nfiles="([a-z_. ]+)"\n', hubsetup.browser_runtime_script()).group(1).split()
        local = {path.stem for path in Path(ROOT).glob("*.py")}
        needed, todo = set(), ["fleet"]
        while todo:
            name = todo.pop()
            if name in needed:
                continue
            needed.add(name)
            nodes = list(ast.parse((Path(ROOT) / f"{name}.py").read_text()).body)
            while nodes:                                # the module's own statements, not its functions' bodies
                node = nodes.pop()
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    continue
                if isinstance(node, ast.Import):
                    todo += [alias.name.split(".")[0] for alias in node.names if alias.name.split(".")[0] in local]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module.split(".")[0] in local:
                    todo.append(node.module.split(".")[0])
                nodes += ast.iter_child_nodes(node)
        self.assertEqual({f"{name}.py" for name in needed} - set(listed), left_out)

    def test_it_needs_root_and_does_nothing_without_it(self):
        code, said = self.run_helper("fleet-writer", root=False)
        self.assertEqual((code, self.changes()), (1, []))
        self.assertIn("needs root", said)

    def test_it_takes_one_argument_and_nothing_else(self):
        for args in ((), ("fleet-writer", "fleet-reader")):
            code, said = self.run_helper(*args)
            self.assertEqual((code, self.changes()), (2, []), args)
            self.assertIn("one argument", said)

    def test_it_refuses_anything_that_is_not_an_agent_user_of_a_fleet(self):
        """The argument is the only input, so it is read before any line that changes this machine."""
        for bad in ("root", "fleet", "fleet-", "fleet-Writer", "fleet-w", "fleet-writer;id", "fleet-writer ",
                    "../root", "writer", "fleet-" + "w" * 27, "FLEET-writer", "fleet-9writer", "fleet-writer/x"):
            code, said = self.run_helper(bad)
            self.assertEqual((code, self.changes()), (2, []), bad)
            self.assertIn("is no agent user of a fleet", said)

    def test_it_takes_every_agent_name_this_fleet_can_give_a_user(self):
        """The helper's own pattern and hubsetup.agent_user must agree, or an agent the hub allows gets no user."""
        for name in ("ab", "writer", "a-b-c", "x9", "w" * 25):
            user = hubsetup.agent_user(name)
            self.assertTrue(hub.AGENT_NAME.fullmatch(name), name)
            self.assertEqual(self.run_helper(user)[0], 0, user)
            self.log.unlink()

    def test_the_longest_name_the_helper_takes_is_the_longest_user_a_system_makes(self):
        longest = "w" * (hubsetup.USER_LIMIT - len("fleet-"))
        self.assertEqual(len(hubsetup.agent_user(longest)), hubsetup.USER_LIMIT)
        # the hub allows 31 characters, so the installer refuses the name instead of making a user that is cut off
        with self.assertRaises(hubsetup.Stop):
            hubsetup.agent_user("w" * (hubsetup.USER_LIMIT - len("fleet-") + 1))

    def test_it_leaves_alone_a_user_of_this_machine_that_is_no_agents(self):
        """DevOps plan 0.3: the service user may ask root for an agent's user, and for nothing more. A user of this
        machine outside the agents' group, a system user or a person, is never put in that group, so the service
        user cannot become it with its sudoers line."""
        self.there.write_text("fleet-somebody\n")              # there already, and in no agents' group
        code, said = self.run_helper("fleet-somebody")
        self.assertEqual(code, 3, said)
        self.assertIn("no agent's, so it stays as it is", said)
        self.assertEqual(self.changes(), [])

    def test_it_never_makes_the_vaults_own_users(self):
        for user in hubsetup.RESERVED_USERS:
            with self.subTest(user=user):
                code, said = self.run_helper(user)
                # a name outside the agents' own form (the central vault's founderizer-vault) stops one line earlier
                self.assertIn(code, (2, 3), said)
                self.assertTrue("never an agent's" in said or "is no agent user of a fleet" in said, said)
                self.assertEqual(self.changes(), [])

    def test_a_second_run_changes_nothing_that_is_already_right(self):
        """Every line of it reads first, so the server service can call it for an agent it installs again."""
        self.assertEqual(self.run_helper("fleet-writer")[0], 0)
        self.log.unlink()
        self.assertEqual(self.run_helper("fleet-writer")[0], 0)
        self.assertNotIn("useradd", "\n".join(self.changes()), "it made the user a second time")
        self.assertIn("id -u fleet-writer", "\n".join(self.lines()))
        self.assertEqual(self.there.read_text().split(), ["fleet-writer"])


class Sudoers(unittest.TestCase):
    """`/etc/sudoers.d/fleet-agents`: what the machine's service user may do with root, and nothing more."""

    def text(self, user="fleet"):
        return hubsetup.sudoers_text(user)

    def rules(self, user="fleet"):
        return [line for line in self.text(user).splitlines() if line and not line.startswith("#")]

    def test_it_gives_the_service_account_only_its_root_helpers_and_runas_groups(self):
        self.assertEqual(self.rules(), [f"fleet ALL=(root) NOPASSWD: {hubsetup.HELPER}",
                                        f'fleet ALL=(root) NOPASSWD: {hubsetup.VAULT_UPDATE} ""',
                                        f"fleet ALL=(%{hubsetup.AGENT_GROUP}) NOPASSWD: ALL",
                                        "fleet ALL=(%fleet-browsers) NOSETENV: NOPASSWD: /usr/bin/python3 -I "
                                        "/usr/local/lib/fleet-vault/browser-ports.py browser-proof, /usr/bin/python3 -I "
                                        "/usr/local/lib/fleet-vault/browser-ports.py browser-proof screen"])

    def test_the_vault_right_is_written_for_no_arguments_at_all(self):
        """sudoers(5): a command written with no argument list may be run with any arguments the caller chooses,
        and `""` is how it says "with no arguments". The program refuses an argument itself too; this is the layer
        that holds whatever the program on the machine turns out to be."""
        line = [one for one in self.rules() if hubsetup.VAULT_UPDATE in one]
        self.assertEqual(line, [f'fleet ALL=(root) NOPASSWD: {hubsetup.VAULT_UPDATE} ""'])
        self.assertNotIn("*", line[0])          # never a wildcard: that is an argument the caller chooses

    def test_the_root_rights_are_the_two_helpers_and_name_no_other_command(self):
        """Each root right is one mechanical act that takes nothing from the caller: one agent user name, which
        the first helper checks itself, and no argument at all for the second, which fetches what it installs. A
        root right that took a path, a value or a command would be a way for this user to run its own code as
        root, which is the one thing a root right of it must not become."""
        root = [line for line in self.rules() if "(root)" in line]
        self.assertEqual([line.split("NOPASSWD: ")[1] for line in root],
                         [hubsetup.HELPER, hubsetup.VAULT_UPDATE + ' ""'])
        for line in root:
            for never in ("ALL=(ALL)", "ALL=(ALL:ALL)", "sh", "bash", "su ", "/bin/", "*"):
                self.assertNotIn(never, line)

    def test_the_other_right_is_the_agent_users_and_never_root(self):
        """The service user becomes an agent to install it and to read it; it may not become root that way."""
        line = [line for line in self.rules() if "(root)" not in line][0]
        self.assertIn(f"(%{hubsetup.AGENT_GROUP})", line)
        self.assertNotIn("(root)", line)
        self.assertNotIn("(ALL", line)

    def test_it_names_the_service_user_it_was_written_for(self):
        self.assertEqual([r.split()[0] for r in self.rules("claude")], ["claude"] * 4)

    def test_it_says_in_the_file_what_the_three_rights_are_for(self):
        """The owner reads this file on their own server, so it carries its own reason -- including why a second
        root right is not a way out of this user, which is the decision a reader of this file meets first."""
        said = self.text()
        self.assertTrue(said.startswith("#"))
        for wanted in ("Founderizer", "hubsetup.py", hubsetup.AGENT_GROUP, "may not become root",
                       "vault broker", "takes no argument", "nothing from the caller"):
            self.assertIn(wanted, said)


class InPlace(unittest.TestCase):
    """`hubsetup.agent_helper`: it puts the helper, the group and the sudoers file in place, and nothing else."""

    def setUp(self):
        self.ran, self.files = [], {}

    def shell(self, script):
        self.ran.append(script)
        return 0, "", ""

    def read(self, path):
        if path not in self.files:
            raise OSError(2, "no such file")
        return self.files[path]

    def there(self, user="fleet"):
        self.files = {hubsetup.HELPER: hubsetup.helper_script(),
                      hubsetup.VAULT_UPDATE: hubsetup.vault_program_script(REPO),
                      hubsetup.SUDOERS: hubsetup.sudoers_text(user),
                      hubsetup.RELEASE_CHECK: (KIT / "releases.py").read_text(),
                      hubsetup.RELEASE_KEYS: (KIT / "release-key.pub").read_text(),
                      hubsetup.VAULT_LIB + "/browser-ports.py": (KIT / "ports.py").read_text(),
                      hubsetup.EARLY_KEYS: (KIT / "early-key.pub").read_text()}

    def test_it_writes_all_three_files_and_makes_the_group(self):
        self.assertEqual(hubsetup.agent_helper("fleet", repo=REPO, run=self.shell, read=self.read), "made")
        script = "\n".join(self.ran)
        self.assertIn(f"groupadd -f {hubsetup.AGENT_GROUP}", script)
        self.assertIn(f"install -o root -g root -m 755", script)
        self.assertIn(hubsetup.HELPER, script)
        self.assertIn(hubsetup.VAULT_UPDATE, script)
        self.assertIn(f"install -o root -g root -m 440", script)
        self.assertIn(hubsetup.SUDOERS, script)

    def test_the_rights_and_the_commands_they_name_are_written_together(self):
        """One run puts both root commands and the sudoers file in place, so the rights and the commands they
        name can never be read apart: a sudoers line that names a command this machine does not have, or a command
        with no line, is a machine nobody can reason about."""
        hubsetup.agent_helper("fleet", repo=REPO, run=self.shell, read=self.read)
        script = "\n".join(self.ran)
        self.assertLess(script.index(hubsetup.VAULT_UPDATE), script.index(hubsetup.SUDOERS))

    def test_visudo_reads_the_file_before_it_is_moved_in(self):
        """A file that sudo cannot parse takes sudo away from the whole machine, so it is checked first."""
        hubsetup.agent_helper("fleet", repo=REPO, run=self.shell, read=self.read)
        script = "\n".join(self.ran)
        self.assertLess(script.index("visudo -cqf"), script.index(hubsetup.SUDOERS))

    def test_the_two_files_it_writes_are_the_two_this_version_makes(self):
        """What it writes is read back by the same two functions, so a later version is put in place by a re-run."""
        written = {}

        def shell(script):
            for _mode, source, target in re.findall(r"install -o root -g root -m (\d+) (\S+) (\S+)", script):
                written[target] = Path(source).read_text()
            return 0, "", ""
        hubsetup.agent_helper("fleet", repo=REPO, run=shell, read=self.read)
        self.assertEqual(written, {hubsetup.HELPER: hubsetup.helper_script(),
                                   hubsetup.VAULT_UPDATE: hubsetup.vault_program_script(REPO),
                                   hubsetup.SUDOERS: hubsetup.sudoers_text("fleet"),
                                   # DevOps plan 0.3: root's own copies of the check and the keys of a release
                                   hubsetup.RELEASE_CHECK: (KIT / "releases.py").read_text(),
                                   hubsetup.RELEASE_KEYS: (KIT / "release-key.pub").read_text(),
                                   # PRODUCT.md 4.3 "Two tracks": and the early keys, which a fleet that takes
                                   # releases early took a release by
                                   hubsetup.VAULT_LIB + "/browser-ports.py": (KIT / "ports.py").read_text(),
                                   hubsetup.EARLY_KEYS: (KIT / "early-key.pub").read_text()})

    def test_an_install_over_a_keyed_or_local_vault_program_keeps_it(self):
        """A vault program of the keyed or the local source (`vault.py configure --source`) stays when the install runs
        again (a repair, a join line run again): its git:// form in that place would fetch nothing once the hub serves
        git:// no more, and that machine's broker would stop taking releases with nobody seeing it (the Vault area's
        read of 28 November 2026). A program of the git:// form for another address is replaced, as before."""
        for kind, source in (("keyed", {"kind": "keyed", "url": "http://100.80.1.2:8765/code/fleet-pilot.git"}),
                             ("local", {"kind": "local", "repo": "/home/fleet/fleet-pilot.git", "user": "fleet"})):
            with self.subTest(kind):
                written, program = {}, vault.program_text(source)

                def shell(script):
                    for _mode, source_file, target in re.findall(r"install -o root -g root -m (\d+) (\S+) (\S+)",
                                                                 script):
                        written[target] = Path(source_file).read_text()
                    return 0, "", ""
                self.there()
                self.files[hubsetup.VAULT_UPDATE] = program
                self.files[hubsetup.HELPER] = "an older helper\n"         # so that the install writes again
                hubsetup.agent_helper("fleet", repo=REPO, run=shell, read=self.read)
                self.assertEqual(written[hubsetup.VAULT_UPDATE], program)
        self.there()
        self.files[hubsetup.VAULT_UPDATE] = hubsetup.vault_program_script("git://100.80.9.9/other.git")
        written = {}
        hubsetup.agent_helper("fleet", repo=REPO, run=lambda script: (written.update(
            {target: Path(source).read_text() for _m, source, target in
             re.findall(r"install -o root -g root -m (\d+) (\S+) (\S+)", script)}), (0, "", ""))[1], read=self.read)
        self.assertEqual(written[hubsetup.VAULT_UPDATE], hubsetup.vault_program_script(REPO))

    def test_a_second_run_with_both_files_in_place_changes_nothing(self):
        self.there()
        self.assertEqual(hubsetup.agent_helper("fleet", repo=REPO, run=self.shell, read=self.read), "there")
        self.assertEqual(self.ran, [])

    def test_upgrade_refreshes_the_installed_service_account_without_replacing_its_vault_source_or_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            helper, rights = base / "fleet-agent-user", base / "fleet-agents"
            helper.write_text("old helper")
            rights.write_text(f"worker ALL=(root) NOPASSWD: {helper}\n")

            def put(path, data, mode):
                Path(path).write_bytes(data)
                Path(path).chmod(mode)
            with patch.object(hubsetup, "HELPER", str(helper)), patch.object(hubsetup, "SUDOERS", str(rights)), \
                    patch.object(hubsetup, "VAULT_LIB", str(base)), patch.object(ports, "BROWSER_LOCKS", str(base / "locks")), \
                    patch.object(hubsetup, "shared_job_lock"), \
                    patch.object(hubsetup.subprocess, "run") as run, patch.object(ports, "put", side_effect=put):
                hubsetup.upgrade_browser_helper()
            self.assertIn("--browser=", helper.read_text())
            self.assertIn("worker ALL=(%fleet-browsers)", rights.read_text())
            self.assertEqual((base / "browser-ports.py").read_bytes(), (KIT / "ports.py").read_bytes())
            self.assertEqual(sorted(p.name for p in base.iterdir()), ["browser-ports.py", "fleet-agent-user",
                                                                       "fleet-agents", "locks"])
            self.assertEqual(stat.S_IMODE((base / "locks" / "install.lock").stat().st_mode), 0o600)
            self.assertEqual(run.call_args_list[0].args[0], ["/usr/sbin/visudo", "-cqf", "-"])

    def test_the_upgrade_puts_the_shared_heavy_job_lock_last_and_inside_the_install_lock(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            helper, rights = base / "fleet-agent-user", base / "fleet-agents"
            helper.write_text("old helper")
            rights.write_text(f"worker ALL=(root) NOPASSWD: {helper}\n")
            seen = []
            real_lock = ports.install_lock

            @contextlib.contextmanager
            def install_lock(*a, **k):
                with real_lock(*a, **k):
                    seen.append("locked")
                    yield
                    seen.append("unlocked")

            def put(path, data, mode):
                seen.append(Path(path).name)
            with patch.object(hubsetup, "HELPER", str(helper)), patch.object(hubsetup, "SUDOERS", str(rights)), \
                    patch.object(hubsetup, "VAULT_LIB", str(base)), patch.object(ports, "BROWSER_LOCKS", str(base / "locks")), \
                    patch.object(ports, "install_lock", install_lock), \
                    patch.object(hubsetup, "shared_job_lock", side_effect=lambda *a, **k: seen.append(("shared", a, k))), \
                    patch.object(hubsetup.subprocess, "run"), patch.object(ports, "put", side_effect=put):
                hubsetup.upgrade_browser_helper()
            self.assertEqual(seen, ["locked", "browser-ports.py", "fleet-agent-user", "fleet-agents", ("shared", (), {}),
                                    "unlocked"])

    def test_a_refused_shared_lock_path_ends_the_upgrade_well_after_its_three_files(self):
        """A shared folder that others can write in (0777), or an error of the system there: the three files are put,
        the upgrade says so in one line and returns, so the door's form reloads the guard and --browser-upgrade
        reports the files that it put."""
        for name, lock in (("0777", None), ("OSError", OSError(28, "No space left on device"))):
            with self.subTest(name), tempfile.TemporaryDirectory() as folder:
                base = Path(folder)
                helper, rights, shared = base / "fleet-agent-user", base / "fleet-agents", base / "fleet-shared"
                helper.write_text("old helper")
                rights.write_text(f"worker ALL=(root) NOPASSWD: {helper}\n")
                shared.mkdir()
                shared.chmod(0o777)
                put, said = [], io.StringIO()
                with patch.object(hubsetup, "HELPER", str(helper)), patch.object(hubsetup, "SUDOERS", str(rights)), \
                        patch.object(hubsetup, "VAULT_LIB", str(base)), \
                        patch.object(ports, "BROWSER_LOCKS", str(base / "locks")), \
                        patch.object(hubsetup, "SHARED_LOCKS", str(shared)), \
                        patch.object(hubsetup.subprocess, "run"), \
                        patch.object(ports, "put", side_effect=lambda path, data, mode: put.append(Path(path).name)), \
                        patch.object(hubsetup.sys, "stderr", said), \
                        (patch.object(hubsetup, "shared_job_lock", side_effect=lock) if lock else
                         contextlib.nullcontext()):
                    self.assertIsNone(hubsetup.upgrade_browser_helper())
                self.assertEqual(put, ["browser-ports.py", "fleet-agent-user", "fleet-agents"])
                self.assertEqual(said.getvalue().count("\n"), 1)
                self.assertTrue(said.getvalue().startswith("the shared heavy-job lock was not put in place: "))
                self.assertEqual((list(shared.iterdir()), stat.S_IMODE(shared.stat().st_mode)), ([], 0o777))

    def test_the_shared_heavy_job_lock_is_a_0644_file_in_a_0755_folder_and_a_second_run_keeps_it(self):
        self.assertEqual((hubsetup.SHARED_LOCKS, hubsetup.HEAVY_JOB_LOCK), ("/var/lib/fleet-shared", "heavy-job.lock"))
        with tempfile.TemporaryDirectory() as folder:
            shared = Path(folder) / "fleet-shared"
            path = hubsetup.shared_job_lock(str(shared), owner=os.getuid())
            self.assertEqual(path, str(shared / "heavy-job.lock"))
            self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), 0o644)
            self.assertEqual(Path(path).read_bytes(), b"")
            inode = Path(path).stat().st_ino
            Path(path).chmod(0o600)
            self.assertEqual(hubsetup.shared_job_lock(str(shared), owner=os.getuid()), path)
            self.assertEqual(Path(path).stat().st_ino, inode)
            self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), 0o644)
            with open(path, "rb") as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_the_shared_lock_takes_over_no_folder_of_another_owner_or_that_others_write_in(self):
        with tempfile.TemporaryDirectory() as folder:
            shared = Path(folder) / "fleet-shared"
            shared.mkdir(0o755)
            with self.assertRaises(hubsetup.Stop):
                hubsetup.shared_job_lock(str(shared), owner=os.getuid() + 1)
            self.assertEqual(list(shared.iterdir()), [])
            shared.chmod(0o777)
            with self.assertRaises(hubsetup.Stop):
                hubsetup.shared_job_lock(str(shared), owner=os.getuid())
            self.assertEqual(list(shared.iterdir()), [])
            self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o777)

    def test_the_shared_lock_follows_no_link_and_changes_no_file_that_it_did_not_make(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            other = base / "other"
            other.write_text("someone's")
            other.chmod(0o600)
            (base / "elsewhere").mkdir(0o700)
            (base / "link-folder").symlink_to(base / "elsewhere")
            with self.assertRaises(hubsetup.Stop):
                hubsetup.shared_job_lock(str(base / "link-folder"), owner=os.getuid())
            self.assertEqual(list((base / "elsewhere").iterdir()), [])
            self.assertEqual(stat.S_IMODE((base / "elsewhere").stat().st_mode), 0o700)
            for name, plant in (("symlink", lambda p: p.symlink_to(other)), ("hardlink", lambda p: os.link(other, p)),
                                ("fifo", os.mkfifo), ("folder", lambda p: p.mkdir())):
                with self.subTest(name):
                    shared = base / name
                    shared.mkdir(0o755)
                    plant(shared / "heavy-job.lock")
                    with self.assertRaises(hubsetup.Stop):
                        bounded(lambda: hubsetup.shared_job_lock(str(shared), owner=os.getuid()),
                                fifo=str(shared / "heavy-job.lock") if name == "fifo" else None)
                    self.assertEqual(stat.S_IMODE(other.stat().st_mode), 0o600)
                    self.assertEqual(other.read_text(), "someone's")

    def test_a_link_or_a_fifo_put_there_after_the_check_is_refused_at_the_open_and_never_waited_on(self):
        """The race between the check and the open: a user puts a link or a FIFO at the file's path after root's
        check found nothing there. O_NOFOLLOW refuses the link (else root's chmod changes the file that it names),
        and O_NONBLOCK opens the FIFO at once (else root waits for a writer for ever)."""
        real_stat = os.stat

        def nothing_there_yet(path, *a, **k):
            if path == hubsetup.HEAVY_JOB_LOCK and k.get("follow_symlinks") is False:
                raise FileNotFoundError(path)
            return real_stat(path, *a, **k)
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            other = base / "other"
            other.write_text("someone's")
            other.chmod(0o600)
            for name, plant in (("symlink", lambda p: p.symlink_to(other)), ("fifo", os.mkfifo)):
                with self.subTest(name):
                    shared = base / name
                    shared.mkdir(0o755)
                    lock = shared / "heavy-job.lock"
                    plant(lock)
                    before = lock.lstat().st_mode
                    with patch.object(hubsetup.os, "stat", nothing_there_yet), self.assertRaises(hubsetup.Stop):
                        bounded(lambda: hubsetup.shared_job_lock(str(shared), owner=os.getuid()),
                                fifo=str(lock) if name == "fifo" else None)
                    self.assertEqual(stat.S_IMODE(other.stat().st_mode), 0o600)
                    self.assertEqual(lock.lstat().st_mode, before)

    def test_the_shared_lock_changes_no_file_of_another_owner_whether_it_reads_it_before_or_after_it_opens(self):
        def foreign(read):
            def wrapped(*a, **k):
                st = read(*a, **k)
                if not stat.S_ISREG(st.st_mode):
                    return st
                values = list(st)
                values[stat.ST_UID] = st.st_uid + 1
                return os.stat_result(values)
            return wrapped
        for name, there in (("stat", True), ("fstat", False)):
            with self.subTest(name), tempfile.TemporaryDirectory() as folder:
                shared = Path(folder) / "fleet-shared"
                shared.mkdir(0o755)
                lock = shared / "heavy-job.lock"
                if there:
                    lock.write_bytes(b"")
                    lock.chmod(0o600)
                with patch.object(hubsetup.os, name, foreign(getattr(os, name))):
                    with self.assertRaises(hubsetup.Stop):
                        hubsetup.shared_job_lock(str(shared), owner=os.getuid())
                self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)

    def test_a_file_from_another_version_is_written_again(self):
        self.there()
        self.files[hubsetup.SUDOERS] = "fleet ALL=(ALL) NOPASSWD: ALL\n"
        self.assertEqual(hubsetup.agent_helper("fleet", repo=REPO, run=self.shell, read=self.read), "made")
        self.assertTrue(self.ran)

    def test_check_mode_says_what_it_would_write_and_runs_nothing(self):
        self.assertEqual(hubsetup.agent_helper("fleet", repo=REPO, check=True, run=self.shell, read=self.read), "would make")
        self.assertEqual(self.ran, [])

    def test_a_step_that_fails_stops_the_install(self):
        with self.assertRaises(hubsetup.Stop) as stopped:
            hubsetup.agent_helper("fleet", repo=REPO, run=lambda script: (1, "", "visudo: parse error"), read=self.read)
        self.assertIn("visudo: parse error", str(stopped.exception))

    def test_it_leaves_no_temporary_file_of_its_own(self):
        kept = []
        hubsetup.agent_helper("fleet", repo=REPO,
                              run=lambda script: (kept.extend(re.findall(r"(/\S+fleet-agent-helper-\S+)",
                                                                        script)), (0, "", ""))[1],
                              read=self.read)
        self.assertTrue(kept)
        for path in kept:
            self.assertFalse(os.path.exists(path), path)


class OneName(unittest.TestCase):
    """The names that `hubsetup.py`, `server.py` and `verify.py` share. A second copy of one of these is how two
    programs come to disagree about which user holds an agent, so each copy is pinned to the one place it is from."""

    def test_the_agent_user_is_one_convention(self):
        self.assertEqual(hubsetup.AGENT_USER, "fleet-%s")
        self.assertEqual(server.AGENT_USER, hubsetup.AGENT_USER)
        self.assertEqual(verify.AGENT_USER, hubsetup.AGENT_USER)

    def test_the_helper_is_one_path(self):
        self.assertEqual(hubsetup.HELPER, "/usr/local/sbin/fleet-agent-user")
        self.assertEqual(server.AGENT_HELPER, hubsetup.HELPER)

    def test_the_vault_helper_and_the_program_it_installs_are_one_path_each(self):
        """The server service runs the second root command and reads the program it installs, so both names are
        taken from the installer that writes them: a second copy of either is how the service comes to ask for
        nothing while the broker is behind."""
        self.assertEqual(hubsetup.VAULT_UPDATE, "/usr/local/sbin/fleet-vault-program")
        self.assertEqual(server.VAULT_HELPER, hubsetup.VAULT_UPDATE)
        self.assertEqual(server.VAULT_PROGRAM, hubsetup.VAULT_LIB + "/vault.py")

    def test_both_installers_put_the_helper_in_place_and_make_no_user_themselves(self):
        for script in (KIT / "hub.sh", KIT / "join.sh"):
            text = script.read_text()
            self.assertIn('hubsetup.py" agent-helper', text, script.name)
            # And with the address of the configuration ref, which the vault helper fetches the broker's program
            # from: without it that helper refuses for ever, and a release that changes vault.py leaves this
            # machine's broker behind with nothing saying why.
            call = re.search(r'agent-helper --user "\$\w+" --repo "(\S+?)"', text)
            self.assertTrue(call, f"{script.name} runs agent-helper without --repo")
            self.assertRegex(call.group(1), r'^(\$REPO|git://\$address/\$repo_name\.git)$')
            self.assertIn('hubsetup.py" agent-users', text, script.name)
            self.assertNotRegex(text, r"useradd --create-home[^\n]*fleet-", script.name)
            # the one place that writes the helper and the sudoers file is hubsetup.agent_helper
            self.assertNotIn("install -o root", text, script.name)

    def test_the_hub_installer_installs_each_agent_under_its_own_user(self):
        text = (KIT / "hub.sh").read_text()
        self.assertIn("as_agent() {", text)
        self.assertIn('runuser -u "$agent_as"', text)
        self.assertIn('hubsetup.py" agent-list', text)
        for wanted in ('fleet.py" service "$agent"', 'systemctl --user enable "fleet-$agent.service"',
                       'hubsetup.py" runtime --runtime "$agent_runtime"'):
            self.assertIn(wanted, text)

    def test_finding_3_a_program_in_the_agents_home_is_never_taken_from_its_path(self):
        """Tess T-12928 finding 3: ~/.local/bin came first in the PATH of every command that this service and the
        hub's installer take as an agent's user, so a program that the agent planted there (systemctl, git, mv, tmux)
        ran in place of the machine's, outside the agent's manager, its memory limit and its hidden /proc."""
        text = (KIT / "hub.sh").read_text()
        body = re.search(r"\nas_agent\(\) \{.*?\n\}\n", text, re.S)[0]
        self.assertNotIn(".local/bin", body)
        service = object.__new__(server.Service)
        service.users = lambda user: (5001, "/home/fleet-ada") if user == "fleet-ada" else None
        argv = service.as_agent("fleet-ada", ["systemctl", "--user", "stop", "fleet-x.service"])
        self.assertIn(f"PATH={server.AGENT_PATH}", argv)
        self.assertFalse([a for a in argv if ".local/bin" in a or a.startswith("PATH=/home")], argv)
        self.assertNotIn("/usr/bin/systemd-run", argv, "a program of the machine's runs as it did")
        self.assertFalse([d for d in server.AGENT_PATH.split(os.pathsep) if d.startswith("/home/")], server.AGENT_PATH)

    def test_t13046_1_the_manager_runs_the_agents_code_from_the_agents_home(self):
        """Tess T-13046 finding 1: --same-dir gave the agent's manager this service's own folder (its kit, under a
        home of mode 700 that the agent may not enter), so the runtime's version, the sign-in status, the channel
        step and Codex's sign-in could not start on a joined server."""
        service = object.__new__(server.Service)
        service.users = lambda user: (5001, "/home/fleet-ada") if user == "fleet-ada" else None
        exe = "/home/fleet-ada/.local/bin/claude"
        for argv in (service.as_agent("fleet-ada", [exe, "--version"]),
                     service.as_agent("fleet-ada", ["/usr/bin/python3", "-c", "x", exe], manager=True),
                     service.as_agent("fleet-ada", ["/usr/bin/codex", "login", "--device-auth"], manager=True)):
            run = argv[argv.index("/usr/bin/systemd-run"):]
            run = run[:run.index("--")]
            self.assertIn("--working-directory=/home/fleet-ada", run, argv)
            self.assertNotIn("--same-dir", run, argv)
        # in_folder enters its folder first and then keeps it: that folder, never this service's
        argv, _cwd = service.in_folder("fleet-ada", "/home/fleet-ada/fleet-ada", [exe, "acp"])
        run = argv[argv.index("/usr/bin/systemd-run"):]
        self.assertIn("--same-dir", run[:run.index("--")])
        self.assertFalse([a for a in argv if a.startswith("--working-directory")], argv)

    def test_finding_3_the_agents_own_program_runs_inside_its_manager(self):
        """Bug: this service runs the agent's runtime, which sits in the agent's home and which the agent can write,
        as a child of sudo in system.slice, with the host's whole /proc and no limit of the agent's."""
        service = object.__new__(server.Service)
        service.users = lambda user: (5001, "/home/fleet-ada") if user == "fleet-ada" else None
        exe = "/home/fleet-ada/.local/bin/claude"
        argv = service.as_agent("fleet-ada", [exe, "--version"])
        self.assertEqual(argv[argv.index("/usr/bin/systemd-run"):], server.in_manager("/home/fleet-ada") + [exe, "--version"])
        self.assertIn("--user", server.IN_MANAGER)
        self.assertIn("--wait", server.IN_MANAGER)
        self.assertIn("--same-dir", server.IN_MANAGER)
        argv = service.as_agent("fleet-ada", ["/usr/bin/python3", "-c", "x", exe], manager=True)
        self.assertEqual(argv[argv.index("/usr/bin/systemd-run"):],
                         server.in_manager("/home/fleet-ada") + ["/usr/bin/python3", "-c", "x", exe])
        argv, cwd = service.in_folder("fleet-ada", "/home/fleet-ada/fleet-ada", [exe, "acp"])
        self.assertIsNone(cwd)
        self.assertEqual(argv[-len(server.IN_MANAGER) - 2:], server.IN_MANAGER + [exe, "acp"])
        self.assertLess(argv.index('cd "$1" && shift && exec "$@"'), argv.index("/usr/bin/systemd-run"),
                        "the folder first, then the manager's run, which keeps it (--same-dir)")
        self.assertEqual(service.as_agent(None, [exe]), [exe], "this service's own user, as before")
        # a program of the machine's that runs the agent's program, or code of the agent's checkout
        for method, call in (("program_answers", "PINNED_ANSWERS, runtime, exe], manager=True)"),
                             ("runtime_step", "CLAUDE_CHANNEL, exe], manager=True)")):
            self.assertIn(call, inspect.getsource(getattr(server.Service, method)), method)
        argv, _cwd = service.in_folder("fleet-ada", "/home/fleet-ada/fleet-ada", ["/usr/bin/python3", "fleet.py", "key"])
        self.assertIn("/usr/bin/systemd-run", argv, "the checkout's code is the agent's to write")
        argv, _cwd = service.in_folder("fleet-ada", "/srv/elsewhere", ["/usr/bin/python3", "x.py"])
        self.assertNotIn("/usr/bin/systemd-run", argv)

    def test_a_mac_runs_its_one_agent_as_its_desktop_account(self):
        """A Mac agent's service is a LaunchAgent of a desktop session, so a second user would have to be logged in
        at the screen (PRODUCT.md P2), and since 10 November 2026 a Mac runs one agent (test_os_users). The join
        script says so, and server.py makes no user there."""
        text = (KIT / "join.sh").read_text()
        self.assertIn("No OS user for each agent on a Mac", text)
        self.assertIn("A Mac runs one agent, as this desktop", text)
        service = server.Service.__dict__
        self.assertIn("whose one agent runs as the desktop account", service["agent_user"].__doc__)
        self.assertIsNone(server.Service.agent_user(_Mac(), "writer"))


class _Mac:
    """Enough of a Service to ask it which user holds an agent on a Mac."""
    platform = "darwin"

    @staticmethod
    def users(_user):
        return 4001, "/Users/dana"


if __name__ == "__main__":
    unittest.main()
