"""The join script (join.sh): the steps it takes on a Linux server and on a Mac, one OS user for each agent of that
machine, and `verify` as its last step.

Nothing here reaches a machine and nothing here joins a fleet. A step is measured in one of two ways: the function's
own text is run with stubs of its own (`run_step`), so the branch is really taken, or the script is read. The hub's
own serving of this script is in test_servers.py, and the per-agent user step itself is in test_hub_install.py,
because `hubsetup.py agent-users` is the one place that makes the user.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import lifecycle
from test_hub_install import run_shell, shell_function
from leftovers import ROOT

KIT = Path(ROOT)
SCRIPT = KIT / "join.sh"
TEXT = SCRIPT.read_text()
# The calls of the Linux join, in its order, as `Shape` runs it with a stand-in for each step and for the system.
LINUX = ["reach", "checkout", "join", "hub_time", "root_kit", "firewall", "harden", "updates", "current",
         "agent_helper", "agent_users", "vault_broker", "vault_source", "key_swap", "egress", "verify_step"]
# The steps that run as root: each one runs root's own clone (root_kit), never the service's checkout.
ROOT_STEPS = ("firewall", "harden", "agent_helper", "agent_users", "vault_broker", "vault_source", "key_swap", "egress")


# The lines of join.sh that make REPO_GIT and REPO_HTTP from HUB and REPO, as the script runs them.
ADDRESSES = TEXT[TEXT.index("hub_host=${HUB#*://}"):TEXT.index('REPO_HTTP="$HUB/code/${REPO##*/}"')
                 + len('REPO_HTTP="$HUB/code/${REPO##*/}"')]


def run_step(name, call, stubs):
    """One function of join.sh with stubs of its own: (exit code, output)."""
    return run_shell(shell_function(SCRIPT, name) + "\n" + call + "\n", extra=stubs)


class Shape(unittest.TestCase):
    def test_the_script_is_valid_shell(self):
        subprocess.run(["sh", "-n", str(SCRIPT)], check=True, capture_output=True)

    def test_the_linux_path_takes_its_steps_in_order(self):
        """The Linux join, run with a stand-in for each step and for the system: the firewall and the hardening come
        before the security updates (until 20 November 2026 they came after them, and a new server's SSH answered the
        whole internet while its first updates waited for apt's lock), the updates before the agents' steps (they end
        that first run of apt, whose lock the vault's own install would wait for), the outgoing gate after the vault
        broker, whose installed program switches it on, and the checks last. A line that the app runs carries
        FLEET_VERIFY=caller (InstallPlan.verifyLater, hub.sh's word) and leaves the checks to the app, which runs them
        right after it: the self-test ran twice in each Add server (point 7 of the review of that day). Each step that
        runs as root gets root's own clone, which comes after the join (root_kit); the service's checkout goes only to
        the steps of the service's user."""
        tmp = Path(tempfile.mkdtemp(prefix="fleet-join-order-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        (tmp / "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        ran, tools = tmp / "ran", tmp / "bin"
        tools.mkdir()
        (tools / "dpkg-query").write_text('#!/bin/sh\necho "install ok installed"\n')    # no function has its name
        (tools / "dpkg-query").chmod(0o755)
        stubs = (f'RAN="{ran}"\nPATH="{tools}:$PATH"\nREPO=x\nHUB=x\ncode=ABCD\nREBOOT_TIME=\nPACKAGES=git\n'
                 + "".join(f'{step}() {{ echo {step} "$@" >> "$RAN"; }}\n' for step in LINUX
                           if step not in ("join", "root_kit"))
                 + 'root_kit() { echo root_kit >> "$RAN"; ROOT_KIT=/tmp/root-kit/fleet-server; }\n'
                 + 'as_worker() { case "$*" in *"server.py join"*) echo join >> "$RAN" ;; esac; cat > /dev/null; }\n'
                 'id() { echo 0; }\nsystemctl() { :; }\nuseradd() { :; }\npasswd() { :; }\nchmod() { :; }\n'
                 'gpasswd() { :; }\nloginctl() { :; }\nsleep() { :; }\nsshd() { echo "port 22"; }\n'
                 'sshd_folder() { :; }\n')
        body = shell_function(SCRIPT, "linux").replace("/etc/os-release", str(tmp / "os-release"))
        given = dict({step: "/home/fleet/fleet-server as_worker" for step in ("checkout", "current", "verify_step")},
                     **{step: "/tmp/root-kit/fleet-server" for step in ROOT_STEPS})
        for word, steps in (("", LINUX), ("caller", LINUX[:-1]), ("later", LINUX)):
            ran.unlink(missing_ok=True)
            code, out = run_shell(body + f"FLEET_VERIFY={word}\nlinux\n", extra=stubs)
            self.assertEqual(code, 0, out)
            self.assertEqual(ran.read_text().splitlines(), [" ".join(filter(None, (step, given.get(step))))
                                                            for step in steps], word or "a line run by hand")
            self.assertEqual("the app goes on from here, and it runs the checks itself" in out, word == "caller", out)

    def test_roots_own_clone_is_made_by_root_in_a_folder_of_roots_alone_that_goes_at_the_end(self):
        """root_kit: the steps that run as root run a clone of root's own, never the service's checkout, which the
        service's user can change (test_hub_install.CheckMode). Root makes it from the hub (as_self), with the address
        that works and then the hub's own port, in a new folder of mode 700 that stays for the root steps and goes
        when the script ends. A hub that gives it from neither address stops the join with words that say so, and no
        folder stays. Bugs: a clone made as the service's user, in a folder that others can open, in a folder of a
        fixed name, in one that goes before the root steps, or in one that stays after the join."""
        tmp = Path(tempfile.mkdtemp(prefix="fleet-join-root-kit-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        # root_kit's folder is in tmp, or where a plain `mktemp -d` of this machine makes a folder with tmp as TMPDIR.
        # That is tmp on Linux, where root_kit runs. The mktemp of macOS takes its own temporary folder before TMPDIR
        # (_CS_DARWIN_USER_TEMP_DIR, man mktemp, measured on macOS 27, 3 December 2026): before this change, this test
        # failed on each run on a Mac.
        made = subprocess.run(["sh", "-c", f'export TMPDIR="{tmp}"\nfolder=$(mktemp -d) && rmdir "$folder" && '
                                           'dirname "$folder"'],
                              capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, check=True)
        places = {tmp, Path(made.stdout.strip())}
        git, http = "git://100.64.0.1/founderizer.git", "http://100.64.0.1:8765/code/founderizer.git"
        # the clone: who makes it and from where, and the folder's mode; it gives the code from $WORKS alone
        stubs = (f'export TMPDIR="{tmp}"\nREPO_HTTP={http}\n'
                 'clone() { echo "CLONE $1 $2 $3"; ls -ld "$(dirname "$1")" | cut -c1-10; [ "$3" = "$WORKS" ] && '
                 'mkdir "$1"; }\n')
        call = 'root_kit\necho "kit=$ROOT_KIT"\n[ -d "$ROOT_KIT" ] && echo "the clone stays for the root steps"'

        def folders(out):
            """The folder of each clone of a run, from the stub's lines (their last two words are $2 and $3). A folder
            that stays on a Mac is not in tmp: the test removes it at its end, and only one in a place of `places`
            (normpath: a ".." in the path never makes a place's own parent a folder to remove)."""
            found = [Path(os.path.normpath(line[len("CLONE "):].rsplit(" ", 2)[0])).parent
                     for line in out.splitlines() if line.startswith("CLONE ")]
            for folder in found:
                if folder.parent in places:
                    self.addCleanup(shutil.rmtree, str(folder), True)
            return found
        kits = set()
        for repo, works, tried in ((git, git, [git]), (git, http, [git, http]), (http, http, [http])):
            with self.subTest(repo=repo, works=works):
                code, out = run_step("root_kit", call, stubs + f"REPO={repo}\nWORKS={works}\n")
                made_here = folders(out)
                self.assertEqual(code, 0, out)
                kit = next(line[len("kit="):] for line in out.splitlines() if line.startswith("kit="))
                self.assertEqual(Path(kit).name, "fleet-server")
                self.assertIn(Path(kit).parent.parent, places)
                self.assertNotIn(Path(kit).parent, kits, "a new folder for each run")
                kits.add(Path(kit).parent)
                self.assertIn("the clone stays for the root steps", out)
                self.assertEqual([line for line in out.splitlines() if line.startswith(("CLONE ", "d"))],
                                 [one for address in tried for one in (f"CLONE {kit} as_self {address}", "drwx------")])
                self.assertEqual([folder.exists() for folder in made_here], [False] * len(tried),
                                 "the folder goes when the script ends")
                self.assertEqual(list(tmp.iterdir()), [])
        for repo, tried in ((git, [git, http]), (http, [http])):
            with self.subTest(repo=repo, works=None):
                code, out = run_step("root_kit", call, stubs + f"REPO={repo}\nWORKS=none\n")
                made_here = folders(out)
                self.assertEqual(code, 1, out)
                self.assertIn(f"Could not get the Founderizer repository from {repo} into a folder of root's own",
                              out)
                self.assertEqual([line.split()[-1] for line in out.splitlines() if line.startswith("CLONE ")], tried)
                self.assertNotIn("kit=", out)
                self.assertEqual([folder.exists() for folder in made_here], [False] * len(tried))
                self.assertEqual(list(tmp.iterdir()), [])

    def test_the_join_code_never_stands_in_an_argument(self):
        """The one-time code goes to server.py on standard input, and the script drops it from its environment."""
        self.assertIn("unset FLEET_JOIN", TEXT)
        for line in TEXT.splitlines():
            if "server.py\" join" in line:
                self.assertIn("printf '%s\\n' \"$code\" |", line)
                self.assertNotIn("--code", line)
        self.assertNotIn("$code\" --", TEXT)

    def test_a_machine_checkout_starts_on_the_configuration_ref(self):
        """The hub writes the owner's team.json on that ref, and the join itself put this machine in it, so verify
        reads the fleet as it now is. A hub from before the split has no such ref and keeps the old clone."""
        body = shell_function(SCRIPT, "clone")
        self.assertIn('git clone -q -o origin -b config -- "$3" "$1.partial"', body)
        self.assertIn('"$2" git clone -q -o origin -- "$3" "$1.partial"', body)
        self.assertIn('clone "$1" "$2" "$REPO"', shell_function(SCRIPT, "checkout"))
        self.assertIn('take "$1" "$2"', shell_function(SCRIPT, "current"))
        self.assertIn('lifecycle.py" may-take "$1"', shell_function(SCRIPT, "take"))      # DevOps plan 0.1

    def test_the_whole_script_is_read_before_anything_runs(self):
        """A command that reads standard input would otherwise take the rest of the script."""
        self.assertTrue(TEXT.rstrip().endswith("main"))


class AgentUsers(unittest.TestCase):
    """One OS user for each agent of this machine, through the one command that makes it."""

    STUBS = ('as_worker() { printf "%s\\n" "$MACHINE_NAME"; }\n'
             'python3() { printf "python3 %s\\n" "$*" >> "$RAN"; }\n')

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-join-step-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.ran = self.tmp / "ran"

    def step(self, name):
        return run_step("agent_users", 'agent_users /kit\n',
                        f'MACHINE_NAME={name}\nRAN={self.ran}\n' + self.STUBS)

    def test_it_makes_a_user_for_each_agent_of_the_machine_the_hub_named(self):
        code, out = self.step("box")
        self.assertEqual(code, 0, out)
        self.assertIn("python3 /kit/hubsetup.py agent-users --team /kit/team.json --machine box",
                      self.ran.read_text())

    def test_a_machine_without_a_name_from_the_hub_makes_no_user(self):
        code, out = self.step("")
        self.assertEqual(code, 0, out)
        self.assertIn("no agent user is made", out)
        self.assertFalse(self.ran.exists(), "it called the command although the hub has not named this machine")

    def test_a_mac_makes_no_agent_user_and_runs_one_agent(self):
        """A Mac agent's service is a LaunchAgent of a desktop session, so a second user would have to be logged in
        at the screen (PRODUCT.md P2): a Mac runs one agent, as its desktop account (test_os_users)."""
        body = shell_function(SCRIPT, "mac")
        self.assertNotIn("agent_users", body)
        self.assertNotIn("useradd", body)
        self.assertIn("PRODUCT.md P2", body)

    def test_the_linux_path_asks_for_the_users_before_it_says_it_is_done(self):
        body = shell_function(SCRIPT, "linux")
        self.assertLess(body.index("agent_users "), body.index('say "done.'))


class Firewall(unittest.TestCase):
    """The join's firewall step is `hubsetup.py firewall` of the new checkout (test_hub_install.Firewall): incoming
    traffic over the private network only, SSH included, and no public SSH rule."""

    def test_it_takes_the_one_firewall_command_of_the_checkout(self):
        tmp = Path(tempfile.mkdtemp(prefix="fleet-join-firewall-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        ran = tmp / "ran"
        code, out = run_step("firewall", "firewall /home/fleet/fleet-server\n",
                             f'RAN={ran}\npython3() {{ printf "python3 %s\\n" "$*" >> "$RAN"; }}\n')
        self.assertEqual(code, 0, out)
        self.assertEqual(ran.read_text(), "python3 /home/fleet/fleet-server/hubsetup.py firewall\n")

    def test_a_firewall_that_could_not_be_set_stops_the_join(self):
        code, out = run_step("firewall", "firewall /kit\necho after\n", "python3() { return 1; }\n")
        self.assertEqual(code, 1)
        self.assertIn("could not be set", out)
        self.assertNotIn("after", out)


class Hardening(unittest.TestCase):
    """The join's step after its firewall is `hubsetup.py harden` of the new checkout (test_hub_install.Harden): SSH
    keys only, npm's seven days and Tailscale's own updates. It never stops the join: the server's own reading tells
    the hub what holds."""

    def test_it_takes_the_one_hardening_command_of_the_checkout_for_the_service_user(self):
        tmp = Path(tempfile.mkdtemp(prefix="fleet-join-harden-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        ran = tmp / "ran"
        code, out = run_step("harden", "harden /home/fleet/fleet-server\n",
                             f'RAN={ran}\npython3() {{ printf "python3 %s\\n" "$*" >> "$RAN"; }}\n')
        self.assertEqual(code, 0, out)
        self.assertEqual(ran.read_text(), "python3 /home/fleet/fleet-server/hubsetup.py harden --user fleet\n")

    def test_a_hardening_that_did_not_finish_is_said_and_the_join_goes_on(self):
        code, out = run_step("harden", "harden /kit\necho after\n", "python3() { return 1; }\n")
        self.assertEqual(code, 0, out)
        self.assertIn("the hardening of this server did not finish", out)
        self.assertIn("after", out)


class Updates(unittest.TestCase):
    """The first security updates run as apt's own daily services, so apt records the run as its timers do: a bare
    unattended-upgrade installs the same updates and leaves no upgrade-stamp until the first daily run, and the
    server's reading then gives the hub no time of a good update. The join waits for the services' own end and reads
    their results: a systemctl start that waits loses its connection when an update of libc6 or systemd re-executes
    systemd, and ends with an error while the services go on to a good end; and while systemd re-executes, it answers
    no question ("Failed to connect to system scope bus via local transport: Connection refused"). Both seen on
    Debian 13 on 5 November 2026."""

    START = "start --no-block apt-daily.service apt-daily-upgrade.service"
    POLL = "list-jobs --no-legend apt-daily.service apt-daily-upgrade.service"
    RESULTS = ["show -p Result --value apt-daily.service", "show -p Result --value apt-daily-upgrade.service"]

    def daily(self, polls=(), start=0, daily="success", upgrade="success"):
        """apt_daily with a stand-in systemctl that gives the polls their answers in order ("job": a job of the two
        services is listed, "unanswered": systemd answers nothing) and no job after them, and the result of each
        service: (what apt_daily said, the systemctl and sleep calls in their order)."""
        tmp = Path(tempfile.mkdtemp(prefix="fleet-join-apt-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        ran = tmp / "ran"
        stubs = (f'RAN="{ran}"\nPOLLS="{" ".join(polls)}"\n'
                 'systemctl() { printf "%s\\n" "$*" >> "$RAN"\n'
                 '    case "$*" in\n'
                 f'        "start "*) return {start} ;;\n'
                 '        "list-jobs "*) n=$(grep -c "^list-jobs" "$RAN"); set -- $POLLS\n'
                 '            [ "$n" -le $# ] || return 0\n'
                 '            eval "answer=\\${$n}"\n'
                 '            [ "$answer" = job ] || return 1\n'
                 '            echo "71 apt-daily-upgrade.service start running" ;;\n'
                 f'        "{self.RESULTS[0]}") echo {daily} ;;\n'
                 f'        "{self.RESULTS[1]}") echo {upgrade} ;;\n'
                 '    esac\n'
                 '}\n'
                 'sleep() { printf "sleep %s\\n" "$*" >> "$RAN"; }\n')
        code, out = run_step("apt_daily", 'if apt_daily; then echo "ended well"; else echo "did not end well"; fi',
                             stubs)
        self.assertEqual(code, 0, out)
        return out.strip().splitlines()[-1], ran.read_text().splitlines()

    def test_the_pending_updates_go_through_apts_own_two_services(self):
        """In both installers, with one function: hub.sh ran a bare unattended-upgrade until 20 November 2026, so the
        first server of a fleet gave the hub no time of a good update until its first daily run (point 9 of the
        review of that day)."""
        hub_sh = KIT / "hub.sh"
        self.assertEqual(shell_function(hub_sh, "apt_daily"), shell_function(SCRIPT, "apt_daily"))
        self.assertIn("systemctl " + self.START, shell_function(SCRIPT, "apt_daily"))
        for script, say in ((SCRIPT, 'say "'), (hub_sh, 'say "  ')):
            body = shell_function(script, "updates")
            self.assertIn(f'apt_daily || {say}some security updates did not install now; the daily run tries again"',
                          body, script.name)
            self.assertNotRegex(body, r"(?m)^\s*unattended-upgrade ", f"{script.name}: a bare unattended-upgrade "
                                                                      f"records no run")
            self.assertLess(body.index("Automatic-Reboot"), body.index("apt_daily ||"),
                            "a server that restarts by itself after updates takes them in its daily run")
        # hub.sh's step, run with stand-ins: a server that restarts by itself after updates installs nothing now
        tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-updates-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        ran, tools = tmp / "ran", tmp / "bin"
        tools.mkdir()
        text = shell_function(hub_sh, "updates").replace("/etc/apt/apt.conf.d/20auto-upgrades", str(tmp / "auto"))
        for rebooting, steps in (("true", []), ("false", ["apt-get", "apt_daily"])):
            ran.unlink(missing_ok=True)
            for name, body in (("apt-config", f"echo \"AUTO_REBOOT='{rebooting}'\"\n"),
                               ("apt-get", f'echo apt-get >> "{ran}"\n')):
                (tools / name).write_text("#!/bin/sh\n" + body)
                (tools / name).chmod(0o755)
            stubs = (f'PATH="{tools}:$PATH"\nAPT_LOCK_WAIT=1\nsystemctl() {{ :; }}\n'
                     f'apt_daily() {{ echo apt_daily >> "{ran}"; }}\n')
            code, out = run_shell(text + "updates\n", extra=stubs)
            self.assertEqual(code, 0, out)
            self.assertEqual(ran.read_text().splitlines() if ran.exists() else [], steps, rebooting)

    def test_the_join_waits_while_the_jobs_are_listed_and_then_reads_each_result(self):
        said, calls = self.daily(["job", "job"])
        self.assertEqual(said, "ended well")
        self.assertEqual(calls, [self.START, self.POLL, "sleep 5", self.POLL, "sleep 5", self.POLL] + self.RESULTS)

    def test_a_question_that_systemd_does_not_answer_is_asked_again(self):
        said, calls = self.daily(["job", "unanswered", "job"])
        self.assertEqual(said, "ended well")
        self.assertEqual(calls.count(self.POLL), 4)
        self.assertEqual(calls[-2:], self.RESULTS)

    def test_only_12_unanswered_questions_in_a_row_end_the_wait(self):
        self.assertEqual(self.daily(["unanswered"] * 11)[0], "ended well")
        self.assertEqual(self.daily(["unanswered"] * 6 + ["job"] + ["unanswered"] * 6)[0], "ended well",
                         "an answer starts the count again")
        said, calls = self.daily(["unanswered"] * 12)
        self.assertEqual(said, "did not end well")
        self.assertEqual(calls.count(self.POLL), 12)
        self.assertNotIn(self.RESULTS[0], calls)

    def test_a_service_that_failed_is_said(self):
        self.assertEqual(self.daily(upgrade="exit-code")[0], "did not end well")
        # apt-daily-upgrade needs apt-daily: when apt-daily fails, the upgrade never runs and keeps its last result
        self.assertEqual(self.daily(daily="exit-code")[0], "did not end well")

    def test_a_start_that_systemd_refuses_is_said_at_once(self):
        """A masked or missing service: nothing runs, so there is nothing to wait for."""
        self.assertEqual(self.daily(start=1), ("did not end well", [self.START]))


class PatchPolicy(unittest.TestCase):
    """FLEET_REBOOT_TIME=<HH:MM> on the line gives an Ubuntu server the fleet patch policy as the last part of its
    update step: the DevOps repository's scripts/security/apt/52fleet-unattended-upgrades, byte for byte, with this
    server's own time, so it takes Ubuntu's -updates as well as -security and restarts at that time (UTC) when an
    update needs one. Without the time the join is as before: security updates only, and never a restart."""

    # The SHA-256 of that file of the DevOps repository (devops 082c792c), with @REBOOT_TIME@ still in it. The two are
    # copies: a change of one is a change of the other.
    TEMPLATE_SHA256 = "0e1a1635227d5249955ae33feba6d2d61889c5e4bcc36f2684caa6bc3623f178"
    TARGET = "/etc/apt/apt.conf.d/52fleet-unattended-upgrades"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-join-policy-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.file = self.tmp / "52fleet-unattended-upgrades"
        self.ran = self.tmp / "ran"

    def template(self):
        body = shell_function(SCRIPT, "patch_policy").splitlines()
        start = next(i for i, line in enumerate(body) if line.endswith("<<'EOF' || return 1"))
        return "\n".join(body[start + 1:body.index("EOF", start)]) + "\n"

    def tool(self, name, body):
        """A stand-in program in the test's own folder, first in PATH: a shell function cannot be named apt-get."""
        folder = self.tmp / "bin"
        folder.mkdir(exist_ok=True)
        (folder / name).write_text("#!/bin/sh\n" + body)
        (folder / name).chmod(0o755)
        return f'PATH="{folder}:$PATH"\n'

    def policy(self, reboot="true", at="02:18", target=None):
        """patch_policy with its file in a folder of the test's own, and an apt-config that reads the restart back as
        the arguments say: (exit code, output)."""
        text = shell_function(SCRIPT, "patch_policy").replace("> " + self.TARGET, f"> {target or self.file}")
        stubs = "REBOOT_TIME=02:18\n" + self.tool("apt-config", f"echo \"AUTO_REBOOT='{reboot}'\"\necho \"AT='{at}'\"\n")
        return run_shell(text + 'patch_policy || echo "the policy was not written"\n', extra=stubs)

    def updates(self, time, rebooting="false", policy_fails=False):
        """updates with stand-ins for apt, systemd and the policy: (exit code, output, the steps in their order)."""
        text = shell_function(SCRIPT, "updates").replace("/etc/apt/apt.conf.d/20auto-upgrades",
                                                         str(self.tmp / "20auto-upgrades"))
        stubs = (f'REBOOT_TIME="{time}"\nRAN="{self.ran}"\nAPT_LOCK_WAIT=1\n'
                 + self.tool("apt-config", f"echo \"AUTO_REBOOT='{rebooting}'\"\n")
                 + self.tool("apt-get", f'echo apt-get >> "{self.ran}"\n')
                 + 'systemctl() { :; }\n'
                 'apt_daily() { echo apt_daily >> "$RAN"; }\n'
                 'patch_policy() { echo "patch_policy $REBOOT_TIME" >> "$RAN"; return %d; }\n' % policy_fails)
        code, out = run_shell(text + "updates\necho after\n", extra=stubs)
        return code, out, self.ran.read_text().splitlines() if self.ran.exists() else []

    def check(self, time, os_id="ubuntu"):
        """The check of FLEET_REBOOT_TIME at the start of the Linux join: (exit code, output)."""
        body = shell_function(SCRIPT, "linux").splitlines()
        start = body.index('    case "$REBOOT_TIME" in')
        fragment = "\n".join(body[start:body.index("    esac", start) + 1])
        return run_shell(fragment + "\necho accepted\n", extra=f'REBOOT_TIME="{time}"\nID={os_id}\n')

    def test_the_template_is_the_devops_file_byte_for_byte(self):
        self.assertEqual(hashlib.sha256(self.template().encode()).hexdigest(), self.TEMPLATE_SHA256)

    def test_it_writes_the_template_with_this_servers_time_and_says_what_apt_reads(self):
        code, out = self.policy()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.file.read_text(), self.template().replace("@REBOOT_TIME@", "02:18"))
        self.assertIn('        "${distro_id}:${distro_codename}-updates";\n', self.file.read_text())
        self.assertIn('Unattended-Upgrade::Automatic-Reboot-Time "02:18";\n', self.file.read_text())
        self.assertIn("a restart at 02:18 UTC when an update needs one", out)

    def test_an_apt_file_that_changes_the_restart_is_said(self):
        for reboot, at in (("false", "02:18"), ("true", "now")):
            code, out = self.policy(reboot, at)
            self.assertEqual(code, 0, out)
            self.assertIn("apt-config shows no restart at 02:18", out)

    def test_a_file_that_cannot_be_written_is_a_failure(self):
        code, out = self.policy(target=self.tmp / "missing" / "52fleet-unattended-upgrades")
        self.assertEqual(code, 0, out)
        self.assertIn("the policy was not written", out)
        self.assertNotIn("a restart at", out)

    def test_without_a_time_nothing_changes(self):
        code, out, steps = self.updates("")
        self.assertEqual(code, 0, out)
        self.assertEqual(steps, ["apt-get", "apt_daily"])
        self.assertIn("after", out)

    def test_the_policy_comes_after_the_pending_updates(self):
        """The pending updates install as before, with no restart; the restart time counts only from the next run."""
        code, out, steps = self.updates("02:18")
        self.assertEqual(code, 0, out)
        self.assertEqual(steps, ["apt-get", "apt_daily", "patch_policy 02:18"])
        body = shell_function(SCRIPT, "updates")
        self.assertLess(body.index("apt_daily ||"), body.index("patch_policy ||"))

    def test_a_server_that_restarts_by_itself_already_gets_the_policy_too(self):
        """The line again on a server that has the policy: its updates wait for the daily run, as before, and the
        policy is written with the time of the new line."""
        code, out, steps = self.updates("02:18", rebooting="true")
        self.assertEqual(code, 0, out)
        self.assertEqual(steps, ["patch_policy 02:18"])

    def test_a_policy_that_could_not_be_written_stops_the_join(self):
        code, out, _ = self.updates("02:18", policy_fails=True)
        self.assertEqual(code, 1)
        self.assertIn("The fleet patch policy could not be written", out)
        self.assertNotIn("after", out)

    def test_the_time_is_hh_mm_in_utc_and_is_checked_before_anything_changes(self):
        for time in ("", "00:00", "02:18", "23:59"):
            code, out = self.check(time)
            self.assertEqual((code, out.strip().splitlines()[-1]), (0, "accepted"), time)
        for time in ("2:18", "24:00", "02:60", "0218", "02:18:00", "now", "02:18; reboot"):
            code, out = self.check(time)
            self.assertEqual(code, 1, time)
            self.assertIn("give the restart time in UTC as HH:MM", out)
            self.assertNotIn("accepted", out)
        body = shell_function(SCRIPT, "linux")
        self.assertLess(body.index('case "$REBOOT_TIME"'), body.index("    reach\n"))
        self.assertLess(body.index('case "$REBOOT_TIME"'), body.index("apt-get"))
        self.assertIn("REBOOT_TIME=${FLEET_REBOOT_TIME:-}", shell_function(SCRIPT, "main"))

    def hub_time(self, given, line="", os_id="ubuntu"):
        """hub_time with the time that the hub's answer left in server.json: (output, REBOOT_TIME after it)."""
        stubs = (f'GIVEN="{given}"\nREBOOT_TIME="{line}"\nID={os_id}\n'
                 'as_worker() { printf "%s\\n" "$GIVEN"; }\n')
        code, out = run_step("hub_time", 'hub_time\necho "REBOOT_TIME=$REBOOT_TIME"', stubs)
        self.assertEqual(code, 0, out)
        lines = out.strip().splitlines()
        return "\n".join(lines[:-1]), lines[-1].split("=", 1)[1]

    def test_the_hubs_time_comes_from_its_answer_and_wins_over_the_line(self):
        """A hub with servers.reboot_times keeps one time for each Linux server, in team.json, and gives it in its
        answer to the join: server.py writes it to server.json, and the join takes it from there. The hub's record is
        then the server's own time, also when the line carries another."""
        self.assertEqual(self.hub_time("00:04"), ("", "00:04"))
        self.assertEqual(self.hub_time("00:04", line="00:04"), ("", "00:04"))
        said, time_ = self.hub_time("00:04", line="02:18")
        self.assertEqual(time_, "00:04")
        self.assertIn("the hub keeps the restart time 00:04 for this server, so FLEET_REBOOT_TIME=02:18 is not used",
                      said)
        for given in ("", "4:00", "now", "00:04; reboot"):
            self.assertEqual(self.hub_time(given, line="02:18"), ("", "02:18"), given)
            self.assertEqual(self.hub_time(given), ("", ""), given)
        said, time_ = self.hub_time("00:04", os_id="debian")
        self.assertEqual(time_, "")
        self.assertIn("only Ubuntu takes the fleet patch policy", said)
        body = shell_function(SCRIPT, "linux")
        self.assertLess(body.index('server.py" join'), body.index("    hub_time\n"))
        self.assertLess(body.index("    hub_time\n"),
                        body.index('    [ "${FLEET_UPDATES_BACKGROUND:-}" = 1 ] || updates\n'))
        self.assertLess(body.index("    hub_time\n"),
                        body.index('    [ "${FLEET_UPDATES_BACKGROUND:-}" != 1 ] || updates\n'))
        self.assertIn('"/home/$WORKER/.fleet/server.json"', shell_function(SCRIPT, "hub_time"))

    def test_a_debian_join_with_a_time_from_the_hub_goes_on_without_the_policy(self):
        """The hub does not know the system of a server that joins, so a Debian server of a fleet with
        servers.reboot_times gets a time in the hub's answer too. Only the line's own FLEET_REBOOT_TIME stops a Debian
        join, before it changes anything: the hub's time is said, and the join goes on with security updates only."""
        self.assertEqual(self.check("", "debian")[0], 0)        # the line itself has no time
        text = (shell_function(SCRIPT, "hub_time") + shell_function(SCRIPT, "updates")).replace(
            "/etc/apt/apt.conf.d/20auto-upgrades", str(self.tmp / "20auto-upgrades"))
        stubs = ('GIVEN="00:04"\nREBOOT_TIME=""\nID=debian\nAPT_LOCK_WAIT=1\n'
                 f'RAN="{self.ran}"\n'
                 + self.tool("apt-config", "echo \"AUTO_REBOOT='false'\"\n")
                 + self.tool("apt-get", f'echo apt-get >> "{self.ran}"\n')
                 + 'as_worker() { printf "%s\\n" "$GIVEN"; }\n'
                 'systemctl() { :; }\n'
                 'apt_daily() { echo apt_daily >> "$RAN"; }\n'
                 'patch_policy() { echo patch_policy >> "$RAN"; }\n')
        code, out = run_shell(text + "hub_time\nupdates\necho after\n", extra=stubs)
        self.assertEqual(code, 0, out)
        self.assertIn("the hub keeps the restart time 00:04 for this server, but only Ubuntu takes the fleet patch "
                      "policy", out)
        self.assertEqual(self.ran.read_text().splitlines(), ["apt-get", "apt_daily"])
        self.assertTrue(out.strip().endswith("after"), out)

    def test_the_policy_is_for_ubuntu_only(self):
        """It adds Ubuntu's -updates. A Debian join with a time stops before it changes anything; without one it goes
        on as before."""
        code, out = self.check("02:18", "debian")
        self.assertEqual(code, 1)
        self.assertIn("FLEET_REBOOT_TIME is for Ubuntu only", out)
        self.assertEqual(self.check("", "debian")[0], 0)


class VerifyStep(unittest.TestCase):
    """The last step of a join is `python3 fleet.py verify` (PRODUCT.md 4.1), and its lines are printed."""

    def answer(self, lines, code):
        return ('as_worker() { shift 2; printf "%s" "$LINES"; return $RC; }\n'
                f'LINES="{lines}"\nRC={code}\n')

    def test_a_healthy_machine_says_so_and_ends_with_nothing_to_fix(self):
        code, out = run_step("verify_step", "verify_step /kit as_worker\n"
                                           '[ "$ready" = yes ] || exit 1\n',
                             self.answer("  ok    disk: 41 GB free\\nREADY\\n", 0))
        self.assertEqual(code, 0, out)
        self.assertIn("ok    disk: 41 GB free", out)
        self.assertIn("this machine of the fleet is healthy", out)

    def test_a_failing_check_is_printed_with_its_fix_and_the_join_ends_in_failure(self):
        code, out = run_step("verify_step", "verify_step /kit as_worker\n"
                                           '[ "$ready" = yes ] || exit 1\n',
                             self.answer("  fail  tailnet: Tailscale is not installed, so this server is on no "
                                         "private network.  (fix: Install Tailscale on this server.)  "
                                         "(run: curl -fsSL https://tailscale.com/install.sh | sh)\\n"
                                         "NOT READY: tailnet\\n", 1))
        self.assertEqual(code, 1, out)
        self.assertIn("NOT READY: tailnet", out)
        self.assertIn("(fix: Install Tailscale on this server.)  (run: curl -fsSL", out)
        self.assertIn("NOT ready", out)

    def test_it_runs_verify_as_the_user_of_the_service_from_that_checkout(self):
        body = shell_function(SCRIPT, "verify_step")
        self.assertIn('"$2" python3 "$1/fleet.py" verify', body)

    def test_both_kinds_of_machine_end_with_it_and_the_script_carries_the_answer(self):
        for kind in ("linux", "mac"):
            self.assertIn("verify_step", shell_function(SCRIPT, kind), kind)
        self.assertIn('[ "$ready" = yes ] || exit 1', shell_function(SCRIPT, "main"))
        self.assertIn("ready=yes", TEXT)

    def test_the_header_says_what_the_last_step_is(self):
        head = TEXT.split("set -eu")[0]
        self.assertIn("fleet.py verify", head)
        self.assertIn("PRODUCT.md 4.1", head)


class NoProviderCredential(unittest.TestCase):
    """The rule that makes this product lawful to sell: a join signs in to no model provider and touches no
    credential of one. The owner signs each machine in afterwards, from the app."""

    def test_the_join_signs_in_to_nothing(self):
        for forbidden in ("setup-token", "claude login", "codex login", "auth login", "API_KEY", "OAUTH_TOKEN",
                          ".claude.json", ".codex/auth"):
            self.assertNotIn(forbidden, TEXT, f"join.sh names {forbidden}")

    def test_it_installs_no_runtime_itself(self):
        """The runtime of an agent comes with that agent, from the server service, and is signed in by the owner."""
        self.assertNotRegex(TEXT, r"runtime_install|install_runtime")

    def test_nothing_of_the_join_is_written_down_as_text(self):
        self.assertNotRegex(TEXT, r">\s*\S*(authkey|join-code|\.code)")


class MacChrome(unittest.TestCase):
    """Claude's extension for a Mac's Chrome: the file that makes Chrome fetch it from its own Web Store."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="fleet-join-chrome-"))
        self.addCleanup(shutil.rmtree, str(self.home), True)

    def test_the_join_leaves_the_file_that_chrome_reads_and_can_run_again(self):
        for _ in range(2):
            lifecycle.offer_extension(str(self.home))
        written = self.home / "Library/Application Support/Google/Chrome/External Extensions" / (lifecycle.CLAUDE_EXTENSION + ".json")
        self.assertEqual(json.loads(written.read_text()),
                         {"external_update_url": "https://clients2.google.com/service/update2/crx"})

    def test_a_folder_that_macos_keeps_for_chrome_leaves_a_mark_and_the_join_goes_on(self):
        """macOS 27.2 keeps a user's own Chrome folder for Chrome alone (App Data: "Operation not permitted" to the
        installer's root step, the owner's Mac mini of 28 November 2026). The join then must not stop after the Mac has
        joined: offer_extension gives False, writes nothing there, and leaves the mark that the installer reads to write
        the file for all users. A bug here: the refusal ends server.py's join, so the installer's line fails three times
        and says that the vault did not install; or no mark, so no profile ever gets the extension."""
        real = os.makedirs
        # a folder made new, and one there from before, whose look by makedirs is refused too (the Vault area's read)
        for error in (PermissionError(1, "Operation not permitted"), FileExistsError(17, "File exists")):
            def refused(path, *args, error=error, **kwargs):
                if "Google" in str(path):
                    raise error
                return real(path, *args, **kwargs)
            with self.subTest(type(error).__name__), patch.object(lifecycle.os, "makedirs", refused):
                self.assertFalse(lifecycle.offer_extension(str(self.home)))
                self.assertFalse((self.home / "Library").exists())
                self.assertEqual((self.home / lifecycle.EXTENSION_WANTED).read_text(),
                                 lifecycle.CLAUDE_EXTENSION + "\n")
                (self.home / lifecycle.EXTENSION_WANTED).unlink()
        self.assertTrue(lifecycle.offer_extension(str(self.home)))         # a folder that Chrome lets the join write

    @unittest.skipUnless((KIT / "app").is_dir(), "the apps' folder app/ is not in this tree (the published repository "
                                                 "has none)")
    def test_the_installer_writes_nothing_into_chrome_s_own_folder_and_offers_it_for_all_users(self):
        """The installer's root step may neither make nor read the user's own Chrome folder on macOS 27.2, and a bare
        failure under set -e ended it with no words (28 November 2026). So Chrome makes its own folder at its first
        start, and after the join the installer writes Claude's extension for all users when the join left its mark. A
        bug here: a mkdir or a touch in Chrome's folder again, a first start with --no-first-run (so the extension's
        start is Chrome's first run), the mark read before the join, or another extension id than lifecycle's."""
        setup = (KIT / "app/Installer/setup.sh").read_text()
        first = setup[setup.index("chrome_first_start() {"):setup.index("chrome_extension_for_all() {")]
        first = "\n".join(line.split("#")[0] for line in first.splitlines())        # its commands, not its words
        self.assertNotRegex(first, r"(mkdir|touch|>)[^\n]*\$chrome")
        # Chrome writes its own "First Run" mark at this start; with --no-first-run it writes none, and the next start,
        # where the extension's prompt must come, would be Chrome's first run (Chromium's own words for that flag)
        self.assertNotIn("--no-first-run", first)
        self.assertIn(f"CLAUDE_EXTENSION={lifecycle.CLAUDE_EXTENSION} ", setup)
        self.assertIn(f'"$home/{lifecycle.EXTENSION_WANTED}"', setup)
        self.assertIn('"/Library/Application Support/Google/Chrome/External Extensions"', setup)
        steps = setup[setup.rindex("\ndeveloper_tools\n"):]
        self.assertLess(steps.index("\njoin\n"), steps.index("\nchrome_extension_for_all"))

    def test_the_server_join_writes_it_and_join_sh_does_not(self):
        self.assertNotIn("External Extensions", TEXT)
        source = (KIT / "server.py").read_text()
        self.assertIn("lifecycle.offer_extension(HOME)", source[source.index("def cmd_join"):source.index("def install_service")])


class MacRoot(unittest.TestCase):
    """The Founderizer installer runs the same line as root, behind macOS's own password dialog, so that its vault step
    needs no terminal: each step of the Mac user still runs as that user, and the checks are the installer's."""

    STUBS = ('HUB=http://100.64.0.2:8765\nREPO=git://100.64.0.2/fleet.git\nHOME=/var/root\nRAN="$(mktemp)"\n'
             "trap 'rm -f \"$RAN\"' EXIT\n"             # each test removes its record, also when mac stops early
             'id() { if [ "$1" = -u ]; then echo 0; else echo root; fi; }\n'
             'sw_vers() { echo 26.6; }\n'
             'dscl() { echo "NFSHomeDirectory: /Users/dana"; }\n'
             'reach() { :; }\n'
             'mac_hold() { :; }\n'                        # MacHold runs it
             'sudo() { printf "sudo %s\\n" "$*" >> "$RAN"; }\n'
             'checkout() { printf "checkout %s %s\\n" "$1" "$2" >> "$RAN"; }\n'
             'current() { printf "current %s %s\\n" "$1" "$2" >> "$RAN"; }\n'
             'mac_vault() { printf "vault %s\\n" "$MAC_USER" >> "$RAN"; }\n'
             'verify_step() { printf "verify\\n" >> "$RAN"; }\n'
             'code=ABCD\n')

    def test_the_line_as_root_needs_the_mac_user_and_runs_each_of_its_steps_as_it(self):
        # mac looks for Homebrew in its two fixed places, which only root could make here: the test gives it a brew
        # of its own in their place. Each command of the Mac user goes through the sudo stub, so this brew never runs.
        tmp = Path(tempfile.mkdtemp(prefix="fleet-join-root-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        brew = tmp / "brew"
        brew.write_text("#!/bin/sh\nexit 0\n")
        brew.chmod(0o755)
        places = "/opt/homebrew/bin/brew /usr/local/bin/brew"
        mac = shell_function(SCRIPT, "mac")
        self.assertIn(f"for b in {places}; do", mac)
        call = 'FLEET_MAC_USER=dana mac\ncat "$RAN"\necho "home=$HOME"\n'
        code, out = run_shell(mac.replace(places, str(brew)) + "\n" + shell_function(SCRIPT, "as_mac_user") + "\n" + call,
                              extra=self.STUBS + 'as_self() { "$@"; }\nsay() { :; }\nstop() { echo "STOP $*"; exit 1; }\n')
        self.assertEqual(code, 0, out)
        self.assertIn("checkout /Users/dana/fleet-server as_mac_user", out)
        self.assertIn("vault dana", out)
        self.assertNotIn("verify", out.replace("the checks", ""))       # the installer runs the checks itself
        self.assertIn("home=/Users/dana", out)

    def test_root_without_a_mac_user_is_refused_as_before(self):
        code, out = run_shell(shell_function(SCRIPT, "mac") + "\nmac\n",
                              extra=self.STUBS + 'say() { :; }\nstop() { echo "STOP $*"; exit 1; }\n')
        self.assertEqual(code, 1, out)
        self.assertIn("not as root", out)


def shell_value(name):
    """One top-level assignment of join.sh (NAME='...' or NAME="..."), as the line that makes it."""
    for line in TEXT.split("\n" + name + "=", 1)[1:]:
        quote = line[0]
        return name + "=" + line[:line.index(quote, 1) + 1]
    raise AssertionError(f"join.sh has no {name}")


class MacVault(unittest.TestCase):
    """A Mac's vault at its join (the owner, 28 October 2026: "it is essential that they all have access to secrets",
    and yes to one password prompt on that Mac): the signed vault of the release channel, checked, and the
    install.py inside it, run once as root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-join-vault-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.ran = self.tmp / "ran"
        self.config = self.tmp / "config.json"          # never this Mac's own: the owner's Mac has a vault

    ON, OFF = "Firewall is enabled. (State = 1)", "Firewall is disabled. (State = 0)"
    BLOCK_OFF = "Firewall has block all state set to disabled."
    BLOCK_ON = "Firewall is blocking all non-essential incoming connections."
    SIGNED_ON = ("Automatically allow built-in signed software ENABLED.\n"
                 "Automatically allow downloaded signed software ENABLED.")
    SIGNED_OFF = "Automatically allow built-in signed software DISABLED."
    MANAGED = "Firewall settings cannot be modified from command line on managed Mac computers."

    def step(self, build=0, sudo=0, name="mini", fleet="0123456789abcdef", track="approved", firewall=ON,
             block=BLOCK_OFF, signed=SIGNED_ON, turns=True):
        """mac_vault with stubs; socketfilterfw is a stand-in that answers with macOS's own words (`firewall`, `block`
        and `signed`, as macOS 27 says them), and a root step that gets the firewall's text and is not refused turns
        the firewall on, unless `turns` is False: a Mac whose firewall a profile keeps off, where socketfilterfw says
        so in its own words."""
        fw = self.tmp / "fw"
        fw.mkdir(exist_ok=True)
        for part, said in (("global", firewall), ("block", block), ("signed", signed)):
            (fw / part).write_text(said + "\n")
        program = fw / "socketfilterfw"
        program.write_text(f'#!/bin/sh\ncase "$1" in --getglobalstate) cat {fw}/global ;; '
                           f'--getblockall) cat {fw}/block ;; --getallowsigned) cat {fw}/signed ;; esac\n')
        program.chmod(0o755)
        stubs = (f'VAULT_CONFIG="{self.config}"\nVAULT_APP="build/Fleet Vault.app"\nVAULT_ROOT_STEP="the root step"\n'
                 'VAULT_REQUIREMENT="the requirement"\nFIREWALL_ROOT_STEP="the firewall step"\n'
                 f'FIREWALL_STATE={program}\n'
                 f'HUB=http://100.64.0.2:8765\nFLEET={fleet}\nCHANNEL=https://founderizer.test\nTRACK={track}\n'
                 f'RAN={self.ran}\n'
                 f'MAC_USER=$(id -un)\npython3() {{ printf "%s\\n" "{name}"; }}\n'
                 f'vault_build() {{ printf "build %s\\n" "$1" >> "$RAN"; return {build}; }}\n'
                 f'sudo() {{ printf "sudo %s" "$*" | tr "\\n" " " >> "$RAN"; echo >> "$RAN"; '
                 f'case "$*" in *"the firewall step"*) [ {sudo} -ne 0 ] || {{ [ {int(not turns)} -ne 0 ] && '
                 f'echo "{self.MANAGED}"; }} || echo "{self.ON}" > {fw}/global ;; esac; '
                 f'return {sudo}; }}\n'
                 + "".join(shell_function(SCRIPT, f) + "\n"
                           for f in ("firewall_state", "firewall_safe", "mac_firewall")))
        return run_step("mac_vault", f'mac_vault\necho "ready=$ready"\necho "firewall=$(cat {fw}/global)"\n', stubs)

    def test_a_mac_without_a_vault_gets_the_checked_one_with_one_password_prompt(self):
        for track in ("approved", "early"):         # the root step gets the fleet's track last
            with self.subTest(track=track):
                self.ran.unlink(missing_ok=True)
                code, out = self.step(track=track)
                self.assertEqual(code, 0, out)
                ran = self.ran.read_text().splitlines()
                self.assertEqual(len(ran), 2, ran)
                self.assertTrue(ran[1].startswith("sudo /bin/sh -c the root step sh "), ran)   # its firewall is on
                self.assertTrue(ran[1].endswith(
                    '/build/Fleet Vault.app ' + __import__("getpass").getuser() + ' mini http://100.64.0.2:8765 '
                    '0123456789abcdef https://founderizer.test the requirement ' + track), ran[1])
                self.assertLess(out.index("macOS asks once for the password"),
                                out.index("installed, with the fleet's own"))
                self.assertIn("ready=yes", out)

    def test_a_mac_whose_vault_is_there_keeps_it_and_asks_for_nothing(self):
        self.config.write_text("{}")
        code, out = self.step()
        self.assertEqual((code, self.ran.exists()), (0, False), out)
        self.assertIn("installed already", out)

    def test_a_mac_that_the_line_joins_ends_with_its_firewall_on(self):
        """The plain join line turned no Mac's firewall on: only the installer's root step did (app/Installer/setup.sh,
        settings), and the owner's Mac Studio read "Firewall is disabled" (25 November 2026). The line now turns it on
        by default in the one root step that it asks for, the vault's (the firewall first, so a vault that fails
        leaves it on), and says it. A run that installs no vault asks for no root step and leaves the firewall as it
        is: an off firewall on a Mac is no fault, and its owner may have turned it off on purpose (his answer of 25
        November 2026, "All Macs: no fault")."""
        code, out = self.step(firewall=self.OFF)
        self.assertEqual(code, 0, out)
        self.assertIn("firewall=" + self.ON, out)
        self.assertIn("this Mac's firewall: on", out)
        self.assertIn("ready=yes", out)
        sudo = [line for line in self.ran.read_text().splitlines() if line.startswith("sudo ")]
        self.assertEqual(len(sudo), 1, sudo)                        # one password, never a second one
        self.assertTrue(sudo[0].startswith("sudo /bin/sh -c the firewall step the root step sh "), sudo)
        for older in ({"block": "Block all DISABLED! "},
                      {"signed": "Automatically allow signed built-in software ENABLED "}):
            with self.subTest(older=older):                     # the forms of older macOS that the program carries
                self.ran.unlink(missing_ok=True)
                code, out = self.step(firewall=self.OFF, **older)
                self.assertIn("firewall=" + self.ON, out)
        self.ran.unlink(missing_ok=True)
        code, out = self.step(firewall=self.OFF, turns=False)    # the root step ran, and a profile keeps it off
        self.assertEqual(code, 0, out)
        self.assertIn(self.MANAGED, out)                        # socketfilterfw's own line shows
        self.assertIn("this Mac's firewall stays off: macOS kept it off, and the line of socketfilterfw above", out)
        self.assertIn("ready=yes", out)                         # no fault: the join does not fail for it
        self.ran.unlink(missing_ok=True)
        code, out = self.step(firewall=self.OFF, sudo=1)         # the password was refused: no step ran
        self.assertIn("this Mac's firewall: off", out)
        self.assertNotIn("macOS kept it off", out)
        for case, kwargs in (("a vault there", {"config": True}), ("no signed vault", {"build": 1}),
                             ("no name", {"name": ""})):
            with self.subTest(case):
                self.ran.unlink(missing_ok=True)
                if kwargs.pop("config", False):
                    self.config.write_text("{}")
                code, out = self.step(firewall=self.OFF, **kwargs)
                self.config.unlink(missing_ok=True)
                self.assertEqual(code, 0, out)
                self.assertIn("firewall=" + self.OFF, out)
                self.assertNotIn("sudo", self.ran.read_text() if self.ran.exists() else "")
                self.assertNotIn("this Mac's firewall", out)

    def test_a_firewall_whose_options_would_cut_off_ssh_stays_off_and_says_why(self):
        """The reads of the Door and Vault areas of 25 November 2026: macOS lets its own SSH and Screen Sharing answer
        through the firewall only while Block all is off and built-in software is allowed. A Block all that a person
        set stays stored while the firewall is off and holds the moment it goes on, and the owner often reaches a
        Mac, or runs the line, over SSH. So the join reads both options by their exact words first; when one of them
        would cut SSH off, or when an answer is not one that it knows, its root step installs the vault alone, the
        firewall stays off, the join says why and where the owner sets it, and it does not fail. An unknown reading of
        the firewall itself changes nothing and says so."""
        for case, kwargs, words in (
                ("Block all on", {"block": self.BLOCK_ON}, 'its option "Block all incoming connections" is on'),
                ("Block all on, in older words",
                 {"block": "Firewall is set to block all non-essential incoming connections "},
                 'its option "Block all incoming connections" is on'),
                ("built-in software not allowed", {"signed": self.SIGNED_OFF},
                 'its option "Automatically allow built-in software to receive incoming connections" is off'),
                ("an unknown answer for Block all", {"block": "Block all: maybe"},
                 "socketfilterfw gave no known answer for its option Block all"),
                ("an unknown answer for built-in software", {"signed": ""},
                 "socketfilterfw gave no known answer for its option of built-in software")):
            with self.subTest(case):
                self.ran.unlink(missing_ok=True)
                code, out = self.step(firewall=self.OFF, **kwargs)
                self.assertEqual(code, 0, out)
                self.assertNotIn("the firewall step", self.ran.read_text())
                self.assertIn("firewall=" + self.OFF, out)
                self.assertIn("this Mac's firewall stays off: " + words, out)
                self.assertIn("System Settings, Network, Firewall, Options", out)
                self.assertIn("ready=yes", out)
        self.ran.unlink(missing_ok=True)
        code, out = self.step(firewall="")
        self.assertEqual(code, 0, out)
        self.assertNotIn("the firewall step", self.ran.read_text())
        self.assertIn("this Mac's firewall could not be read: socketfilterfw gave no known answer", out)
        self.assertIn("ready=yes", out)

    @unittest.skipUnless((KIT / "app").is_dir(), "the apps' folder app/ is not in this tree (the published repository has none)")
    def test_the_installer_turns_the_firewall_on_with_the_join_steps_command(self):
        """The Mac installer and the join line turn the firewall on with one command: if one of them changes alone,
        a Mac that joins by the line and a Mac that installs the app end with different firewalls."""
        command = shell_value("FIREWALL_ROOT_STEP").split("=", 1)[1][1:-1]
        self.assertIn(command + " ", (KIT / "app/Installer/setup.sh").read_text())

    def test_the_firewall_step_is_the_installers_own_command(self):
        """The join's root step turns the firewall on with the installer's own command, and the join reads it with
        the same program: a wrong path or word would leave every Mac that joins by the line with its firewall off."""
        step = shell_value("FIREWALL_ROOT_STEP").split("=", 1)[1][1:-1]
        command = "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"
        self.assertEqual(step, command)                         # its own words show: a managed Mac says why
        self.assertIn("FIREWALL_STATE=" + command.split(" ", 1)[0] + " ", TEXT)
        program = self.tmp / "socketfilterfw"
        for said, state in (("Firewall is enabled. (State = 1)", "on"), ("Firewall is enabled. (State = 2)", "on"),
                            ("Firewall is disabled. (State = 0)", "off"), ("", "unknown")):
            with self.subTest(said=said):
                program.write_text(f'#!/bin/sh\n[ "$1" = --getglobalstate ] && echo "{said}"\n')
                program.chmod(0o755)
                code, out = run_step("firewall_state", "firewall_state", f"FIREWALL_STATE={program}\n")
                self.assertEqual((code, out.strip()), (0, state), out)

    def test_no_signed_vault_no_name_or_no_fleet_asks_for_nothing_and_says_so(self):
        for kwargs, words in (({"build": 1}, "gave no signed vault"), ({"name": ""}, "no name or no release channel"),
                              ({"fleet": ""}, "no name or no release channel")):
            with self.subTest(**kwargs):
                self.ran.unlink(missing_ok=True)
                code, out = self.step(**kwargs)
                self.assertEqual(code, 0, out)
                self.assertIn(words, out)
                self.assertIn("ready=no", out)
                self.assertNotIn("sudo", self.ran.read_text() if self.ran.exists() else "")

    def test_a_refused_root_step_ends_the_join_in_failure(self):
        code, out = self.step(sudo=1)
        self.assertEqual(code, 0, out)
        self.assertIn("the lines above say why", out)
        self.assertIn("ready=no", out)

    def build(self, url, digest_of=b"zip", track="approved"):
        """vault_build with stub downloads: the manifest names `url` and the SHA-256 of `digest_of`."""
        import hashlib
        digest = hashlib.sha256(digest_of).hexdigest()
        stubs = (shell_value("VAULT_APP") + "\nCHANNEL=https://founderizer.test\nFLEET=0123456789abcdef\n"
                 f"TRACK={track}\nRAN={self.ran}\n"
                 'curl() { printf "curl %s\\n" "$*" >> "$RAN"; while [ "$1" != -o ]; do shift; done; '
                 'printf zip > "$2"; }\n'
                 f'plutil() {{ case "$2" in url) printf "%s" "{url}" ;; sha256) printf "{digest}" ;; hold) printf false ;; '
                 'esac; }\n'
                 'ditto() { mkdir -p "$4/Founderizer.app/Contents/Library/Fleet Vault.app"; }\n')
        return run_step("vault_build", f'vault_build {self.tmp}\n', stubs + shell_function(SCRIPT, "mac_offer"))

    def test_the_build_is_the_channels_own_by_its_sha256(self):
        code, out = self.build("https://founderizer.test/downloads/Founderizer-0.1.68.zip")
        self.assertEqual(code, 0, out)
        ran = self.ran.read_text()
        self.assertIn("-H Founderizer-Fleet: 0123456789abcdef -o", ran)
        self.assertIn("https://founderizer.test/releases/app", ran)
        for url, data in (("https://elsewhere.test/Founderizer.zip", b"zip"),
                          ("https://founderizer.test/../Founderizer.zip", b"zip"),
                          ("https://founderizer.test/downloads/Founderizer.zip", b"another zip")):
            with self.subTest(url=url):
                self.assertNotEqual(self.build(url, data)[0], 0)

    def test_an_early_fleet_asks_for_the_early_track_and_every_other_value_for_the_approved_one(self):
        """PRODUCT.md 4.3, "Two tracks": the manifest of the fleet's own track, as the vault's updater asks for it.
        Only the exact word early asks for the early track; anything else, a placeholder no hub filled included,
        asks for the approved track."""
        for track, asked in (("early", "https://founderizer.test/releases/app?track=early"),
                             ("approved", "https://founderizer.test/releases/app"),
                             ("__FLEET_TRACK__", "https://founderizer.test/releases/app")):
            with self.subTest(track=track):
                self.ran.unlink(missing_ok=True)
                code, out = self.build("https://founderizer.test/downloads/Founderizer-0.1.113.zip", track=track)
                self.assertEqual(code, 0, out)
                self.assertEqual(self.ran.read_text().splitlines()[0].rsplit(" ", 1)[1], asked)

    def root_step(self, signed=0, installer=True, track="approved"):
        """VAULT_ROOT_STEP itself, as this user, with stubs for what only root may do."""
        app = self.tmp / "user" / "Fleet Vault.app"
        (app / "Contents/Resources").mkdir(parents=True)
        if installer:
            (app / "Contents/Resources/install.py").write_text("installer")
        bin_ = self.tmp / "bin"
        bin_.mkdir()
        # ditto is the Mac's, which Linux has not: its stand-in copies the bundle's contents into the stage as
        # `ditto SOURCE DESTINATION` does, and takes no other form.
        for name, body in (("chown", "exit 0"), ("codesign", f'echo "codesign $*" >> {self.ran}; exit {signed}'),
                           ("python3", f'echo "python3 $*" >> {self.ran}'),
                           ("ditto", '[ "$#" -eq 2 ] || exit 64\nmkdir -p "$2" && cp -R "$1"/. "$2"/')):
            (bin_ / name).write_text(f"#!/bin/sh\n{body}\n")
            (bin_ / name).chmod(0o755)
        # The text between the quotes is what sh -c gets; root's own Python is the stub here.
        step = shell_value("VAULT_ROOT_STEP").split("=", 1)[1][1:-1].replace("/usr/bin/python3", "python3")
        done = subprocess.run(["sh", "-c", step, "sh", str(app), "dana", "mini", "http://100.64.0.2:8765",
                               "0123456789abcdef", "https://founderizer.test", "the requirement", track],
                              capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              env={"PATH": f"{bin_}:/usr/bin:/bin"})
        return done.returncode, done.stdout + done.stderr, app

    def test_the_root_step_runs_the_installer_of_its_own_checked_copy(self):
        code, out, app = self.root_step()
        self.assertEqual(code, 0, out)
        codesign, python = self.ran.read_text().splitlines()
        self.assertIn("--verify --deep --strict -R =the requirement /tmp/fleet-vault-root.", codesign)
        stage = codesign.split(" -R =the requirement ", 1)[1]
        self.assertNotIn(str(app), codesign)                # never the copy this user can change
        self.assertTrue(python.startswith(f"python3 {stage}/Contents/Resources/install.py --app {stage} --user dana "
                                          "--agent mini --hub http://100.64.0.2:8765 --store --fleet 0123456789abcdef "
                                          "--channel https://founderizer.test"), python)
        self.assertFalse(Path(stage).exists())              # root's copy goes when the step ends

    def test_only_an_early_fleet_gives_the_installer_a_track(self):
        """The early track reaches the vault's updater only through update.json, which only install.py writes, as
        root. An approved fleet passes no --track: the install.py of an approved build may be older than the flag,
        and it refuses an argument it does not know. Its updater then takes the approved track, the default."""
        for track, passed in (("early", " --track early"), ("approved", ""), ("__FLEET_TRACK__", "")):
            with self.subTest(track=track):
                shutil.rmtree(self.tmp / "user", True)
                shutil.rmtree(self.tmp / "bin", True)
                self.ran.unlink(missing_ok=True)
                code, out, _ = self.root_step(track=track)
                self.assertEqual(code, 0, out)
                python = self.ran.read_text().splitlines()[1]
                self.assertTrue(python.endswith(" --channel https://founderizer.test" + passed), python)

    def test_a_vault_that_fails_its_check_or_carries_no_installer_runs_nothing(self):
        for kwargs, words in (({"signed": 1}, ""), ({"installer": False}, "carries no installer yet")):
            with self.subTest(**kwargs):
                shutil.rmtree(self.tmp / "user", True)
                shutil.rmtree(self.tmp / "bin", True)
                self.ran.unlink(missing_ok=True)
                code, out, _ = self.root_step(**kwargs)
                self.assertNotEqual(code, 0, out)
                self.assertIn(words, out)
                self.assertNotIn("python3", self.ran.read_text() if self.ran.exists() else "")

    def test_the_mac_join_takes_the_vault_before_it_verifies_and_asks_for_root_nowhere_else(self):
        body = shell_function(SCRIPT, "mac")
        self.assertLess(body.index("mac_vault"), body.index("verify_step "))
        self.assertNotIn("sudo", body)
        self.assertEqual([n for n in ("checkout", "current", "reach", "verify_step", "vault_build")
                          if "sudo" in shell_function(SCRIPT, n)], [])


# plutil(1) of macOS 12 and later, for a machine without it: `-extract <key> raw [-expect bool] -o - <file>` of a JSON
# file and no other form. A Mac runs its own, here and in app/Vault/test_update.py (JoinOffer), which CI runs on a Mac.
PLUTIL = """#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
if a[:1] != ["-extract"] or a[2:3] != ["raw"] or a[-3:-1] != ["-o", "-"] or a[3:-3] not in ([], ["-expect", "bool"]):
    sys.exit("this stand-in knows no such form")
try:
    value = json.load(open(a[-1]))[a[1]]
except (ValueError, KeyError, TypeError):
    sys.exit(1)
if value is None or (a[3:-3] and not isinstance(value, bool)):
    sys.exit(1)
print(str(value).lower() if isinstance(value, bool) else len(value) if isinstance(value, (list, dict)) else value)
"""


class MacHold(unittest.TestCase):
    """A Mac does not join while the newest Mac build is on hold at the release channel (backlog B-569): the join would
    install the vault of the held build. The whole Mac join runs here, with a stand-in for each program that would
    change the Mac, and each stand-in writes down that it ran."""

    OFFER = {"version": "0.1.553", "build": 554, "hold": False,
             "url": "https://founderizer.test/downloads/Founderizer-0.1.553.zip",
             "sha256": hashlib.sha256(b"zip").hexdigest()}
    # what a whole join of a new Mac does, in its order
    WHOLE = ["brew install", "checkout", "join", "current", "sudo", "verify"]

    def join(self, *offers, vault=False, fleet="0123456789abcdef", root=False):
        """The join of a new Mac whose channel gives `offers`, one for each read and the last one again: a value as
        JSON, a text as it is, and None for a channel that does not answer. (exit code, output, what ran)."""
        tmp = Path(tempfile.mkdtemp(prefix="fleet-join-hold-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        bin_, ran = tmp / "prefix/bin", tmp / "ran"
        for folder in (bin_, tmp / "tmp", tmp / "offers"):
            folder.mkdir(parents=True)
        ran.touch()
        for i, offer in enumerate(offers):
            if offer is not None:
                (tmp / f"offers/{i}").write_text(offer if isinstance(offer, str) else json.dumps(offer))
        if vault:
            (tmp / "config.json").write_text("{}")
        programs = {
            "brew": f'[ "$1" != --prefix ] || {{ echo {tmp}/prefix; exit 0; }}\necho "brew $1" >> {ran}',
            # no Python that is new enough, so the join has something to install with Homebrew
            "python3": 'case "$*" in *version_info*) exit 1 ;; *server.json*) echo mini ;; '
                       f'*"server.py join"*) echo "join $(cat)" >> {ran} ;; esac',
            "curl": f'for last; do :; done\nwhile [ "$1" != -o ]; do shift; done\ncase "$last" in *.zip) printf zip > "$2"; '
                    f'exit 0 ;; esac\nn=$(cat {tmp}/reads 2>/dev/null || echo 0)\necho $((n + 1)) > {tmp}/reads\n'
                    f'[ "$n" -lt {len(offers)} ] || n={len(offers) - 1}\n'
                    f'[ -f {tmp}/offers/$n ] || exit 22\ncp {tmp}/offers/$n "$2"',
            "ditto": 'mkdir -p "$4/Founderizer.app/Contents/Library/Fleet Vault.app"'}
        for name, body in programs.items():
            (bin_ / name).write_text(f"#!/bin/sh\n{body}\n")
        if sys.platform != "darwin":
            (bin_ / "plutil").write_text(PLUTIL.replace("/usr/bin/env python3", sys.executable))
        for program in bin_.iterdir():
            program.chmod(0o755)
        stubs = (f'PATH={bin_}:$PATH\nTMPDIR={tmp}/tmp\nHOME={tmp}/home\nREPO=git://100.64.0.2/fleet.git\n'
                 f'HUB=http://100.64.0.2:8765\nCHANNEL=https://founderizer.test\nTRACK=early\nFLEET={fleet}\ncode=ABCD\n'
                 f'VAULT_CONFIG={tmp}/config.json\nVAULT_ROOT_STEP=root\nVAULT_REQUIREMENT=ours\n'
                 + shell_value("VAULT_APP") + "\n"
                 f'id() {{ if [ "$1" = -u ]; then echo {0 if root else 501}; else echo dana; fi; }}\n'
                 'sw_vers() { echo 26.6; }\nreach() { :; }\nas_self() { "$@"; }\nas_mac_user() { "$@"; }\n'
                 f'dscl() {{ echo "NFSHomeDirectory: {tmp}/home"; }}\n'
                 f'sudo() {{ echo sudo >> {ran}; }}\nfirewall_state() {{ echo on; }}\nmac_firewall() {{ :; }}\n'
                 + "".join(f'{step}() {{ echo {word} >> {ran}; }}\n' for step, word in
                           (("checkout", "checkout"), ("current", "current"), ("verify_step", "verify"))))
        # a function that this join.sh does not have is left out, so that an older one shows what it installs
        body = "".join(shell_function(SCRIPT, name) for name in ("mac_offer", "mac_hold", "vault_build", "mac_vault", "mac")
                       if f"\n{name}() " in TEXT)
        places = "/opt/homebrew/bin/brew /usr/local/bin/brew"
        self.assertIn(places, body)
        code, out = run_shell(body.replace(places, f"{bin_}/brew") + '\nmac\necho "ready=$ready"\n',
                              extra=stubs + ("FLEET_MAC_USER=dana\n" if root else ""))
        self.assertEqual(os.listdir(tmp / "tmp"), [], "the join left its scratch folder")
        return code, out, ran.read_text().replace("join ABCD", "join").splitlines()

    def refused(self, words, *offers, **kwargs):
        code, out, ran = self.join(*offers, **kwargs)
        self.assertEqual((code, ran), (1, []), out)         # nothing was installed, and the join code is not used
        self.assertIn(words, out)
        self.assertIn("The join installed nothing. Try again later with the same line", out)
        self.assertEqual(out.count("\n"), 1, out)           # one line of plain words and no more

    def test_a_mac_does_not_join_while_the_newest_build_is_held(self):
        for kwargs in ({}, {"root": True}):                 # the line in Terminal, and the installer's run as root
            with self.subTest(**kwargs):
                self.refused("newest Mac build is on hold, so this Mac cannot join yet", dict(self.OFFER, hold=True),
                             **kwargs)

    def test_an_offer_that_cannot_be_read_counts_as_held(self):
        without = {key: {k: v for k, v in self.OFFER.items() if k != key} for key in ("hold", "url", "sha256")}
        for case, offer in (("no answer", None), ("an empty answer", ""), ("a page", "<html>Maintenance</html>"),
                            ("a list", [self.OFFER]), ("half an answer", json.dumps(self.OFFER)[:-9]),
                            ("no hold", without["hold"]), ("hold as the text false", dict(self.OFFER, hold="false")),
                            ("hold as 0", dict(self.OFFER, hold=0)), ("hold as null", dict(self.OFFER, hold=None)),
                            ("hold as an empty list", dict(self.OFFER, hold=[])),
                            ("no address", without["url"]), ("no SHA-256", without["sha256"]),
                            ("another host", dict(self.OFFER, url="https://elsewhere.test/Founderizer.zip"))):
            with self.subTest(case):
                self.refused("could not read from https://founderizer.test whether", offer)

    def test_a_mac_joins_while_the_newest_build_is_released(self):
        code, out, ran = self.join(self.OFFER)
        self.assertEqual((code, ran), (0, self.WHOLE), out)
        self.assertIn("ready=yes", out)

    def test_a_hold_that_comes_during_the_join_keeps_the_vault_away(self):
        code, out, ran = self.join(self.OFFER, dict(self.OFFER, hold=True))
        self.assertEqual((code, ran), (0, [step for step in self.WHOLE if step != "sudo"]), out)
        self.assertIn("newest Mac build is on hold. Run the line again later.", out)
        self.assertIn("ready=no", out)

    def test_a_mac_that_takes_no_build_is_not_stopped_by_a_hold(self):
        """A Mac that has its vault runs the line again (its token, its service), and a hub without an id at the
        release channel gives a Mac no vault: neither takes the held build."""
        for case, kwargs in (("its vault is there", {"vault": True}), ("no id at the channel", {"fleet": ""})):
            with self.subTest(case):
                code, out, ran = self.join(dict(self.OFFER, hold=True), **kwargs)
                self.assertEqual((code, ran), (0, [step for step in self.WHOLE if step != "sudo"]), out)


class CodeReach(unittest.TestCase):
    """The hub's port 9418 in the first check (`code_reach`, after the hub's health in `reach`): a Tailscale rule that
    drops that port made the two clones of `checkout` wait about two minutes each before the join stopped (a customer's
    join of 16 November 2026). Now the code comes over the hub's own port (REPO_HTTP, hub feature code_over_hub_port)
    when the connection itself timed out: curl ends with 28 and no connect time. The stand-in curl answers as a real one
    did on this machine: git daemon ends the request at once (56), a closed port refuses it (7), and a dropped one times
    out (28)."""

    def run_check(self, repo="git://100.64.0.2/fleet.git", ended=56, connect="0.000179"):
        with tempfile.TemporaryDirectory() as folder:
            ran = Path(folder) / "ran"
            stubs = (f"REPO={repo}\nREPO_HTTP=http://100.64.0.2:8765/code/fleet.git\nRAN={ran}\n"
                     f'curl() {{ printf "curl %s\\n" "$*" >> "$RAN"; printf "%s" "{connect}"; return {ended}; }}\n')
            code, out = run_step("code_reach", 'code_reach\necho "went-on with $REPO"', stubs)
            return code, out, ran.read_text() if ran.exists() else ""

    def test_only_a_connection_that_timed_out_moves_the_code_to_the_hubs_own_port(self):
        for connect in ("0.000000", "0,000000"):
            code, out, _ = self.run_check(ended=28, connect=connect)
            self.assertEqual(code, 0, out)
            self.assertIn("the hub's port 9418 does not answer this machine: its code comes over the hub's port 8765",
                          out)
            self.assertIn("went-on with http://100.64.0.2:8765/code/fleet.git", out)
        # git daemon that ends the request, a refused port, a port that answered and then took the whole time, and a
        # curl that cannot make the request: the join goes on to git://, and the clone says what it meets.
        for ended, connect in ((56, "0.000179"), (52, "0.004000"), (7, "0.000000"), (28, "0.004000"), (1, "0.000000"),
                               (0, "0.000412")):
            with self.subTest(ended=ended, connect=connect):
                code, out, _ = self.run_check(ended=ended, connect=connect)
                self.assertEqual(code, 0, out)
                self.assertIn("went-on with git://100.64.0.2/fleet.git", out)

    def test_it_asks_the_port_of_the_code_with_no_curlrc_and_no_proxy_and_a_short_time(self):
        for repo, url in (("git://100.64.0.2/fleet.git", "http://100.64.0.2:9418/"),
                          ("git://100.64.0.2:9419/fleet.git", "http://100.64.0.2:9419/"),
                          ("git://[fd7a:115c:a1e0::2]/fleet.git", "http://[fd7a:115c:a1e0::2]:9418/"),
                          ("git://[fd7a:115c:a1e0::2]:9419/fleet.git", "http://[fd7a:115c:a1e0::2]:9419/")):
            with self.subTest(repo=repo):
                code, out, ran = self.run_check(repo=repo)
                self.assertEqual(code, 0, out)
                self.assertEqual(ran.split(), ["curl", "-q", "-s", "--noproxy", "*", "-o", "/dev/null",
                                               "--connect-timeout", "10", "-m", "15", "-w", "%{time_connect}", url])

    def test_a_code_that_is_not_the_hubs_git_is_not_asked(self):
        for repo in ("/home/fleet/fleet.git", "https://example.com/founderizer.git"):
            with self.subTest(repo=repo):
                code, out, ran = self.run_check(repo=repo, ended=28, connect="0.000000")
                self.assertEqual((code, ran), (0, ""), out)

    def test_the_first_check_asks_it_after_the_hubs_health(self):
        body = shell_function(SCRIPT, "reach")
        self.assertLess(body.index("/health"), body.index("code_reach"))
        for path in ("linux", "mac"):
            self.assertIn("    reach\n", shell_function(SCRIPT, path))
        # The one stop is the clone's, after both ways, and an app reads it as the same cause as before (InstallCause's
        # row "could not get the founderizer repository").
        self.assertNotIn("stop ", shell_function(SCRIPT, "code_reach"))
        self.assertIn('stop "Could not get the Founderizer repository from $tried. ', shell_function(SCRIPT, "checkout"))


class CodeOnlyRepository(unittest.TestCase):
    """A real repository in the form of the hub's code-only repository (route 2 of the keyed configuration ref): main
    holds the code with lifecycle.py and the published placeholder team.json, and config is a commit of release.json
    alone on top of it; HEAD is main. The clone of config gives no fleet tree; the clone with no ref, when the clone of
    config failed once, gives main, which is no checkout of a hub that has a configuration ref (the Door area's MUST 2
    on 460daac35). A bug here takes the release code with the placeholder team.json as a fleet tree, and every later
    run stands on main, for good. A hub from before the split, with no config at all, still clones its main."""

    def repository(self, folder, config=True):
        bare, work = Path(folder) / "code.git", Path(folder) / "work"
        def git(*args, at=work):
            subprocess.run(["git", "-C", str(at), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True,
                           capture_output=True)
        work.mkdir()
        git("init", "-q", "-b", "main")
        (work / "lifecycle.py").write_text("# the code\n")
        (work / "team.json").write_text('{"name": "placeholder"}\n')
        git("add", "-A")
        git("commit", "-q", "-m", "a release")
        if config:
            git("checkout", "-q", "-b", "config")
            git("rm", "-q", "lifecycle.py", "team.json")
            (work / "release.json").write_text("{}\n")
            git("add", "-A")
            git("commit", "-q", "-m", "the carrier")
            git("checkout", "-q", "main")
        subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True, capture_output=True)
        return bare

    def clone(self, config, config_clone_fails):
        with tempfile.TemporaryDirectory() as folder:
            bare = self.repository(folder, config)
            refused = Path(folder) / "refused"
            stubs = ("as_self() { \"$@\"; }\n"
                     + (f"git() {{ case \"$*\" in clone*\"-b config\"*) echo it >> {refused}; return 128 ;; esac; "
                        "command git \"$@\"; }\n" if config_clone_fails else ""))
            code, out = run_step("clone", f'clone "{folder}/kit" as_self "{bare}" && echo cloned || echo none',
                                 stubs + shell_function(SCRIPT, "fleet_tree"))
            if config_clone_fails:
                self.assertTrue(refused.exists(), "the clone of config was not the one that failed")
                refused.unlink()
            said = "cloned" if "cloned" in out.split() else "none" if "none" in out.split() else out  # git's words too
            return said, sorted(p.name for p in Path(folder).iterdir())

    def test_the_old_worker_install_takes_no_code_only_tree(self):
        """install-worker.sh (the old path with --repo) clones as join.sh does: the configuration ref, a clone with no ref
        only from a repository with no configuration ref, and only a tree of the fleet; else it removes what it cloned
        and stops (Door's list of the readers of route 2's carrier, item 4). A bug here starts a worker on the release
        code with the placeholder team.json."""
        real_git = shutil.which("git")
        for config, config_fails, went in ((True, False, False), (True, True, False), (False, False, True)):
            with self.subTest(config=config, config_fails=config_fails), tempfile.TemporaryDirectory() as folder:
                bare, stubs = self.repository(folder, config), Path(folder) / "bin"
                stubs.mkdir()
                (stubs / "python3").write_text("#!/bin/sh\necho would-run-the-worker\n")
                (stubs / "python3").chmod(0o755)
                refused = Path(folder) / "refused"
                if config_fails:            # the clone of config fails once: the plain clone then gives main
                    (stubs / "git").write_text(f'#!/bin/sh\ncase "$*" in clone*"-b config"*) echo it >> {refused}; '
                                               f'exit 128 ;; esac\nexec {real_git} "$@"\n')
                    (stubs / "git").chmod(0o755)
                done = subprocess.run(["sh", str(KIT / "install-worker.sh"), "--agent", "w", "--repo", str(bare),
                                       "--directory", f"{folder}/worker"], capture_output=True, text=True,
                                      env={"PATH": f"{stubs}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
                                           "HOME": folder})
                self.assertEqual(done.returncode == 0, went, done.stdout + done.stderr)
                self.assertEqual((Path(folder) / "worker").exists(), went)
                self.assertEqual("would-run-the-worker" in done.stdout, went)
                self.assertEqual(refused.exists(), config_fails)        # the config clone was the one that failed

    def test_a_clone_of_the_code_only_repository_is_no_checkout(self):
        self.assertEqual(self.clone(config=True, config_clone_fails=False), ("none", ["code.git", "work"]))
        self.assertEqual(self.clone(config=True, config_clone_fails=True), ("none", ["code.git", "work"]))
        self.assertEqual(self.clone(config=False, config_clone_fails=False), ("cloned", ["code.git", "kit", "work"]))


class CodeOverTheHubsPort(unittest.TestCase):
    """The fleet's code over the hub's own port (hub feature code_over_hub_port; the plan install-auto-repair, part 2):
    a clone that git:// does not give comes from REPO_HTTP; a checkout of this hub's git:// address that cannot fetch
    takes REPO_HTTP as its origin, when that gives it; and the address that worked (REPO) goes on to the server
    service and to the root helper. git is a stand-in function that answers each address as the case says."""

    GIT = "git://100.64.0.2/fleet.git"
    HTTP = "http://100.64.0.2:8765/code/fleet.git"

    def run_with(self, name, call, works, repo=None, origin=None, carrier=(), folders=None, leftover=False):
        """`works`: the addresses whose clone and fetch work. `origin`: the origin of the checkout that `take` reads.
        `carrier`: the addresses whose clone or fetch gives only the code (route 2 of the keyed configuration ref).
        `folders`: a list that gets the names in the work folder after the call. `leftover`: a clone folder that a
        stopped run left is there first. REPO_GIT and REPO_HTTP are made by the script's own lines (ADDRESSES)."""
        with tempfile.TemporaryDirectory() as folder:
            ran = Path(folder) / "ran"
            if leftover:
                (Path(folder) / "fleet-server.partial" / "half").mkdir(parents=True)
            stubs = (f"HUB=http://100.64.0.2:8765\nREPO={repo or self.GIT}\n{ADDRESSES}\nRAN={ran}\n"
                     f"ORIGIN={origin or self.GIT}\nWORKS='{' '.join(works)}'\nHERE={folder}\n"
                     f"CARRIER='{' '.join(carrier)}'\nCLONED=\n"
                     "as_self() { \"$@\"; }\n"
                     "python3() { return 0; }\n"
                     "git() {\n"
                     '    printf "git %s\\n" "$*" >> "$RAN"\n'
                     '    case "$*" in\n'
                     '        *"remote get-url origin"*) printf "%s\\n" "$ORIGIN" ;;\n'
                     '        *"remote set-url origin "*) for a; do ORIGIN=$a; done ;;\n'
                     '        *"fetch -q origin"*) case " $WORKS " in *" $ORIGIN "*) return 0 ;; esac; return 128 ;;\n'
                     '        *"rev-parse"*) printf "%s\\n" 0123456789abcdef0123456789abcdef01234567 ;;\n'
                     '        *"cat-file -e HEAD:"*) case " $CARRIER " in *" $CLONED "*) return 1 ;; esac ;;\n'
                     '        *"cat-file -e "*) case " $CARRIER " in *" $ORIGIN "*) return 1 ;; esac ;;\n'
                     '        *clone*) for b; do last=$b; done; [ ! -e "$last" ] || return 128\n'
                     '            for a in $WORKS; do case "$*" in *" $a "*) CLONED=$a\n'
                     '            mkdir -p "$last"; return 0 ;; esac; done; return 128 ;;\n'
                     "    esac\n"
                     "}\n")
            code, out = run_step(name, call, stubs + shell_function(SCRIPT, "clone")
                                 + shell_function(SCRIPT, "fleet_tree") + shell_function(SCRIPT, "hub_git")
                                 + (shell_function(SCRIPT, "take") if name == "checkout" else ""))
            if folders is not None:
                folders.extend(sorted(p.name for p in Path(folder).iterdir() if p.name != "ran"))
            return code, out, [line for line in ran.read_text().splitlines() if " cat-file " not in line] \
                if ran.exists() else []

    def test_a_clone_that_git_does_not_give_comes_from_the_hubs_own_port(self):
        call = 'checkout "$HERE/fleet-server" as_self\necho "repo=$REPO"'
        code, out, ran = self.run_with("checkout", call, [self.HTTP])
        self.assertEqual(code, 0, out)
        self.assertIn(f"repo={self.HTTP}", out)
        self.assertEqual([line.split()[-2] for line in ran if " clone " in line], [self.GIT, self.GIT, self.HTTP])
        # git:// that gives it: the address stays, and the hub's port is not asked
        code, out, ran = self.run_with("checkout", call, [self.GIT])
        self.assertEqual((code, len([line for line in ran if " clone " in line])), (0, 1), out)
        self.assertIn(f"repo={self.GIT}", out)

    def test_a_git_address_that_gives_only_the_code_leaves_no_checkout(self):
        """From the hub's last step of the keyed configuration ref (route 2), its git:// address gives only the code,
        or a commit of release.json alone: a clone of it leaves no folder and the hub's own port gives the checkout; a
        checkout whose fetch gives it moves to the hub's port and takes nothing of git://; with the hub's port the
        same, the join stops with both addresses (the Door area's MUST on route 2). A bug here leaves a folder with no
        lifecycle.py, on which the next step stops, and each later run of the line takes it and stops for good."""
        call = 'checkout "$HERE/fleet-server" as_self\necho "repo=$REPO"'
        folders = []
        code, out, ran = self.run_with("checkout", call, [self.GIT, self.HTTP], carrier=[self.GIT], folders=folders)
        self.assertEqual(code, 0, out)
        self.assertIn(f"repo={self.HTTP}", out)
        self.assertEqual([line.split()[-2] for line in ran if " clone " in line], [self.GIT, self.HTTP])
        self.assertEqual(folders, ["fleet-server"])                 # no .partial folder stays
        folders = []
        code, out, ran = self.run_with("checkout", call, [self.GIT], carrier=[self.GIT], folders=folders)
        self.assertEqual(code, 1, out)
        self.assertIn(f"Could not get the Founderizer repository from {self.GIT} or from {self.HTTP}.", out)
        self.assertEqual(folders, [])                               # nothing that a later run would take
        call = 'take "$HERE" as_self && echo "took from $ORIGIN, repo=$REPO" || echo "kept $ORIGIN, repo=$REPO"'
        code, out, ran = self.run_with("take", call, [self.GIT, self.HTTP], carrier=[self.GIT])
        self.assertIn(f"took from {self.HTTP}, repo={self.HTTP}", out)
        self.assertEqual([line.split()[-1] for line in ran if " merge " in line],
                         ["0123456789abcdef0123456789abcdef01234567"])      # the commit that rev-parse gave
        code, out, ran = self.run_with("take", call, [self.GIT], carrier=[self.GIT])
        self.assertIn(f"kept {self.GIT}, repo={self.GIT}", out)
        self.assertFalse([line for line in ran if " merge " in line], ran)

    def test_after_the_keyed_ref_a_git_checkout_moves_to_the_hubs_port(self):
        """From the last step of the keyed configuration ref, the hub gives REPO on its own port, and REPO_GIT is still
        its git:// address, made from HUB: a checkout of that address, whose fetch gives only the code, moves to the
        port (the Door area's MUST 1 on 460daac35). A bug here makes REPO_GIT the port too, so the checkout stays on
        git:// at its last commit, and the server service fetches the carrier on every run, for good. And a clone
        folder that a stopped run left is made again, not a stop at both addresses."""
        call = 'take "$HERE" as_self && echo "took from $ORIGIN, repo=$REPO" || echo "kept $ORIGIN, repo=$REPO"'
        code, out, ran = self.run_with("take", call, [self.GIT, self.HTTP], repo=self.HTTP, carrier=[self.GIT])
        self.assertIn(f"took from {self.HTTP}, repo={self.HTTP}", out)
        code, out = run_shell("HUB=http://100.64.0.2:8765\nREPO=http://100.64.0.2:8765/code/founderizer.git\n"
                              + ADDRESSES + '\necho "$REPO_GIT $REPO_HTTP"\n')
        self.assertEqual(out.split(), ["git://100.64.0.2/founderizer.git",
                                       "http://100.64.0.2:8765/code/founderizer.git"])
        code, out = run_shell("HUB=http://[fd7a:115c:a1e0::5]\nREPO=http://[fd7a:115c:a1e0::5]/code/founderizer.git\n"
                              + ADDRESSES + '\necho "$REPO_GIT"\n')
        self.assertEqual(out.split(), ["git://[fd7a:115c:a1e0::5]/founderizer.git"])     # IPv6 with no port
        call = 'checkout "$HERE/fleet-server" as_self\necho "repo=$REPO"'
        folders = []
        code, out, ran = self.run_with("checkout", call, [self.GIT], leftover=True, folders=folders)
        self.assertEqual(code, 0, out)
        self.assertEqual(folders, ["fleet-server"])

    def test_a_checkout_of_an_older_name_of_the_hubs_repository_moves_too(self):
        """The hub serves its older names too (fleet-pilot.git), and route 2 gives only the code under each: a checkout
        whose origin is such a name on the hub's host moves to the port as the current name does (the Door area's
        SHOULD 5 on clone-check round 2). And a port that gives only the code too moves nothing, and the old address
        goes back (the tree check after the move)."""
        old = "git://100.64.0.2/fleet-pilot.git"
        call = 'take "$HERE" as_self && echo "took from $ORIGIN, repo=$REPO" || echo "kept $ORIGIN, repo=$REPO"'
        code, out, ran = self.run_with("take", call, [old, self.HTTP], origin=old, carrier=[old])
        self.assertIn(f"took from {self.HTTP}, repo={self.HTTP}", out)
        code, out, ran = self.run_with("take", call, [self.GIT, self.HTTP], carrier=[self.GIT, self.HTTP])
        self.assertIn(f"kept {self.GIT}, repo={self.GIT}", out)
        self.assertEqual([line.split()[-1] for line in ran if "set-url" in line], [self.HTTP, self.GIT])
        # another hub whose number starts with this hub's (100.64.0.20 after 100.64.0.2) is no address of this hub
        near = "git://100.64.0.20/fleet.git"
        code, out, ran = self.run_with("take", call, [self.HTTP], origin=near)
        self.assertIn(f"kept {near}, repo={self.GIT}", out)
        self.assertFalse([line for line in ran if "set-url" in line], ran)

    def test_both_ways_refused_stop_the_join_with_both_addresses(self):
        call = 'checkout "$HERE/fleet-server" as_self\necho went-on'
        code, out, ran = self.run_with("checkout", call, [])
        self.assertEqual(code, 1, out)
        self.assertIn(f"Could not get the Founderizer repository from {self.GIT} or from {self.HTTP}. Check the "
                      "Tailscale access rules for the hub's ports 8765 and 9418.", out)
        self.assertNotIn("went-on", out)
        # The first check moved the code already: the hub's port is tried, and once.
        code, out, ran = self.run_with("checkout", call, [], repo=self.HTTP)
        self.assertEqual(code, 1, out)
        self.assertEqual([line.split()[-2] for line in ran if " clone " in line], [self.HTTP, self.HTTP])

    def test_a_checkout_of_this_hub_that_cannot_fetch_takes_the_hubs_own_port(self):
        call = 'take "$HERE" as_self && echo "took from $ORIGIN, repo=$REPO" || echo "kept $ORIGIN, repo=$REPO"'
        code, out, _ = self.run_with("take", call, [self.HTTP])
        self.assertEqual(code, 0, out)
        self.assertIn("takes its code over the hub's own port (http://100.64.0.2:8765) from now on", out)
        self.assertIn(f"took from {self.HTTP}, repo={self.HTTP}", out)
        # The hub's port does not give it either: the origin goes back, and the checkout stays as it is.
        code, out, _ = self.run_with("take", call, [])
        self.assertIn(f"kept {self.GIT}, repo={self.GIT}", out)
        # A checkout of another address, or one whose fetch works, keeps its origin.
        stranger = "git://198.51.100.9/fleet.git"
        code, out, ran = self.run_with("take", call, [self.HTTP], origin=stranger)
        self.assertIn(f"kept {stranger}, repo={self.GIT}", out)
        self.assertFalse([line for line in ran if "set-url" in line], ran)
        code, out, ran = self.run_with("take", call, [self.GIT])
        self.assertIn(f"took from {self.GIT}, repo={self.GIT}", out)
        self.assertFalse([line for line in ran if "set-url" in line], ran)

    def test_a_checkout_that_an_earlier_run_moved_keeps_the_hubs_own_port(self):
        """A second run of the line (the app's retry, or the owner's): the checkout's origin is REPO_HTTP already, and
        what follows it (the server service, the root helper) gets that address too, where REPO stayed git:// because
        the first check found port 9418 refused, not dropped (a review of 16 November 2026)."""
        call = 'take "$HERE" as_self && echo "took from $ORIGIN, repo=$REPO"'
        code, out, ran = self.run_with("take", call, [self.HTTP], origin=self.HTTP)
        self.assertEqual(code, 0, out)
        self.assertIn(f"took from {self.HTTP}, repo={self.HTTP}", out)
        self.assertFalse([line for line in ran if "set-url" in line], ran)
        call = 'mkdir -p "$HERE/fleet-server/.git"\ncheckout "$HERE/fleet-server" as_self\necho "repo=$REPO"'
        code, out, ran = self.run_with("checkout", call, [self.HTTP], origin=self.HTTP)
        self.assertEqual(code, 0, out)
        self.assertIn(f"repo={self.HTTP}", out)
        self.assertFalse([line for line in ran if "clone" in line], ran)

    def test_a_dropped_port_moves_this_hubs_checkout_at_once(self):
        """The first check found port 9418 dropped (REPO is REPO_HTTP): a checkout of this hub's git:// address moves
        at once, with no fetch over git:// first, which would wait about two minutes for git's own time-out."""
        call = 'take "$HERE" as_self && echo "took from $ORIGIN, repo=$REPO"'
        code, out, ran = self.run_with("take", call, [self.HTTP, self.GIT], repo=self.HTTP)
        self.assertEqual(code, 0, out)
        self.assertIn(f"took from {self.HTTP}, repo={self.HTTP}", out)
        moves = [line for line in ran if " fetch " in line or "set-url" in line]
        self.assertTrue(moves[0].endswith(f"remote set-url origin {self.HTTP}"), ran)

    def test_the_address_that_worked_goes_on_to_the_service_and_the_root_helper(self):
        code, out = run_shell("HUB=http://100.64.0.2:8765\nREPO=git://100.64.0.2/founderizer.git\n" + ADDRESSES
                              + '\necho "$REPO_GIT $REPO_HTTP"\n')
        self.assertEqual(out.split(), ["git://100.64.0.2/founderizer.git",
                                       "http://100.64.0.2:8765/code/founderizer.git"])
        self.assertIn('as_worker env FLEET_REPO_USED="$REPO" python3 "/home/$WORKER/fleet-server/server.py" join',
                      shell_function(SCRIPT, "linux"))
        self.assertIn('"$runner" env FLEET_REPO_USED="$REPO" "$prefix/bin/python3" "$HOME/fleet-server/server.py" join',
                      shell_function(SCRIPT, "mac"))
        self.assertIn('--repo "$REPO"', shell_function(SCRIPT, "agent_helper"))


if __name__ == "__main__":
    unittest.main()
