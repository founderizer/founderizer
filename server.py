#!/usr/bin/env python3
"""The Fleet server service (owner feature servers): one on each server that joined with a join code, as the OS user of
its agents (fleet on Linux, the Mac user on a Mac). Standard library only.

    python3 server.py join --hub URL --kind linux|mac [--ssh-port N]    once, from the join line (join.sh); the join
                                                                        code comes on standard input
    python3 server.py service                                           write and start this server's service again
    python3 server.py run                                               the service

The service sends the server's reading every five minutes, takes the server's jobs from the hub and updates its own
checkout when it has no job. With no job it also brings this machine's vault broker onto the vault.py of that
checkout, through the second root command the installers put in place (hubsetup.vault_program_script): a release
reaches every checkout here and never the broker's root-owned copy, so without that step a release that changed
vault.py left the broker behind while this machine reported the new revision.

Three job kinds. install: an agent. Its steps on Linux: the agent's own OS user fleet-<agent>, then its
runtime, its checkout ~fleet-<agent>/fleet-<agent>, its service and the runtime's sign-in
when that user is not signed in (Codex: a link and a code in Fleet; Claude Code: the sign-in that the hub drives for
that agent, machine_signin, which the owner finishes in the app and never in a terminal). Everything of one agent is
in that user's home at mode 700, so no other agent of the machine can read its runtime credential or its vault token. This service has no root, so the user is made by the one root command the
installers put in place (/usr/local/sbin/fleet-agent-user, hubsetup.agent_helper) and the rest is run as that user
through the one sudoers line beside it. A Mac runs one agent, as this service's own user, the desktop account (PRODUCT.md
P2), and an agent from before the move runs as this service's user too: there every step is this service's own user.
The hub holds an agent of that kind beside another (one OS user for each agent). prepare: the other runtime of an agent
on this server, before the owner switches it, with the same runtime and sign-in steps, under that agent's own user;
it changes no agent, checkout or service. rename: an agent the owner gave a new name (agent_rename): its checkout, its
agent key and its service move to the new name under the OS user it already has, so it keeps its runtime and its
sign-in. remove: an agent the owner deleted (agent_remove): its service and session end, then what is its own goes, and
nothing of another agent: on Linux its own OS user with its whole home, through the same root command
(`fleet-agent-user --remove=fleet-<agent>`); where its home is this service's own (a Mac, or an agent from before the move), its
checkout and its files there, by name. The service runs no AI session and reads no secret. Its key is
~/.fleet/server.key (mode 600); the hub keeps only its SHA-256, and it opens only this server's routes.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import plistlib
import pwd
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import lifecycle
import onboard
import ports
from lifecycle import shown_name      # a name as the apps show it

KIT = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
FLEET = os.path.join(HOME, ".fleet")
KEY_FILE = os.path.join(FLEET, "server.key")
CONF_FILE = os.path.join(FLEET, "server.json")
LABEL, UNIT = "com.agentfleet.server", "fleet-server.service"
REPORT_EVERY = 300              # seconds between readings
# A move of this checkout that failed for a passing reason (Service.update: a start check that did not end in time, a
# git call that failed under load) waits before its next try of the same revision: this many seconds, doubled with
# each failed try, and never longer than the cap.
UPDATE_RETRY_FIRST, UPDATE_RETRY_CAP = 60, 1800
# The features of this service that the hub reads: it reports its status while a job runs too (beating), so the
# hub tells a long step of a live server from a server that stopped, with no clock of its own (plan C2).
JOB_HEARTBEAT = "job_heartbeat"
NAMES_FEATURE = "server_names"  # it takes a new name from the hub (adopt): hub.NAMES_FEATURE
KEY_FEATURE = "rename_key"      # its rename job moves the agent's key file (carry_key): hub.KEY_FEATURE
INSTALL_KEY = "install_key"     # its install job registers the new agent's key (key_step): hub.INSTALL_KEY
MODEL_ACCOUNTS = "model_accounts"  # its install job takes an agent of a model account with no sign-in and a pinned
                                  # program (install): lifecycle.FEATURES has the same name for the helper
# its reading of the browser parts reads the step lines of root's ports file and keeps the rows beside them
# (lifecycle.browser_reading, `step_ports`): a writer of the file writes one only then; lifecycle.FEATURES has the same
# name for the helper
STEP_PORT_LINES = "step_port_lines"
POLL = 5                        # seconds between looks for a job
CHROME_SETTLES = 30             # seconds from Chrome's start to the reading that says whether it answers
SIGN_IN_WAIT = 900              # seconds a sign-in may take
SIGN_IN_JOB_LOOK = 30           # seconds between two looks, in that wait, at whether the hub still has the job open
HELPER_WAIT = 120               # seconds for a new agent's own helper to reach the hub, before its sign-in can start
PATH_ENV = os.pathsep.join([os.path.join(HOME, ".local", "bin"), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin",
                            "/usr/sbin", "/sbin"])
# The runtimes this service installs, with the word the owner reads for each (lifecycle.RUNTIMES): one that the fleet
# drives a sign-in for, and one whose program the fleet downloads itself at its pin (`pinned`). Another runtime is
# none of this service's business.
LABELS = {name: e["label"] for name, e in lifecycle.RUNTIMES.items() if e["sign_in"] or e["pinned"]}
NAME = re.compile(r"[a-z][a-z0-9-]{1,30}")
# One agent's own OS user (hubsetup.AGENT_USER), the one root command that makes it (hubsetup.HELPER), and the PATH
# of a command run as that user: the machine's alone. Its own ~/.local/bin came first, so a program that the agent put
# there (systemctl, git, mv) ran in place of the machine's, outside its manager (Tess T-12928 finding 3).
AGENT_USER = "fleet-%s"
USER_NAME = re.compile(r"fleet-[a-z][a-z0-9-]{1,25}")       # a user a job names: an agent keeps it after a rename
AGENT_HELPER = "/usr/local/sbin/fleet-agent-user"
AGENT_PATH = os.pathsep.join(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"])
# The agent's own code (a program in its home, its runtime, its checkout's code) runs as a service of the agent's own
# manager (user@<uid>.service), with its hidden /proc, its memory limit and its temporary folder
# (hubsetup.agents_apart), never as sudo's child in system.slice. --same-dir keeps the folder, --wait and --pipe the
# exit status, input and output, so the caller sees what it saw before (systemd 255 of Ubuntu 24.04).
IN_MANAGER = ["/usr/bin/systemd-run", "--user", "--quiet", "--pipe", "--wait", "--collect", "--same-dir",
              "--service-type=exec", f"--setenv=PATH={AGENT_PATH}", "--"]


def in_manager(home):
    """IN_MANAGER from the agent's own home: --same-dir would give the manager this service's own folder, which sits
    under a home of mode 700 that the agent may not enter, so the unit could not start (Tess T-13046 finding 1)."""
    return [f"--working-directory={home}" if a == "--same-dir" else a for a in IN_MANAGER]
# The live proof's listener (Service.prove_port), as an agent and by the system's own Python, never one of the agent's
# PATH: it takes the agent's lock of the port that it tries (lifecycle.BROWSER_LOCK for the DevTools port, which the
# start of its browser takes too; lifecycle.STEP_LOCK for the step port, which the step's bind takes) for five seconds
# at most, then 127.0.0.1:<port> (SO_REUSEADDR: a connection that ended a moment ago holds no port), says `ready`
# (`taken` where something holds the port, `locked` where the lock stays taken), takes each connection, and ends when
# its standard input closes, or after 15 seconds.
PROOF_PYTHON = "/usr/bin/python3"
PROOF_LISTENER = ("import fcntl, os, select, socket, sys, time\n"
                  "lock, port = sys.argv[1], int(sys.argv[2])\n"
                  "os.makedirs(os.path.dirname(lock), mode=0o700, exist_ok=True)\n"
                  "held = open(lock, 'a')\n"
                  "end = time.monotonic() + 5\n"
                  "while True:\n"
                  "    try:\n"
                  "        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                  "        break\n"
                  "    except OSError:\n"
                  "        if time.monotonic() > end:\n"
                  "            print('locked', flush=True)\n"
                  "            sys.exit(0)\n"
                  "        time.sleep(0.1)\n"
                  "s = socket.socket()\n"
                  "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                  "try:\n"
                  "    s.bind(('127.0.0.1', port))\n"
                  "    s.listen(8)\n"
                  "except OSError:\n"
                  "    print('taken', flush=True)\n"
                  "    sys.exit(0)\n"
                  "print('ready', flush=True)\n"
                  "end = time.monotonic() + 15\n"
                  "while time.monotonic() < end:\n"
                  "    ready = select.select([s, sys.stdin], [], [], max(0.0, end - time.monotonic()))[0]\n"
                  "    if sys.stdin in ready:\n"
                  "        break\n"
                  "    if s in ready:\n"
                  "        s.accept()[0].close()\n")
# This machine's vault broker: the root-owned copy of vault.py it runs (hubsetup.VAULT_LIB), and the other root
# command the installers put in place, which brings that copy onto the vault.py of the fleet's configuration ref
# (hubsetup.VAULT_UPDATE). A release reaches every checkout here and never that copy, so this service asks for it.
VAULT_PROGRAM = "/usr/local/lib/fleet-vault/vault.py"
VAULT_HELPER = "/usr/local/sbin/fleet-vault-program"
# The marks of a vault program of the keyed and of the local source (vault.PROGRAM_SOURCE_MARK + "keyed)" or "local)"),
# and how often this service runs such a program while nothing else does: the hub's last step of the keyed
# configuration ref waits for a read of each server's from its new source within 7 days (the coordinator's validator,
# VS-S2), so 3 days leaves a missed run. The local source too, so that a hub machine with this service tries a failed
# first run again (the Vault area's read of 28 November 2026, nit a).
VAULT_KEYED_MARK = "# Its source (vault.py configure --source keyed)"
VAULT_READ_MARKS = (VAULT_KEYED_MARK, "# Its source (vault.py configure --source local)")
VAULT_READ_EVERY = 3 * 24 * 3600
VAULT_EVERY = 600               # seconds before a try that did not settle it is made again
EGRESS_CONTROL = "/run/founderizer-egress/control.sock"     # vault.EGRESS_CONTROL: the outgoing gate's control socket
EGRESS_RULES = "/etc/founderizer-egress/rules.nft"          # vault.EGRESS_RULES: root's, there while the gate is on
EGRESS_LOADED = "/run/founderizer-egress-table"             # vault.EGRESS_LOADED: root's word on the kernel's table
EGRESS_KEPT = 20000             # rows of the gate's counts that wait here while the hub does not take them
HOME_PYTHON = "/usr/bin/python3"    # the system's Python, for the home reading (homes_round): never one on a PATH
HOME_READING_MOST = 2 * 1024 * 1024     # characters of one agent's home reading that the service posts
HOME_READING_TIME = 60          # seconds of one agent's home reading, ended by /usr/bin/timeout as that agent
HOME_READING_AGAIN = 3600       # seconds after a hub's 404 before the service tries its home readings again
HOME_READING_WAIT = HOME_READING_TIME + 30      # seconds that the service waits for one reading's output, at most
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# The words of `fleet.py install-pinned` when an address of the pin could not be reached: fleet.install_pinned names
# the failure of each address by its exception ("could not be downloaded (x.ai: URLError; …)"). A refused address
# (HTTPError), a file with other bytes and a full disk are no network failure, and are not tried again.
PINNED_OFFLINE = re.compile(r"could not be downloaded \([^)]*\b(?:URLError|TimeoutError|timeout|gaierror|"
                            r"ConnectionError|ConnectionResetError|ConnectionRefusedError|ConnectionAbortedError|"
                            r"BrokenPipeError|RemoteDisconnected|IncompleteRead|SSLEOFError)\b")
# The proof that a pinned program runs (Service.program_answers), as one script in the way of onboard.CLAUDE_CHANNEL:
# the program starts once as a session of the agent starts it, in a folder of its own that goes again at the end
# (Lifecycle.acp_model_options), and answers ACP's `initialize` (acp_runner.read_models), with no account, no key and
# no prompt. It runs as the agent's own user in the agent's checkout, whose acp_programs, acp_runner and lifecycle it
# imports. Arguments: the runtime and the program's path. It ends 0 when the program answered, else 1 with the reason.
PINNED_ANSWERS = r"""
import os, shlex, sys, uuid
import acp_programs, acp_runner, lifecycle

name, program = sys.argv[1], sys.argv[2]
adapter = acp_programs.adapter(lifecycle.runtime_fact(name, "acp_adapter"), os.path.expanduser("~"))
session = str(uuid.uuid4())
try:
    adapter.prepare(session)
    argv = [program] + shlex.split(lifecycle.runtime_fact(name, "acp_command") or "")[1:]
    _options, error = acp_runner.read_models(argv, os.getcwd(), acp_runner.started_env(name, adapter, session, None),
                                             adapter, "initialize")
finally:
    adapter.remove(session)
if error:
    sys.exit(error)
"""
# The name of the AI in the install lines of an agent whose model account has a kind: the provider that the owner
# picked, never the program (his answer 12 to the AI providers' pictures, 14 November 2026: "The name I picked").
# A key's provider has its label in lifecycle.KEY_PROVIDERS; his own model server is this one.
MODEL_SERVER_LABEL = "Model server"


def provider_label(job, runtime):
    """The name of the AI in an install job's lines: the job's `provider_label`, which the hub writes for an agent of
    a model account, when it is the label of a provider whose program is this runtime (a key's provider, or the
    owner's own model server); else the runtime's own word (LABELS), as for every other job."""
    named = job.get("provider_label")
    programs = {p["label"]: p["runtime"] for p in lifecycle.KEY_PROVIDERS.values()}
    programs[MODEL_SERVER_LABEL] = lifecycle.OWN_SERVER["runtime"]
    return named if isinstance(named, str) and programs.get(named) == runtime else LABELS[runtime]


class StepFailed(Exception):
    def __init__(self, step, detail, timed_out=False):
        super().__init__(detail)
        self.step = step
        self.timed_out = timed_out      # only the owner's own step did not come in time (UI-API.md, `timed_out`)


def failed(step, words, raw=None):
    """A step that failed, in the words he reads on the server's page. The system's own text (a command's error, a
    status number) goes to this service's log, never to his screen (UX fix round 3)."""
    if raw:
        print(f"{step or 'job'}: {ANSI.sub('', str(raw).strip())[-2000:]}", file=sys.stderr, flush=True)
    return StepFailed(step, words)


class Passing(str):
    """Service.update's reason for a move that failed for a passing reason of this machine (a git call that failed
    under load): no refusal, so the revision keeps its tries, as lifecycle.CheckTimedOut does."""


class Gone(Exception):
    """The hub ended the job (the owner removed the server): stop working on it."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, never a second request: the server key must not go to another place."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Hub:
    def __init__(self, url, key=None):
        self.url, self.key = url.rstrip("/"), key
        self.headers = {}               # tests: the caller's test address

    def call(self, method, path, body=None, timeout=30):
        headers = dict(self.headers, **{"Accept": "application/json", "X-Fleet-Client": "fleet-server/1"})
        if self.key:
            headers["Authorization"] = "Bearer " + self.key
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        request = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            with opener.open(request, timeout=timeout) as answer:
                return answer.status, json.loads(answer.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 0, {"error": str(e)}


def account(user):
    """(uid, home) of an OS user, or None when this machine has no such user."""
    try:
        found = pwd.getpwnam(str(user or ""))
    except (KeyError, TypeError):
        return None
    return found.pw_uid, found.pw_dir


def die(text):
    print("Founderizer join stopped: " + text, file=sys.stderr)
    sys.exit(1)


def tail(text, n=200):
    return ANSI.sub("", (text or "").strip())[-n:]


def program_sha256(path):
    """The SHA-256 of a file, or None when it cannot be read. The broker's installed program is root-owned and
    world-readable, so this service reads it with no root at all."""
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def server_key(make=False):
    """This server's key, or None. make: a new key when it has none (256 random bits, mode 600)."""
    try:
        with open(KEY_FILE, encoding="utf-8") as f:
            key = f.read().strip()
        if key:
            return key
    except OSError:
        pass
    if not make:
        return None
    os.makedirs(FLEET, mode=0o700, exist_ok=True)
    os.chmod(FLEET, 0o700)
    key, new = secrets.token_urlsafe(32), KEY_FILE + ".new"
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    os.replace(new, KEY_FILE)
    return key


# The hub's address in server.json, as a join writes it: http or https, a host name or an address, a port, and at most
# a plain path. No user part, query, fragment, space or control character.
HUB_ADDRESS = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)*/?")


def hub_address(value):
    """True when `value` is a hub's address of the form HUB_ADDRESS, with a port that a socket takes."""
    if not isinstance(value, str) or not HUB_ADDRESS.fullmatch(value):
        return False
    try:
        urllib.parse.urlsplit(value).port       # ValueError for a port over 65535
    except ValueError:
        return False
    return True


def load_conf():
    """This server's settings (server.json), or None when it has none that the service can use: a name that is no
    server's, or a `hub` that is no hub's address (hub_address). The service sends the server's key to that address
    at each start (cmd_run), and with None it waits as a server that has not joined, sending nothing. A task session on
    a Mac cannot write the file (fleet.MAC_NO_WRITE), so this check is for a file that something else broke."""
    try:
        with open(CONF_FILE, encoding="utf-8") as f:
            conf = json.load(f)
        return conf if isinstance(conf, dict) and NAME.fullmatch(str(conf.get("name"))) and \
            hub_address(conf.get("hub")) else None
    except (OSError, ValueError):
        return None


def save_conf(conf):
    """Writes server.json through a new file of a name of its own (mkstemp: O_EXCL, so no link that a task session on
    a Mac left at a fixed name in ~/.fleet is followed), then moves it over the old one."""
    os.makedirs(FLEET, mode=0o700, exist_ok=True)
    fd, new = tempfile.mkstemp(prefix="server.json.", suffix=".new", dir=os.path.dirname(CONF_FILE))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(conf, f, indent=2)
        os.replace(new, CONF_FILE)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(new)
        raise


def own_kind():
    """This machine's kind, as a join must name it: a Mac's agents all run as its desktop account (one agent there),
    and a Linux server gives each agent its own user, so a Mac that joined as Linux would give several agents one."""
    return "mac" if sys.platform == "darwin" else "linux"


def repo_used(answer):
    """The address of the fleet's code that this server keeps (server.json `repo`), from which the service clones each
    agent's checkout: the address that join.sh took the code from (FLEET_REPO_USED), when it is the hub's git:// address
    or the same repository over the hub's own port (hub feature code_over_hub_port, for a machine whose way to port 9418
    a Tailscale rule drops); else the hub's own answer, as before."""
    repo, used = answer.get("repo"), os.environ.get("FLEET_REPO_USED", "")
    if isinstance(repo, str) and used in (repo, f"{answer['hub']}/code/{repo.rsplit('/', 1)[-1]}"):
        return used
    return repo


def cmd_join(args):
    """The join: the server key, POST /join with the code from standard input, then the server service. The same
    server again (the line once more after a failed step) is a repeat for the hub."""
    code = sys.stdin.readline().strip()
    if not code:
        die("No join code. Copy the whole line from Founderizer: Settings, Servers, Add server.")
    own = own_kind()
    if args.kind != own:        # one OS user for each agent: a Mac's agents all run as its desktop account
        die(f"This machine is {'a Mac' if own == 'mac' else 'Linux'}, and the line says --kind {args.kind}. Copy the "
            f"line for {'a Mac' if own == 'mac' else 'Linux'} from Founderizer: Settings, Servers, Add server.")
    key = server_key(make=True)
    status, answer = Hub(args.hub).call("POST", "/join", {
        "code": code, "key_sha256": hashlib.sha256(key.encode()).hexdigest(), "kind": args.kind,
        "user": pwd.getpwuid(os.getuid()).pw_name, "ssh_port": args.ssh_port})
    if status != 200:
        die(answer.get("error") or f"The hub did not answer ({status}). Check the private network, then run the line "
                                   f"again.")
    name = answer.get("server")
    if not NAME.fullmatch(str(name)) or not re.fullmatch(r"http://[0-9.:\[\]a-f]+", str(answer.get("hub"))):
        die("The hub gave an answer that Founderizer cannot use.")
    conf = {"name": name, "hub": answer["hub"], "repo": repo_used(answer)}
    if re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", str(answer.get("reboot_time"))):
        conf["reboot_time"] = answer["reboot_time"]     # join.sh: the fleet patch policy at this server's own time
    save_conf(conf)
    again = " (it had joined already)" if answer.get("replayed") else ""
    print(f"Founderizer: this machine is the server {name}{again}", flush=True)
    install_service()
    print("Founderizer: the server service runs", flush=True)
    if args.kind == "mac" and answer.get("extension", True):    # a sitting for ChatGPT alone shows no Claude prompt
        if lifecycle.offer_extension(HOME):
            print("Founderizer: Claude's extension: Chrome fetches it at its next start and asks once to enable it",
                  flush=True)
        else:
            print("Founderizer: Claude's extension: macOS keeps Chrome's own folder for Chrome alone, so the "
                  "Founderizer installer writes it for all users of this Mac, or it comes from its page in Chrome's "
                  "Web Store", flush=True)


def install_service(run=subprocess.run, platform=sys.platform):
    """Write this server's service and start it again: a LaunchAgent on a Mac, a systemd user service on Linux."""
    argv = [sys.executable, os.path.join(KIT, "server.py"), "run"]
    os.makedirs(FLEET, mode=0o700, exist_ok=True)
    if platform == "darwin":
        folder = os.path.join(HOME, "Library", "LaunchAgents")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, LABEL + ".plist")
        with open(path, "wb") as f:
            plistlib.dump({"Label": LABEL, "ProgramArguments": argv, "WorkingDirectory": KIT,
                           "EnvironmentVariables": {"PATH": PATH_ENV}, "RunAtLoad": True, "KeepAlive": True,
                           "ThrottleInterval": 10, "ProcessType": "Background",
                           "StandardOutPath": os.path.join(FLEET, "server.log"),
                           "StandardErrorPath": os.path.join(FLEET, "server.err")}, f)
        domain = f"gui/{os.getuid()}"
        run(["launchctl", "bootout", f"{domain}/{LABEL}"], capture_output=True)
        started = run(["launchctl", "bootstrap", domain, path], capture_output=True, text=True)
        if started.returncode != 0:
            die("The server service did not start: " + tail(started.stderr))
        return path

    def quote(x):
        return json.dumps(x.replace("%", "%%"))
    folder = os.path.join(HOME, ".config", "systemd", "user")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, UNIT)
    with open(path, "w", encoding="utf-8") as f:
        f.write("[Unit]\nDescription=Founderizer server service\nAfter=network-online.target\n[Service]\nType=simple\n"
                "WorkingDirectory=" + KIT.replace("%", "%%").replace(" ", r"\x20") + "\nEnvironment=" +
                quote("PATH=" + PATH_ENV) + "\nExecStart=" + " ".join(map(quote, argv)) + "\nRestart=always\n"
                "RestartSec=5\nKillMode=process\nTimeoutStopSec=15\n[Install]\nWantedBy=default.target\n")
    for step in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", UNIT],
                 ["systemctl", "--user", "restart", UNIT]):
        done = run(step, capture_output=True, text=True)
        if done.returncode != 0:
            die("The server service did not start: " + tail(done.stderr))
    return path


def cmd_finish(args):
    """The installer's last press on a new Mac: the hub goes on with this Mac's setup, now or after its restart."""
    conf, key = load_conf(), server_key()
    if not conf or not key:
        die("This machine has not joined your fleet.")
    code, out, _ = lifecycle.Lifecycle(KIT, None, {}, None, lambda: False).run(["sysctl", "-n", "kern.bootsessionuuid"])
    status, answer = Hub(conf["hub"], key).call("POST", f"/server/{conf['name']}/setup", {
        "boot": out.strip() if code == 0 else None, "restarts": not args.no_restart})
    if status not in (200, 404):        # 404: a Mac of the fleet from before, whose sitting the hub does not carry
        die(answer.get("error") or f"The hub did not answer ({status}).")


def cmd_needs(args):
    """What this Mac needs, as one line of JSON, for its installer. A hub that does not know this Mac any more answers
    403, and the installer goes back to its link code."""
    conf, key = load_conf(), server_key()
    if not conf or not key:
        die("This machine has not joined your fleet.")
    status, answer = Hub(conf["hub"], key).call("GET", f"/server/{conf['name']}/needs")
    print(json.dumps(dict(answer, status=status)))


def cmd_add_claude(args):
    """Claude Code and Chrome's offer of its extension, for the installer's Add Claude on a Mac that had no Claude."""
    if not lifecycle.exe("claude", HOME):
        pin = onboard.RUNTIME_PINS["claude"]
        done = subprocess.run(["/bin/sh", "-c", 'mkdir -p "$HOME/.local/bin" && ' + onboard.runtime_install("claude", pin)],
                              cwd=HOME, capture_output=True, text=True, timeout=900)
        exe = lifecycle.exe("claude", HOME)
        if done.returncode != 0 or not exe:
            die("Claude Code did not install. Try again.")
        subprocess.run([sys.executable, "-c", onboard.CLAUDE_CHANNEL, exe], capture_output=True, timeout=120)
    lifecycle.offer_extension(HOME)


def cmd_desktop(args):
    """What this Mac's desktop is now, as one line of JSON: the reading of its status report, for the installer, with
    `hidden` beside it (lifecycle.chrome_hidden). macOS 27 refused a list of Chrome's folder also over SSH and in a tmux
    of the Mac's own user (the owner's Mac Studio, 17 November 2026), so the installer's reading can be refused too:
    `extension` is null there whatever Chrome has, and only `hidden` tells the installer to start Claude Code's sign-in
    all the same. The hub tells such a Mac by its `browser`, which nobody reads before that sign-in."""
    life = lifecycle.Lifecycle(KIT, None, {}, None, lambda: False, home=HOME)
    desktop = life.desktop()
    # Lifecycle.desktop's own rule: a profile that reads the extension as off says so, whatever another one hides.
    print(json.dumps(dict(desktop, hidden=desktop["extension"] is None and lifecycle.chrome_hidden(life.home))))


def cmd_chrome_script(args):
    """This Mac's vault's own check of Chrome, for the installer's page Allow JavaScript from Apple Events (owner API
    1.271): the vault's one line of JSON. Without --quiet, macOS asks its one question for the vault now, while a person
    is here, and a Chrome that does not run starts. With --quiet the check shows nothing, starts nothing and waits for no
    window (lifecycle.vault_chrome's request), so the page's later checks keep the vault's one queue of jobs free."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30 if args.quiet else 280)
        s.connect(os.path.join(HOME, "Library", "Application Support", "AgentFleet", "vault.sock"))
        s.sendall(b'{"v": 2, "op": "chrome", "quiet": true}\n' if args.quiet else b'{"v": 2, "op": "chrome"}\n')
        print(s.makefile().readline().strip())


def cmd_computer_use(args):
    """One harmless call of Computer Use, so that it asks macOS for its two permissions while a person is here: macOS
    lists an app on those pages only once the app has asked. No model runs."""
    client = os.path.join(HOME, ".codex", "computer-use", "Codex Computer Use.app", "Contents", "SharedSupport",
                          "SkyComputerUseClient.app", "Contents", "MacOS", "SkyComputerUseClient")
    print(lifecycle.mcp_call([client, "mcp"], "list_apps", timeout=60))


def cmd_service(args):
    if not load_conf():
        die("This machine has not joined your fleet. Run the join line from Founderizer: Settings, Servers, Add "
            "server.")
    print("Founderizer: wrote and started " + install_service())


def cmd_run(args):
    conf, key = load_conf(), server_key()
    if not conf or not key:
        print("This server has not joined your fleet; its Founderizer service waits.", flush=True)
        while True:
            time.sleep(600)
    Service(conf, Hub(conf["hub"], key), floor=lifecycle.floor_path(HOME)).loop()


def egress_loaded(path=None):
    """The version of the outgoing gate's table that the kernel has now, by root's word (EGRESS_LOADED), or None."""
    try:
        with open(path or EGRESS_LOADED, encoding="ascii") as f:
            text = f.read(16)
    except (OSError, UnicodeDecodeError):
        return None
    return int(text) if re.fullmatch(r"[0-9]{1,6}\n", text) else None


def check_agent_subuid(user, subuid_path="/etc/subuid", passwd_path="/etc/passwd"):
    """Return an error string if `user`'s /etc/subuid entries overlap any /etc/passwd UID or another user's subuid
    range, or if /etc/subuid cannot be read whole; None when disjoint or when /etc/subuid has no entries for `user`."""
    if not subuid_path or not os.path.exists(subuid_path):
        return None
    sys_uids = {0}
    if passwd_path and os.path.exists(passwd_path):
        try:
            with open(passwd_path, encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    parts = ln.strip().split(":")
                    if len(parts) > 2 and parts[2].isdigit():
                        sys_uids.add(int(parts[2]))
        except OSError:
            pass
    try:
        with open(subuid_path, encoding="utf-8", errors="surrogateescape") as f:
            lines = f.read().splitlines()           # the whole file: a range after a cut would go unread
    except OSError as e:
        return f"EgressSubuidUnread: {subuid_path} could not be read ({e.__class__.__name__})"
    mine, others = [], []
    uid_str = None
    with contextlib.suppress(KeyError):
        uid_str = str(pwd.getpwnam(user).pw_uid)
    for ln in lines:
        m = re.fullmatch(r"([^:\s]+):([0-9]{1,10}):([0-9]{1,10})", ln.strip())
        if not m:
            continue
        owner, start, count = m.group(1), int(m.group(2)), int(m.group(3))
        if count < 1:
            continue
        end = start + count - 1
        if owner == user or (uid_str is not None and owner == uid_str):
            mine.append((start, end))
        else:
            others.append((owner, start, end))
    for start, end in mine:
        over_sys = sorted(u for u in sys_uids if start <= u <= end)
        if over_sys:
            return f"EgressSubuidOverlap: {user} subuid {start}-{end} overlaps /etc/passwd UID {over_sys[0]}"
        for other_owner, o_start, o_end in others:
            if start <= o_end and o_start <= end:
                return f"EgressSubuidOverlap: {user} subuid {start}-{end} overlaps {other_owner} ({o_start}-{o_end})"
    return None


class Service:
    """The loop of one server's service. run(argv, cwd, timeout, env) -> (code, out, err) runs a command; tests replace
    it, popen, the clock and the sleep."""

    # clock measures only how long something has taken here — the report cadence and the two waits of a sign-in —
    # and nothing of it is ever reported or written down, so it is the monotonic clock and not the wall clock. A wall
    # clock steps (NTP correcting a drifted server, a VM's host setting it back), and a step backwards would stop
    # this service's five-minute reading for the whole of the step while the hub went on showing the last one.
    def __init__(self, conf, hub, kit=KIT, home=HOME, run=None, clock=time.monotonic, sleep=time.sleep,
                 platform=sys.platform, life=None, popen=subprocess.Popen, users=account, lives=None, floor=None,
                 egress=EGRESS_CONTROL, egress_rules=EGRESS_RULES):
        self.name, self.repo, self.hub, self.kit, self.home = conf["name"], conf.get("repo"), hub, kit, home
        self.floor = floor              # this user's release floor (lifecycle.floor_path), under which its checkout moves
        self.run, self.popen = run or self.command, popen
        self.clock, self.sleep, self.platform = clock, sleep, platform
        self.users = users              # (OS user) -> (uid, home) or None: which agent user this machine has
        self.lives = lives or self.agent_lifecycle      # (OS user) -> the reading of that agent's runtime
        self.kept = {}                  # one reading for each agent user, because each makes its own git call
        self.exes = {}                  # (OS user) -> the runtime programs agent_exe gave: each runs in its manager
        self.life = life or lifecycle.Lifecycle(kit, None, {}, None, lambda: False, platform_name=platform, home=home)
        self.loaded = self.revision()
        self.desired = self.last_report = None
        # the hub's own commit of its configuration ref, beside desired_revision in the status answer
        # (lifecycle.CONFIG_HEAD): the checkouts follow exactly it, from the hub's own address (self.code)
        self.config_head = None
        self.code = lifecycle.code_addresses(getattr(hub, "url", None))
        self.chrome_opened = self.report_at = None      # keep_chrome: when it last opened Chrome, and the reading due
        self.stuck = None               # a revision that did not fast-forward: no new try for it
        self.retry = None               # (revision, tries, monotonic time of the next try) after a passing failure
        self.updating = None            # the revision that this checkout moves to now, which each reading says
        self.proof_lock = threading.Lock()     # one live proof of the browser ports at a time (browser_proof)
        self.browser_prepared = {}
        self.browser_setup_lock = threading.Lock()
        self.run_folder = "/run/user"   # where each agent's runtime folder is, with its browser lock
        self.listening = lifecycle.browser_listening
        self.lock_path, self.lock_wait = lifecycle.BROWSER_PORTS_LOCK, 10.0     # browser_now
        self.proof_path = lifecycle.BROWSER_PROOF
        self.vault_tried = None         # when the vault broker was last asked to catch up (vault_program)
        self.vault_read = None          # when the program of the keyed source last ran (vault_program)
        self.egress, self.egress_kept = egress, []      # the gate's control socket, and its rows that wait for the hub
        self.egress_rules = egress_rules                # root's rules file: this machine has the gate
        self.egress_on = True           # the hub may hold this machine's gate from before: a machine with none says so
        self.egress_lock = threading.Lock()             # a report of the job's heartbeat and one of the loop
        self.homes_at = self.homes_off = None   # by this clock: the last home reading; a hub's 404 for it

    @staticmethod
    def command(argv, cwd=None, timeout=120, env=None):
        try:
            done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                                  stdin=subprocess.DEVNULL, env=env)
        except (OSError, subprocess.SubprocessError) as e:
            return 1, "", str(e)
        return done.returncode, done.stdout, done.stderr

    def sh(self, script, cwd=None, timeout=120):
        return self.run(["/bin/sh", "-c", script], cwd=cwd, timeout=timeout,
                        env=dict(os.environ, PATH=PATH_ENV, HOME=self.home))

    # ---- each agent under its own OS user (PRODUCT.md, "What the move to per-agent users decided")

    @staticmethod
    def os_user(agent, named=None):
        """The OS user of this agent on Linux: the one its job names, which an agent keeps after a rename (team.json
        "user", owner feature agent_rename), else `fleet-<agent>`."""
        return named if isinstance(named, str) and USER_NAME.fullmatch(named) else AGENT_USER % agent

    def agent_user(self, agent, named=None):
        """The OS user whose home holds this agent's checkout, runtime, credential and service (os_user), where that
        user exists. None on a Mac, whose one agent runs as the desktop account, and None for an agent from before the
        move, whose checkout then stays where this service made it."""
        if self.platform == "darwin":
            return None
        user = self.os_user(agent, named)
        return user if self.users(user) else None

    def home_of(self, user):
        return (self.users(user) or (0, f"/home/{user}"))[1] if user else self.home

    def short_of(self, agent, user=None):
        """The agent's checkout as a line the owner reads: the whole path under its own user's home, and the old
        `~/fleet-<agent>` where the agents share this service's user."""
        return os.path.join(self.home_of(user), f"fleet-{agent}") if user else f"~/fleet-{agent}"

    def as_agent(self, user, argv, manager=None):
        """argv as that agent's own OS user, through the one sudoers line the installers put in place: its own HOME,
        the machine's PATH (AGENT_PATH) and its user services. This service has no root and the agent's home is of
        mode 700, so this is the only way it reaches it. `manager`: argv is the agent's own code, which then runs in
        its manager (IN_MANAGER); by default, when its program is in the agent's home. Without a user, argv as it
        is."""
        if not user:
            return list(argv)
        uid, home = self.users(user) or (0, f"/home/{user}")
        argv = [str(a) for a in argv]
        if manager or (manager is None and argv[:1] and argv[0].startswith(home.rstrip("/") + "/")):
            argv = in_manager(home) + argv
        return ["sudo", "-n", "-u", user, "--", "env", f"HOME={home}", f"XDG_RUNTIME_DIR=/run/user/{uid}",
                f"PATH={AGENT_PATH}"] + argv

    def in_folder(self, user, folder, argv, manager=None):
        """argv as that agent's own user, from that folder: sudo cannot be given a folder this service may not
        open, so the folder is entered after it has become the user. Code that runs in the agent's home (its
        checkout) is the agent's to write, so it runs in the agent's manager (as_agent's `manager`)."""
        if not user:
            return list(argv), folder
        home = (self.users(user) or (0, f"/home/{user}"))[1].rstrip("/") + "/"
        argv = [str(a) for a in argv]
        if manager or (manager is None and (str(folder).startswith(home) or argv[:1] and argv[0].startswith(home))):
            argv = IN_MANAGER + argv
        return self.as_agent(user, ["sh", "-c", 'cd "$1" && shift && exec "$@"', "sh", folder] + argv,
                             manager=False), None

    def agent_run(self, user):
        """A `run` for another module (lifecycle), every command of it taken as that agent's own user. sudo does not
        pass the environment of a hardened git (lifecycle.hardened_git, which a caller gives with `env`) on, so that
        agent's own git settings, which its session can write, would steer it: its hardening goes in the arguments,
        through hardened_git's own `through`."""
        def run(argv, cwd=None, timeout=120, env=None):
            if user and env is not None and argv[:1] == ["git"]:
                argv, env = lifecycle.hardened_git(argv[1:], env, through=self.as_agent(user, []))
                return self.run(argv, cwd=cwd, timeout=timeout, env=env)
            own = bool(user and argv[:1] and str(argv[0]) in self.exes.get(user, ()))
            return self.run(self.as_agent(user, argv, manager=own or None), cwd=cwd, timeout=timeout, env=env)
        return run

    def agent_life(self, user):
        """The reading of one agent's runtime: this service's own user when the agents share it, else that agent's
        own user, where its credential is."""
        return self.life if not user else self.lives(user)

    def agent_lifecycle(self, user):
        """One agent's reading, made in that user's own home. It is the reading lifecycle makes everywhere else, so
        this service and the agent's own helper never disagree.

        Every part of it runs as that agent, the look for the executable first of all: this service may not open a
        home of mode 700, and its own PATH is not that agent's. Without that the reading was of the wrong user or
        of nobody, and the sign-in step of an install waited out its fifteen minutes on a machine that was signed
        in."""
        if user not in self.kept:
            self.kept[user] = lifecycle.Lifecycle(self.kit, None, {}, None, lambda: False,
                                                  platform_name=self.platform, home=self.home_of(user),
                                                  run=self.agent_run(user),
                                                  which=lambda name: self.agent_exe(name, user))
        return self.kept[user]

    def prepare_browser_user(self, user):
        """Install the browser account and refresh its signed system programs. Its sub-uids, which the helper repaired
        as an agent user's (hubsetup.browser_runtime_script), are then checked as an agent user's are (user_step)."""
        browser = ports.browser_account(user)
        code, out, err = self.run(["sudo", "-n", AGENT_HELPER, "--browser=" + user], timeout=120)
        if code or not self.users(browser):
            raise StepFailed("user", f"{browser} is waiting for its browser helper: {tail(err or out, 240)}")
        fault = check_agent_subuid(browser)
        if fault:
            raise StepFailed("user", f"{browser} has no private subordinate UID range: {fault}")

    def prepare_browser_users(self):
        """Refresh each assigned browser once per verified release. A failed provision can retry."""
        if self.platform == "darwin":
            return
        try:
            revision = os.readlink("/usr/local/lib/fleet-browser")
            helper = (os.stat(AGENT_HELPER).st_mtime_ns, os.stat("/usr/local/lib/fleet-vault/vault.py").st_mtime_ns)
        except OSError:
            revision, helper = "", None
        with self.browser_setup_lock:
            for agent, entry in self.agents_here():
                if not {"browser", "shell"}.issubset(entry.get("can") or []):
                    continue
                user = self.agent_user(agent, entry.get("user"))
                if not user or not lifecycle.browser_port(user):
                    continue
                owner = self.users(ports.browser_account(user))
                stamp = (self.loaded, revision, helper, owner)
                last, retry = self.browser_prepared.get(user, (None, 0))
                if last == stamp and (retry is None or self.clock() < retry):
                    continue
                try:
                    self.prepare_browser_user(user)
                    self.browser_prepared[user] = (stamp, None)
                except StepFailed as error:
                    self.browser_prepared[user] = (stamp, self.clock() + 600)
                    print(f"Could not prepare the browser for {user}: {error}", file=sys.stderr, flush=True)

    def user_step(self, job, agent):
        """The agent's own OS user, made by the one root command the installers put in place. This service runs as
        the machine's service user and has no root, so that command and nothing else is what it may run as root."""
        if self.platform == "darwin":
            return None
        user = self.os_user(agent, job.get("user"))
        self.post(job, "running", "user", f"Preparing {shown_name(agent)}'s account on {self.name}.")
        code, out, err = self.run(["sudo", "-n", AGENT_HELPER, user], timeout=120)
        if code != 0 or not self.users(user):
            raise failed("user", f"{shown_name(agent)}'s account on {self.name} could not be made. Run the join line "
                                 f"again on {self.name}.", f"OS user {user}: {err or out}")
        subuid_fault = check_agent_subuid(user)
        if subuid_fault:
            # the same words as an account that could not be made; the sub-uid detail goes to this service's log only
            raise failed("user", f"{shown_name(agent)}'s account on {self.name} could not be made. Run the join line "
                                 f"again on {self.name}.", f"OS user {user}: {subuid_fault}")
        return user

    def revision(self):
        code, out, _ = self.run(["git", "-C", self.kit, "rev-parse", "HEAD"])
        return out.strip() if code == 0 and re.fullmatch(r"[0-9a-f]{40}", out.strip()) else None

    # ---- the reading
    # The words of the outgoing gate's root file that this service passes on to the hub in its features: the gate's
    # rules step writes them from the table text that the kernel has (vault.EGRESS_FEATURES, egress_features)
    GATE_FEATURES = "/run/founderizer-egress-features"
    GATE_WORDS = ("step_guard",)    # the loaded table drops another user's packet from a step port: a writer of step
                                    # lines writes one only then

    def with_gate(self, features):
        """The features of the service's reading, with the outgoing gate's words (gate_features) after them."""
        return list(features) + self.gate_features()

    def gate_features(self, path=None, owner=0, rules=None):
        """The words of GATE_WORDS that root's file of the gate's loaded table names, in GATE_WORDS' order: only from a
        regular file of root's that no other user can change, opened with no link followed and no wait, and read up to 4
        KiB. The gate's rules step writes that file at each load of its table, without the word for a table with no
        guard (a no), and removes it with the table and before a load whose words differ from the file's (or whose file
        it cannot read), so a load or a write that failed leaves no file. A file that is there and is not such a file,
        or cannot be read, gives none: a no. A file that is not there gives one word of this code's own, never one read
        from a file: `gate_unsure` while root's rules file is there (any entry at its path: the gate is on, and its
        table not loaded yet, as after a boot before the rules step's first load), and `gate_off` when it is not there
        either (`--egress off` removes it: no gate, so no direct pass to guard). Never an error. owner, rules: a test's
        own user and rules file."""
        import stat
        try:
            fd = os.open(path or self.GATE_FEATURES, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            try:
                os.lstat(rules or self.egress_rules)
            except FileNotFoundError:
                return ["gate_off"]
            except OSError:
                pass
            return ["gate_unsure"]
        except OSError:
            return []
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
                return []
            words = os.read(fd, 4096).decode("ascii", "replace").split()
        except OSError:
            return []
        finally:
            os.close(fd)
        return [word for word in self.GATE_WORDS if word in words]

    def reading(self):
        """The service's reading; its features carry the outgoing gate's words (with_gate)."""
        life = self.life
        try:
            self.prepare_browser_users()
            browser = self.browser_now()
        except Exception as e:          # the browser parts never stop this server's report
            print(f"The browser parts of this server could not be read: {e}", flush=True)
            browser = None
        checked = lifecycle.read_start_check(self.floor, "server")     # its own last start check (lifecycle.take)
        return {**({"start_check": checked} if checked else {}),
                **({"updating": self.updating} if self.updating else {}),     # in the middle of a move (update)
                # the hub's revision that it knew as it read: a report before the answer that names a release has not
                # heard of it yet (autopublish.fleet_took); a new process knows none yet, and names its own revision,
                # which does not have a release that it has not taken
                **({"heard": self.desired or self.loaded} if self.desired or self.loaded else {}),
                # the address that this server takes its code from (server.json's repo, as its vault program and its
                # agents' checkouts have it): the hub's last step of the keyed configuration ref waits for a vault read
                # of this server only while it names git:// (Hub core's route 2)
                **({"repo": re.sub(r"^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@", r"\1", self.repo)}   # no user:token@ part
                   if isinstance(self.repo, str) and self.repo else {}),
                "revision": self.loaded, "os": life.os_info(), "security": life.security(),
                "runtimes": self.runtimes(), "load": lifecycle.machine_load(self.platform),
                "access": dict(life.access(), user=pwd.getpwuid(os.getuid()).pw_name, uid=os.getuid()),
                "agents": self.agent_users(), "browser": browser, "room": lifecycle.room_reading(self.platform),
                "features": self.with_gate([JOB_HEARTBEAT, NAMES_FEATURE, KEY_FEATURE, INSTALL_KEY, MODEL_ACCOUNTS,
                                            STEP_PORT_LINES])}

    # ---- the live proof of the agents' browser ports (build plan 04, D11)

    def browser_now(self):
        """The browser parts (lifecycle.browser_reading) and their live proof, read under a shared hold of the lock
        under which the owner's Mac writes the ports and loads the table (lifecycle.BROWSER_PORTS_LOCK): so no proof
        tries a port whose new rule is not loaded yet, and stops every agent's browser for it. Only root can hold that
        lock (the Mac's step, the root helper): where it stays held, each agent's verdict is `unread`, and no verdict of
        an earlier reading stays in force."""
        try:
            held = os.open(self.lock_path, os.O_RDONLY | os.O_CLOEXEC)
        except OSError:
            held = None                 # no lock: no parts that a step of the Mac changes
        try:
            free = held is None or self.shared(held)
            browser = lifecycle.browser_reading(self.platform, run=self.run)
            if browser is None or browser["state"] == "unsupported":
                return browser
            return dict(self.browser_proof(browser, keep=self.proof_path, prove=free), worker=os.getuid())
        finally:
            if held is not None:
                os.close(held)

    def shared(self, held):
        """A shared hold of that open lock within `lock_wait` seconds: the Mac's step holds it for a moment only."""
        end = time.monotonic() + self.lock_wait
        while True:
            try:
                fcntl.flock(held, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return True
            except OSError:
                if time.monotonic() >= end:
                    return False
                time.sleep(0.2)

    def browser_proof(self, browser, keep=lifecycle.BROWSER_PROOF, prove=True):
        """**The port rule, tested as it works, at each reading.** This service has no root and cannot list nftables
        or the kernel's cgroup programs, so it tries each agent's ports itself, as this service's user (prove_port).
        Two layers of root's refuse that try: the cgroup guard (ports.browser_instructions, the error EPERM), whose
        links stay pinned, so where the loaded guard names a port it holds that port alone while the table reloads and
        after a flush; and the table's rule (a reset). lifecycle.browser_connect counts either as `refused`. So a
        verdict `holds` proves "the guard or the table", and a connection proves that neither holds that port: the table
        gone, or the owner's `table.nft` in its place, which has no step rule (a flush of the whole ruleset that no
        event of nftables.service brought, such as `nft flush ruleset` by hand, or an nftables.service event after which
        browser-guard failed), on a server whose guard does not name that port (no guard loaded; a guard of an earlier
        release with no step ports, until root's copy of ports.py is of this release and loads again: a release loads no
        root code; the server service's run of root's helper at each release (prepare_browser_users) and the door's
        fleet-helper form put the copy in place, and the next browser-check or nftables event loads it; the Mac's
        browser step does both; or a table loaded with no guard after browser-guard failed). Then it stops each agent's
        browser and screen units at once, and a `ready` reading says `table_missing`. Where the loaded guard names the
        port, a flush alone gives no connection, and stops nothing. What the table adds alone, which the proof cannot
        see: its out chain drops each answer from a socket that holds a guarded port with no bind() of its own (the
        local port of an outgoing connection, which the outgoing gate's reserved ports keep out of the step ports) or
        with a bind() from before the guard named that port (at boot before the guard loads, or of a port before its
        line came), which no reserved port stops; and its last client rule closes each port of the three ranges that no
        line assigns, which the guard does not name. The
        verdicts, one for each agent, go into `keep` with the version of the table that they tested (the SHA-256 of
        the ports file): a file of this service's own, in a folder that the owner's Mac made for it and that no agent
        can write, from which an agent's helper starts its browser only with a verdict `holds` of its own for the
        current version. The reading says how many agents got each verdict, and `proof_kept` whether that file holds
        them. A `ready` reading says `table_missing` also where no agent's DevTools and screen verdict is `holds` (each
        one `unread`), which stops nothing. One proof at a time: the heartbeat of a job and the report after it can read
        at once. `prove` false: every verdict is `unread` (browser_now).

        An agent with a step port (`step_ports`, the step lines of the ports file, B5 piece 4) gets it proved too, by
        the same try (the MUST 1 of the area "Door and security" on the step port's part 3): the guard and the table's
        step rule refuse each user but root and the agent, as they do for its DevTools port with the broker, so its
        verdict proves "the guard or the table" too. Its verdict is a line of its own,
        `<user> step <verdict> <port>`, from which the helper starts a step only with `holds` for its own port
        (lifecycle.browser_step_proof_holds), so that a squat on the step port keeps no agent's own browser from its
        start. A port that connects, either one, is held by neither guard nor table: the verdicts go into `keep` first
        (where they cannot be written, the file of before goes), so that no helper starts a step or a browser on the
        verdicts of before while the stops run, and then each agent's browser steps stop too (lifecycle.STEP_SCOPES:
        each filter, its proxy, its server and its Chrome; MUST 2). The counts
        take an agent with a step port as `holds` only where both hold, and as `open` where either connects."""
        rows = browser.get("ports") or []
        if not rows:
            return browser
        steps = lifecycle.browser_step_rows(browser.get("step_ports")) or {}
        with self.proof_lock:
            def verdict(row, field, lock):
                return self.prove_port(ports.browser_account(row["user"]), row[field], lock=lock) if prove else "unread"

            proof = {row["user"]: verdict(row, "devtools", lifecycle.BROWSER_LOCK) for row in rows}
            screens = {row["user"]: verdict(row, "screen", "screen") for row in rows}
            held = self.kept_holds(keep, browser["files"]["ports"])
            for user in proof:
                if screens[user] == "busy":
                    # The owner's take-over: x11vnc -once took the viewer and listens no more, while its start holds
                    # the screen's lock. The DevTools try of this reading proves the guard or the table, and the screen
                    # keeps the verdict that this table's version had before, so that the take-over goes on.
                    on = self.run(["systemctl", "is-active", "--quiet",
                                   "fleet-vnc@" + user.removeprefix("fleet-") + ".service"], timeout=10)[0] == 0
                    screens[user] = "holds" if on and proof[user] == "holds" and user in held else "unread"
                proof[user] = self.both(proof[user], screens[user])
            stepped = {row["user"]: (steps[row["user"]], self.prove_port(row["user"], steps[row["user"]],
                                                                         lock=lifecycle.STEP_LOCK)
                                     if prove else "unread") for row in rows if row["user"] in steps}
            kept = self.keep_proof(browser["files"]["ports"], proof, keep, stepped)
            both = {user: self.both(word, stepped[user][1] if user in stepped else None)
                    for user, word in proof.items()}
            if not kept and "open" in both.values():
                # verdicts that could not be written (a full disk) leave no `holds` of before in force: no file is no
                # verdict for any helper
                with contextlib.suppress(OSError):
                    os.unlink(keep)
            if "open" in both.values():
                for row in rows:
                    if self.users(row["user"]):
                        for unit in ("fleet-browser", "fleet-vnc"):
                            target = unit + "@" + row["user"].removeprefix("fleet-") + ".service"
                            self.run(self.as_agent(row["user"], ["sudo", "-n", "/usr/bin/systemctl",
                                                                 "stop", target]), timeout=30)
                        # a command of its own: a unit of the line above that is not loaded fails that command alone
                        self.run(self.as_agent(row["user"], ["systemctl", "--user", "stop", lifecycle.STEP_SCOPES]),
                                 timeout=30)
        state = browser["state"]
        if state == "ready" and ("open" in both.values() or "holds" not in proof.values()):
            state = "table_missing"
        # the reading has how many agents got each verdict, so that it keeps its size with many agents; each agent's
        # own verdict is in the file, for its helper
        counts = {word: list(both.values()).count(word) for word in ("holds", "open", "unread")}
        verified = {row["user"]: row["screen"] for row in rows if proof[row["user"]] == "holds" and kept}
        # each agent whose step port's own verdict holds, by that port (B5 piece 4): the hub refuses a step at once
        # where its helper would refuse it at its start (hub.step_parts_refusal)
        steps_held = {user: port for user, (port, word) in stepped.items() if word == "holds" and kept}
        return dict(browser, proof=counts, proof_kept=kept, verified_screens=verified, verified_steps=steps_held,
                    state=state)

    @staticmethod
    def kept_holds(path, version):
        """The users whose verdict in the proof file (keep_proof) is `holds` for this version of the table, from a
        reading of the last BROWSER_PROOF_AGE seconds."""
        try:
            with open(path, encoding="ascii") as f:
                lines = f.read(1 << 16).splitlines()
            age = time.time() - os.path.getmtime(path)
        except (OSError, UnicodeDecodeError):
            return set()
        if not version or not lines or lines[0] != version or not -60 <= age <= lifecycle.BROWSER_PROOF_AGE:
            return set()
        return {line.split()[0] for line in lines[1:] if len(line.split()) == 2 and line.split()[1] == "holds"}

    @staticmethod
    def both(devtools, step=None):
        """One agent's verdict for the stops and the counts: `open` where either of its ports connects, `holds` where
        each holds, else `unread`."""
        said = [devtools] + ([step] if step else [])
        return "open" if "open" in said else "holds" if set(said) == {"holds"} else "unread"

    def prove_port(self, user, port, lock=lifecycle.BROWSER_LOCK):
        """One agent's DevTools port or step port, tried as this service's user (lifecycle.browser_connect,
        browser_verdict). A refusal (the table's reset, or the guard's EPERM) says nothing where nobody listens there,
        because the kernel resets that too: so a listener of the agent's own takes the port first (PROOF_LISTENER), or
        its browser or its step holds it already, and a refusal counts only while the kernel lists a socket of the
        agent's own that listens there. `unread` where
        the agent has no user here, or its listener could not take its lock or did not start; `busy` for a screen port
        whose own start holds its lock with no listener: a take-over runs (browser_proof). `lock`: the lock of
        that port in the agent's runtime folder, which its own start takes too (lifecycle.BROWSER_LOCK for the
        DevTools port, lifecycle.STEP_LOCK for the step port)."""
        found = self.users(user)
        if not found:
            return "unread"
        if lock == "screen" or lock == lifecycle.BROWSER_LOCK and user.startswith(("fleet-browser-", "fbr-")):
            command = ["sudo", "-n", "-H", "-u", user, "--", PROOF_PYTHON, "-I",
                       "/usr/local/lib/fleet-vault/browser-ports.py", "browser-proof"] + (["screen"] if lock == "screen" else [])
        else:
            lock = os.path.join(self.run_folder, str(found[0]), lock)
            command = self.as_agent(user, [PROOF_PYTHON, "-I", "-c", PROOF_LISTENER, lock, str(port)])
        try:
            listener = self.popen(command,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError:
            return "unread"
        try:
            word = listener.stdout.readline().strip() if select.select([listener.stdout], [], [], 10)[0] else ""
            if word not in ("ready", "taken", "locked"):
                return "unread"
            if word == "locked" and not self.listening(port, found[0]):
                # the screen's start holds its lock through x11vnc, whose -once listener closes once a viewer came
                return "busy" if lock == "screen" else "unread"
            said = lifecycle.browser_connect(port)
            return lifecycle.browser_verdict(said, said == "refused" and self.listening(port, found[0]))
        finally:
            with contextlib.suppress(OSError):
                listener.stdin.close()        # the listener ends at the close of its input: sudo's kill is root's
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                listener.wait(timeout=20)
            with contextlib.suppress(OSError):
                listener.stdout.close()

    @staticmethod
    def keep_proof(version, proof, path, steps=None):
        """`<version>`, a line `<user> <verdict>` for each agent, and a line `<user> step <verdict> <port>` for each
        agent with a step port (`steps`: {user: (port, verdict)}) in `path`, written whole beside itself. A helper of
        before reads its own whole line `<user> holds` only, so the step lines change nothing for it. False where
        that could not be done: no folder (the owner's Mac makes it with the parts), or a folder of another mode."""
        folder = os.path.dirname(path)
        if not version or not os.path.isdir(folder):
            return False
        fd, part = None, None
        try:
            fd, part = tempfile.mkstemp(dir=folder, prefix=".state-")
            with os.fdopen(fd, "w", encoding="ascii") as f:
                fd = None
                f.write(version + "\n" + "".join(f"{user} {word}\n" for user, word in proof.items()) +
                        "".join(f"{user} step {word} {port}\n" for user, (port, word) in (steps or {}).items()))
            os.chmod(part, 0o644)
            os.replace(part, path)
            part = None
            return True
        except OSError:
            return False
        finally:
            if fd is not None:
                os.close(fd)
            if part:
                with contextlib.suppress(OSError):
                    os.unlink(part)

    def agent_users(self):
        """{agent: {user, uid}} of this machine's agents: the OS user that each one's service runs as (agent_user), or
        this service's own user where it has none of its own (a Mac's one agent, and a Linux agent from before the
        per-agent move, whose checkout is in this service's own home). An agent that has neither yet (its install has
        not made its user, or failed before) runs nowhere: {user: None, uid: None}, so the hub never takes it for one
        that runs as this service's user. The hub compares them (one OS user for each agent): this service's key is
        its own user's, which no agent user of a Linux server can read, so its reading is the one the hub trusts
        there."""
        me, out = pwd.getpwuid(os.getuid()).pw_name, {}
        for name, entry in self.agents_here()[:64]:
            user = self.agent_user(name, entry.get("user"))
            found = self.users(user) if user else None
            if found:
                out[name] = {"user": user, "uid": found[0]}
            elif self.platform == "darwin" or self.from_before(name):
                out[name] = {"user": me, "uid": os.getuid()}
            else:
                out[name] = {"user": None, "uid": None}
        return out

    def from_before(self, agent):
        """True for an agent from before the per-agent move: its checkout is in this service's own home, and it is not
        this service's own checkout (~/fleet-server, which an agent named server would name)."""
        folder = os.path.join(self.home, f"fleet-{agent}")
        return os.path.isdir(folder) and os.path.realpath(folder) != os.path.realpath(self.kit)

    def runtimes(self):
        """Codex and Claude Code as this server's agent reads them: as its own OS user, in its own home and on its own
        PATH (agent_life), so this reading says what that agent's own helper says.

        On Linux this service's user is not that user: each agent has a user of its own, and its runtime and its
        credential are in a home of mode 700. Read as this service, one of the owner's servers said that neither
        runtime was there and another an older Claude Code that nobody had signed in to, while the helper of each
        agent read Claude Code signed in (27 October 2026). A Mac's one agent runs as this service's user, and so does an
        agent from before the move, so there and on a server with no agent yet the reading is this service's own."""
        here, life = self.agents_here(), self.life
        if here:
            agent, entry = here[0]
            life = self.agent_life(self.agent_user(agent, entry.get("user")))
        runtimes = {n: life.runtime(n) for n in lifecycle.SWITCH_RUNTIMES}
        return {n: {"version": r["version"], "signed_in": r["signed_in"]} for n, r in runtimes.items()}

    def agents_here(self):
        """[(agent, its team.json entry)] of this server, in team order, from the team.json of this service's own
        checkout: it stands on the fleet's configuration ref, where the hub writes it (update), and the join's
        agent-users step reads the same file. A server can have several agents (hub.add_server_agent)."""
        try:
            with open(os.path.join(self.kit, "team.json"), encoding="utf-8") as f:
                agents = json.load(f).get("agents") or {}
            return [(name, a) for name, a in agents.items() if isinstance(a, dict) and a.get("machine") == self.name]
        except (OSError, ValueError, AttributeError):
            return []

    def works_in_chrome(self):
        """Whether an active agent of this server has the browser among its tools, on a runtime whose browser tasks
        work in tabs of this Mac's Chrome through Claude's extension: the hub's rule for a Mac with a browser agent
        (hub.mac_desktop_sweep, hub.server_agents, hub.browser_tabs), read from this service's team.json (agents_here).
        A value of another shape counts as no such agent: it never stops the loop."""
        return any(entry.get("active", True) is not False and entry.get("placed") is not False and
                   isinstance(entry.get("can"), list) and "browser" in entry["can"] and
                   isinstance(entry.get("runtime"), str) and lifecycle.runtime_fact(entry["runtime"], "browser_tabs")
                   for _name, entry in self.agents_here())

    def report(self, homes=True):
        """The reading, then the gate's counts and (homes: not in a job's heartbeat) the home reading."""
        reading = self.reading()
        reading["security"]["tailscale"] = self.life.private_network()      # as it leaves (Lifecycle.report)
        status, answer = self.hub.call("POST", f"/server/{self.name}/status", reading)
        self.last_report = self.clock()
        if status == 200 and re.fullmatch(r"[0-9a-f]{40}", str(answer.get("desired_revision"))):
            self.desired = answer["desired_revision"]
        if status == 200:
            head = answer.get(lifecycle.CONFIG_HEAD)
            self.config_head = head if isinstance(head, str) and lifecycle.COMMIT.fullmatch(head) else None
        if status == 200:
            self.adopt(answer.get("server"))
            self.egress_round()
            try:
                if homes:
                    self.homes_round()
            except Exception as e:      # noqa: BLE001 -- the home reading never stops this server's report
                print(f"The home reading of this server could not be made: {type(e).__name__}", flush=True)
        return status

    # ---- the home reading (the session wall, version 2, slice 0): what stays in each agent's home
    def homes_round(self):
        """Each agent's home reading, posted to the hub (POST /server/<name>/homes), at most once in REPORT_EVERY by
        this service's own clock (a report of a job's heartbeat makes none). home_reading.py's text from this
        service's own checkout goes into a new file of this service that an agent user can read and not change
        (mkstemp in the sticky /tmp), and not onto the command line, which sudo writes to the system's log.

        An agent with an OS user of its own: that user runs it through the one sudoers line, as
        `/usr/bin/timeout ... /usr/bin/python3 -I <file>` from the folder /: no word of the hub or of an agent and no
        program of the agent's PATH, and an end after HOME_READING_TIME that the agent's user cannot lift. An agent
        that runs as this service's own user (a Mac's one agent, or a Linux agent from before the per-agent move):
        this service runs it itself, with its own Python. Each process of that user can write into the reading's
        pipe, so this service reads at most HOME_READING_MOST bytes of it before a deadline and takes no error output
        (home_reading_run). It records and stops nothing, no message goes out of it, and a fault in one agent's
        reading costs that one reading only. A hub that has no such route (404) gets no readings for an hour."""
        if self.homes_off is not None and self.clock() - self.homes_off < HOME_READING_AGAIN:
            return None
        if self.homes_at is not None and self.clock() - self.homes_at < REPORT_EVERY:
            return None
        self.homes_at = self.clock()
        me = pwd.getpwuid(os.getuid()).pw_name
        users = {agent: found["user"] for agent, found in self.agent_users().items() if found.get("user")}
        if not users:
            return None
        try:
            with open(os.path.join(self.kit, "home_reading.py"), "rb") as f:
                program = f.read()
        except OSError:
            return None
        fd, path = tempfile.mkstemp(prefix="fleet-home-reading-", suffix=".py", dir="/tmp")
        readings = {}
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(program)
            os.chmod(path, 0o644)
            for agent, user in users.items():
                if user == me:
                    argv = [sys.executable, "-I", path]
                elif os.path.exists(HOME_PYTHON):
                    argv = self.as_agent(user, ["/usr/bin/timeout", "-k", "5", str(HOME_READING_TIME), HOME_PYTHON,
                                                "-I", path])
                else:
                    continue
                try:
                    code, out = self.home_reading_run(argv)
                    reading = json.loads(out) if code == 0 and out and len(out) <= HOME_READING_MOST else None
                except Exception:       # noqa: BLE001 -- bytes that are no text, a nesting too deep: that one reading
                    code, reading = None, None
                readings[agent] = reading if isinstance(reading, dict) else \
                    {"error": f"the reading of {user} failed (exit {code})" if code else "the reading gave no object"}
        finally:
            with contextlib.suppress(OSError):
                os.unlink(path)
        if not readings:
            return None
        status, _ = self.hub.call("POST", f"/server/{self.name}/homes", {"agents": readings})
        self.homes_off = self.clock() if status == 404 else None
        return status

    def home_reading_run(self, argv):
        """(exit code or None, the reading's output) of one home reading: at most HOME_READING_MOST + 1 bytes of its
        standard output, read in this thread with select and os.read until HOME_READING_WAIT has passed, with no error
        output. A process of the agent's user can write into that pipe as long as it likes, or hold it open and write
        nothing, so this service never reads more than the bound and never waits past the deadline: then it ends the
        reading's sudo (whose real user is this service's, so the signal reaches it, and sudo hands it on) and closes
        the pipe, which no other thread reads, so the close never waits."""
        try:
            proc = self.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                              cwd="/")
        except OSError:
            return None, ""
        fd, got, most = proc.stdout.fileno(), bytearray(), HOME_READING_MOST + 1
        deadline, ended = time.monotonic() + HOME_READING_WAIT, False
        waiting = select.poll()         # poll and not select: select refuses a file number of 1024 or more
        waiting.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
        try:
            while len(got) < most:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                if not waiting.poll(int(min(left, 1.0) * 1000) + 1):
                    continue
                block = os.read(fd, min(1 << 16, most - len(got)))
                if not block:
                    ended = True
                    break
                got += block
        except (OSError, ValueError):
            pass
        if not ended:
            with contextlib.suppress(OSError):
                proc.terminate()
        with contextlib.suppress(OSError, ValueError):
            proc.stdout.close()
        try:
            code = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)    # reaped, so no sudo stays behind as a zombie
            code = None
        return code, bytes(got).decode("utf-8", "replace")

    # ---- the outgoing gate (vault.py, "the outgoing gate"): the service user is the gate's one road to the hub
    def egress_ask(self, request, timeout=10):
        """One request on the gate's control socket, and its answer; None when no gate answers. The gate answers this
        service's own user only (SO_PEERCRED): the policy and the counts never pass an agent's hands."""
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect(self.egress)
                s.sendall((json.dumps(request) + "\n").encode())
                data = b""
                while not data.endswith(b"\n") and len(data) < 64 * 1024 * 1024:
                    part = s.recv(1 << 20)
                    if not part:
                        break
                    data += part
            answer = json.loads(data)
        except (OSError, ValueError):
            return None
        return answer if isinstance(answer, dict) else None

    def egress_round(self):
        """With each reading, while root's rules file says that this machine has the gate: the gate's state, null
        when the gate does not answer (also after a boot where it never started, so never made its socket), and the
        counts that it took since the last one, each row named by its agent (one OS user for each agent), to the hub;
        and the hub's policy to the gate. Rows that the hub did not take wait for the next round, up to EGRESS_KEPT.
        With no rules file, once in this process's life until the hub takes it: that the machine has no gate (after
        `--egress off`, or an install whose gate did not start), so that the hub forgets the gate's state."""
        if self.platform == "darwin":
            return
        with self.egress_lock:
            if os.path.exists(self.egress_rules):
                self.egress_on = True
                self.egress_once()
            elif self.egress_on:
                status, _ = self.hub.call("POST", f"/server/{self.name}/egress",
                                          {"gate": None, "rows": [], "other_users": 0, "installed": False})
                self.egress_on = status == 0 or status >= 500       # the hub did not answer: next round

    def egress_once(self):
        status = self.egress_ask({"op": "status"})
        if status is None:              # with root's word on the table, which the gate gives when it answers
            self.post_egress({"gate": None, "table": egress_loaded(), "rows": [], "other_users": 0})
            return
        counts = self.egress_ask({"op": "counts"}) or {}
        accounts = self.agent_users()
        whose = {v["uid"]: name for name, v in accounts.items() if v.get("uid") is not None}
        for name, account in accounts.items():
            if account.get("user") and account.get("uid") is not None:
                with contextlib.suppress(ports.Refused, KeyError):
                    whose[ports.browser_uid(account["user"])] = name
        rows, other = [], 0
        for r in counts.get("rows") or []:
            agent = whose.get(r.get("uid")) if isinstance(r, dict) else None
            if agent is None:
                other += 1
                continue
            rows.append({k: r[k] for k in ("host", "port", "verdict", "how", "cls", "dns", "conns", "up", "down",
                                           "first", "last", "via") if k in r} | {"agent": agent})
        rows = (self.egress_kept + rows)[-EGRESS_KEPT:]
        answer, sent = self.post_egress({"gate": {k: status.get(k) for k in ("program", "table", "knows_table",
                                                                              "lookup", "policy", "mode", "since",
                                                                              "open", "callers", "resets",
                                                                              "caller_mark", "handover")},
                                         "rows": rows, "other_users": other})
        self.egress_kept = rows[sent:]          # a part that the hub took is not posted again
        policy = (answer or {}).get("policy")
        if isinstance(policy, dict) and policy != status.get("policy"):
            said = self.egress_ask({"op": "policy", "policy": policy})
            if said and not said.get("ok"):
                print(f"The outgoing gate of this machine kept its policy: {said.get('reason')}", file=sys.stderr,
                      flush=True)

    def post_egress(self, body):
        """POST /server/<name>/egress in parts of at most 2,000 rows, each with its number, so that the hub counts the
        gate's state once for each report: (the hub's last answer or None, the rows that it took)."""
        rows, answer = body["rows"], None
        for start in range(0, max(len(rows), 1), 2000):
            status, answer = self.hub.call("POST", f"/server/{self.name}/egress",
                                           dict(body, rows=rows[start:start + 2000], part=start // 2000))
            if status != 200:
                return None, start
        return answer, len(rows)

    def adopt(self, name):
        """The name the hub gives this server in its answer to a reading: its name in Tailscale. A machine renamed there
        gets its new name in Fleet (hub.rename_machine), which it takes once its own checkout's team.json has it, so
        that agents_here always reads one name in one file; it keeps it in server.json and calls with it from then on.
        Until then it calls with the old one, and the hub knows it by its address and key."""
        if name == self.name or not NAME.fullmatch(str(name)):
            return
        try:
            with open(os.path.join(self.kit, "team.json"), encoding="utf-8") as f:
                if name not in (json.load(f).get("addresses") or {}):
                    return
        except (OSError, ValueError, AttributeError):
            return
        conf = load_conf() or {"hub": getattr(self.hub, "url", None), "repo": self.repo}
        save_conf(dict(conf, name=name))
        print(f"Founderizer: this machine is the server {name} now, its name in Tailscale (it was {self.name})",
              flush=True)
        self.name = name

    # ---- the loop
    def keep_chrome(self):
        """Chrome stays open on a Mac whose extension is on, so browser tasks work after a restart with no hands. A
        Chrome that opens gets a reading of its own soon: it answers the runtime's account some seconds later. It is
        opened once in REPORT_EVERY, so a Chrome that does not start stops no reading, and a person can quit it.

        An extension that macOS hides (lifecycle.chrome_hidden) is kept too, on a Mac with an agent that works in
        Chrome (works_in_chrome): until 19 November 2026 such a Mac's Chrome stayed closed after each restart, its
        browser tasks waited, and the manager heard "Chrome does not run" (hub.mac_desktop_sweep, which says that line
        only for a Mac with such an agent). macOS 27 can hide that folder from any Mac's service, so a Mac with no such
        agent keeps its Chrome closed, as before."""
        if self.platform != "darwin" or \
                (self.chrome_opened is not None and self.clock() - self.chrome_opened < REPORT_EVERY):
            return
        extension = lifecycle.chrome_extension(self.home)
        hidden = extension is None and self.works_in_chrome() and lifecycle.chrome_hidden(self.home)
        if not (extension is True or hidden) or self.run(["pgrep", "-x", "Google Chrome"])[0] == 0:
            return
        self.run(["open", "-g", "-a", "Google Chrome"])
        self.chrome_opened = self.clock()
        self.report_at = self.clock() + CHROME_SETTLES

    def loop(self, rounds=None):
        while rounds is None or rounds > 0:
            rounds = None if rounds is None else rounds - 1
            self.keep_chrome()
            if self.last_report is None or self.clock() - self.last_report >= REPORT_EVERY or \
                    (self.report_at is not None and self.clock() >= self.report_at):
                self.report_at = None
                self.report()
            status, answer = self.hub.call("GET", f"/server/{self.name}/jobs")
            if status == 403:
                print("The hub does not know this server, or its key: the service waits. It joins again with a new "
                      "join line.", flush=True)
                self.sleep(600)
                continue
            jobs = answer.get("jobs") if status == 200 else None
            if jobs:
                self.take_head(answer)
            for job in jobs or []:
                with self.beating():
                    self.work(job)
                # this checkout's own team.json first: the reading names its agents (agents_here), and one taken
                # before the move named the list from before the job
                self.update()
                self.report()
            if jobs == []:
                self.vault_program()
                self.update()
            self.sleep(POLL)

    def take_head(self, answer):
        """The hub's own commit for the jobs of this answer, before the first of them reaches checkout_step. The hub
        commits team.json (a new agent, a new name) and then queues the job, so the commit of this service's last
        reading, up to REPORT_EVERY old, can be from before it: the checkout then followed it, and the job stopped at
        "The repository does not list <agent> yet", or, in a rename, after the files had moved and before the old
        service ended. The jobs answer names the commit (lifecycle.CONFIG_HEAD, as the status answer does); a hub
        that names none, or a value that is no commit, gets a reading first, whose answer names it as before."""
        head = answer.get(lifecycle.CONFIG_HEAD)
        if isinstance(head, str) and lifecycle.COMMIT.fullmatch(head):
            self.config_head = head
            return
        try:
            self.report(homes=False)
        except Exception as e:      # noqa: BLE001 -- the job goes on with the commit it had, as before
            print(f"The reading before this server's jobs could not be sent: {type(e).__name__}", file=sys.stderr,
                  flush=True)

    @contextlib.contextmanager
    def beating(self):
        """The status goes on while a job runs, every REPORT_EVERY seconds: a first install or clone can take an
        hour, and its own steps say nothing in between (plan C2, hub.expire_server_jobs)."""
        done = threading.Event()

        def beat():
            while not done.wait(REPORT_EVERY):
                try:
                    self.report(homes=False)
                except Exception:
                    pass        # the next beat, or the report after the job, tries again
        threading.Thread(target=beat, name="job-heartbeat", daemon=True).start()
        try:
            yield
        finally:
            done.set()

    def work(self, job):
        try:
            kind = {"install": self.install, "prepare": self.prepare, "rename": self.rename,
                    "remove": self.remove}.get(job.get("kind"))
            if kind is None:
                # The job's kind is the hub's own id, not his word: a server that does not know it is older.
                raise failed(None, f"{self.name} runs an older Founderizer that cannot do this. Update Founderizer, "
                                   f"then try again.", f"no job {job.get('kind')!r} here")
            kind(job)
        except StepFailed as e:
            self.post(job, "failed", e.step, str(e)[:500], quiet=True, timed_out=e.timed_out)
        except Gone:
            pass
        except Exception as e:          # one bad job never stops the service
            print(f"job {job.get('id')}: {e!r}", file=sys.stderr, flush=True)
            self.post(job, "failed", None, "The server service failed. Try again.", quiet=True)

    def post(self, job, state, step, detail, prompt=None, quiet=False, timed_out=False):
        body = {"state": state, "step": step, "detail": detail, "prompt": prompt}
        if timed_out:
            body["timed_out"] = True
        status, answer = self.hub.call("POST", f"/server/{self.name}/jobs/{job['id']}", body)
        if status in (404, 409) and not quiet:
            raise Gone()
        return status

    # ---- install an agent
    def install(self, job):
        """The agent's steps in their order: its user, its runtime, its checkout, its key, its service and its
        sign-in. A program that the fleet downloads at its pin (the runtime's fact `pinned`: Grok Build, OpenCode)
        comes from fleet.py of the agent's own checkout, so there the checkout comes before the runtime, and after the
        service the program shows that it answers (program_answers). The sign-in step does not run for a job that says
        it has none ("at_the_mac": the installer leads it at this Mac's own screen; "none": the agent's model account
        is a key or an address), nor for a runtime with no sign-in of its own."""
        agent, runtime = job.get("agent"), job.get("runtime")
        if not NAME.fullmatch(str(agent)) or runtime not in LABELS:
            raise StepFailed(None, f"{self.name} runs an older Founderizer that cannot do this. Update Founderizer, "
                                   f"then try again.")      # a newer hub's provider or name (review, 30 October)
        pinned, label = lifecycle.runtime_fact(runtime, "pinned"), provider_label(job, runtime)
        if pinned and self.platform == "darwin":
            # The pins are Linux programs (onboard.PINNED), and the hub gives such a job to a Linux server only: a Mac
            # makes nothing for it.
            raise failed("runtime", f"{label} did not install. Try again.",
                         f"{LABELS[runtime]} has no pinned program for a Mac")
        user = self.user_step(job, agent)
        # The Mac's browser-parts sweep assigns ports after this install. The next
        # reading provisions their dedicated accounts, including on an upgraded server.
        if pinned:
            folder = self.checkout_step(job, agent, user)
            exe = self.runtime_step(job, runtime, user)
        else:
            exe = self.runtime_step(job, runtime, user)
            folder = self.checkout_step(job, agent, user)
        self.key_step(job, agent, folder, user)
        self.service_step(job, agent, runtime, folder, user)
        if pinned:
            self.program_answers(label, runtime, exe, folder, user)
        signs_in = job.get("sign_in") not in ("at_the_mac", "none") and bool(lifecycle.runtime_fact(runtime, "sign_in"))
        if signs_in:
            self.sign_in_step(job, agent, runtime, exe, user)
        # The hub reads an install that ended done at "sign_in" as a sign-in that finished (finished_sign_in): one
        # whose sign-in did not run ends at its service, the last step that ran.
        self.post(job, "done", "sign_in" if signs_in else "service",
                  f"{shown_name(agent)} runs on {self.name}. Open it to finish its setup.")

    # ---- prepare the other runtime of an agent (owner feature runtime_switch)
    def prepare(self, job):
        """The runtime that the owner switches the agent to, with the runtime and sign-in steps of an install: the
        pinned version when the server has none, for Codex the trust of the agent's checkout, and the sign-in in that
        checkout when the server is not signed in. The agent keeps its runtime until the owner switches it."""
        agent, runtime = job.get("agent"), job.get("runtime")
        if not NAME.fullmatch(str(agent)) or runtime not in LABELS:
            raise StepFailed(None, f"{self.name} runs an older Founderizer that cannot do this. Update Founderizer, "
                                   f"then try again.")      # a newer hub's provider or name (review, 30 October)
        user = self.agent_user(agent, job.get("user"))
        folder = os.path.join(self.home_of(user), f"fleet-{agent}")
        if not self.ours(folder, agent, user):
            raise failed(None, f"{shown_name(agent)} has no copy of Founderizer on {self.name}. Report a problem "
                               f"from the Help menu.", f"no checkout of Founderizer's at {self.short_of(agent, user)}")
        exe = self.runtime_step(job, runtime, user)
        if runtime == "codex":
            self.codex_trust(folder, "runtime", user, agent)
        self.sign_in_step(job, agent, runtime, exe, user)
        self.post(job, "done", "sign_in", f"{LABELS[runtime]} is installed and signed in on {self.name}. Now switch "
                                          f"{shown_name(agent)} to it.")

    # ---- a new name for an agent (owner feature agent_rename)
    def rename(self, job):
        """The agent under the new name the hub gave it: its checkout moves to fleet-<new> and is marked as the new
        name's, the service of the old name ends, its agent key takes the new name and the service of the new name
        starts. It stays in the home of the OS user it has (the job names that user once the agent keeps an earlier
        name's), so its runtime and its sign-in stay where they are and nobody signs in again. Each step reads first,
        so Try again repeats only what is missing."""
        agent, was, runtime = job.get("agent"), job.get("was"), job.get("runtime")
        if not NAME.fullmatch(str(agent)) or not NAME.fullmatch(str(was)) or agent == was or runtime not in LABELS:
            raise StepFailed(None, f"{self.name} runs an older Founderizer that cannot do this. Update Founderizer, "
                                   f"then try again.")      # a newer hub's provider or name (review, 30 October)
        user = self.agent_user(agent, job.get("user"))
        old, folder = (os.path.join(self.home_of(user), f"fleet-{name}") for name in (was, agent))
        if not self.there(folder, user) and self.ours(old, was, user):
            self.post(job, "running", "checkout", f"Moving {shown_name(was)}'s files to {shown_name(agent)}.")
            code, out, err = self.run(self.as_agent(user, ["mv", old, folder]))
            if code != 0:
                raise failed("checkout", f"{shown_name(was)}'s files could not move to {shown_name(agent)}. Try "
                                         f"again.", f"{self.short_of(was, user)} -> {self.short_of(agent, user)}: "
                                                    f"{err or out}")
            self.mark(folder, agent, user)
        elif self.ours(folder, was, user) and not self.there(old, user):
            # A try that stopped between its move and its mark (a stop of this service, a restart of the machine)
            # left the old name's mark in the new folder, and each next try stopped there: "was not made by
            # Founderizer". The folder is this agent's own checkout, which this job moved, so it takes the new mark.
            self.mark(folder, agent, user)
        folder = self.checkout_step(job, agent, user)
        self.post(job, "running", "service", f"The service of {shown_name(was)} ends, and the service of "
                                             f"{shown_name(agent)} starts.")
        self.retire(job, was, user)
        self.carry_key(was, agent, user)
        self.carry_browser(was, agent, user)
        self.service_step(job, agent, runtime, folder, user)
        self.post(job, "done", "service", f"{shown_name(agent)} runs on {self.name}.")

    # ---- an agent the owner deleted (owner feature agent_remove)
    def remove(self, job):
        """The agent leaves this server, and nothing of another agent is touched: its service and its tmux session end,
        then its files go. On Linux they are its own OS user's whole home, emptied as that user, and then that user
        goes with its home, by the one root command the installers put in place. Where its home is this service's own
        (a Mac, or an agent from before the move), its checkout and its files there go by their names (own_files). Each
        step reads first, so Try again repeats only what is missing."""
        agent = job.get("agent")
        if not NAME.fullmatch(str(agent)):
            raise StepFailed(None, f"{self.name} runs an older Founderizer that cannot do this. Update Founderizer, "
                                   f"then try again.")
        user = self.agent_user(agent, job.get("user"))
        self.post(job, "running", "service", f"Stopping {shown_name(agent)}.")
        self.retire(job, agent, user)
        self.post(job, "running", "files", f"Removing {shown_name(agent)}'s files.")
        if user:
            browser = ports.browser_account(user)
            if ports.member(browser, ports.BROWSER_GROUP) or os.path.exists(f"/etc/tmpfiles.d/fleet-browser-{user[6:]}.conf"):
                code, out, err = self.run(["sudo", "-n", AGENT_HELPER, "--remove-browser=" + user], timeout=120)
                if code:
                    raise failed("user", f"{shown_name(agent)}'s account on {self.name} could not be removed. Run the join "
                                         f"line again on {self.name}.", f"Browser user {browser}: {err or out}")
            home = self.home_of(user)
            self.run(self.as_agent(user, ["find", home, "-mindepth", "1", "-maxdepth", "1", "-exec", "rm", "-rf", "--",
                                          "{}", "+"]), timeout=300)
            self.post(job, "running", "user", f"Removing {shown_name(agent)}'s account on {self.name}.")
            code, out, err = self.run(["sudo", "-n", AGENT_HELPER, f"--remove={user}"], timeout=120)
            if code != 0 or self.users(user):
                raise failed("user", f"{shown_name(agent)}'s account on {self.name} could not be removed. Run the join "
                                     f"line again on {self.name}, then try again.", f"OS user {user}: {err or out}")
        else:
            left = []
            for path in self.own_files(agent):
                try:
                    if os.path.isdir(path) and not os.path.islink(path):
                        shutil.rmtree(path)
                    else:
                        os.remove(path)
                except FileNotFoundError:
                    pass
                except OSError as e:
                    left.append(f"{path}: {e}")
            if left:
                raise failed("files", f"Some of {shown_name(agent)}'s files on {self.name} could not be removed. Try "
                                      f"again.", "; ".join(left))
        self.post(job, "done", "user" if user else "files", f"{shown_name(agent)} is removed from {self.name}.")

    def own_files(self, agent):
        """The files of one agent in this service's own home, each by its whole name, so that removing `scout` leaves
        the files of `scout-two`: its checkout (only one that this service made), its helper's files in ~/.fleet as
        fleet.py and lifecycle.py name them (its key, its usage reading, its slow reading, its sign-in reading, its
        chat and manager records and locks, its log, its checkout's mark), its session credentials, an onboarding
        record, and the transcripts that Claude Code keeps for its checkout."""
        fleet, folder = os.path.join(self.home, ".fleet"), os.path.join(self.home, f"fleet-{agent}")
        real = os.path.realpath(folder)
        paths = [os.path.join(fleet, name) for name in (
            f"agent-{agent}.key", f"usage-{agent}.json", f"helper-{agent}.lock", f"{agent}.log", f"{agent}.err",
            f"slow-{agent}.json", "checkout-" + hashlib.sha256(real.encode()).hexdigest()[:16])]
        paths += [lifecycle.signed_in_path(self.home, agent), os.path.join(fleet, "onboarding", f"{agent}.json"),
                  os.path.join(self.home, ".claude", "projects", re.sub(r"[^A-Za-z0-9]", "-", real))]
        named = ((fleet, re.compile(rf"(?:chat|manager)-{re.escape(agent)}\.[a-z.]+")),
                 (os.path.join(fleet, "sessions"), re.compile(rf"{re.escape(agent)}\.[^/]+")))
        for where, pattern in named:
            with contextlib.suppress(OSError):
                paths += [os.path.join(where, n) for n in sorted(os.listdir(where)) if pattern.fullmatch(n)]
        if self.ours(folder, agent):
            paths.append(folder)
        return paths

    def carry_key(self, was, agent, user=None):
        """The agent's key file under its new name, as the hub's record of that key is (hub.rename_rows): after the
        old name's helper stopped, and before the new name's starts. On a machine with several agents a helper cannot
        register a key, so without this file the agent would stay out of the hub until the owner registers one."""
        old, new = (os.path.join(self.home_of(user), ".fleet", f"agent-{name}.key") for name in (was, agent))
        if self.there(old, user):
            code, out, err = self.run(self.as_agent(user, ["mv", "-f", old, new]))
            if code != 0:
                raise failed("service", f"The key of {shown_name(agent)} could not take its new name. Try again.",
                             err or out)

    def carry_browser(self, was, agent, user=None):
        """The helper's own lists of the agent's browser under its new name (build plan 04, S2 and S5): the clears that
        wait for the browser's next start (a login whose use ended), the clears done, and the tasks whose browser starts
        new. Its Chrome profile stays where it is, with the OS user (~/.fleet/browser). A list that is not there is no
        failure; one that does not move is, so that no clear is lost."""
        for kind in ("clears", "done", "fresh"):
            old, new = (os.path.join(self.home_of(user), ".fleet", f"browser-{kind}-{name}.json")
                        for name in (was, agent))
            if self.there(old, user):
                code, out, err = self.run(self.as_agent(user, ["mv", "-f", old, new]))
                if code != 0:
                    raise failed("service", f"The browser lists of {shown_name(agent)} could not take its new name. "
                                            f"Try again.", err or out)

    def retire(self, job, was, user=None):
        """The old name of a renamed agent ends on this server: its service stops and never starts again, and its tmux
        session ends. What is not there is no failure; a service that still runs is."""
        if self.platform == "darwin":
            job_name = f"gui/{os.getuid()}/com.agentfleet.{was}"
            self.run(["launchctl", "bootout", job_name])
            self.run(["rm", "-f", os.path.join(self.home, "Library", "LaunchAgents", f"com.agentfleet.{was}.plist")])
            if self.run(["launchctl", "print", job_name])[0] == 0:
                raise StepFailed("service", f"The service of {shown_name(was)} did not stop. Restart "
                                            f"{self.name}, then try again.")
        else:
            unit = f"fleet-{was}.service"
            self.run(self.as_agent(user, ["systemctl", "--user", "disable", "--now", unit]))
            code, out, _err = self.run(self.as_agent(user, ["systemctl", "--user", "is-active", unit]))
            if out.strip() == "active":
                raise StepFailed("service", f"The service of {shown_name(was)} did not stop. Restart "
                                            f"{self.name}, then try again.")
            self.run(self.as_agent(user, ["rm", "-f", os.path.join(self.home_of(user), ".config", "systemd", "user",
                                                                   unit)]))
            self.run(self.as_agent(user, ["systemctl", "--user", "daemon-reload"]))
        self.run(self.as_agent(user, ["tmux", "kill-session", "-t", f"=fleet-{was}:"]))

    def runtime_step(self, job, runtime, user=None):
        """The runtime of this agent, in the home of its own user: the credential the vendor's client writes lives
        beside it, and a home of mode 700 cannot be shared, so a machine with several agents carries one copy for
        each.

        A vendor installer that could not reach the internet is run again by itself, up to onboard.NETWORK_RETRIES
        times, while the owner's page stays on its moving words and the job's line stays "Installing Codex.". Its own
        words go to this service's log, one line for each try with the job's id, and the job's line says what failed
        in plain words: the owner can act on "could not reach the internet", and on no installer's error text
        (T-35).

        A program that the fleet downloads at its pin (the runtime's fact `pinned`) has no vendor installer: `fleet.py
        install-pinned` of the agent's own checkout, run as the agent's user, downloads the pin's file and holds it to
        the digest that the checkout carries. Its program is taken only at the path of its pin
        (lifecycle.pinned_path), never from a PATH, and a download that could not reach an address is tried again in
        the same way."""
        label = provider_label(job, runtime)
        self.post(job, "running", "runtime", f"Looking for {label}.")
        exe = self.agent_exe(runtime, user)
        if exe:
            return exe
        if lifecycle.runtime_fact(runtime, "pinned"):
            pin = (onboard.PINNED.get(runtime) or {}).get("version")
            home = self.home_of(user)
            want = lifecycle.pinned_path(runtime, home)
            argv, cwd = self.in_folder(user, os.path.join(home, f"fleet-{job.get('agent')}"),
                                       [sys.executable, "fleet.py", "install-pinned", runtime])
            # ~/.fleet of mode 700, as each other part of the fleet makes it: install-pinned makes only its folder of
            # runtimes, and in a new agent's home it is the first to write in ~/.fleet
            self.run(self.as_agent(user, ["mkdir", "-p", "-m", "700", os.path.join(home, ".fleet")]))

            def attempt():
                code, out, err = self.run(argv, cwd=cwd, timeout=900)
                printed = (out.strip().splitlines() or [""])[-1].strip()
                return code, out, err, want if code == 0 and want and printed == want else None
            offline_in = PINNED_OFFLINE.search
        else:
            pin = onboard.RUNTIME_PINS[runtime]
            script = 'mkdir -p "$HOME/.local/bin" && ' + onboard.runtime_install(runtime, pin)

            def attempt():
                code, out, err = self.agent_sh(user, script, timeout=900)
                return code, out, err, self.agent_exe(runtime, user)
            offline_in = onboard.network_failure
        for again in range(onboard.NETWORK_RETRIES + 1):
            # One line for every try, without the version: the tries are the log's (T-35). Each try still posts it,
            # so a job cancelled between two tries stops here (Gone).
            self.post(job, "running", "runtime", f"Installing {label}.")
            code, out, err, exe = attempt()
            if code == 0 and exe:
                break
            offline = bool(offline_in(f"{err}\n{out}"))
            print(f"job {job.get('id')}: {LABELS[runtime]} {pin} did not install (try {again + 1} of "
                  f"{onboard.NETWORK_RETRIES + 1}{', a network error' if offline else ''}): "
                  f"{' '.join(tail(err or out, 500).split())}", flush=True)
            if not offline or again == onboard.NETWORK_RETRIES:
                raise StepFailed("runtime", f"{label} did not install: {self.name} could not reach the internet. "
                                            f"Try again when it can." if offline else f"{label} did not install. Try again.")
            self.sleep(onboard.NETWORK_WAIT)
        if runtime == "claude":         # its updates follow the stable channel, as after the SSH setup
            self.run(self.as_agent(user, [sys.executable, "-c", onboard.CLAUDE_CHANNEL, exe], manager=True),
                     timeout=120)
        return exe

    def agent_sh(self, user, script, timeout=120):
        """One shell script as that agent's own user, from its home."""
        if not user:
            return self.sh(script, timeout=timeout)
        return self.run(self.as_agent(user, ["/bin/sh", "-c", 'cd "$HOME" && ' + script]), timeout=timeout)

    def agent_exe(self, runtime, user=None):
        """This agent's runtime binary: lifecycle.exe for this service's own user, and the same two places read as
        the agent's user, because its home cannot be read from outside. A program that the fleet downloads at its pin
        is the file of its pin (lifecycle.pinned_path) when that file is there and can run, and nothing else: a
        program of that name on a PATH or in ~/.local/bin is never taken."""
        if lifecycle.runtime_fact(runtime, "pinned"):
            path = lifecycle.pinned_path(runtime, self.home_of(user))
            if not path:
                return None
            if not user:
                return path if os.path.isfile(path) and os.access(path, os.X_OK) else None
            code, _out, _err = self.run(self.as_agent(user, ["/bin/sh", "-c", '[ -f "$1" ] && [ -x "$1" ]', "sh",
                                                             path]))
            return self.agent_exe_kept(user, path if code == 0 else None)
        if not user:
            return lifecycle.exe(runtime, self.home)
        # the agent's own copy first, as its session finds it, and the machine's PATH only where it has none that runs
        # (Tess T-12989 finding 4: a system-wide copy beside it is not the one the agent runs)
        code, out, _err = self.run(self.as_agent(user, [
            "/bin/sh", "-c", 'if [ -f "$HOME/.local/bin/$1" ] && [ -x "$HOME/.local/bin/$1" ]; then '
                             'printf %s "$HOME/.local/bin/$1"; else command -v "$1"; fi',
            "sh", runtime]))
        return self.agent_exe_kept(user, (out.strip() or None) if code == 0 else None)

    def agent_exe_kept(self, user, path):
        """agent_exe's answer, kept for agent_run: the runtime reads settings that its agent writes and that can name
        commands, so it runs in the agent's manager (IN_MANAGER) wherever the program lies."""
        if user and path:
            self.exes.setdefault(user, set()).add(path)
        return path

    def program_answers(self, label, runtime, exe, folder, user=None):
        """The proof that the agent's pinned program runs (PINNED_ANSWERS): it starts once, as the agent's own user
        in the agent's checkout, with a folder of its own as a session has it, and answers ACP's `initialize`. A
        program that does not answer fails the job at its runtime step: a file of the right bytes can still need what
        this machine does not have. Its own words go to this service's log."""
        argv, cwd = self.in_folder(user, folder, [sys.executable, "-c", PINNED_ANSWERS, runtime, exe], manager=True)
        code, out, err = self.run(argv, cwd=cwd, timeout=120)
        if code != 0:
            raise failed("runtime", f"{label} did not install. Try again.",
                         f"{LABELS[runtime]} at {exe} did not answer initialize: {err or out or f'exit {code}'}")

    def checkout_step(self, job, agent, user=None):
        """The agent's own checkout fleet-<agent> in the home of its own OS user, on the fleet's configuration ref:
        the branch that the hub writes, so the folder never starts on the code branch and the agent reads the
        owner's team.json, its profile and the owner's knowledge from its first task session. It is cloned as that
        user, over git:// like every worker's, so this service never writes into the agent's home. A folder that
        this service did not make stays as it is and stops the job."""
        folder, short = os.path.join(self.home_of(user), f"fleet-{agent}"), self.short_of(agent, user)
        self.post(job, "running", "checkout", f"Getting Founderizer for {shown_name(agent)}.")
        if self.there(folder, user):
            if not self.ours(folder, agent, user):
                raise failed("checkout", f"{shown_name(agent)}'s folder on {self.name} was not made by Founderizer, "
                                         f"and Founderizer leaves it as it is. Move it aside, then try again.",
                             f"the folder {short}")
        else:
            if not self.repo:
                raise StepFailed("checkout", "This server has no repository address. Run the join line again.")
            # The clone is made beside the folder and moved into its place only once it is marked and at this server's
            # own revision. A clone that its timeout or a stop cut off, or one whose reset failed, is then never the
            # folder: the next try makes it again, where it found a folder with no mark, which it may not touch, or a
            # marked one at whatever the hub's repository holds.
            partial = folder + ".partial"
            self.run(self.as_agent(user, ["rm", "-rf", "--", partial]))
            code, out, err = self.run(self.as_agent(user, ["git", "clone", "-q", self.repo, partial]), timeout=300)
            if code != 0:
                raise failed("checkout", f"{self.name} could not get the Founderizer repository. Try again.",
                             err or out)
            self.mark(partial, agent, user)
            # DevOps plan 0.2: a new checkout starts at this machine's own checked revision, the one this service
            # took under lifecycle.may_take, and not at whatever the hub's repository holds; from there it moves
            # under the same check. A commit is named by its content, so the clone's objects cannot change it.
            here = self.revision()
            code, out, err = self.run(self.as_agent(user, ["git", "-C", partial, "reset", "-q", "--hard",
                                                           here or "missing"]))
            if not here or code != 0:
                raise failed("checkout", f"{shown_name(agent)}'s copy of Founderizer could not start at this "
                                         f"server's own revision. Try again.", err or out)
            code, out, err = self.run(self.as_agent(user, ["mv", "--", partial, folder]))
            if code != 0 or not self.ours(folder, agent, user):
                raise failed("checkout", f"{shown_name(agent)}'s copy of Founderizer could not be put in its place. "
                                         f"Try again.", err or out or f"{folder} holds no copy of Founderizer's")
        # an origin from before the split stays as it was; the hub's own commit, when its status answer named one
        problem = lifecycle.follow_config_ref(folder, self.agent_run(user), head=self.config_head, code=self.code,
                                              place=os.path.join(self.home_of(user), lifecycle.FLEET_DIR,
                                                                 lifecycle.FOLLOW_DIR), tell=self.said_follow)
        if problem:
            # His words only: the one plain reason stays, git's own text goes to the log.
            own = problem.startswith("the checkout has its own changes")
            raise failed("checkout", f"{shown_name(agent)}'s copy of Founderizer has changes of its own, and "
                         f"Founderizer leaves it as it is. Put those changes away, then try again." if own else
                         f"{shown_name(agent)}'s copy of Founderizer could not be brought up to date. Try again.",
                         f"{short}: {problem}")
        code, out, _err = self.run(self.as_agent(user, ["cat", os.path.join(folder, "team.json")]))
        try:
            listed = code == 0 and agent in (json.loads(out or "{}").get("agents") or {})
        except ValueError:
            listed = False
        if not listed:
            branch = lifecycle.checkout_branch(folder, self.agent_run(user))
            raise failed("checkout", f"The repository does not list {shown_name(agent)} yet. Try again in a minute.",
                         f"{short}: no {agent} in team.json on {branch or 'this checkout'}")
        return folder

    def mark(self, folder, agent, user=None):
        """The checkout's .git/fleet-server mark, which names the agent whose checkout this service made: written as
        the agent's own user, because this service never writes into an agent's home itself."""
        mark = os.path.join(folder, ".git", "fleet-server")
        code, out, err = self.run(self.as_agent(user, ["/bin/sh", "-c", 'printf "%s\\n" "$2" > "$1"', "sh", mark,
                                                       agent]))
        if code != 0:
            raise failed("checkout", f"{shown_name(agent)}'s folder could not be marked as Founderizer's. Try "
                                     f"again.", f"{self.short_of(agent, user)}: {err or out}")

    def there(self, path, user=None):
        """Whether this folder or file is there, read as the agent's own user: its home is of mode 700, so this
        service cannot even look inside it."""
        if not user:
            return os.path.exists(path)
        return self.run(self.as_agent(user, ["test", "-e", path]))[0] == 0

    def ours(self, folder, agent, user=None):
        """True for the agent's checkout that this service made: its .git/fleet-server mark names the agent, read
        as the agent's own user."""
        if not user:
            try:
                with open(os.path.join(folder, ".git", "fleet-server"), encoding="utf-8") as f:
                    return f.read().strip() == agent
            except OSError:
                return False
        code, out, _err = self.run(self.as_agent(user, ["cat", os.path.join(folder, ".git", "fleet-server")]))
        return code == 0 and out.strip() == agent

    def service_step(self, job, agent, runtime, folder, user=None):
        """The agent's service from its own checkout, as `fleet.py service` writes it, then started. On Linux both
        happen as the agent's own OS user, so the unit is in that user's own systemd manager and its session runs
        as it. A Codex agent's checkout is trusted first, as the worker installer does it; an owner's own setting
        that does not trust it stays."""
        self.post(job, "running", "service", f"Starting {shown_name(agent)}.")
        if runtime == "codex":
            self.codex_trust(folder, "service", user, agent)
        argv, cwd = self.in_folder(user, folder, [sys.executable, "fleet.py", "service", agent])
        code, out, err = self.run(argv, cwd=cwd)
        if code != 0:
            raise failed("service", f"The service of {shown_name(agent)} could not be written. Try again.", err or out)
        if self.platform == "darwin":
            job_name = f"gui/{os.getuid()}/com.agentfleet.{agent}"
            if self.run(["launchctl", "print", job_name])[0] == 0:
                code, out, err = self.run(["launchctl", "kickstart", job_name])
            else:
                plist = os.path.join(self.home, "Library", "LaunchAgents", f"com.agentfleet.{agent}.plist")
                code, out, err = self.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", plist])
        else:
            code, out, err = self.run(self.as_agent(user, ["systemctl", "--user", "enable", "--now",
                                                           f"fleet-{agent}.service"]))
        if code != 0:
            raise failed("service", f"The service of {shown_name(agent)} did not start. Try again.", err or out)

    def key_step(self, job, agent, folder, user=None):
        """The agent's key, before its helper first starts: `fleet.py key` makes it in that agent's own home (mode 600)
        when it has none and prints only its SHA-256, which goes to the hub with this job (hub.install_key). A helper
        registers its own key only while it is alone on its machine, so without this the second agent of a server would
        never reach the hub. The key itself never leaves that home, and is never on a command line."""
        argv, cwd = self.in_folder(user, folder, [sys.executable, "fleet.py", "key", agent])
        code, out, err = self.run(argv, cwd=cwd)
        digest = (out.strip().splitlines() or [""])[-1]
        if code != 0 or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise failed("service", f"{shown_name(agent)}'s key could not be made. Try again.", err or out)
        for again in range(3):          # a hub that did not answer is asked again, as a heartbeat would be
            status, answer = self.hub.call("POST", f"/server/{self.name}/jobs/{job['id']}",
                                           {"state": "running", "step": "service", "prompt": None,
                                            "detail": f"Starting {shown_name(agent)}.", "key_sha256": digest})
            if (status != 0 and status < 500) or again == 2:
                break
            self.sleep(5)
        if status == 404 or (status == 409 and str(answer.get("error") or "").startswith("the job is")):
            raise Gone()
        if status != 200:
            raise failed("service", f"The hub did not take {shown_name(agent)}'s key. Try again.",
                         str(answer.get("error") or status))

    def codex_trust(self, folder, step, user=None, agent=None):
        """Codex's trust of the agent's checkout, with the worker installer's function, so that a Codex session there
        does not stop at its trust question. It is that agent's own setting in its own home. An owner's own setting
        that does not trust it stays and stops the job."""
        argv, cwd = self.in_folder(user, folder, [sys.executable, "-c", "import worker_install; "
                                                  "print(worker_install.trust_codex_checkout())"])
        code, out, err = self.run(argv, cwd=cwd)
        if code != 0:
            raise failed(step, f"Codex could not be set to trust {shown_name(agent)}'s folder. Try again.",
                         f"{folder}: {err or out}")
        if out.strip() == "kept":
            raise failed(step, f"Codex has its own setting that does not trust {shown_name(agent)}'s folder. "
                               f"Founderizer leaves it as it is. Change it, then try again.",
                         f"the setting for {folder}")

    def sign_in_step(self, job, agent, runtime, exe, user=None):
        """The sign-in of this agent's own runtime. The credential is in that agent's user's home, so the sign-in
        runs as that user and signs that agent in; every agent of a machine is signed in on its own row of
        Machines in the app."""
        label = LABELS[runtime]
        self.post(job, "running", "sign_in", f"Checking the sign-in of {label}.")
        if self.agent_life(user).runtime(runtime)["signed_in"] is True:
            return
        if runtime == "codex":
            return self.codex_sign_in(job, exe, user)
        return self.claude_sign_in(job, agent, runtime, user)

    def claude_sign_in(self, job, agent, runtime, user=None):
        """Claude Code's own sign-in, driven by the hub for this agent (machine_signin), which is the one way a
        runtime is ever signed in: the agent's own helper runs `claude /login` in that agent's own home, where the
        credential belongs, the owner reads the link in the app and pastes the code back there. This service asks
        for it and waits. No link, no code and no credential passes through it, and no console is opened.

        The agent's helper was started one step earlier, so a hub that answers 503 has not heard from it yet and is
        asked again; every other refusal fails this step with the hub's own words."""
        deadline = self.clock() + HELPER_WAIT
        while True:
            status, answer = self.hub.call("POST", f"/server/{self.name}/signin", {"agent": agent, "runtime": runtime})
            if status == 200:
                break
            if status != 503 or self.clock() >= deadline:
                # The hub's own refusal is words for him; a status number alone is not, so it goes to the log.
                if answer.get("error"):
                    raise StepFailed("sign_in", f"The sign-in did not start: {answer['error']}")
                raise failed("sign_in", "The sign-in did not start, because the hub did not answer. Try again.",
                             f"POST /server/{self.name}/signin answered {status}")
            self.post(job, "running", "sign_in", f"Waiting for {shown_name(agent)} to reach the hub.")
            self.sleep(10)
        self.post(job, "needs_owner", "sign_in", f"Sign {shown_name(agent)} in to {LABELS[runtime]} in Founderizer.",
                  prompt={"kind": "signin", "purpose": "claude_login", "agent": agent, "login": answer["login"]["id"]})
        self.wait_signed_in(runtime, user, job)

    def codex_sign_in(self, job, exe, user=None):
        """Codex's device sign-in: its link and code go to Fleet, then a wait for the sign-in. It runs as the
        agent's own user, because the credential it writes is that agent's. The output of the login stays in a
        mode-600 file of this service, which reads the link and the code and removes it afterwards."""
        folder = os.path.join(self.home, ".fleet")
        log = os.path.join(folder, "codex-login.log")
        self.agent_sh(user, onboard.STOP_CODEX_LOGIN)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            login = self.popen(self.as_agent(user, [exe, "login", "--device-auth"], manager=True), stdout=fd,
                               stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True,
                               env=dict(os.environ, PATH=PATH_ENV))
        finally:
            os.close(fd)
        try:
            url = code = None
            for _ in range(15):
                with open(log, encoding="utf-8", errors="replace") as f:
                    text = ANSI.sub("", f.read())
                found_url = re.search(r"https://auth\.openai\.com/\S+", text)
                found_code = re.search(r"\b[A-Z0-9]{4}-[A-Z0-9]{4,6}\b", text)
                if found_url and found_code:
                    url, code = found_url.group(0), found_code.group(0)
                    break
                self.sleep(2)
            if not url:
                raise StepFailed("sign_in", "Codex gave no sign-in link. Try again.")
            self.post(job, "needs_owner", "sign_in", "Sign in to Codex with this code.",
                      prompt={"kind": "open_url", "purpose": "codex_login", "url": url, "code": code})
            self.wait_signed_in("codex", user, job)
        finally:
            # On Linux the login runs through sudo as the agent's own user, and this service may not signal it: its
            # terminate() raised PermissionError, which took the place of the job's own end (a sign-in that was made,
            # or its timeout) and left the log. The agent's user then ends it, as at the start.
            try:
                if login.poll() is None:
                    with contextlib.suppress(OSError):
                        login.terminate()
                    if login.poll() is None:
                        self.agent_sh(user, onboard.STOP_CODEX_LOGIN)
            finally:
                with contextlib.suppress(OSError):
                    os.remove(log)

    def wait_signed_in(self, runtime, user=None, job=None):
        """The wait for the owner's sign-in, at most SIGN_IN_WAIT. With the job, also a look every SIGN_IN_JOB_LOOK
        seconds at whether the hub still has it open: the hub ends it when its sign-in failed (hub.py
        sign_in_job_failed), when the machine reported the sign-in (end_signed_in_waits), or when the owner removed the
        server, and the wait then ends at once (Gone) and frees this service for its next job. A hub that does not
        answer ends no wait."""
        life = self.agent_life(user)
        deadline = self.clock() + SIGN_IN_WAIT
        look = self.clock() + SIGN_IN_JOB_LOOK
        while self.clock() < deadline:
            if life.runtime(runtime)["signed_in"] is True:
                return
            if job is not None and self.clock() >= look:
                look = self.clock() + SIGN_IN_JOB_LOOK
                status, answer = self.hub.call("GET", f"/server/{self.name}/jobs")
                if status == 200 and job.get("id") not in [one.get("id") for one in answer.get("jobs") or []
                                                           if isinstance(one, dict)]:
                    raise Gone()
            self.sleep(2)           # the owner's sign-in shows as soon as it is made (live_changes)
        raise StepFailed("sign_in", f"{LABELS[runtime]} did not sign in within 15 minutes. Try again in Founderizer.",
                         timed_out=True)

    # ---- updates
    def update(self):
        """With no job, and after each job: the hub's revision, when it changes a Python file or team.json, by a
        fast-forward of this checkout and a new start of this process (a job not yet done stays open on the hub, and
        the next round takes it). The revision is a commit of the fleet's configuration ref, so the
        checkout follows that ref first (lifecycle.follow_config_ref: it moves a checkout that still stands on the
        code branch, and leaves an origin from before the split as it was). A revision that does not fast-forward
        gets no second try. Before each move the release's own start check runs on this machine (lifecycle.take,
        `starts`): a release that does not start here moves nothing and starts nothing, and the line on standard
        error says which release and why; a later revision of the same release is refused at once. A check that did
        not end in time moves nothing either, and neither does a git call that failed (Passing, lifecycle.GitFailed: a
        fetch of the hub's config ref while the hub answers, a comparison or a listing): none of these marks the
        revision stuck, and its next try waits UPDATE_RETRY_FIRST seconds, doubled with each failed try up to
        UPDATE_RETRY_CAP; a new target tries at once.

        When the status answer named the hub's own commit (config_head), the checkout follows exactly that commit, from
        the hub's own address and a bare repository of this service's own (lifecycle.follow_hub_commit), and never the
        ref's tip; with none, the tip, as before. That commit is then the move's target, for the code that it loads too:
        the hub's 30-second revision is taken no more after it (it is the hub's commit or older, and take refused an
        older one, so that a newer release came one round late), and one that the commit does not hold is said and
        not taken.

        A move that this process starts again for (code) is said to the hub before its check, as `updating` in a
        report at once, and the end of a move that did not happen is said at once too: the hub's approval of a
        release for customers waits while a service is in the middle of its update (autopublish.fleet_took), and
        hears a refusal at once and not at the next round. The new process reports at its start, as always. A move
        of data alone, which each task's output and each change of the owner's files makes, sends no report of its
        own: a reading runs `apt-get -s upgrade`, which can take a minute."""
        desired, head = self.desired, self.config_head
        target = head or desired
        if not desired or target in (self.loaded, self.stuck):
            return
        if self.retry and self.retry[0] == target and self.clock() < self.retry[2]:
            return                      # a passing failure of this revision: its next try waits (UPDATE_RETRY_FIRST)
        if self.run(["git", "-C", self.kit, "fetch", "-q", "origin"], timeout=120)[0] != 0:
            return                      # no network: this revision keeps its try for the next round
        code, out, _ = self.run(["git", "-C", self.kit, "diff", "--name-only", self.loaded or "HEAD", target])
        loads = code == 0 and any((p.endswith(".py") and not p.startswith((lifecycle.OUTPUTS, lifecycle.SKILLS + "/")))
                                  or p == "team.json" for p in out.split())
        if loads:
            self.updating = target
            self.report_now()
        # Every move under the one check (lifecycle.may_take), and the release's start check on this machine: onto
        # the ref, and onto the hub's revision when no commit of the hub's was named.
        problem = Passing("git diff failed") if code != 0 else \
            lifecycle.follow_config_ref(self.kit, self.run, self.floor, starts="server", head=head, code=self.code,
                                        tell=self.said_follow) or \
            (None if head else lifecycle.take(self.kit, desired, self.run, self.floor, starts="server"))
        if head and not problem and not lifecycle.follow_holds(self.kit, desired, self.run):
            self.said_follow(f"the hub's revision {desired[:12]} is not in the history of its own commit {head[:12]}, "
                             f"so this server stays on that commit")
        if isinstance(problem, lifecycle.NoAnswer):
            # the hub's port did not answer (its own restart after a release): the target keeps its try, as a fetch
            # of origin that failed keeps it above
            self.said_follow(f"{problem}; this server tries {target[:12]} again at the next round")
            if self.updating:
                self.updating = None
                self.report_now()
            return
        if isinstance(problem, (lifecycle.CheckTimedOut, lifecycle.GitFailed, Passing)):
            # no refusal: the checkout and the floor stay, and the revision is tried again after a growing wait
            tries = self.retry[1] + 1 if self.retry and self.retry[0] == target else 1
            wait = min(UPDATE_RETRY_CAP, UPDATE_RETRY_FIRST * 2 ** min(tries - 1, 16))
            self.retry = (target, tries, self.clock() + wait)
            if isinstance(problem, (lifecycle.GitFailed, Passing)):
                self.said_follow(f"{problem}; this server tries {target[:12]} again in {wait} seconds")
            else:
                print(problem, file=sys.stderr, flush=True)
            if self.updating:
                self.updating = None
                self.report_now()
            return
        if problem:
            self.stuck = target
            if isinstance(problem, lifecycle.Refused):
                print(problem, file=sys.stderr, flush=True)
            else:
                branch = lifecycle.checkout_branch(self.kit, self.run) or "this checkout"
                print(f"Fleet could not fast-forward {branch} to {target[:12]}: {problem}; this server keeps "
                      f"{str(self.loaded)[:12]}.", file=sys.stderr, flush=True)
            if self.updating:
                self.updating = None
                self.report_now()       # its refusal, or the end of a move that did not happen, at once
            return
        if loads:
            self.restart()              # a task's output and an agent's skill are no code that this service loads
        self.loaded, self.updating, self.retry = target, None, None

    @staticmethod
    def said_follow(line):
        """One line of a follow of the hub's commit (lifecycle.follow_hub_commit), on standard error as this service's
        other words of a move."""
        print("checkout: " + line, file=sys.stderr, flush=True)

    def report_now(self):
        """A report out of the loop's turn, for the hub's view of this service's update (update). It changes nothing of
        that update: the revision that the loop moves to next comes from the loop's own report, and one that fails
        stops nothing, as the loop's next report says the same."""
        desired, head = self.desired, self.config_head
        try:
            self.report(homes=False)
        except Exception as e:      # noqa: BLE001 -- a report is never worth a move
            print(f"The report of this server's update could not be sent: {type(e).__name__}", file=sys.stderr,
                  flush=True)
        self.desired, self.config_head = desired, head

    def vault_program(self):
        """This machine's vault broker onto the vault.py of this checkout, through the one root command the
        installers put in place for it (hubsetup.vault_program_script).

        **Why the service does this at all.** A release updates every checkout on this machine and never the
        broker: it runs a root-owned copy of vault.py outside all of them as a system service, and a helper never
        loads that file (lifecycle.OWNER_ONLY), so a commit that changes only it advances the revision this
        machine reports. A release that changed vault.py therefore left the broker running the copy installed
        before it while the Updates page said the fleet was current, and the owner pasted one root command per
        machine after every such release. This is that catch-up, done by the machine that needs it.

        **The gate is a reading and needs no root.** The installed program is root-owned and world-readable, so
        this service hashes it and this checkout's vault.py itself and asks for nothing while they agree. Where
        they differ it asks, and root fetches the bytes from the configuration ref itself: this service passes no
        bytes, no path and no revision, so a wrong reading here can only cost root one fetch that finds nothing to
        do. A try that did not settle it -- no network, or a broker that did not come up and kept the program that
        was serving -- is made again at VAULT_EVERY and not once a round; a broker that stays behind is what the
        hub's own `vault_behind` warning is for."""
        if self.platform == "darwin":
            return                      # a Mac's vault is the signed app, which Founderizer updates itself
        here = program_sha256(os.path.join(self.kit, "vault.py"))
        there = program_sha256(VAULT_PROGRAM)
        if not there:
            return                      # no broker on this machine
        # A program of the keyed or the local source runs at VAULT_READ_EVERY also when vault.py did not change: its
        # read is how the hub knows that this machine fetches from its new source (the program is world-readable, as
        # the vault.py is). Two runs at once are the program's own lock's to stop.
        try:
            with open(VAULT_HELPER, encoding="utf-8") as f:
                head = f.read(65536)
            keyed = any(mark in head for mark in VAULT_READ_MARKS)
        except (OSError, UnicodeError):
            keyed = False
        read_due = keyed and (self.vault_read is None or self.clock() - self.vault_read >= VAULT_READ_EVERY)
        if (not here or here == there) and not read_due:
            return                      # it runs this vault.py already, and no read of its source is due
        if not read_due and self.vault_tried is not None and self.clock() - self.vault_tried < VAULT_EVERY:
            return
        self.vault_tried = self.clock()
        if keyed:
            self.vault_read = self.clock()
        code, out, err = self.run(["sudo", "-n", VAULT_HELPER], timeout=300)
        said = tail(err or out, 300)
        if code == 0:
            print(said or f"Fleet brought this machine's vault broker onto the vault.py of "
                          f"{str(self.loaded)[:12]}.", flush=True)
            if os.path.exists(self.egress):
                self.egress_ask({"op": "status"})       # the word: the gate lets the new program take over
            return
        # The command says its own name, so a line that does not carry it is sudo refusing the command and not the
        # command refusing the work: the first needs the installer run again, the second needs reading.
        ran = said.startswith(os.path.basename(VAULT_HELPER) + ":")
        print(f"Fleet could not bring this machine's vault broker onto the vault.py of {str(self.loaded)[:12]}: "
              + (said if ran else f"{said or 'the command said nothing'}. The server needs {VAULT_HELPER} from "
                                  f"the Fleet installer; run the join line again on {self.name}."),
              file=sys.stderr, flush=True)

    def restart(self):
        os.execv(sys.executable, [sys.executable, os.path.join(self.kit, "server.py"), "run"])


def main():
    parser = argparse.ArgumentParser(description="The Fleet server service")
    sub = parser.add_subparsers(dest="cmd", required=True)
    join = sub.add_parser("join")
    join.add_argument("--hub", required=True)
    join.add_argument("--kind", choices=("linux", "mac"), required=True)
    join.add_argument("--ssh-port", type=int)
    sub.add_parser("service")
    sub.add_parser("run")
    finish = sub.add_parser("finish")
    finish.add_argument("--no-restart", action="store_true")
    sub.add_parser("desktop")
    sub.add_parser("needs")
    sub.add_parser("add-claude")
    sub.add_parser("chrome-script").add_argument("--quiet", action="store_true")
    sub.add_parser("computer-use")
    args = parser.parse_args()
    {"join": cmd_join, "service": cmd_service, "run": cmd_run, "finish": cmd_finish, "desktop": cmd_desktop,
     "needs": cmd_needs, "add-claude": cmd_add_claude, "chrome-script": cmd_chrome_script,
     "computer-use": cmd_computer_use}[args.cmd](args)


if __name__ == "__main__":
    main()
