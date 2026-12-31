"""No process, tmux socket file or folder that a test starts or makes outlives the test process, however it ends.

A test stops what it started and removes what it made in a cleanup of its own, which a test process that is killed
never runs: at a caller's time-out, or when its terminal closes. On 11 November 2026 ten hubs of ended runs of
selftest.py still served on the owner's Mac with parent PID 1, the oldest for eight days; killed unit tests left
their hubs, tmux servers and git daemons the same way; and the temporary folders held the folders of killed tests and
a socket file of every tmux server that a test had started, which tmux never removes.

So each hub that a test starts reads LIFE, whose write end only the test process holds, and stops itself when that
process is gone (hub.py --parent-pipe, as in selftest.py). A server that cannot read LIFE runs under a keeper, its
parent, which reads LIFE for it (git daemon). And a guard reads GONE, whose write ends the test process and each of its
hubs hold: when all of them have ended, it runs the commands that it was given, which stop the servers that leave the
process that starts them at once (a tmux server), and then removes the folders and files that it was given. The guard
runs in a session of its own, so that a Ctrl-C or a kill of the test's process group does not reach it, and as the
child of a process that ends at once, so that the test process leaves no child of its own running when it ends.

It imports nothing of the fleet's own, so a test that takes it pays for no import of the hub (scratch_home loads
fleet.py when a test file calls it). test_ui_api.HubProcesses checks all of it.

And no test reads or writes the home folder of the person who runs it: the helper's side with scratch_home, a hub's
own files with hub_files."""
import atexit
import contextlib
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from unittest.mock import patch

# Where a test finds files (the owner's "Yes, build (a)" of 17 November 2026). This checkout keeps its tests at its top,
# beside the hub. The published repository carries them, with this file and ui_fixture.py, in tests/ (publish.py
# TEST_FOLDER), one folder below the hub's files. So a test reaches a file of the hub through ROOT and a file of the
# tests through TEST_DIR, and never through its own __file__, which names another folder in each of the two places
# (test_publish.PublishedTests holds that).
TEST_DIR = os.path.dirname(os.path.abspath(__file__))
# The hub: its package hub/ (R16), or the one hub.py of a checkout from before the package.
ROOT = TEST_DIR if any(os.path.isfile(os.path.join(TEST_DIR, name)) for name in ("hub/__init__.py", "hub.py")) \
    else os.path.dirname(TEST_DIR)


# Program files of the hub whose names the Mac app's list (HubDiagnostics.files) gets with a later Mac version. A change
# of the hub that adds one of them then needs no file of the app, and so starts no Mac version of its own. Until the app
# has a name, it shows a frame of that file as `lib`. The app's change that adds a name takes it out here, which
# test_hub_package.py and test_publish.py hold.
APP_NAMES_LATER = frozenset({"cloud_server_enroll.py", "cloud_server_ops.py", "hub/access_changes.py",
                             "hub/access_followups.py", "hub/page_controls.py", "hub/page_copies.py",
                             "hub/page_looks.py", "hub/signing_keys.py"})


# The hub's code is the package hub/ (R16): hub/__init__.py runs each part of its PARTS, in that order, in the one
# namespace of `hub`. hub.__file__ names hub/__init__.py alone, and inspect.getsource(hub) gives that file alone, so a
# test that reads the hub's source reads it through these two. A checkout from before the package has the one hub.py.
def hub_code_files(root=None):
    """The files of the hub package of `root` (ROOT), in the order in which the hub runs them: hub/__init__.py, then
    each part of its PARTS. PARTS is read with ast, so no import of the hub. Without hub/__init__.py: the one hub.py."""
    import ast
    folder = os.path.join(root or ROOT, "hub")
    if not os.path.isfile(os.path.join(folder, "__init__.py")):
        return [os.path.join(root or ROOT, "hub.py")]
    with open(os.path.join(folder, "__init__.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    parts = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                 and any(getattr(target, "id", None) == "PARTS" for target in node.targets))
    return [os.path.join(folder, "__init__.py")] + [os.path.join(folder, f"{name}.py") for name in parts]


def hub_source(root=None):
    """The hub's whole source as one text: its files (hub_code_files) in that order, each ending with a line end. It
    parses as one module that holds each top-level statement of the hub; a line number in it is a line of a file only
    for the one hub.py."""
    texts = []
    for path in hub_code_files(root):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        texts.append(text if text.endswith("\n") else text + "\n")
    return "".join(texts)

GUARD = """import json, os, shutil, subprocess, sys
if os.fork():
    os._exit(0)
told = b""
while True:
    got = os.read(int(sys.argv[1]), 65536)
    if not got:
        break
    told += got
told = [json.loads(line) for line in told.splitlines()]
for argv in [what for kind, what in told if kind == "run"]:
    try:
        subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=60)
    except (OSError, subprocess.SubprocessError):
        pass
for path in [what for kind, what in told if kind == "remove"]:
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            os.remove(path)
    except OSError:
        pass
"""
KEEPER = """import os, signal, subprocess, sys, threading
server = subprocess.Popen(sys.argv[2:])
signal.signal(signal.SIGTERM, lambda *_: server.terminate())
def watch(life):
    while os.read(life, 4096):
        pass
    server.terminate()
threading.Thread(target=watch, args=(int(sys.argv[1]),), daemon=True).start()
sys.exit(server.wait())
"""
LIFE, GONE = [], []     # LIFE's read and write ends, from their first use; GONE's write end, once the guard runs


def life():
    """LIFE's read end. Only this process holds its write end, so a read of it ends when this process has ended."""
    if not LIFE:
        LIFE.extend(os.pipe())
    return LIFE[0]


def guard(kind, what):
    """GONE's write end, once the guard knows what to do when this process and its hubs have ended: a command to run,
    or a folder or a file to remove (kind). The first call starts the guard."""
    if not GONE:
        gone, gone_w = os.pipe()
        subprocess.run([sys.executable, "-I", "-c", GUARD, str(gone)], pass_fds=(gone,),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       start_new_session=True)
        os.close(gone)
        GONE.append(gone_w)
    with contextlib.suppress(BrokenPipeError):         # no guard: a hub still stops, and only what it was told stays
        os.write(GONE[0], json.dumps([kind, what]).encode() + b"\n")
    return GONE[0]


def parent_pipe(folder):
    """What a hub.py process that a test starts takes, so that neither it nor `folder`, where it keeps its records,
    outlives this test process, however that ends: the descriptor to give it as `--parent-pipe`, and the descriptors
    to pass it (pass_fds). The guard removes `folder` once this process and its hubs have ended, which the test's own
    cleanup has usually done already."""
    gone_w = guard("remove", os.path.abspath(folder))
    return life(), (life(), gone_w)


def while_this_test_runs(argv):
    """A server that cannot read a pipe itself (git daemon), so that it does not outlive this test process, however
    that ends: argv under a keeper, its parent, which stops it when this process is gone, and the descriptors to pass
    the keeper (pass_fds). The keeper passes a SIGTERM on to the server and ends with it, so the test stops the server
    and reads its output as before."""
    return [sys.executable, "-I", "-c", KEEPER, str(life()), *argv], (life(),)


def when_gone(argv):
    """The command that stops a server which leaves the process that starts it at once, so that no keeper can hold
    it: the guard runs it when this process and its hubs have ended, however that happened, before it removes what it
    was given. It also runs when the test's own cleanup has stopped that server already, so it must name the server
    by a name of this run alone."""
    guard("run", list(argv))


def removed_when_gone(path):
    """`path`, a folder or a file that a test makes, which the guard removes when this process and its hubs have
    ended: a test that is killed runs no cleanup of its own. The test still removes it itself, and the guard then
    finds nothing."""
    guard("remove", os.path.abspath(path))
    return path


def tmux_socket(name):
    """The socket of a tmux server that a test starts, for `tmux -S`: a path of this run alone in /tmp, because the
    path of a socket has at most 104 bytes on a Mac and a test can run with a longer TMPDIR. The server leaves the
    process that starts it at once, and tmux leaves its socket file when the server ends, so the guard stops the
    server and then removes the file. `-S` reaches the server whatever environment it started with (`env -i` too),
    which `-L` does not: its folder follows TMUX_TMPDIR."""
    path = f"/tmp/{name}-{uuid.uuid4().hex[:8]}"
    when_gone(["tmux", "-S", path, "kill-server"])
    return removed_when_gone(path)


# hub.CFG key: hub.py's own name below ~/.fleet, and below ~/.config/founderizer for the key of the Google file, which
# is not kept beside the file that it seals (UI-API.md 1.202)
HUB_FILES = {"attachment_dir": "attachments", "google_file": "google.json", "github_app": "github-app.pem",
             "mcp_file": "mcp.json", "door_secrets": "door.json", "google_key": "google-file.key",
             "blob_dir": "blobs"}           # R15: the hub's blob store (hub.blob_dir)


def hub_files(folder):
    """The hub.CFG settings that give a hub its own files in `folder`. A hub with none of them reads and writes those
    of ~/.fleet on the machine that runs it, and its timer removes every file of ~/.fleet/attachments that its own
    database does not name. Each tool that serves a hub in its own process passes them (ui_fixture.py and the decode
    check: test_ui_api.AttachmentFolder reads that), test_ui_api.OwnerAPI.setUp gives a test's hub each one that the
    test does not set itself (test_ui_api.own_files), and in a test process the writers fail before they write
    (test_ui_api.own_file_first). On 13 November 2026 each run of the decode check left a file of its upload in
    ~/.fleet/attachments of the owner's Mac."""
    return {key: os.path.join(folder, name) for key, name in HUB_FILES.items()}


def scratch_home():
    """In a test file's setUpModule: the home folder is a folder of this run for every test of the file, and it is
    removed at the module's end. That is HOME in the environment, for each `~` that the code under test and the
    programs it starts read, and the folders that fleet.py made from it at its import: the helper's own (fleet.HOME,
    fleet.SESSIONS, fleet.KEPT_RUNTIMES), the repositories (fleet.WORK) and the conversation folders (fleet.CHATS).
    CLAUDE_CONFIG_DIR and CODEX_HOME, which win over HOME, are not set while it holds, and fleet.MAC_BOX is off. A class
    that gives the helper a folder of its own still does, inside this one. Returns the folder.

    git keeps the name and the settings of the person who runs the test (GIT_CONFIG_GLOBAL), for the commits that
    tests make. fleet.CLAUDE_VERSIONS stays: the helper only reads it, and with an empty one a closed conversation
    would get its program from the vendor.

    Each test file that names fleet.Helper calls it (test_helper_session.OwnFolder checks that). On 13 November 2026
    a test class built a Helper with stand-in tmux answers and no folder of its own, because its tests reached no code
    that writes there. Then a mutation run took one guard out of the code, the real start of a chat ran, and it wrote
    a chat record and a session file into ~/.fleet of the owner's Mac; a later run read that record and failed for
    it. The same day two tests of the machine sign-in, which make their helper with no call of its constructor, wrote
    the trust answers of their folders into the owner's own ~/.claude.json at each run. A test must not depend on
    which code it reaches for that."""
    import fleet
    folder = removed_when_gone(tempfile.mkdtemp(prefix="fleet-test-home-"))
    unittest.addModuleCleanup(shutil.rmtree, folder, True)
    env = {"HOME": folder}
    for own in (os.path.expanduser("~/.gitconfig"), os.path.expanduser("~/.config/git/config")):
        if "GIT_CONFIG_GLOBAL" not in os.environ and "GIT_CONFIG_GLOBAL" not in env and os.path.isfile(own):
            env["GIT_CONFIG_GLOBAL"] = own
    patchers = [patch.dict(os.environ, env)]
    home = os.path.join(folder, ".fleet")
    for name, path in (("HOME", home), ("SESSIONS", os.path.join(home, "sessions")),
                       ("KEPT_RUNTIMES", os.path.join(home, "runtimes")),
                       ("WORK", os.path.join(folder, "fleet-work")), ("CHATS", os.path.join(folder, "fleet-chats"))):
        patchers.append(patch.object(fleet, name, path))
    # A task start makes the same command on every system: no Mac task box (fleet.mac_task_box), which a test of that
    # box sets itself. A module of the test server also runs on the Mac when the server has no room for it.
    patchers.append(patch.object(fleet, "MAC_BOX", False))
    for patcher in patchers:
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):        # the stop of patch.dict gives them back
        os.environ.pop(name, None)
    return folder


# What the queue's sandbox allows a test step (T-10163): some steps there lost a local connection, and no log said what
# the sandbox's limits are. Only a step of testrun_server/sandbox_run.py ("sandbox_run.py unit <its result file>")
# prints these lines, so a run on a Mac, on a developer's machine or of a test's own child stays as it was. The log goes
# to the queue, and its lines of tests are read as results: so each value here is a number or a word of this file.
LIMITS_LINE = 150       # characters: the end of a failed step's log, of which the queue keeps little, holds two lines
HIDDEN = ((ConnectionRefusedError, "refused"), (ConnectionResetError, "reset"), (ConnectionAbortedError, "aborted"),
          (BrokenPipeError, "broken-pipe"), (TimeoutError, "timeout"), (json.JSONDecodeError, "not-json"),
          (FileNotFoundError, "no-file"), (PermissionError, "no-access"), (OSError, "os-error"))


def _limit(read, words=()):
    """What `read` gives when it is a number of at most 10 digits or one of `words`, else "unreadable", also when it
    fails: it never stops a run."""
    try:
        found = str(read()).strip()
        return found if found in words or re.fullmatch("[0-9]{1,10}", found) else "unreadable"
    except Exception:
        return "unreadable"


def _file(path):
    with open(path, encoding="ascii", errors="replace") as f:
        return f.read()


def _pids():
    """(pids.max, pids.current, level) of the cgroup with the least room left: this process's own ("own") or one above
    it ("up1" is its parent), because the limit of each holds here. With no limit, those of the nearest one that can be
    read. A "?" after the level: a cgroup on the way could not be read, so a tighter limit can be there. (The machine's
    own top folder has no such files, which is no doubt.)"""
    top, levels, doubt = "/sys/fs/cgroup", [], ""
    try:
        path = next(line[3:] for line in _file("/proc/self/cgroup").splitlines() if line.startswith("0::"))
        folder = os.path.normpath(top + path)
        if folder != top and not folder.startswith(top + "/"):
            raise ValueError(folder)
        for level in range(100):
            absent = []

            def read(name):
                try:
                    return _file(f"{folder}/{name}")
                except FileNotFoundError:
                    absent.append(name)
                    raise
            most, now = _limit(lambda: read("pids.max"), ("max",)), _limit(lambda: read("pids.current"))
            if "unreadable" in (most, now) and not (folder == top and len(absent) == 2):
                doubt = "?"
            if most != "unreadable":
                levels.append((most, now, f"up{level}" if level else "own"))
            if folder == top:
                break
            folder = os.path.dirname(folder)
        else:
            doubt = "?"
    except Exception:
        doubt = "?"

    def room(one):      # a limit whose count is not known comes after each whole one, and no limit comes last
        most, now, _level = one
        return (2, 0) if most == "max" else (1, int(most)) if now == "unreadable" else (0, int(most) - int(now))
    most, now, level = min(levels, key=room) if levels else ("unreadable", "unreadable", "")
    return most, now, level + doubt or "?"


def _nproc():
    import resource
    soft = resource.getrlimit(resource.RLIMIT_NPROC)[0]
    return "unlimited" if soft == resource.RLIM_INFINITY else soft


@functools.lru_cache(maxsize=None)
def _kernel():
    """uname -r, read once: a test can put its own os.uname there later."""
    try:
        return re.fullmatch(r"[0-9A-Za-z.+_~-]{1,64}", os.uname().release)[0]
    except Exception:
        return "unreadable"


def _hidden(error):
    """The word of HIDDEN for the error that `error` hides (raise ... from None), "other" for each type that is not
    there, None when it hides none. The type's own name is a test's text, so it is never printed."""
    if not getattr(error, "__suppress_context__", False) or error.__context__ is None:
        return None
    return next((word for kind, word in HIDDEN if type(error.__context__) is kind), "other")


def limits_line(attempt, when, error=None):
    """One line: ulimit -u, the cgroup's pids.max and pids.current with their level (_pids), this process's threads as
    Python and as the kernel count them, the type of an error that `error` hides (_hidden), and the kernel (uname
    -r), which comes last: it alone gives way when the line is full."""
    most, now, level = _pids()
    hid = _hidden(error)
    threads = _limit(lambda: next(one[8:] for one in _file("/proc/self/status").splitlines()
                                  if one.startswith("Threads:")))
    line = (f"limits try={attempt} {when}: nproc={_limit(_nproc, ('unlimited',))} pids.max={most} pids.current={now} "
            f"level={level} active={_limit(threading.active_count)} Threads={threads}" + (f" hid={hid}" if hid else ""))
    room = LIMITS_LINE - len(line) - len(" uname=")
    return line + (f" uname={_kernel()[:room]}" if room > 0 else "")


def report_limits(argv):
    """In a step of the sandbox: a line now, one at the first error or failure, and both again as the last lines of the
    log, because the queue keeps only a log's end. `try` is the sandbox's number of this try (its result folder's
    name): a step's second try has a higher one."""
    if os.path.basename(argv[0]) != "sandbox_run.py" or argv[1:2] != ["unit"] or len(argv) < 4:
        return
    attempt = os.path.basename(os.path.dirname(argv[2]))
    attempt = attempt if re.fullmatch("[0-9]{1,6}", attempt) else "?"
    start, first = limits_line(attempt, "start"), []

    def say(text):      # from a new line: a test can leave its last one open
        with contextlib.suppress(Exception):    # (python flushes stdout before atexit: no test's words come after)
            sys.__stderr__.write("\n" + text + "\n")
            sys.__stderr__.flush()

    def look(args, kwargs):
        """The line of the first error: `err`, by its name or as the last one, is (type, value, traceback), or None for
        a subTest that passed. The step's own result is a class of sandbox_run.py: one that a test makes is not it."""
        error = kwargs["err"] if "err" in kwargs else args[-1]
        if error and not first and type(args[0]).__module__ == "__main__":
            first.append(limits_line(attempt, "error", error[1]))
            say(first[0])

    def watched(was):
        @functools.wraps(was)
        def add(*args, **kwargs):
            with contextlib.suppress(Exception):        # what this report cannot do is never the test's failure
                look(args, kwargs)
            return was(*args, **kwargs)
        return add
    for name in ("addError", "addFailure", "addSubTest"):
        setattr(unittest.TestResult, name, watched(getattr(unittest.TestResult, name)))
    say(start)
    atexit.register(lambda: say(start + "\n" + (first[0] if first else f"limits try={attempt} error: missing")))


report_limits(sys.argv)
