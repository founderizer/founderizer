#!/usr/bin/env python3
"""The contract between the helper and the runner of a session window; standard library only (Python 3.10).

Every session that a helper starts runs in a runner: claude_runner.py (Claude Code), screen_runner.py (Codex) or
acp_runner.py (an ACP program). The runner speaks its program's structured protocol over pipes, and the helper never
reads a window's screen or types into it (architecture item R18, 1 December 2026: until then the helper read Claude
Code's and Codex's terminal screens with capture-pane and typed each line with send-keys). Three files of a window's
own folder, ~/.fleet/runners/<agent>/<window>/, carry what the screen and the keys carried:

- inbox/: what the helper sends, one JSON file for each message, written whole and then renamed into place, so that
  the runner never reads half of one. Its name orders it ("<nanoseconds>-<random>.json"). The runner takes each
  message and removes its file. Kinds: "line" (a line of text: a prompt, a signal or a steer), "cancel" (end the
  turn that runs and keep the session) and "no_listing" (the helper's word that the program did not list the
  fleet's tools, acp_programs.NO_LISTING).
- state.json: what the runner says of its session, written whole at each change: its process, its state (STATES),
  the count of its ended turns and of its cancels, its session id and its last error.
- the session's log, ~/.fleet/logs/<agent>/<window>.log: one JSON line for each structured event, in a ring of
  LOG_FILES files of at most LOG_BYTES each, so that its disk use stays bounded (`fleet.py logs <agent> [window]`).

The helper resets a window's folder before it starts the window (reset), so that a new runner never takes an old
window's messages or state. A runner writes its state only while the state file is its own (State): once the helper
made the folder new, or another runner wrote its own state there, a late write of a closed window's runner (its
"ended" after a slow stop) changes nothing of the window that now has the name. A lock file of the folder makes the
check and the write one step, and the reset takes it too.

No file of the folder or of the log is opened, listed or removed through a symbolic link, and `fleet.py logs` prints no
control character of a log line (show): a log holds text that strangers wrote, such as a tool's output. A task's
session writes its own folder and log ring (its box allows it them, fleet.mac_task_sandbox_profile), so it can leave a
link at the folder's name, at its inbox or at a file there: the folder is opened by its path with no link followed at
its own name (the names above it are the helper's, ~/.fleet/runners/<agent>, which no session writes), its inbox
through the folder's descriptor in the same way, and each file of them through its folder's descriptor (dir_fd), never
followed and only when it is a plain file. A link there fails the step (the helper's line goes nowhere, and the
helper reads no state), and the reset removes it, never what it points to (architecture item R18, round 7: until then
the helper followed a link at a task's inbox to the owner chat's, and its lines and cancels reached that session).
"""
import contextlib
import errno
import json
import os
import re
import secrets
import stat
import time

try:
    import fcntl
except ImportError:         # no lock where there is none; the check alone stays
    fcntl = None

STATES = ("starting", "idle", "running", "ended")
KINDS = ("line", "cancel", "no_listing")
LOG_BYTES = 1 << 20         # one file of a session's log ring
LOG_FILES = 3               # the files of one ring: <window>.log, .log.1 and .log.2; at most 3 MiB for each window
TEXT_MOST = 2000            # characters of one text in a log line
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")      # fleet.CONTROL: in a terminal, these would act
LOCK_FILE = "state.lock"    # the lock of a folder's state file (State, reset)
FOLDER = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW      # a folder, never through a link at its own name


def fleet_home():
    """~/.fleet of this user, as fleet.HOME gives it."""
    return os.path.expanduser("~/.fleet")


def window_dir(agent, window, home=None):
    """The control folder of one window of one agent."""
    return os.path.join(home or fleet_home(), "runners", agent, window)


def log_path(agent, window, home=None):
    """The newest file of a window's log ring."""
    return os.path.join(home or fleet_home(), "logs", agent, f"{window}.log")


def _private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)


def _is_link(name, at):
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=at, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _open_folder(name, at=None, make=False):
    """The descriptor of the folder `name`, never through a symbolic link at that name (FOLDER: a link there fails,
    with ELOOP or ENOTDIR). at: the descriptor of the folder that holds it (dir_fd), or None for a path whose names
    above the last are the helper's. make: a missing folder is made first (mode 700), and its parents for a path."""
    try:
        return os.open(name, FOLDER, dir_fd=at)
    except FileNotFoundError:
        if not make:
            raise
    parent = os.path.dirname(name) if at is None else ""
    if parent and not os.path.isdir(parent):
        _private_dir(parent)
    with contextlib.suppress(FileExistsError):
        os.mkdir(name, 0o700, dir_fd=at)
    return os.open(name, FOLDER, dir_fd=at)


def _own_folder(name, at):
    """The descriptor of a folder of its own at `name` in the folder `at`: a symbolic link or a file there goes first,
    never what a link points to, and a missing one is made (reset)."""
    for _ in range(3):
        try:
            return _open_folder(name, at, make=True)
        except FileNotFoundError:
            continue                # gone between the steps: once more
        except OSError:
            try:
                info = os.stat(name, dir_fd=at, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(info.st_mode):
                raise               # a folder that cannot be opened stays as it is
            with contextlib.suppress(FileNotFoundError):
                os.unlink(name, dir_fd=at)
    return os.open(name, FOLDER, dir_fd=at)


@contextlib.contextmanager
def _opened(folder, *names, make=False):
    """The descriptor of a window's folder, or of a folder in it (names: "inbox"), each opened with no symbolic link
    followed at its own name (_open_folder); closed at the end."""
    fd = _open_folder(folder, make=make)
    try:
        for name in names:
            inner = _open_folder(name, fd, make=make)
            fd, outer = inner, fd
            os.close(outer)
        yield fd
    finally:
        os.close(fd)


def _reader(name, at=None, errors="strict"):
    """The file `name` (in the folder `at`) opened to read, never through a symbolic link at its name, and only a
    plain file: a FIFO or a device that a session put there would hold the helper's open or read for ever."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=at)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a plain file", name)
        return os.fdopen(fd, encoding="utf-8", errors=errors)
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def _locked(at):
    """The lock of a folder's state file (at: the folder's descriptor), held for one check and write (State) or one
    reset."""
    if fcntl is None:
        yield
        return
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    try:
        fd = os.open(LOCK_FILE, flags, 0o600, dir_fd=at)
    except OSError:
        if not _is_link(LOCK_FILE, at):
            raise
        os.unlink(LOCK_FILE, dir_fd=at)     # a link at the lock's name: the link goes, never what it points to
        fd = os.open(LOCK_FILE, flags, 0o600, dir_fd=at)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _write_whole(at, name, text):
    """Write the file `name` of the folder `at` whole and then rename it into place: a reader sees the old file or the
    new one, never a part."""
    part = f"{name}.{secrets.token_hex(4)}.part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(part, name, src_dir_fd=at, dst_dir_fd=at)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(part, dir_fd=at)
        raise


# ---------------------------------------------------------------- the helper's side

def reset(folder):
    """Make a window's folder new before its runner starts: no message and no state of an earlier window stays. The
    folder and its inbox are folders of their own: a symbolic link at either name goes, never what it points to
    (_own_folder), from the folder that holds the window's, which is the helper's. The state file goes under the
    folder's lock, so that a closed window's runner that still stops writes no state after it (State)."""
    parent, name = os.path.split(os.path.abspath(folder))
    _private_dir(parent)
    above = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        at = _own_folder(name, above)
    finally:
        os.close(above)
    try:
        inbox = _own_folder("inbox", at)
        try:
            for one in os.listdir(inbox):
                with contextlib.suppress(OSError):
                    os.unlink(one, dir_fd=inbox)
        finally:
            os.close(inbox)
        with _locked(at):
            with contextlib.suppress(FileNotFoundError):
                os.unlink("state.json", dir_fd=at)
    finally:
        os.close(at)


def post(folder, kind, text=None):
    """Put one message into a window's inbox. Returns its file's name. Raises OSError, and writes nothing, when the
    folder or its inbox is no folder of its own (a symbolic link that a session left there)."""
    if kind not in KINDS:
        raise ValueError(f"no message kind {kind}")
    name = f"{time.time_ns():020d}-{secrets.token_hex(4)}.json"
    message = {"kind": kind, "at": time.time()}
    if text is not None:
        message["text"] = str(text)
    with _opened(folder, "inbox", make=True) as at:
        _write_whole(at, name, json.dumps(message))
    return name


def has_inbox(folder):
    """True when the window's folder and its inbox are folders of their own, with no symbolic link at either name."""
    try:
        with _opened(folder, "inbox"):
            return True
    except OSError:
        return False


def waiting(folder):
    """The names of the messages that the runner has not taken yet, oldest first."""
    try:
        with _opened(folder, "inbox") as at:
            return sorted(n for n in os.listdir(at) if n.endswith(".json"))
    except OSError:
        return []


def read_state(folder):
    """The runner's state, or None when it wrote none (it did not start yet) or the file cannot be read."""
    try:
        with _opened(folder) as at, _reader("state.json", at) as f:
            state = json.load(f)
    except (OSError, ValueError):
        return None
    return state if isinstance(state, dict) and state.get("state") in STATES else None


def alive(pid):
    """True while the process runs (a zombie that waits for its parent counts as running here)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def live_state(folder, pid=None):
    """The runner's state while its process runs; a state whose process ended says "ended"; None with no state. pid:
    the window's own runner, when the caller read it (its pane's process): an "ended" of another process is no state
    of this window (a closed window's runner of the same name), so None."""
    state = read_state(folder)
    if state is not None and pid is not None and state["state"] == "ended" and state.get("pid") != pid:
        return None
    if state is not None and state["state"] != "ended" and not alive(state.get("pid")):
        state = dict(state, state="ended")
    return state


# ---------------------------------------------------------------- the runner's side

class Inbox:
    """The runner's end of its window's inbox."""

    def __init__(self, folder):
        self.folder = folder
        self.path = os.path.join(folder, "inbox")
        with _opened(folder, "inbox", make=True):
            pass

    def take(self, handle=None):
        """Each message that waits, oldest first, as {"kind", "text"}; each one is taken once (its file goes). handle:
        called with each message before its file goes, so that a reader of the window never sees an empty inbox and
        a state from before the message (the helper reads a session as idle only with no message waiting). A file
        that is not a message is removed and passed over."""
        out = []
        with contextlib.ExitStack() as stack:
            try:
                at = stack.enter_context(_opened(self.folder, "inbox"))
                names = sorted(n for n in os.listdir(at) if n.endswith(".json"))
            except OSError:
                return out
            for name in names:
                try:
                    with _reader(name, at) as f:
                        message = json.load(f)
                except FileNotFoundError:
                    continue
                except (OSError, ValueError):
                    message = None          # a link or a file that is not a message: it goes, never its target
                try:
                    if isinstance(message, dict) and message.get("kind") in KINDS:
                        message = {"kind": message["kind"], "text": str(message.get("text") or "")}
                        out.append(message)
                        if handle is not None:
                            handle(message)
                finally:
                    with contextlib.suppress(OSError):
                        os.unlink(name, dir_fd=at)
        return out


class State:
    """The runner's state file, written whole at each change, and only while it is this runner's own: the first write
    makes it so, and a later one finds this runner's pid in it, under the folder's lock (_locked). A file that the
    helper's reset removed, or that another runner wrote, is no more its own, and the runner writes no state after it
    (architecture item R18: until then the late "ended" of a closed window's runner, after its slow stop, made the
    next window of that name look ended to the helper)."""

    def __init__(self, folder, runner, **fields):
        self.folder = folder
        self.path = os.path.join(folder, "state.json") if folder else None
        self.own = True             # False once the file is another's: no write after that
        self.data = {"version": 1, "runner": runner, "pid": os.getpid(), "state": "starting", "turns": 0,
                     "cancels": 0, "taken": 0, "session": None, "error": None, "since": time.time()}
        self.data.update(fields)
        self.write(first=True)

    def set(self, **fields):
        changed = any(self.data.get(k) != v for k, v in fields.items())
        self.data.update(fields)
        if changed:
            self.write()

    def count(self, field):
        self.data[field] = int(self.data.get(field) or 0) + 1
        self.write()

    def write(self, first=False):
        if not self.path or not self.own:
            return
        self.data["at"] = time.time()
        try:
            with _opened(self.folder, make=True) as at, _locked(at):
                if not first:
                    try:
                        with _reader("state.json", at) as f:
                            now = json.load(f)
                    except (OSError, ValueError):
                        now = None
                    if not isinstance(now, dict) or now.get("pid") != self.data["pid"]:
                        self.own = False        # reset, or another runner's: this one says no more
                        return
                _write_whole(at, "state.json", json.dumps(self.data))
        except OSError:
            pass                    # a state that cannot be written changes nothing of the session


def clip(value, most=TEXT_MOST):
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= most else text[:most] + f"… [{len(text) - most} more]"


class RingLog:
    """A session's structured log: JSON lines in a ring of `files` files of at most `most` bytes each. A write that
    fails is lost and changes nothing of the session."""

    def __init__(self, path, most=LOG_BYTES, files=LOG_FILES, session=None):
        self.path, self.most, self.files, self.session = path, most, max(1, files), session

    def turn(self):
        """The oldest file goes, and each other moves one place: <log>.1 to <log>.2, <log> to <log>.1."""
        for n in range(self.files - 1, 0, -1):
            older = f"{self.path}.{n}"
            newer = self.path if n == 1 else f"{self.path}.{n - 1}"
            try:
                os.replace(newer, older)
            except FileNotFoundError:
                pass
        if self.files == 1:
            try:
                os.remove(self.path)
            except FileNotFoundError:
                pass

    def write(self, kind, **fields):
        if not self.path:
            return
        line = {"ts": round(time.time(), 3), "kind": kind}
        if self.session:
            line["session"] = self.session
        line.update({k: clip(v) if isinstance(v, str) else v for k, v in fields.items() if v is not None})
        data = (json.dumps(line, default=str) + "\n").encode("utf-8")
        try:
            _private_dir(os.path.dirname(self.path))
            try:
                size = os.lstat(self.path).st_size
            except OSError:
                size = 0
            if size and size + len(data) > self.most:
                self.turn()
            # never through a symbolic link at the log's name (O_NOFOLLOW: the open fails, and the line is lost)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "ab") as f:
                f.write(data)
        except OSError:
            pass


def ring_files(path, files=LOG_FILES):
    """The files of one log ring, oldest first: plain files only, never a symbolic link."""
    return [p for p in [f"{path}.{n}" for n in range(files - 1, 0, -1)] + [path]
            if os.path.isfile(p) and not os.path.islink(p)]


def read_log(path, session=None, files=LOG_FILES):
    """The lines of one log ring, oldest first, as dicts; with `session`, only that session's."""
    out = []
    for one in ring_files(path, files):
        try:
            with _reader(one, errors="replace") as f:      # never through a link that came after ring_files
                for line in f:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(row, dict) and (session is None or row.get("session") == session):
                        out.append(row)
        except OSError:
            continue
    return out


def pane(text):
    """A model's words as the window shows them: its lines, each with no control character (CONTROL), as show."""
    return "\n".join(CONTROL.sub(" ", line) for line in str(text).split("\n"))


def show(row):
    """One log line as a person reads it: its time, its kind and its words, on one line and with no control
    character (CONTROL): a terminal would act on an escape sequence in a tool's output that a stranger wrote."""
    try:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(row.get("ts") or 0)))
    except (TypeError, ValueError, OverflowError, OSError):
        when = "?"
    rest = {k: v for k, v in row.items() if k not in ("ts", "kind", "session")}
    text = rest.pop("text", None)
    words = " ".join(f"{k}={v if isinstance(v, (int, float, str)) else json.dumps(v, default=str)}"
                     for k, v in rest.items())
    body = " ".join(x for x in (str(text) if text is not None else "", words) if x)
    return CONTROL.sub(" ", f"{when} {str(row.get('kind', '?')):<10} {body}").rstrip()
