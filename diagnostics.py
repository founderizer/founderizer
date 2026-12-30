"""The hub's own faults and refused calls, kept as their kinds and their places in the code, never as their words.

The owner, 14 November 2026: "Pictures first (Recommended)" (build the hub's error recorder: error type and
file:line, no text) and, to the pictures of Report a problem and System status, "ok yes, make sure we include all
relevant inforamtion that is SAFE to send". The plan is ~/dev/founderizer-plans/feedback-diagnostics-plan.md, and
the review that it follows is ~/dev/founderizer-plans/audit/feedback-diagnostics-review-2026-11-14.md (sections 4.3
and 4.5).

**What a fault keeps, and nothing else:**

- the class of the exception, when its name is in CLASSES, else "other". Never its message: a message can hold a
  login, a path, a person's name or a stranger's words. Never the name of a class that is not on the list either,
  because code, a library or a page can choose that name;
- its errno and its HTTP status, when it has them: numbers in a range;
- at most MAX_FRAMES frames, the innermost last. Each frame is a file of this code tree with its line. A frame
  anywhere else is ("lib", 0), so no path of the machine, no user name and no library's version leaves the tree;
- how many times it came, and the first and the last time.

A refused call keeps the name of the tool (a name of the hub's own tool list, which the caller checks), the place
of the refusal (its innermost frame in the code tree), and the same count and times.

**record() and refused() are called from an `except` block.** Neither raises, neither takes a lock but its own, and
neither writes to a disk: they count in memory, and the hub's tick takes the counts with pending() and writes them.
So a handler that holds the hub's lock, or none, costs the same, and a database that refuses a write cannot make a
fault of its own handler. At most MAX_KINDS kinds wait between two takes; one more kind is not kept.

**A stall names itself** (watch(), the thread "stall-watch" of the hub). On 20 November 2026 one thread of the hub
searched a delivery for logins in pure Python for about 4 minutes, every call of the hub ran about 100 times slower,
and nothing in the hub's own records said which code held it (the area "Hub core", ask 2 of that stall's evidence).
The watch keeps a stall as a fault keeps itself: its kind, the places of the thread that caused it, a count and
times, never a value. A busy stall whose thread stands in no file of the code tree, or waits for the hub's lock, or
that names no thread, keeps the places of the thread that held the hub's lock then (lock_reader), behind one
("lib", 0): files and lines of the code tree, and nothing of what that thread held. It is counted as kind "stall", which no app reads and no warning counts: the owner's screen has
no element for a stall yet.

view() makes the owner route's answer from the stored rows, and checks every value again on its way out: a value
that does not have its type and its shape is left out. Standard library only, as hidden.py is."""

import functools
import gc
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error

ROOT = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
MAX_FRAMES = 12         # the innermost frames of a fault; the rest are cut
MAX_KINDS = 200         # kinds of faults, and kinds of refused calls, that wait in memory between two takes
MAX_SHOWN = 20          # faults, and refused calls, in one answer of view()

# The exception classes whose name a fault may carry. Any other class is "other".
CLASSES = frozenset((
    "ArithmeticError", "AssertionError", "AttributeError", "BlockingIOError", "BrokenPipeError", "BufferError",
    "CalledProcessError", "ChildProcessError", "ConnectionAbortedError", "ConnectionError", "ConnectionRefusedError",
    "ConnectionResetError", "DatabaseError", "EOFError", "FileExistsError", "FileNotFoundError", "HTTPError",
    "ImportError", "IncompleteRead", "IndexError", "IntegrityError", "InterfaceError", "InterruptedError",
    "IsADirectoryError", "JSONDecodeError", "KeyError", "LookupError", "MemoryError", "ModuleNotFoundError",
    "NameError", "NotADirectoryError", "NotImplementedError", "OSError", "OperationalError", "OverflowError",
    "PermissionError", "ProcessLookupError", "ProgrammingError", "RecursionError", "RemoteDisconnected",
    "RuntimeError", "SSLError", "StopIteration", "SubprocessError", "TimeoutError", "TimeoutExpired", "ToolError",
    "TypeError", "URLError", "UnboundLocalError", "UnicodeDecodeError", "UnicodeEncodeError", "UnicodeError",
    "ValueError", "ZeroDivisionError"))
PROGRAMS = ("hub",)
HUB_PACKAGE = "hub"     # the folder of the hub's own code (R16), whose files code_id holds with the top folder's
# A file of the code tree as its path inside the tree: letters, digits, "_", "-", "." and "/" only, ending ".py".
FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}){0,3}\.py")
NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")      # a tool's name, and "other"
LINE_MOST = 10_000_000
COUNT_MOST = 1_000_000_000

_lock = threading.Lock()
_kinds = {}             # (kind, program, name, frames) -> [count, first, last, errno, http]
_held = {"fault": 0, "refusal": 0, "stall": 0}     # kinds of each that wait: refusals and stalls never crowd out a fault


def place(filename, line):
    """One frame as (file, line): a file of this code tree by its path inside the tree, else ("lib", 0)."""
    try:
        rel = os.path.relpath(os.path.realpath(filename), ROOT)
    except (TypeError, ValueError, OSError):
        return ("lib", 0)
    if rel.startswith(os.pardir) or os.path.isabs(rel) or ".." in rel.split(os.sep) or not FILE.fullmatch(rel):
        return ("lib", 0)
    return (rel, line if isinstance(line, int) and 0 < line < LINE_MOST else 0)


def places(tb):
    """The frames of a traceback as places, the innermost last, at most MAX_FRAMES of them. It reads no source
    file: the frame's own code object names its file."""
    raw = []
    while tb is not None:
        raw.append((tb.tb_frame.f_code.co_filename, tb.tb_lineno))
        tb = tb.tb_next
    return tuple(place(name, line) for name, line in raw[-MAX_FRAMES:])     # a deep recursion resolves 12 paths


def kind_of(exc):
    name = type(exc).__name__
    return name if name in CLASSES else "other"


def number(value, low, high):
    return value if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high else None


def errno_of(exc):
    return number(getattr(exc, "errno", None), 0, 100_000)


def http_of(exc):
    return number(exc.code, 100, 599) if isinstance(exc, urllib.error.HTTPError) else None


def _count(key, at, errno=None, http=None, times=1, first=None):
    """Count `key` `times` times at `at`, which came first at `first` (else at `at`); 0 times only moves its last
    time (a stall that goes on)."""
    first = at if first is None else first
    with _lock:
        row = _kinds.get(key)
        if row is None:
            if _held.get(key[0], MAX_KINDS) >= MAX_KINDS:
                return
            _held[key[0]] += 1
            row = _kinds[key] = [0, first, at, None, None]
        row[0] += times
        row[1] = min(row[1], first)
        row[2] = max(row[2], at)
        if errno is not None:
            row[3] = errno
        if http is not None:
            row[4] = http


def record(program="hub", info=None, clock=time.time):
    """Count the exception that is being handled now (or `info`, an exc_info triple) as a fault of `program`."""
    try:
        _, exc, tb = info or sys.exc_info()
        if exc is None or program not in PROGRAMS:
            return
        _count(("fault", program, kind_of(exc), places(tb)), float(clock()), errno_of(exc), http_of(exc))
    except Exception:       # the recorder never raises: the handler that called it goes on as before
        pass


def refused(tool, info=None, clock=time.time):
    """Count a call that the hub refused: `tool`, a name of the hub's own tool list or "other", and the place of the
    refusal, the innermost frame of the exception being handled that is in the code tree."""
    try:
        if not isinstance(tool, str) or not NAME.fullmatch(tool):
            tool = "other"
        _, exc, tb = info or sys.exc_info()
        if exc is None:
            return
        inside = [p for p in places(tb) if p[0] != "lib"]
        site = inside[-1] if inside else ("lib", 0)
        _count(("refusal", "hub", tool, (site,)), float(clock()))
    except Exception:
        pass


def pending():
    """The counts since the last take, as rows, and nothing kept in memory after it."""
    global _kinds
    with _lock:
        taken, _kinds = _kinds, {}
        for kind in _held:
            _held[kind] = 0
    return [{"kind": k[0], "program": k[1], "name": k[2], "frames": [list(f) for f in k[3]], "count": v[0],
             "first": v[1], "last": v[2], "errno": v[3], "http": v[4]} for k, v in taken.items()]


def signature(kind, program, name, frames):
    """The key of one kind of fault or refusal: the same kind, program, name and frames give the same key."""
    text = json.dumps([kind, program, name, [list(f) for f in frames]], separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:24]


_code = {}


def code_id():
    """The code of this tree: a hash of every program file directly in it, and of each file of the hub package
    (hub/, R16), tests left out. A release that changes one gives a new id, so the faults of the code before it end
    (the review, 4.9: a fault ends with its release), and the same code gives the same id at every start, whatever a
    process has imported. The hub reads it once, at its start (hub.main), before a release can move a file under
    it."""
    if "id" not in _code:
        digest = hashlib.sha256()
        try:
            names = sorted(n for n in os.listdir(ROOT) if n.endswith(".py") and not n.startswith("test_"))
        except OSError:
            names = []
        try:
            names += sorted(os.path.join(HUB_PACKAGE, n) for n in os.listdir(os.path.join(ROOT, HUB_PACKAGE))
                            if n.endswith(".py"))
        except OSError:
            pass
        for name in names:
            try:
                with open(os.path.join(ROOT, name), "rb") as f:
                    digest.update(name.encode() + b"\0" + f.read() + b"\0")
            except OSError:
                continue
        _code["id"] = digest.hexdigest()[:24]
    return _code["id"]


def _frames(text):
    try:
        frames = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(frames, list) or not 1 <= len(frames) <= MAX_FRAMES:
        return None
    out = []
    for f in frames:
        if not (isinstance(f, list) and len(f) == 2 and isinstance(f[0], str)):
            return None
        line = number(f[1], 0, LINE_MOST - 1)
        if line is None or not (f[0] == "lib" and line == 0 or FILE.fullmatch(f[0]) and in_tree(f[0])):
            return None
        out.append({"file": f[0], "line": line})
    return out


def in_tree(name):
    """Whether a file of that name is in this code tree now."""
    try:
        return os.path.isfile(os.path.join(ROOT, name)) and place(os.path.join(ROOT, name), 1)[0] == name
    except (TypeError, ValueError, OSError):
        return False


def view(rows, tools=None):
    """The owner route's answer from the stored rows of this code: the newest faults, refused calls and stalls first,
    at most MAX_SHOWN of each. Every value is checked again here, and a row with one value out of shape is left out:
    a file must be in this code tree, a refused call's tool in `tools` (the hub's own list) or "other", and a
    stall's kind one of STALLS."""
    faults, refusals, stalls = [], [], []
    for r in sorted(rows, key=lambda r: r["last"] or 0, reverse=True):
        frames = _frames(r["frames"])
        # a stall row that only went on is one stall: its first count was lost to a write that the database refused
        count = number(r["count"], 0 if r["kind"] == "stall" else 1, COUNT_MOST)
        if frames is None or count is None or not isinstance(r["first"], (int, float)) \
                or not isinstance(r["last"], (int, float)):
            continue
        times = {"count": max(count, 1), "first": round(float(r["first"]), 3), "last": round(float(r["last"]), 3)}
        if r["kind"] == "fault" and r["program"] in PROGRAMS and (r["name"] in CLASSES or r["name"] == "other"):
            if len(faults) < MAX_SHOWN:
                faults.append(dict({"program": r["program"], "class": r["name"], "frames": frames,
                                    "errno": number(r["errno"], 0, 100_000), "http": number(r["http"], 100, 599)},
                                   **times))
        elif r["kind"] == "refusal" and isinstance(r["name"], str) and NAME.fullmatch(r["name"]) and len(frames) == 1 \
                and (tools is None or r["name"] in tools or r["name"] == "other"):
            if len(refusals) < MAX_SHOWN:
                refusals.append(dict({"tool": r["name"], "file": frames[0]["file"], "line": frames[0]["line"]},
                                     **times))
        elif r["kind"] == "stall" and r["program"] in PROGRAMS and r["name"] in STALLS:
            if len(stalls) < MAX_SHOWN:
                stalls.append(dict({"kind": r["name"], "frames": frames}, **times))
    return {"faults": faults, "refusals": refusals, "stalls": stalls}


# ---------------------------------------------------------------- a stall names itself (the area "Hub core")

STALL_TICK = 0.1        # seconds of the watch's sleep: its look after it waits for Python's interpreter lock
STALL_STEP = 1.0        # seconds between two readings of each thread's time on a CPU
STALL_HOLD = 2.0        # a look this many seconds late: for that long no other thread of Python ran
STALL_WINDOW = 10.0     # seconds over which the threads' time on a CPU is measured, sliding by STALL_STEP
STALL_SHARE = 0.5       # a process that ran this share of a window on a CPU stalls the hub. The owner's hub, 21
                        # November 2026, 69 to 80 threads: 0.004 to 0.12 of each window of 10 s
STALL_PART = 0.1        # a thread that a busy stall names ran this share of the window (that hub's busiest thread:
                        # 0.04 to 0.07)...
STALL_OF = 0.2          # ...and this share of the process's time in it, so that a bystander is not named
STALL_END = STALL_WINDOW    # a stall ends when nothing saw it for this many seconds: a thread's seconds stay in the
                            # window that long after it stops, so its tail and a stall near a bound are one stall
STALL_IDLE = 0.25       # a late look, or a window, in which the hub's process ran less than this share on a CPU
STALL_NAMED = 3         # threads named for one busy window, the most time first
STALL_ROWS = 100        # the newest stall rows that the table faults keeps (hub.fault_flush)
STALL_REST = 60.0       # seconds before the watch starts again after a fault of its own...
STALL_TRIES = 3         # ...and how many starts it has
TASKS = "/proc/self/task"
# What a stall is, as its row names it:
# - "busy": the process ran STALL_SHARE of a window on a CPU. In Python, each other thread waits for the interpreter
#   lock at each of its turns (on 20 November 2026 each call took about 100 times as long); in C code that lets the
#   lock go, it takes a CPU of the hub's machine. The places of the live threads that ran STALL_PART of it, the most
#   first, when the window ended, at most STALL_NAMED of them at a time; a thread's stall goes on while it runs
#   STALL_PART of the window and the process STALL_SHARE. With no such thread and no other stall (many threads that
#   each ran a little, or that ended), it has no place.
# - "hold": a look came STALL_HOLD late while the process ran: one thread held the interpreter lock in one call of C
#   code (a regular expression, json, sum). The thread that ran the most since the reading before the hold, with its
#   places at the look: the call has returned by then, so its innermost line can be the next one.
# - "collect": the same, while Python's garbage collector spent half of that time in full collections.
# - "paused": a late look, or a window whose looks were late for half of it by delays below STALL_HOLD, while the
#   process ran less than STALL_IDLE of that time: the machine gave the hub no CPU, slowed it or stopped it. No
#   thread is named.
# A stall that names no thread, and every stall on a system with no /proc, has the one place ("lib", 0).
STALLS = ("busy", "hold", "collect", "paused")
NO_PLACE = (("lib", 0),)

try:
    _TICKS = os.sysconf("SC_CLK_TCK")
except (AttributeError, ValueError, OSError):
    _TICKS = None


def thread_cpu(ids, tasks=TASKS):
    """Each thread's time on a CPU in seconds (user and system), by its native id, from Linux's /proc. A thread that
    ended is left out, and a system with no /proc (macOS) gives None."""
    if not _TICKS or not os.path.isdir(tasks):
        return None
    out = {}
    for n in ids:
        try:
            fd = os.open(os.path.join(tasks, str(n), "stat"), os.O_RDONLY)
            try:
                line = os.read(fd, 4096)
            finally:
                os.close(fd)
            fields = line[line.rindex(b")") + 2:].split()      # its name, in brackets, can hold spaces
            out[n] = (int(fields[11]) + int(fields[12])) / _TICKS
        except (OSError, ValueError, IndexError):
            continue
    return out


def frames_of(frame):
    """A frame and its callers as (file, line), the innermost first. It keeps no frame and calls nothing that lets
    the interpreter lock go, so every line is where its thread stood when the walk began."""
    out = []
    while frame is not None and len(out) < 1000:
        out.append((frame.f_code.co_filename, frame.f_lineno))
        frame = frame.f_back
    return out


def stack(raw, most=MAX_FRAMES):
    """frames_of's list as places, the innermost last: each run of frames outside the code tree is one ("lib", 0),
    and the innermost `most` are kept. Each file is resolved once."""
    names, out = {}, []
    for name, line in reversed(raw):
        if name not in names:
            names[name] = place(name, 1)[0]
        here = NO_PLACE[0] if names[name] == "lib" else \
            (names[name], line if isinstance(line, int) and 0 < line < LINE_MOST else 0)
        if here != NO_PLACE[0] or not out or out[-1] != here:
            out.append(here)
    return tuple(out[-most:])


_lock_readers = []      # the hub's one reader of its lock (TeamLock.held_by), set at its import (hub/db.py)


def lock_reader(read):
    """Name the reader of the hub's lock: a call that gives the ident of the thread that holds it, or None, and the
    idents of the threads that wait for it. The hub names one; a second call replaces it."""
    _lock_readers[:] = [read]


def lock_state():
    """The hub's lock now, as its reader gives it: (holder, waiters), or (None, frozenset()) with no reader or a
    reader that fails. It never raises."""
    try:
        holder, waiters = _lock_readers[0]()
        return (holder if isinstance(holder, int) else None), frozenset(waiters)
    except Exception:
        return None, frozenset()


def where(places):
    """"at hub.py 5574, from hub.py 74318": the innermost two places in the code tree, for the journal."""
    inside = [p for p in reversed(places) if p[0] != "lib"]
    if not inside:
        return "at no place in the code"
    return f"at {inside[0][0]} {inside[0][1]}" + (f", from {inside[1][0]} {inside[1][1]}" if len(inside) > 1 else "")


class Watch:
    """The stall watch between two looks (watch()). Its readers are arguments, so that a test gives its own."""

    def __init__(self, me=None, cpu=thread_cpu, frames=sys._current_frames, threads=threading.enumerate,
                 clock=time.monotonic, wall=time.time, process=time.process_time, out=None, held=lock_state):
        self.me, self.cpu, self.frames, self.threads, self.held = me, cpu, frames, threads, held
        self.clock, self.wall, self.process, self.out = clock, wall, process, out
        self.spent = Spent(self.say, threads, clock, process)   # what the hub's time goes to (CPU_EVERY)
        self.lost = 0.0         # the seconds that the looks came late, all of them but holds and pauses
        self.readings = [self.reading()]        # (clock, process, lost, threads), one each STALL_STEP
        self.spent.take(self.readings[0])
        self.stalls = {}    # (native id, ident) of its thread, or its kind when it names none: [key, since, seen, first]
        # (since and seen on the clock, first on the wall clock: the row's first time)

    def read(self):
        """Each thread of Python but the watch: its time on a CPU and its ident, by its native id. None with no /proc."""
        idents = {t.native_id: t.ident for t in self.threads() if t.native_id is not None and t.native_id != self.me}
        cpu = self.cpu(idents)
        return None if cpu is None else {n: (s, idents[n]) for n, s in cpu.items() if n in idents}

    def reading(self, threads=None):
        return (self.clock(), self.process(), self.lost, self.read() if threads is None else threads)

    def raw(self):
        """The frames of every thread, read at once, by ident (frames_of)."""
        stacks = self.frames()
        try:
            return {ident: frames_of(frame) for ident, frame in stacks.items()}
        finally:
            stacks.clear()      # the dict holds this thread's own frame too: no cycle is left for the collector

    @staticmethod
    def ran(before, now, least, took, between=()):
        """(seconds, (native id, ident), alive) of each thread that ran `least` seconds or more on a CPU between two
        readings `took` seconds apart, the most first. A thread that ended in between counts up to the newest of the
        readings `between` that had it. A thread that is not in the first counts all of its time only when that is
        no more than `took`: else it was there before, and its time in between is not known."""
        if before is None or now is None:
            return []
        first = {(n, ident): seconds for n, (seconds, ident) in before.items()}
        newest = dict(first)
        for reading in between:
            newest.update({(n, ident): seconds for n, (seconds, ident) in (reading or {}).items()})
        alive = {(n, ident) for n, (seconds, ident) in now.items()}
        newest.update({(n, ident): seconds for n, (seconds, ident) in now.items()})
        ran = []
        for thread, seconds in newest.items():
            if thread in first:
                used = seconds - first[thread]
            elif seconds <= took + 0.05:
                used = seconds
            else:
                continue
            if used >= least:
                ran.append((used, thread, thread in alive))
        return sorted(ran, reverse=True)

    def look(self, late, used, collecting=0.0, inside=False):
        """One look, `late` seconds after the watch's sleep should have ended. In that time the hub's process ran
        `used` seconds on a CPU, and the garbage collector spent `collecting` seconds in full collections. `inside`:
        the hold came while the look before it read, so the newest reading may have been taken in the hold."""
        if late >= STALL_HOLD:
            raw = self.raw()        # first: the thread that held the lock goes on at the watch's next pause
            if used < STALL_IDLE * late:
                self.stall("paused", "paused", NO_PLACE, late)
            else:
                kind = "collect" if collecting >= late / 2 else "hold"
                before, now = self.readings[-2 if inside and len(self.readings) > 1 else -1], self.reading()
                ran = [r for r in self.ran(before[3], now[3], late / 2, now[0] - before[0])[:1] if r[2]]
                if not self.name(kind, ran, raw, late):
                    self.stall(kind, kind, NO_PLACE, late)
        else:       # a slow machine is many small delays: a hold or a pause is said already
            self.lost += max(late, 0.0)
        now = self.clock()
        if now - self.readings[-1][0] >= STALL_STEP:
            self.step(now)

    def step(self, now):
        """A reading, and the window from the newest reading that is STALL_WINDOW old: a window that a pause made
        longer than two is not measured, as late looks say what happened in it."""
        current = self.reading()
        self.readings.append(current)
        self.spent.take(current)
        while len(self.readings) > 2 and self.readings[1][0] <= now - STALL_WINDOW:
            del self.readings[0]
        base, before = self.readings[0], self.readings[-2]
        took = current[0] - base[0]
        if STALL_WINDOW <= took <= 2 * STALL_WINDOW:
            process, lost = current[1] - base[1], current[2] - base[2]
            if process >= STALL_SHARE * took:
                least = max(STALL_PART * took, STALL_OF * process)
                ran = self.ran(base[3], current[3], least, took, [r[3] for r in self.readings[1:-1]])
                recent = {r[1] for r in self.ran(before[3], current[3], 0.005, current[0] - before[0])}
                going = [r[1] for r in ran if r[1] in self.stalls]
                running = [thread for thread in going if thread in recent]
                for thread in running:      # it ran since the reading before: its stall goes on
                    self.stall("busy", thread, None, took)
                new = [r for r in ran if r[2] and r[1] not in self.stalls][:max(STALL_NAMED - len(running), 0)]
                named = self.name("busy", new, self.raw()) if new else 0
                if not going and not named and set(self.stalls) <= {"busy"}:      # many threads that each ran a
                    self.stall("busy", "busy", NO_PLACE, min(took, process))        # little, or that ended
            elif lost >= STALL_SHARE * took and process < STALL_IDLE * took:
                self.stall("paused", "paused", NO_PLACE, took)
        for owner, (key, since, seen, first) in list(self.stalls.items()):
            if seen <= now - STALL_END:     # nothing saw it for STALL_END: it ended when it was seen last
                del self.stalls[owner]
                self.say(f"the hub's stall ({key[2]}) {where(key[3])} ended after about {seen - since:.0f} s")

    def name(self, kind, ran, raw, took=None):
        """Count a stall of `kind` for each thread of `ran` whose frames `raw` holds, with its places, which began
        `took` seconds ago, or (a busy thread) as many seconds ago as the thread ran. How many it named."""
        found = [(thread, stack(raw[thread[1]]), used) for used, thread, _ in ran if thread[1] in raw]
        for thread, places, used in found:
            self.stall(kind, thread, places, used if took is None else took, raw)
        return len(found)

    def holding(self, owner, places, raw=None):
        """A new busy stall's places: as they are, or, when its thread stands in no file of the code tree or waits
        for the hub's lock, or it names no thread, one ("lib", 0) and then the places in the code tree of the thread
        that holds the hub's lock now, its innermost MAX_FRAMES - 1. Only files and lines: no value of that thread."""
        holder, waiters = self.held()
        ident = owner[1] if isinstance(owner, tuple) else None
        if holder is None or holder == ident:
            return places, False
        if any(p[0] != "lib" for p in places) and ident not in waiters:
            return places, False
        frames = (self.raw() if raw is None else raw).get(holder)
        inside = [p for p in stack(frames or [], most=1000) if p[0] != "lib"]
        if not inside:
            return places, False
        return NO_PLACE + tuple(inside[-(MAX_FRAMES - 1):]), True

    def stall(self, kind, owner, places, took, raw=None):
        """A new stall, which began `took` seconds ago, is counted once and said in the journal; one that goes on
        moves its row's last time and keeps its first, so that one stall's row says how long it lasted."""
        now, at = self.clock(), self.wall()
        held = self.stalls.get(owner)
        if held is None:
            holder = False
            if kind == "busy":
                places, holder = self.holding(owner, places, raw)
            key = ("stall", "hub", kind, places)
            held = self.stalls[owner] = [key, now - max(took, 0.0), now, at - max(took, 0.0)]
            _count(key, held[3])
            self.say(f"WARNING: the hub stalls ({kind}) {where(places)}"
                     + (", where the thread that holds the hub's lock stands" if holder else ""))
        held[2] = now
        _count(held[0], at, first=held[3], times=0)

    def say(self, line):
        try:
            print(line, file=self.out or sys.stderr, flush=True)
        except Exception:       # a journal that cannot take the line: the row keeps the stall
            pass


_gc = {"start": None, "spent": 0.0}     # the seconds of full collections, all of them (_gc_timer)


def _gc_timer(phase, info):
    """gc.callbacks: the time of each full collection (its oldest generation), in whichever thread runs it."""
    try:
        if info.get("generation") != 2:
            return
        if phase == "start":
            _gc["start"] = time.monotonic()
        elif _gc["start"] is not None:
            _gc["spent"] += time.monotonic() - _gc["start"]
            _gc["start"] = None
    except Exception:       # the collector goes on whatever this says
        pass


_watching = {"thread": None}
_watch_lock = threading.Lock()


def watch(stop=None, tick=STALL_TICK, make=Watch, rest=STALL_REST):
    """The stall watch: a look every `tick` seconds until `stop` is set. Each look comes back only once this thread
    holds Python's interpreter lock again, so its delay is the time that other threads held it (or that the machine
    gave the hub no CPU); a look that itself took STALL_HOLD (a hold that came while it read) is a late look too.
    time.sleep, because a lock's timed wait follows the wall clock before Python 3.11. A fault of the watch is
    counted, and the watch starts again `rest` seconds later, STALL_TRIES times in all: no fault comes ten times a
    second, and one fault does not end it."""
    stop = stop or threading.Event()
    for _ in range(STALL_TRIES):
        try:
            w = make(me=threading.get_native_id())
            while not stop.is_set():
                used, collecting, t0 = time.process_time(), _gc["spent"], time.monotonic()
                time.sleep(tick)
                t1, u1, g1 = time.monotonic(), time.process_time(), _gc["spent"]
                w.look(t1 - t0 - tick, u1 - used, g1 - collecting)
                inside = time.monotonic() - t1
                if inside >= STALL_HOLD:
                    w.look(inside, time.process_time() - u1, _gc["spent"] - g1, inside=True)
            return
        except Exception:
            record("hub")
            if stop.wait(rest):
                return


def watch_stalls():
    """Start the hub's stall watch once (hub.main): a thread of its own, which runs while the hub runs, and the timer
    of the garbage collector's full collections."""
    with _watch_lock:
        if _watching["thread"] is None:
            gc.callbacks.append(_gc_timer)
            _watching["thread"] = threading.Thread(target=watch, name="stall-watch", daemon=True)
            _watching["thread"].start()


# ---------------------------------------------------------------- what the hub's time on a CPU goes to (B-720)
#
# On 23 December 2026 the owner's hub ran half a CPU or more for 92% of an hour, and for the largest part of it the
# watch above named no place in the code: a stall says where a thread stood, not what it spent. So each request, each
# tool call and each step of the timers is a piece (counted) that adds its thread's CPU time to its name, and every
# CPU_EVERY seconds the watch says one line in the journal: the process's own time in the window, what no name
# explains of it, and each name with CPU_LEAST seconds or more, the most first, with its calls that ended. What the
# count itself costs follows from the line: its calls of each kind and its threads (measured on 23 December 2026,
# Python 3.12: up to 8 microseconds a call, and 1 microsecond a thread each second).
#
# - A second counts once: a piece inside another one takes its own time, and the outer one keeps the rest.
# - A piece that is still open (a stream, a thread's loop) has its time so far: at each reading of the threads (every
#   STALL_STEP) the watch gives each thread's new time to the piece that it has open, or else to the thread's own name.
#   So a thread that ends between two readings leaves at most its last second to "no name".
# - A window ends in one moment, under the count's lock: its clock, its process time and its rows. What a thread spent
#   across that end is in a name only when the watch read the thread just before (what it spent since that reading is
#   in the next window). With no /proc the watch reads only itself: a piece that goes on over the end keeps its call and
#   leaves its time to "no name", where all time of a thread with no piece is.
# - Each connection has a thread, and "connections" is their time outside the requests: a thread's start, the head of a
#   request until its route begins, and the end. It has no call for a connection of a server in a protected file.
# - A name comes from the code alone: a route of CPU_ROUTES with its method, a tool of the hub's list, a function of
#   the timers, a thread of CPU_THREADS. Everything else is "other", so no id, value or text of a request is kept.
# - A route of the owner's apps and tools ("/ui/") says who asked, with the calls of each: "(270 Mac app 553 + 15 owner
#   tool)". That is a kind of CPU_ASKERS, by the User-Agent, and for the two apps of Apple's systems the build number
#   beside it, the one value of a request in this line. It is what the program says of itself, and no proof of it.
# - It takes no lock but its own, for one update of a small dict, and an error of the count fails nothing.

CPU_EVERY = 600.0       # seconds between two lines
CPU_LEAST = 1.0         # a name with fewer seconds in a window is in one sum with the others like it
CPU_LINE = 3000         # characters of a line, at most
# The routes of the hub (hub/http_server.py) and of the connected apps (hub/connect.py), by how they begin: "*" is one
# part of a path that is no fixed word, "**" the rest of it. A route that is not here counts as "route other".
CPU_ROUTES = {
    "/": """
        / .well-known/oauth-authorization-server .well-known/oauth-protected-resource
        .well-known/oauth-protected-resource/mcp api/price attachment/file/* authorize board board.txt cases
        code/** events/* evidence google/file/* health hook/activity/*/* hook/permission/*/* join keys/* leakcheck
        mac-setup/* mcp mcp/* mcp/*/*/*/* needs/* outbox records register revoke say sealed sealed/* secrets token
        worker/install/*""",
    "/bridge/": """
        config files files/* inbound link out out/* places receipt status""",
    "/door/": """
        approvals peer-policy release sealed sealed/* sealed/fresh""",
    "/helper/": """
        ack/* blobs/*/* chat-stop/* control/* conversations/*/*/start deposit/*/* desktop/*/* dialog/*/* events/*
        fresh/*/* integrations/* job/*/* key/* knowledge/* limit/* login/*/* mcp/program/* mint/* outputs/*
        outputs/*/* pages/* presence/* repo-upstream/* session/* status/* takeover/* trigger/*/* turn/* usage/*
        vault/* vault/*/created vault/*/fingerprints vault/*/read vault/*/signed vault/*/swap withdraw/*/*""",
    "/server/": """
        */egress */homes */jobs */jobs/* */needs */setup */signin */status""",
    "/site/": """
        account blue check key login logout mfa mfa/expire orange price""",
    "/ui/": """
        agent-messages attachments attachments/* attachments/*/keep backlog backup backups/confirm blobs/*
        briefing capacity chat-apps chat-apps/*/link chat-apps/*/token chat-apps/*/unlink chat-apps/pause
        chat-stops/* chats/*/stop chats/*/stop-tool checks cloud/certs cloud/certs/enroll cloud/certs/renew
        cloud/certs/revoke cloud/devices/pair commands/* company company/assistant/propose company/layout
        company/templates connect connect/*/revoke connect/code connect/settings conversations conversations/*
        costs diagnostics door door/github-app door/host door/mode door/repo-app door/repo-reach door/secrets
        door/store-key error-reports github-app github/repos goals/* goals/*/state google/connect
        google/disconnect google/finish health history homes hosts knowledge knowledge/access knowledge/list
        kpis machines machines/*/check machines/*/manager machines/*/signin machines/*/signin/cancel
        machines/*/signin/code machines/*/update mcp/check mcp/connect mcp/disconnect mcp/find mcp/finish
        mcp/package memory/* memory/*/*/forget messages mobile mobile/asks/* mobile/chat/* mobile/ended
        mobile/requests/* mobile/task/* needs needs/* needs/*/later needs/*/secret needs/*/takeover needs/*/talk
        notes/* notes/*/restore older outbound/*/again outcomes/* owner/computer owner/devices
        owner/devices/*/certify owner/devices/*/code owner/devices/*/push owner/devices/*/recovery
        owner/devices/*/recovery/held owner/devices/code owner/enroll owner/key pages pages/* pages/*/files/**
        pages/*/rows pages/*/wait people people/*/handles people/*/links people/accounts people/codes
        people/handles profile-orders profiles profiles/* releases releases/auto releases/check
        releases/control-hold releases/entitlement releases/update repo-work resources resources/take
        responsibilities responsibilities/* responsibilities/*/state restore roles secrets/add
        secrets/fingerprints secrets/grant secrets/import secrets/salts secrets/same servers servers/*/agents
        servers/*/install-ended servers/*/key-swap servers/*/key-swap-reading servers/*/prepare servers/*/remove
        servers/grant servers/join servers/made servers/made/swept servers/shape settings skills skills/remove
        standing standing/*/end state stream tasks tasks/*/artifact tasks/*/artifacts tasks/*/control
        tasks/*/desktop tasks/*/events tasks/*/steer tasks/older team team/access team/accounts team/agents/*
        team/agents/*/key team/agents/*/move team/agents/*/remove team/agents/*/rename team/chat-apps
        team/google team/lines team/logins team/mcp team/reload team/repos team/tools teams/claim triggers
        triggers/* triggers/*/state vault vault/client vault/grant vault/intake vault/kept vault/kept/delete
        vault/kept/put-back vault/launch vault/pin vault/recovery wait""",
}
# The hub's own threads by their names in the code, a number at the end left out ("read-12"), and those that have
# none by their functions. A connection's thread is not here: its name is CPU_CONNECTIONS.
CPU_THREADS = frozenset("""
    MainThread central-vault children-before ci-waits cloud-owner-wait cloud-revoked-later cloud-unix code_feed
    config-keyed config-ref-look config-ref-size connected-apps connected-apps-gate connected-apps-sync
    control-sign door-record drive-names error-report feed fetch-for-update github-reach github-repos
    google-revokes handoff-check history-index history-unindex hold-changes hub-hardening hub-stop integrity-check
    kit-own-unreadable kit-pack knowledge-pages launch-pin licence-poll logins-ahead machine-names parent-pipe pings
    read read-checks release-probe release-restart release-update repo-writers review-verdicts search-cache
    session-token-count skill-marks stall-watch tailnet-names teams-sweep timers w1-sent
    watchdog-pings""".split())
CPU_CONNECTIONS = "connections"
# Who asks on a route of "/ui/": the kind and how its User-Agent begins, with the build number as the group where the
# line says it. The PC's app sends no User-Agent, so "no name" is that app or a program that sends none either.
CPU_ASKERS = tuple((kind, re.compile(begins)) for kind, begins in (
    ("Mac app", r"Founderizer/([0-9]{1,6}) CFNetwork/"), ("iPhone app", r"FleetMobile/([0-9]{1,6}) CFNetwork/"),
    ("owner tool", r"founderizer-(?:cli|owner)/"), ("script", r"(?:Python-urllib|curl)/"), ("browser", r"Mozilla/"),
    ("no name", r"\Z")))
CPU_ASKERS_KEPT = 8     # kinds and builds kept for one route in a window: a caller can send any number as its build
CPU_ASKERS_SAID = 3     # and of them in the line, those with the most calls

_own_time = time.thread_time
_cpu_lock = threading.Lock()
_cpu = {}               # name -> [calls that ended, seconds, wakes], since the last line
_cpu_asked = {}         # name of a route of "/ui/" -> {who asked: calls that ended}, since the last line
_cpu_window = 0         # the number of the window that these rows are of


def _route_tree(groups):
    tree = {}
    for head, routes in groups.items():
        for route in routes.split():
            route, node = head + route.lstrip("/"), tree
            for part in filter(None, route.split("/")):
                node = node.setdefault(part, {})
            node[None] = route
    return tree


_ROUTES = _route_tree(CPU_ROUTES)
# A path is cut so often and no more, two above the deepest route (a slash at its end, and a doubled one)
_ROUTE_CUTS = 2 + max((head + route).count("/") for head, routes in CPU_ROUTES.items() for route in routes.split())


def route_name(request):
    """A request's method with its route of CPU_ROUTES, else "route other": never a part of its path that is no fixed
    word. A method is a name of the code too: http.server answers only those that its handler has a function for.
    It reads the path as it came, and Handler.route() decodes it first: so "route other" also holds the encoded paths
    of real routes ("/ui/st%61te"). It runs before any check of the request, so a path of 65,000 slashes must cost
    hardly more than a short one: what is left after _ROUTE_CUTS is one part with a slash in it, which no route has."""
    node = _ROUTES
    for part in request.path.partition("?")[0].split("/", _ROUTE_CUTS):
        if part:
            node = None if "/" in part else node.get(part) or node.get("*")
            if node is None:
                return "route other"
            if "**" in node:
                node = node["**"]
                break
    route = node.get(None)
    return f"{request.command} {route}" if route else "route other"


def thread_name(name):
    """A thread's name of CPU_THREADS, else "thread other"; and CPU_CONNECTIONS for the thread of a connection."""
    unnamed = re.fullmatch(r"Thread-\d+ \((\w+)\)", name)
    name = unnamed[1] if unnamed else re.sub(r"-\d+$", "", name)
    if name == "process_request_thread":        # socketserver's own
        return CPU_CONNECTIONS
    return "thread " + (name if name in CPU_THREADS else "other")


class _Account:
    """One thread's time on a CPU: the thread's own name, the names of its open pieces, its seconds that are given
    already, and the window in which it was last read. It stands on its Thread object, so that it ends with it."""
    __slots__ = ("own", "open", "given", "window")

    def __init__(self, name):
        self.own, self.open, self.given, self.window = thread_name(name), [], 0.0, _cpu_window


def _account(thread):
    """The account of a thread. Under _cpu_lock."""
    account = thread.__dict__.get("cpu_account")
    if account is None:
        account = thread.__dict__["cpu_account"] = _Account(thread.name)
    return account


def _give(account, seconds, calls=0):
    """Give what the thread spent until `seconds` and no name has yet to its innermost open piece, or to its own name.
    A reading that is older than the last one gives nothing, and neither does the first one of a window at whose
    beginning the thread was not read: how much of that time is this window's, nobody knows. Under _cpu_lock."""
    row = _cpu.setdefault(account.open[-1] if account.open else account.own, [0, 0.0, 0])
    row[0] += calls
    if seconds > account.given:
        if account.window == _cpu_window:
            row[1] += seconds - account.given
        account.given = seconds
    account.window = _cpu_window


class counted:
    """`with counted(kind, name, *args)`: the body is one piece of work named kind + name(*args). The name is made in
    here, so that an error in it, as every error of the count, leaves the body as it was: it runs once, uncounted."""
    __slots__ = ("kind", "name", "args", "account")

    def __init__(self, kind, name, *args):
        self.kind, self.name, self.args, self.account = kind, name, args, None

    def __enter__(self):
        try:
            name = self.kind + self.name(*self.args)
            with _cpu_lock:
                account = _account(threading.current_thread())
                _give(account, _own_time())
                account.open.append(name)
            self.account = account
        except Exception:
            pass

    def __exit__(self, *exc):
        if self.account is not None:
            try:
                with _cpu_lock:
                    try:
                        _give(self.account, _own_time(), calls=1)
                    finally:
                        self.account.open.pop()
            except Exception:
                pass


def counted_route(kind=""):
    """The decorator of a handler's method that answers one request: the request is one piece, named by its route."""
    def decorate(answer):
        @functools.wraps(answer)
        def run(handler, *args, **kwargs):
            with counted(kind, route_name, handler):
                try:
                    return answer(handler, *args, **kwargs)
                finally:
                    counted_asker(handler)
        return run
    return decorate


def asker_name(words):
    """The kind of CPU_ASKERS of a request with this User-Agent, with the build number of an app that gives it, else
    "other": no other part of the words."""
    for kind, begins in CPU_ASKERS:
        found = begins.match(words)
        if found:
            return f"{kind} {int(found[1])}" if begins.groups else kind
    return "other"


def counted_asker(handler):
    """Who asked, for the request that this thread has open: one more call of its kind, on a route of "/ui/" alone."""
    try:
        with _cpu_lock:
            name = _account(threading.current_thread()).open[-1]
        if " /ui/" not in name:
            return
        asker = asker_name(handler.headers.get("User-Agent") or "")
        with _cpu_lock:
            asked = _cpu_asked.setdefault(name, {})
            if asker not in asked and len(asked) >= CPU_ASKERS_KEPT:
                asker = "other"
            asked[asker] = asked.get(asker, 0) + 1
    except Exception:
        pass


def counted_as(kind, name, *args):
    """This thread's open piece of that kind goes on under another name: call_capability is the call of the tool that
    it names, so it is one call of that tool and none of its own."""
    try:
        name = kind + name(*args)
        with _cpu_lock:
            pieces = _account(threading.current_thread()).open
            if pieces and pieces[-1].startswith(kind):
                pieces[-1] = name
    except Exception:
        pass


def counted_wake():
    """A change woke the request that this thread holds (Handler.events), for one more round of its reads: one more in
    the row of the piece that it has open."""
    try:
        with _cpu_lock:
            _cpu.setdefault(_account(threading.current_thread()).open[-1], [0, 0.0, 0])[2] += 1
    except Exception:
        pass


def counted_rest():
    """The end of a connection, in its thread: its time since its last piece goes to its own name, with one call."""
    try:
        with _cpu_lock:
            _give(_account(threading.current_thread()), _own_time(), calls=1)
    except Exception:
        pass


def askers_said(asked):
    """" (270 Mac app 553 + 15 owner tool)" of the calls of each asker of one route, the most first, or nothing."""
    most = sorted(asked.items(), key=lambda a: (-a[1], a[0]))
    said = [f"{calls} {asker}" for asker, calls in most[:CPU_ASKERS_SAID]]
    rest = sum(calls for _, calls in most[CPU_ASKERS_SAID:])
    return f" ({' + '.join(said + [f'{rest} more'] * bool(rest))})" if said else ""


def cpu_line(took, process, threads, rows, asked=None):
    """The journal's line of a window of `took` seconds in which the process ran `process` seconds, with its threads
    now and its rows of _cpu: "<name> <seconds>/<calls>" (a thread has no calls), with "(<n> wakes)" for a held request
    that changes woke, and with who asked (its rows of _cpu_asked) for a route of "/ui/". A held request and the
    connections have their own number also when it is small, and the names that do not fit in CPU_LINE are in one
    sum."""
    big, small, ended = [], [], {"tool": 0, "timer": 0, CPU_CONNECTIONS: 0, "request": 0}
    for name, (calls, s, wakes) in rows.items():
        (big if s >= CPU_LEAST or wakes or name == CPU_CONNECTIONS else small).append((s, name, calls, wakes))
        kind = name.partition(" ")[0]
        ended[kind if kind in ended else "request"] += calls
    big.sort(reverse=True)
    few, seconds_of_few = sum(row[2] for row in small), sum(row[0] for row in small)
    unnamed = process - sum(row[1] for row in rows.values())
    line = (f"the hub's CPU time in {took:.0f} s: {process:.1f} s; {threads} threads, {ended[CPU_CONNECTIONS]} "
            f"connections, {ended['request']} requests, {ended['tool']} tool calls, {ended['timer']} steps of timers. "
            f"No name explains {unnamed:.1f} s; {len(small)} names under {CPU_LEAST:.0f} s have "
            f"{seconds_of_few:.1f}/{few}. Seconds/calls by name:")
    for i, (seconds, name, calls, wakes) in enumerate(big):
        item = (f" {name} {seconds:.1f}" + ("" if name.startswith("thread ") else f"/{calls}") +
                (f" ({wakes} wakes)" if wakes else "") + askers_said((asked or {}).get(name, {})) + ",")
        if len(line) + len(item) > CPU_LINE - 50:       # room for the words of the rest
            return line + f" and {len(big) - i} more {sum(b[0] for b in big[i:]):.1f}/{sum(b[2] for b in big[i:])}"
        line += item
    return line.rstrip(",:") if big else line + " none"


class Spent:
    """The count's side of the watch: each reading of the threads goes to their names, and each CPU_EVERY seconds the
    rows go into one line. The first reading only begins: what was spent before it is in no window."""

    def __init__(self, say, threads, clock, process):
        self.say, self.threads, self.clock, self.process, self.since = say, threads, clock, process, None

    def take(self, reading):
        """One reading of the watch: (clock, _, _, threads). After an error of its own it takes no more."""
        global _cpu_window
        if self.say is None:
            return
        try:
            clock, _, _, seen = reading
            me, threads, read = threading.current_thread(), list(self.threads()), []
            for thread in threads:
                seconds, ident = (seen or {}).get(thread.native_id, (0.0, None))
                if thread is me:            # the watch reads no file for itself
                    seconds, ident = _own_time(), me.ident
                with _cpu_lock:
                    account = _account(thread)      # also when it is not read: this is its first window
                    if ident == thread.ident:
                        _give(account, seconds)
                        read.append(account)
            if self.since is None or clock - self.since[0] >= CPU_EVERY:
                with _cpu_lock:     # in one moment: a piece that ended since the reading is in the rows
                    clock, process, rows, asked = self.clock(), self.process(), dict(_cpu), dict(_cpu_asked)
                    _cpu.clear()
                    _cpu_asked.clear()
                    _cpu_window += 1
                    for account in read:
                        account.window = _cpu_window
                if self.since is not None:
                    self.say(cpu_line(clock - self.since[0], process - self.since[1], len(threads), rows, asked))
                self.since = clock, process
        except Exception:
            self.say = None
            record("hub")
