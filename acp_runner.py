#!/usr/bin/env python3
"""One Fleet task run by an Agent Client Protocol (ACP) agent: Grok Build (`grok agent stdio`), OpenCode
(`opencode acp`), or another program that speaks ACP.

The helper starts this runner in the task's tmux window, as it starts screen_runner.py for a screen task. The
runner starts the agent and speaks ACP to it in JSON-RPC lines: initialize, authenticate with the method that the
start names, session/new with the task-bound fleet MCP server and the agent's own MCP servers, the session's model
and effort as options of the session, then one session/prompt per turn. Every session/update becomes a thread record
for the hub, in the shapes that the transcript readers send. A line in the window's inbox (runner_io: the helper's
signal, never a key typed into the window) is the next prompt. With the policy `full` the runner allows each
permission request itself, as a worker with full access; with `ask` the request goes to the task's requester through
the hub, as a Claude Code hook does. A cancel (the inbox's, or Ctrl-C) ends the turn with session/cancel and keeps
the session for the next line; a program that does not end its turn after the cancel ends with the runner. SIGTERM
and SIGHUP (a window that closes) cancel the turn, end the agent's process group and exit. The runner says its state
in the window's state file and writes its structured events into the session's ring-buffered log.

A prompt that fails ends its turn and not the runner: the failure is a thread record with its cause (a limit, no
credit, a refused call, no answer), the turn's result is `error`, and the runner waits for the next line. So the hub's
message after a limit is the next prompt of the same session. Only a start that fails before the first prompt ends
the runner with 1. One such failure has a result too: the helper's word that the program did not list the fleet's
tools (acp_programs.NO_LISTING), a line that is never a prompt. It ends the start wherever the start waits, and no
prompt goes to a session that would never have the fleet's tools.

A standing session (an owner chat; the manager's window later) runs here too, with no task (the parity plan of 30
November 2026): --journal keeps its records on the machine, where the helper reads them as it reads a Claude or a
Codex conversation file, and nothing goes to the hub's task route; --home is this start's own new folder of the
program; --keep holds its one conversation between two starts, which the runner copies there after each turn and
takes into the next start's folder (--resume, the program's own id of it); --form chat is the owner chat's lock,
with the policy "chat". It has no first prompt of its own: the helper's first line is its first prompt.

What one program does in its own way is in its adapter (acp_programs.py), and nothing here compares a runtime to a
name. The program gets none of the variables of its own names (lifecycle.RUNTIMES `own_env`) but the ones that the
fleet's start sets, and never the session's credential.
"""
import argparse
import contextlib
import ctypes
import fcntl
import json
import os
import queue
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

import acp_programs
import runner_io

# the codes of a failed call that are the provider's (acp_programs.Program.failure), not the program's own answer
PROVIDER_FAULTS = (acp_programs.NO_ANSWER, acp_programs.REFUSED, acp_programs.LIMIT, acp_programs.NO_CREDIT)
TOOL_KINDS = ("read", "edit", "delete", "move", "search", "execute", "think", "fetch", "other")
STATUSES = ("pending", "in_progress", "completed", "failed")
STOPS = {"end_turn": "end_turn", "cancelled": "cancelled", "max_tokens": "max_tokens",
         "max_turn_requests": "max_tokens", "refusal": "refusal"}
BATCH_BYTES = 60000             # the hub takes at most 64 KiB in one batch
MODEL_FIELDS = 5                # usage.MODEL_FIELDS: input, cache_read, cache_write, output, calls


class Failed(RuntimeError):
    """The agent answered a call with a JSON-RPC error: `error` is its own object."""

    def __init__(self, method, error):
        self.error = error if isinstance(error, dict) else {}
        super().__init__(f"{method}: {self.error.get('message', 'error')}")


class Ended(RuntimeError):
    """The agent's process ended before it answered."""


class Refused(RuntimeError):
    """A start that the runner refuses, in the words of its error record."""


class Unlisted(RuntimeError):
    """The helper's word came before the first prompt: the program did not list the fleet's tools."""


def text_of(content):
    """The text of an ACP content block, or of a list of tool-call content items."""
    if isinstance(content, list):
        return "\n".join(t for t in (text_of(c) for c in content) if t)
    if not isinstance(content, dict):
        return ""
    if content.get("type") == "text":
        return str(content.get("text") or "")
    if content.get("type") == "content":
        return text_of(content.get("content"))
    if content.get("type") == "diff":
        return f"changed {content.get('path')}"
    return ""


class Records:
    """Thread records for the hub, numbered per session and sent in small batches; a failed batch is sent again.
    adapter: the program's own (acp_programs), which gives a tool call the fleet's name for it."""

    def __init__(self, post, adapter=None, output=800, mask=None):
        self.post, self.adapter = post, adapter or acp_programs.Program()
        self.output = output                    # the characters of a tool's output that a record keeps
        # T-11478: the session's own tokens (fleet.SessionMask) are masked in each record before it is kept to send,
        # and in a text or an output before it is cut, so that no part of a token stays at the cut
        self.mask = mask.value if mask is not None else (lambda value: value)
        self.seq, self.pending, self.lock = 0, [], threading.Lock()
        self.kind, self.parts = None, []        # message chunks of one kind become one record
        self.dead = False                       # the hub refused this session's records for good (409)

    def add(self, record):
        with self.lock:
            self._flush_text()
            self._add(record)

    def _add(self, record):
        self.seq += 1
        self.pending.append(self.mask(dict(record, seq=self.seq, ts=time.time())))

    def chunk(self, kind, text):
        with self.lock:
            if kind != self.kind:
                self._flush_text()
                self.kind = kind
            self.parts.append(text)

    def _flush_text(self):
        if self.parts:
            limit = 2000 if self.kind == "agent_thought" else 4000
            self._add({"type": self.kind, "text": self.mask("".join(self.parts))[:limit]})
        self.kind, self.parts = None, []

    def send(self):
        """The rule of threads.Tailer.deliver: a batch that the hub did not take goes again at the next send; a 409
        (an old generation or attempt) ends the sending, and a batch of another 4xx, which the hub will never take,
        is passed over, so that it holds back no later record."""
        with self.lock:
            self._flush_text()
            while self.pending and not self.dead:
                batch, size = [], 0
                for record in self.pending[:100]:
                    size += len(json.dumps(record))
                    if batch and size > BATCH_BYTES:
                        break
                    batch.append(record)
                try:
                    code, _ = self.post(batch)
                except Exception:
                    return False
                if code == 409:
                    self.dead = True
                elif code != 200 and not 400 <= code < 500:
                    return False
                del self.pending[:len(batch)]
            if self.dead:
                self.pending.clear()            # these records have no place any more
            return True

    def tool(self, update, record):
        """One tool call's record, and the records of the calls that the program made inside it (the adapter's)."""
        output = self.mask(text_of(update.get("content")))
        record = dict(record, output=output[:self.output]) if output else record
        inner = self.adapter.tool(update, record)
        for one in inner:
            self.add(one)
        self.add(record)

    def update(self, update):
        """One session/update from the agent, in record shapes."""
        kind = update.get("sessionUpdate")
        if kind in ("agent_message_chunk", "agent_thought_chunk", "user_message_chunk"):
            text = text_of(update.get("content"))
            if text:
                self.chunk(kind[:-len("_chunk")], text)     # masked when its chunks are one text (_flush_text)
            return
        update = self.mask(update)      # before a title, an output or a plan entry is cut
        if kind == "tool_call":
            self.tool(update, {"type": "tool_call", "tool_call_id": str(update.get("toolCallId") or "")[:100],
                               "title": str(update.get("title") or "tool")[:300],
                               "kind": update.get("kind") if update.get("kind") in TOOL_KINDS else "other",
                               "status": update.get("status") if update.get("status") in STATUSES else "pending"})
        elif kind == "tool_call_update":
            self.tool(update, {"type": "tool_call_update", "tool_call_id": str(update.get("toolCallId") or "")[:100],
                               "status": update.get("status") if update.get("status") in STATUSES else "in_progress"})
        elif kind == "plan":
            entries = [{"content": str(e.get("content") or "")[:300],
                        "status": e.get("status") if e.get("status") in ("pending", "in_progress", "completed") else "pending"}
                       for e in (update.get("entries") or [])[:50] if isinstance(e, dict)]
            self.add({"type": "plan", "entries": entries})


class Usage:
    """The usage file of one session, ~/.fleet/acp/<fleet session>.json (the AI providers spec, section 3.7): the
    tokens of its turns by model, which the usage collector reads (usage.acp_sessions). Numbers and model names only.
    It is written whole at each change, to a .part file and then by a rename, with mode 600. A session whose program
    gives no token kinds leaves no file, and its tokens stay unknown."""

    def __init__(self, path, session, kit, runtime):
        self.path, self.session, self.kit, self.runtime = path, session, kit, runtime
        self.models, self.first, self.context, self.model = {}, None, None, None
        self.since = self.last = None

    def go_on(self):
        """A standing session that goes on with its conversation in a new process (Runner, resume) adds to the file
        of its earlier starts, which names the same session: a new file would drop the tokens that they spent. A file
        that cannot be read, or of another session, runtime or folder, is written anew."""
        try:
            with open(self.path, "rb") as f:
                kept = json.loads(f.read(1 << 20))
        except (OSError, ValueError):
            return
        if not isinstance(kept, dict) or (kept.get("session_id"), kept.get("kit"), kept.get("runtime")) != \
                (self.session, self.kit, self.runtime):
            return
        models = kept.get("models") if isinstance(kept.get("models"), dict) else {}
        self.models = {name: [max(0, int(v)) for v in row[:MODEL_FIELDS]] for name, row in models.items()
                       if isinstance(name, str) and isinstance(row, list) and len(row) >= MODEL_FIELDS and
                       all(isinstance(v, int) and not isinstance(v, bool) for v in row[:MODEL_FIELDS])}
        first = kept.get("first")
        self.first = first if isinstance(first, list) and all(isinstance(v, int) for v in first) else None
        self.since = kept.get("since") if isinstance(kept.get("since"), (int, float)) else None
        self.last = kept.get("last") if isinstance(kept.get("last"), (int, float)) else None
        self.model = kept.get("model") if isinstance(kept.get("model"), str) else None
        self.took(kept.get("context"))

    def add(self, spent, model=None, now=None):
        """One turn: what the adapter read from the prompt's answer (acp_programs.Program.usage). A row of a model is
        that model's own numbers, and a model that spent no token gets no row."""
        rows = {name: [max(0, int(v)) for v in row[:MODEL_FIELDS]] for name, row in (spent.get("models") or {}).items()
                if isinstance(name, str) and name and len(row) >= MODEL_FIELDS and any(row[:4])}
        if not rows:
            return
        now = time.time() if now is None else now
        self.since, self.last = self.since or now, now
        for name, row in rows.items():
            held = self.models.setdefault(name, [0] * MODEL_FIELDS)
            held[:] = [a + b for a, b in zip(held, row)]
        if self.first is None:
            self.first = [sum(column) for column in zip(*(row[:4] for row in rows.values()))]
        self.model = model or self.model or next(iter(rows))
        self.took(spent.get("context"))
        self.write()

    def took(self, context):
        """The newest reading of the context: how much of it is used, and its size."""
        if isinstance(context, dict) and all(isinstance(context.get(k), int) and not isinstance(context.get(k), bool)
                                             and context[k] >= 0 for k in ("used", "size")):
            self.context = {"used": context["used"], "size": context["size"]}

    def write(self):
        if not self.path or not self.models:
            return
        data = {"session_id": self.session, "kit": self.kit, "runtime": self.runtime, "since": self.since,
                "last": self.last, "model": self.model, "models": self.models, "first": self.first,
                "context": self.context}
        try:
            os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            part = self.path + ".part"
            with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(part, self.path)
        except OSError:
            pass                    # a failed write cannot change the task


PR_SET_PDEATHSIG, PR_SET_NO_NEW_PRIVS = 1, 38
# Landlock's three calls have the same numbers on x86_64 and on arm64 (the generic table)
LANDLOCK_CREATE_RULESET, LANDLOCK_ADD_RULE, LANDLOCK_RESTRICT_SELF = 444, 445, 446
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR, FS_TRUNCATE, FS_IOCTL_DEV = 1, 2, 4, 8, 1 << 14, 1 << 15
FS_REFER = 1 << 13
NET_BIND_TCP, NET_CONNECT_TCP = 1, 2
# The oldest Landlock that a chat runs on (Door's read of round 3, SHOULD 5): ABI 3 limits truncate(2), ABI 4 the TCP
# ports. The workers' Ubuntu 24.04 kernels have 4 (30 November 2026).
ABI_FLOOR = 4
FS_FILE = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV    # the rights that a file's rule takes
SCOPES = 1 | 2          # ABI 6: abstract UNIX sockets and signals stay inside the limited processes
# What an owner chat's program may read beside its own file and folder (Door's read of piece 1, round 2, MUST 1): the
# system's programs and libraries, the CA, resolver and time zone files and the two random devices. Grok Build 1.0.77
# ran a chat with these and nothing of /proc or /sys (the trial of 30 November 2026). A path that a machine does not
# have is passed over. /proc stays out: with it, the program could read the runner's own /proc/<pid>/environ.
SYSTEM_READS = ("/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/etc/ssl", "/etc/ca-certificates", "/etc/pki",
                "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/gai.conf", "/etc/host.conf",
                "/etc/localtime", "/etc/timezone", "/dev/urandom", "/dev/random")


def landlock_abi():
    """The Landlock ABI of this kernel, or 0 where it has none (and on each system that is not Linux)."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        call = ctypes.CDLL(None, use_errno=True).syscall
    except (OSError, AttributeError):
        return 0
    call.restype = ctypes.c_long
    abi = call(ctypes.c_long(LANDLOCK_CREATE_RULESET), None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    return abi if abi > 0 else 0


class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class NetPort(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]


PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 22, 2
SECCOMP_ALLOW, SECCOMP_EACCES = 0x7FFF0000, 0x00050000 | 13
# The machines whose chat a live run passed (test_acp_runner_live_<runtime>-<version>-<platform>.json holds the SHA-512
# of that machine's program of the pin: x86_64 runs linux-x64, aarch64 linux-arm64, another binary): its audit arch
# (AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64), the numbers of socket(2), socketpair(2) and io_uring_setup(2) (x86_64's own
# table; aarch64 has the generic one, include/uapi/asm-generic/unistd.h: 198, 199 and 425), and the bit of another ABI's
# calls on the same arch (x32's), or 0. A chat runs on no other machine until a live result file of its own program
# (Door's read of round 4, SHOULD 2; the validator's read of round 5, MUST 1: an Arm server is a normal server of the
# fleet). seccomp_data is the same on both, and both are little-endian: an argument's low half is at its own offset
SECCOMP_ARCH = {"x86_64": (0xC000003E, 41, 53, 425, 0x40000000), "aarch64": (0xC00000B7, 198, 199, 425, 0)}
CHAT_MACHINES = tuple(SECCOMP_ARCH)
# socket(2)'s families that a chat's program may open, and the types and protocols of AF_INET and AF_INET6:
# Landlock's TCP rights hold plain TCP only, and MPTCP (262, on in Ubuntu, with its fall back to TCP), SMC and SCTP
# would pass the port rules (Door's read of round 4, SHOULD 1). The protocol 0 is the first protocol of the socket's
# TYPE, which is TCP for SOCK_STREAM and UDP for SOCK_DGRAM only: SOCK_SEQPACKET with 0 is SCTP once any process
# loaded its module, and SOCK_DCCP with 0 is DCCP (Door's read of round 5, SHOULD 1). AF_NETLINK only of
# NETLINK_ROUTE, which the C library's name lookup and its list of addresses use: NETLINK_SOCK_DIAG (4) lists every
# socket of the machine, and NETLINK_USERSOCK (2) sends to another process's socket (Door's and the chat and files
# reads of round 5, NITs).
# Linux's own numbers, whatever system builds the filter: AF_INET 2, AF_INET6 10, AF_NETLINK 16; TCP 6, UDP 17;
# SOCK_STREAM 1, SOCK_DGRAM 2; NETLINK_ROUTE 0
AF_INET, AF_INET6, AF_NETLINK, SOCK_STREAM, SOCK_DGRAM, IPPROTO_TCP, IPPROTO_UDP = 2, 10, 16, 1, 2, 6, 17
NETLINK_ROUTE = 0


def bpf(program):
    """The sock_filter rows of a small program: each row (code, k) or (code, k, label if true, label if false), a
    label (a str) names the next row, and a jump's label is resolved to its offset."""
    rows, labels = [], {}
    for row in program:
        if isinstance(row, str):
            labels[row] = len(rows)
        else:
            rows.append(row)
    out = []
    for at, row in enumerate(rows):
        code, k, yes, no = (row + (None, None))[:4]
        jump = lambda label: 0 if label is None else labels[label] - at - 1
        out.append((code, jump(yes), jump(no), k))
    return out


def unix_socket_filter(machine=None):
    """The seccomp filter of a chat's program (Door's reads of part 3, SHOULD 3, of round 4, SHOULD 1 and its NIT, and
    of round 5, SHOULD 1 and its NIT). socket(2) is an allow list: AF_INET and AF_INET6 of SOCK_STREAM with the protocol
    0 or TCP, or of SOCK_DGRAM with the protocol 0 or UDP (the type less SOCK_NONBLOCK and SOCK_CLOEXEC), and
    AF_NETLINK of NETLINK_ROUTE; anything else is EACCES, so AF_UNIX (tmux's socket, the session bus, an ssh-agent, an
    abstract socket: no Landlock right up to ABI 6 covers a named UNIX socket's connect(2)), MPTCP, SMC, SCTP and DCCP
    (which pass Landlock's TCP port rules, by their protocol or by their type with 0), a raw socket and a netlink
    socket of another protocol are refused.
    socketpair(2) only of SOCK_STREAM: a datagram pair could send to a named datagram socket (journald, /dev/log). It
    refuses each call of another arch (i386's socketcall on x86_64, AArch32's calls on aarch64), x32's calls and
    io_uring_setup, whose socket calls no filter sees. Raises OSError on a machine of another kind (CHAT_MACHINES): no
    chat starts there."""
    machine = machine or os.uname().machine
    if machine not in SECCOMP_ARCH:
        raise OSError(95, f"no chat of this program has passed its live run on {machine}")
    arch, socket_nr, pair_nr, uring_nr, other_abi = SECCOMP_ARCH[machine]
    ld, jeq, jset, alu_and, ret = 0x20, 0x15, 0x45, 0x54, 0x06
    rows = bpf([(ld, 4), (jeq, arch, "native", "deny"),
                "native", (ld, 0), *([(jset, other_abi, "deny", None)] if other_abi else []),
                (jeq, uring_nr, "deny", None),
                (jeq, socket_nr, "socket", None), (jeq, pair_nr, "pair", "allow"),
                "socket", (ld, 16),                                     # the family (the first argument's low half)
                (jeq, AF_NETLINK, "netlink", None), (jeq, AF_INET, "inet", None), (jeq, AF_INET6, "inet", "deny"),
                "netlink", (ld, 32), (jeq, NETLINK_ROUTE, "allow", "deny"),           # the third argument: the protocol
                "inet", (ld, 24), (alu_and, 0xF),                       # the type, less SOCK_NONBLOCK and SOCK_CLOEXEC
                (jeq, SOCK_STREAM, "stream", None), (jeq, SOCK_DGRAM, "datagram", "deny"),
                "stream", (ld, 32), (jeq, 0, "allow", None), (jeq, IPPROTO_TCP, "allow", "deny"),
                "datagram", (ld, 32), (jeq, 0, "allow", None), (jeq, IPPROTO_UDP, "allow", "deny"),
                "pair", (ld, 24), (alu_and, 0xF), (jeq, SOCK_STREAM, "allow", "deny"),          # the type
                "allow", (ret, SECCOMP_ALLOW),
                "deny", (ret, SECCOMP_EACCES)])
    table = (SockFilter * len(rows))(*(SockFilter(*one) for one in rows))
    return table, SockFprog(len(rows), ctypes.cast(table, ctypes.POINTER(SockFilter)))


class Death:
    """The kernel's SIGKILL for the program when the runner's thread that started it ends (Linux), so that a program
    never outlives a runner that a kill -9, an OOM or a crash ended. A program whose client is gone lets each call of
    its hook go on (Grok Build 1.0.77: "failing open"), so a chat's lock needs its runner alive (Door's read of piece
    1, SHOULD 1). Its call is found here, in the runner, and the program's child only makes it (Door's read of round 2,
    SHOULD 3; the chat and files read, NIT 3: no library is loaded after the fork of a runner with threads). A child
    whose call fails, or whose runner ended before it, ends at once and never runs the program. No owner chat runs off
    Linux (fleet.acp_chat_refusal); a Rust program goes on after a write to a closed pipe, so on another system nothing
    ends a program whose runner died."""

    def __init__(self):
        libc = ctypes.CDLL(None, use_errno=True)
        self.prctl = libc.prctl
        self.prctl.restype = ctypes.c_int
        self.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        self.syscall = libc.syscall
        self.syscall.restype = ctypes.c_long
        self.runner = os.getpid()

    def child(self):
        """In the program's child, before it runs (Popen's preexec_fn)."""
        if self.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != self.runner:
            os._exit(126)


class Confine(Death):
    """An owner chat's program held to its own folders by the kernel (Landlock; Door's read of piece 1, round 2, MUST
    1). The program reads the file of use_tool's file forms BEFORE any check of the runner, and the fleet's own files
    belong to the same OS user: so the program may run only its own file and its ELF loader, read only SYSTEM_READS
    and `reads`, read and write (no run, no link across folders) only in `writes` (its session's folder and the chat's
    folder), and connect only to the TCP `ports` (ABI 4). A file anywhere else, such as a key in ~/.fleet, an AGENTS.md
    or a ~/.grok of the user's home, is EACCES to the program; a UNIX socket is refused by the seccomp filter (Door's
    reads of round 3, SHOULD 4, and of part 3, SHOULD 3). The rules are made
    here, in the runner; the child sets its death signal, checks its parent, sets no-new-privileges and restricts
    itself, each call checked, else it ends with 126 before the program runs. Raises OSError where the kernel's
    Landlock is older than ABI_FLOOR, and before anything else: no chat starts there.

    Its limits: Landlock does not cover stat(2) or readlink(2), so the program can learn the size and the time of a file
    whose path it guesses, not its text; UDP is not limited (DNS); a port's rule opens that port on EVERY address, this
    machine's own too, so 443, 53, the route's port and a remote proxy's port are open on 127.0.0.1 and on each local
    address as well (loopback() drops only a proxy whose own host is local; Door's read of round 5, NIT); no Landlock
    right up to ABI 6 covers connect(2) to a named UNIX socket, nor MPTCP, SMC, SCTP or DCCP, so a seccomp filter takes
    socket(2) from an allow list and socketpair(2) of SOCK_STREAM only (unix_socket_filter); the ELF loader that a
    dynamic program needs can run another program of the system (`ld.so /usr/bin/tmux`: Landlock does not check mmap),
    which is held by the same limit and filter; and below ABI 6 there are no scopes, so the program can signal each
    process of the user (a SIGSTOP of the runner leaves a hook unanswered, and 1.0.77 then lets the call go on after
    about 30 s) (the chat and files read of part 3, NIT 1; Door's read of part 3, SHOULD 3 and its NITs)."""

    def __init__(self, program, writes, reads=(), ports=(), abi=None):
        abi = landlock_abi() if abi is None else abi
        if abi < ABI_FLOOR:             # before Death(): off Linux there is no prctl to find (Door's NIT)
            raise OSError(38, f"this kernel's Landlock is ABI {abi}, and a chat needs {ABI_FLOOR} or later")
        super().__init__()
        self.abi = abi
        handled = (1 << {1: 13, 2: 14, 3: 15, 4: 15}.get(abi, 16)) - 1     # ABI 2 REFER, 3 TRUNCATE, 5 IOCTL_DEV
        attr = RulesetAttr(handled, NET_CONNECT_TCP | NET_BIND_TCP, SCOPES if abi >= 6 else 0)
        fd = self.syscall(ctypes.c_long(LANDLOCK_CREATE_RULESET), ctypes.byref(attr),
                          ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
        if fd < 0:
            raise OSError(ctypes.get_errno(), "landlock_create_ruleset")
        self.rules, self.ports = [], sorted(set(ports))
        own = handled & ~(FS_EXECUTE | FS_REFER)
        try:
            loader = interpreter(program)
            for path, rights, how in [(program, FS_EXECUTE | FS_READ_FILE, "program"),
                                      *([(loader, FS_EXECUTE | FS_READ_FILE, "loader")] if loader else []),
                                      *((p, FS_READ_FILE | FS_READ_DIR, "system") for p in SYSTEM_READS),
                                      *((p, FS_READ_FILE | FS_READ_DIR, "read") for p in reads),
                                      ("/dev/null", FS_READ_FILE | FS_WRITE_FILE, "system"),
                                      *((p, own, "own") for p in writes)]:
                self.add(fd, path, rights & handled, how)
            for port in self.ports:
                rule = NetPort(NET_CONNECT_TCP, port)
                if self.syscall(ctypes.c_long(LANDLOCK_ADD_RULE), fd, LANDLOCK_RULE_NET_PORT, ctypes.byref(rule),
                                ctypes.c_uint32(0)) != 0:
                    raise OSError(ctypes.get_errno(), f"landlock_add_rule port {port}")
            self.table, self.fprog = unix_socket_filter()
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd

    def add(self, fd, path, rights, how):
        """One path's rule. A system path that a machine does not have is passed over, and a link there is its target;
        the program, the folders that it writes and a read of the caller's own are no link, and the folders are this
        user's own."""
        flags = os.O_PATH | os.O_CLOEXEC
        if how != "system":
            flags |= os.O_NOFOLLOW | (os.O_DIRECTORY if how == "own" else 0)
        try:
            where = os.open(path, flags)
        except FileNotFoundError:
            if how != "system":
                raise
            return
        try:
            st = os.fstat(where)
            if how == "own" and st.st_uid != os.getuid():
                raise OSError(1, f"{path} is not this user's own folder")
            if how == "program" and (not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.getuid())):
                raise OSError(1, f"{path} is no program of this user or of root")
            if how == "loader" and (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or
                                    not path.startswith(("/usr/", "/lib/", "/lib64/", "/lib32/"))):
                raise OSError(1, f"{path} is no loader of the system's own")      # Door's read of part 3, NIT
            if not stat.S_ISDIR(st.st_mode):
                rights &= FS_FILE
            rule = PathBeneath(rights, where)
            if self.syscall(ctypes.c_long(LANDLOCK_ADD_RULE), fd, LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(rule),
                            ctypes.c_uint32(0)) != 0:
                raise OSError(ctypes.get_errno(), f"landlock_add_rule {path}")
            self.rules.append(path)
        finally:
            os.close(where)

    def child(self):
        super().child()
        if self.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 or \
                self.syscall(LANDLOCK_RESTRICT_SELF, self.fd, 0) != 0 or \
                self.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(self.fprog), 0, 0) != 0:
            os._exit(126)

    def close(self):
        with contextlib.suppress(OSError):
            os.close(self.fd)


def interpreter(path):
    """The ELF loader that the kernel runs with a dynamic program (its PT_INTERP), as its real path, or None (a static
    program, or no ELF file)."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
            if head[:4] != b"\x7fELF" or head[4] not in (1, 2) or head[5] not in (1, 2):
                return None
            wide, order = head[4] == 2, "<" if head[5] == 1 else ">"
            at, size, count = struct.unpack_from(order + ("QHH" if wide else "IHH"), head, 32 if wide else 28)[0], \
                *struct.unpack_from(order + "HH", head, 54 if wide else 42)
            for n in range(min(count, 128)):
                f.seek(at + n * size)
                one = f.read(size)
                if len(one) < (56 if wide else 32) or struct.unpack_from(order + "I", one, 0)[0] != 3:   # PT_INTERP
                    continue
                offset, length = struct.unpack_from(order + ("Q" if wide else "I"), one, 8 if wide else 4)[0], \
                    struct.unpack_from(order + ("Q" if wide else "I"), one, 32 if wide else 16)[0]
                f.seek(offset)
                name = f.read(min(length, 4096)).split(b"\0")[0].decode("utf-8", "replace")
                return os.path.realpath(name) if name.startswith("/") else None
    except (OSError, struct.error):
        return None
    return None


def confined(program, writes, ports):
    """The production limit of an owner chat's program (Runner's `confine`): the object whose child() is the
    program's preexec (Confine)."""
    return Confine(program, writes, ports=ports)


class Client:
    """JSON-RPC over the agent's stdin and stdout, one message per line. child: the program's child's own steps before
    it runs (Death, Confine); by default its death signal, on Linux."""

    def __init__(self, argv, cwd, on_update, on_request, env=None, on_notice=None, child=None):
        if child is None and sys.platform.startswith("linux"):
            child = Death()
        self.proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, start_new_session=True,
                                     preexec_fn=child.child if child else None)
        self.on_update, self.on_request, self.on_notice = on_update, on_request, on_notice
        self.next_id, self.waiting, self.lock = 0, {}, threading.Lock()
        self.rest = queue.Queue(1000)       # the requests for which no thread could start (answer_rest)
        try:
            threading.Thread(target=self.read, daemon=True, name="acp-read").start()
            threading.Thread(target=self.answer_rest, daemon=True, name="acp-rest").start()
        except (RuntimeError, MemoryError):
            self.stop()                     # no program without its reader
            raise

    def write(self, message):
        with self.lock:
            self.proc.stdin.write((json.dumps(message) + "\n").encode())
            self.proc.stdin.flush()

    def read(self):
        try:
            for line in self.proc.stdout:
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(message, dict):
                    continue
                if "method" not in message and "id" in message:
                    waiter = self.waiting.pop(message["id"], None)
                    if waiter:
                        waiter.put(message)
                elif message.get("method") == "session/update":
                    try:            # a fault in one update's record never stops the reader, which answers each hook
                        self.on_update((message.get("params") or {}).get("update") or {})
                    except Exception:
                        pass
                elif "method" in message and "id" in message:
                    once = threading.Lock()
                    try:
                        threading.Thread(target=self.answer, args=(message, once), daemon=True,
                                         name="acp-answer").start()
                    except (RuntimeError, MemoryError):
                        self.rest.put_nowait((message, once))   # no more threads on this system; full: the program ends
                elif "method" in message and self.on_notice:
                    try:            # a notification of the program's own (the adapter reads it)
                        self.on_notice(message["method"], message.get("params") or {})
                    except Exception:
                        pass
        except Exception:
            # A reader that stopped answers no later request of the program, which then lets its hooks go on: the
            # program ends with it (Door's read of piece 1, SHOULD 1)
            self.kill()
        for waiter in list(self.waiting.values()):
            waiter.put({"ended": True})
        self.rest.put(None)

    def answer_rest(self):
        """Answers the requests for which no thread could start, one after the other, from a thread that runs since the
        program's start. It waits for no decision, which would hold every later one. The reader never writes itself:
        with both pipes full, it and the program would wait for each other."""
        for message, once in iter(self.rest.get, None):
            self.answer(message, once, wait=False)

    def kill(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def answer(self, message, once, wait=True):
        """The answer to one request of the program. once: the lock that its one answer takes, because a start can fail
        after the thread runs. wait=False: an answer that must not wait for a person's or the hub's decision."""
        if not once.acquire(blocking=False):
            return
        try:
            self.write({"jsonrpc": "2.0", "id": message["id"], "result": self.on_request(
                message["method"], message.get("params") or {}, **({} if wait else {"wait": False}))})
        except LookupError:
            try:
                self.write({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601,
                                                                             "message": "not supported"}})
            except (OSError, ValueError):
                pass                    # the program's pipe is gone (Door's read of round 2, NIT)
        except (OSError, ValueError):
            pass
        except Exception:
            # on_request answers each fault of its own checks (Runner.request); a request that still gets no answer
            # would let a hook go on: the program ends here
            self.kill()

    def call(self, method, params, timeout=None, stop=None):
        """The result of one request. Raises Failed with the agent's own error object, Ended when its process ended,
        and TimeoutError when the wait was given up."""
        if stop is not None and stop():
            raise TimeoutError(f"{method} was given up")
        with self.lock:
            self.next_id += 1
            ident = self.next_id
        waiter = queue.Queue()
        self.waiting[ident] = waiter
        self.write({"jsonrpc": "2.0", "id": ident, "method": method, "params": params})
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            try:
                message = waiter.get(timeout=0.1)
                break
            except queue.Empty:
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError(f"{method} got no answer")
                if stop is not None and stop():
                    raise TimeoutError(f"{method} was given up")
        if message.get("ended"):
            raise Ended(f"{method}: the agent ended")
        if "error" in message:
            raise Failed(method, message["error"])
        return message.get("result") or {}

    def notify(self, method, params):
        self.write({"jsonrpc": "2.0", "method": method, "params": params})

    def stop(self):
        try:
            os.killpg(self.proc.pid, signal.SIGTERM)
            self.proc.wait(timeout=5)
        except (ProcessLookupError, subprocess.TimeoutExpired, PermissionError):
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self.proc.wait(timeout=5)       # no process of this runner stays as a zombie
            except subprocess.TimeoutExpired:
                pass
        for pipe in (self.proc.stdin, self.proc.stdout):
            try:
                pipe.close()
            except OSError:
                pass


def option(options, category):
    """The option of one category in a session's configOptions, found by its category and never by its id: the ids
    are each program's own (`reasoning_effort` in one, `effort` in another)."""
    return next((o for o in options if isinstance(o, dict) and o.get("category") == category), None)


def values(one):
    return [x.get("value") for x in (one or {}).get("options") or [] if isinstance(x, dict)]


def options_of(answer):
    """The configOptions of an answer: of session/new, and of session/set_config_option, which gives the whole list
    again."""
    listed = answer.get("configOptions") if isinstance(answer, dict) else answer
    return listed if isinstance(listed, list) else []


class Runner:
    def __init__(self, argv, prompt, mcp_url, cwd, runtime, records, permission, lines, token=None, *, system=None,
                 model=None, effort=None, auth=None, stored=None, label=None, servers=(), usage=None, policy="ask",
                 adapter=None, env=None, session=None, unlisted=None, state=None, log=None, stopping=None, home=None,
                 resume=None, keep=None, form=None, chat_tools=(), confine=None, mask=None):
        """system: the session's stable text, which goes on the program's own road to its system message (the
        adapter's), else at the head of the first prompt. auth: the ACP sign-in method of this start, and stored: the
        method that the program names while it holds a sign-in of its own, where `auth` is the account's key.
        servers: the agent's own MCP servers, in the shapes of ACP. usage: the session's Usage, or None. policy:
        "full" allows each permission request here; "ask" asks the hub. env: the program's environment. session: the
        Fleet session's id, whose folder the adapter removes at the end. unlisted: the threading.Event that the reader
        of the typed lines sets at the helper's word acp_programs.NO_LISTING (stdin_lines). stopping: the
        threading.Event of the session's end, which also ends the reader of the window's inbox (inbox_lines).

        A standing session (the manager's window, an owner chat: the parity plan of 30 November 2026) also has: home,
        the id of this start's own folder of the program, new at each start (session names the conversation, its usage
        file and its records); resume, the program's own id of the conversation that it goes on with, with no first
        prompt; keep, the folder that holds that conversation between two starts (acp_programs KEEP_MOST); and form
        "chat", the owner chat's lock of the program (standing_meta), with the policy "chat", whose fleet tools are
        exactly chat_tools (the ones of fleet.CHAT_TOOLS that its route serves: fleet.chat_hook_tools). prompt None: no
        first prompt, and the first typed line is the first prompt. confine(reads, writes): the chat's limit of its
        program to its own folders, which gives the child's own steps or raises OSError (confined, the kernel's
        Landlock); a test's own stands in for it.

        The form "chat" and the policy "chat" go together, each never without the other (Door's read of round 2, MUST
        3): with the policy "full" a chat would allow each request, the file forms of use_tool too.

        mask: the session's own tokens (fleet.SessionMask, T-11478), masked in a permission request's tool name before
        it is cut (request); the request itself is masked whole by fleet.ask_permission."""
        if (form == "chat") != (policy == "chat"):
            raise ValueError("an owner chat's form and its policy go together")
        self.argv, self.prompt, self.mcp_url, self.cwd, self.runtime = argv, prompt, mcp_url, cwd, runtime
        self.headers = [{"name": "Authorization", "value": f"Bearer {token}"}] if token else []     # owner API 1.12
        self.records, self.permission, self.lines = records, permission, lines
        self.mask = (lambda value: mask.apply(value)[0]) if mask is not None else (lambda value: value)
        self.system, self.model, self.effort, self.auth, self.stored = system, model, effort, auth, stored
        self.label = label or runtime
        self.servers, self.usage, self.policy = list(servers), usage, policy
        self.adapter = adapter or acp_programs.Program()
        # the session's server names, the fleet's first, for the adapter's names of their tools (OpenCode.tool, D32)
        self.adapter.servers = ("fleet", *(s["name"] for s in self.servers
                                           if isinstance(s, dict) and isinstance(s.get("name"), str) and s["name"]))
        self.env, self.session = env, session
        self.home = home or session     # the id of this start's own folder of the program
        self.resume, self.keep, self.form = resume, keep, form
        self.adapter.chat_tools = frozenset(chat_tools)
        self.keep_lock = None           # the keep's lock for this runner's life (hold_keep)
        self.sid_ready = False          # a resume that the program took
        self.carrying = threading.Lock()    # one copy into the keep at a time
        self.reads = set()              # the tool calls of this turn that read the fleet's messages
        self.loading = False            # session/load sends the old turns again as updates: no record of them
        self.reported = None            # the (model, effort) of the newest model record
        self.stopping = stopping if stopping is not None else threading.Event()
        self.unlisted = unlisted if unlisted is not None else threading.Event()
        self.cancelled_at = None
        self.turn_cancel = None         # monotonic time of a cancel of the turn that runs (cancel_turn)
        self._in_turn = False           # True only while session/prompt is in flight (AUD-10)
        self._sig_stop = False          # lock-free flag set by SIGTERM/SIGHUP signal handler (AUD-10)
        self._sig_cancel_turn = False   # lock-free flag set by SIGINT signal handler (AUD-10)
        self.state = state or runner_io.State(None, "acp")
        self.log = log or runner_io.RingLog(None)
        self.client = self.sid = None
        self.current = None             # the session's model now
        self.limited = False            # this turn ended at the program's own word for a limit
        self.confine = confine or confined
        # the chat's tripwire (Door's read of round 2, MUST 1): the tool calls that its permission answer allowed, and
        # its searches of the tools, which ask none; any other call that runs ends the program
        self.allowed, self.searches, self.tripped = set(), set(), False
        self.finished = {}              # each tool call's last status that ended it: completed or failed
        # the calls that the chat's hook let go ({}), and those that a permission request asked for (Door's read of
        # part 3, MUST 1: a call that ran with no request can end as only `failed`)
        self.hook_passed, self.asked_ids = set(), set()
        self.landlock = None            # the ABI of the chat's limit, which its session record names
        self.resume_refused = False     # the program itself refused to go on with the kept conversation
        self.closing = False            # the end of the run: no copy into the keep after it (carry)

    def request(self, method, params, wait=True):
        """The answer to one request of the program. wait=False (Client.answer_rest): a permission that the requester
        decides is refused for this call, and everything else is answered as always, with no wait."""
        if method != "session/request_permission":
            # a hook of the program's own (its adapter's answer), else nothing: no file system or terminal is offered.
            # A check that fails with an error denies in a chat: a program lets a call go on at an error of its client
            # A chat's check that fails in any way denies, a LookupError of its own too (Door's read of round 2, SHOULD
            # 7): the adapter's denied() raises LookupError only for a method that takes no deny
            if self.policy == "chat" and not isinstance(params, dict):
                return self.adapter.denied(method)      # a question of no shape is denied (Door's NIT)
            try:
                answer = self.adapter.answer(method, params if isinstance(params, dict) else {}, self.policy)
            except Exception:
                if self.policy != "chat":
                    raise
                return self.adapter.denied(method)
            if self.policy == "chat" and answer == {} and params.get("hookEventName") == "pre_tool_use" and \
                    isinstance(params.get("toolUseId"), str):
                self.hook_passed.add(params["toolUseId"])
            return answer
        tool = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
        if isinstance(tool.get("toolCallId"), str):
            self.asked_ids.add(tool["toolCallId"])
        if self.policy in ("full", "chat"):
            # Fleet's worker form: no question, and no record of its own. An owner chat: only the fleet's own tools,
            # in their one plain form (the adapter's permits), which its form's lock already leaves alone
            try:
                allowed = self.adapter.permits(tool, self.policy)
            except Exception:
                allowed = self.policy == "full"
        else:
            raw = tool.get("rawInput") if isinstance(tool.get("rawInput"), dict) else {"title": tool.get("title")}
            name = self.mask(str(tool.get("title") or tool.get("kind") or "tool"))[:80]
            allowed = wait and self.permission(name, raw)
            if not wait:
                self.log.write("error", name=name, text="permission request failed: no thread could start")
        # Once, either way: a reject_always could take a tool from the session for the rest of its life, and from its
        # keep (Door's read of round 2, SHOULD 2). With no such option the request is cancelled.
        wanted = "allow_once" if allowed else "reject_once"
        chosen = next((o for o in params.get("options") or [] if isinstance(o, dict) and o.get("kind") == wanted and
                       "optionId" in o), None)
        if chosen and allowed and self.policy == "chat" and isinstance(tool.get("toolCallId"), str):
            self.allowed.add(tool["toolCallId"])
        return {"outcome": {"outcome": "selected", "optionId": chosen["optionId"]}} if chosen else \
            {"outcome": {"outcome": "cancelled"}}

    def _flush_signals(self):
        """Process deferred lock-free signal flags on a normal thread (never inside a signal handler)."""
        if self._sig_stop:
            self._sig_stop = False
            self.cancel()
        if self._sig_cancel_turn:
            self._sig_cancel_turn = False
            self.cancel_turn()

    def _wait_settle(self, seconds):
        deadline = time.monotonic() + seconds
        while not self.stopping.is_set():
            self._flush_signals()
            if self.stopping.is_set():
                return
            left = deadline - time.monotonic()
            if left <= 0:
                return
            self.stopping.wait(min(0.1, left))

    def cancel(self, signum=None, *_):
        """A closed window (SIGTERM, SIGHUP): cancel the turn; run() then ends the agent and exits. Ctrl-C and the
        helper's cancel (the owner's Stop of a chat) end the turn only, and the session stays for the next message, a
        standing session's too (cancel_turn; the chat and files read of piece 1: until then a Stop ended the whole
        chat). When called as a signal handler (signum is not None), only sets a lock-free flag so main-thread
        self.client.lock cannot self-deadlock (AUD-10)."""
        if signum is not None:
            self._sig_stop = True
            return
        if not self.stopping.is_set():
            self.stopping.set()
            self.cancelled_at = time.monotonic()
            self.end_turn()

    def cancel_turn(self, signum=None, *_):
        """A cancel of the helper's (chat_stop, a Pause) or Ctrl-C: the turn that runs ends with session/cancel, and the
        session stays for the next line. Lock-free when invoked as a signal handler (signum is not None)."""
        if signum is not None:
            self._sig_cancel_turn = True
            return
        if self.stopping.is_set():
            return
        if not self._in_turn:
            self.log.write("cancel", text="no turn was running")
            return
        if self.turn_cancel is None:
            self.turn_cancel = time.monotonic()
        self.log.write("cancel", text="session/cancel requested")
        self.end_turn()

    def end_turn(self):
        if self.client and self.sid:
            try:
                self.client.notify("session/cancel", {"sessionId": self.sid})
            except (OSError, ValueError):
                pass

    def given_up(self):
        self._flush_signals()
        if self.turn_cancel is not None and time.monotonic() - self.turn_cancel > 10:
            self.stopping.set()             # the program did not end its turn: the session ends with the runner
            self.cancelled_at = self.cancelled_at or self.turn_cancel
            return True
        return self.stopping.is_set() and time.monotonic() - self.cancelled_at > 10

    def update(self, update):
        """One session/update: what the runner keeps of it, then its thread record."""
        kind = update.get("sessionUpdate")
        if kind == "usage_update" and self.usage:
            self.usage.took(update)             # the newest context: used and size
        elif kind == "config_option_update":
            chosen = option(options_of(update), "model")
            if chosen and isinstance(chosen.get("currentValue"), str):
                self.current = chosen["currentValue"]
            effort = (option(options_of(update), "thought_level") or {}).get("currentValue")
            # an update with no effort's option keeps the effort of the newest record while the model is the same
            # (the chat and files read of piece 1); a model with no efforts has none
            before = self.reported or (None, None)
            self.model_record(self.current, effort if isinstance(effort, str) else
                              before[1] if self.current == before[0] else None)
        if self.loading:
            return                              # an old turn that session/load sends again
        if self.form == "chat" and kind in ("tool_call", "tool_call_update") and self.ran_unallowed(update):
            return
        if self.keep and kind == "tool_call" and self.adapter.reads_messages(update):
            self.reads.add(update.get("toolCallId"))
        hit = None if self.limited else self.adapter.update(update, time.time())
        if hit:
            # The program's own word for a limit, while it still waits to try again: the record goes now, and the
            # turn ends here, because the program's own wait could hold it for hours.
            record, end = hit
            self.limited = True
            self.records.add(record)
            if end:
                self.end_turn()
            return
        self.records.update(update)
        if (self.keep or self.form == "chat") and kind == "tool_call_update" and update.get("status") in ("completed", "failed"):
            # A standing session's records reach its journal at each tool's end, not only at the turn's: a read of the
            # fleet's messages that a crash, an OOM or a restart ends is in the journal then, and its conversation in
            # the keep (when the runtime continues on disk), so that what the hub marked read is not lost
            self.records.send()
            if self.keep and update.get("toolCallId") in self.reads:
                self.reads.discard(update.get("toolCallId"))
                threading.Thread(target=self.carry, daemon=True, name="acp-keep").start()

    def ran_unallowed(self, update):
        """The chat's tripwire, its third line after the Landlock limit and the permission answer (Door's reads of round
        2, MUST 1, and of round 3, SHOULDs 1, 2 and 6). A call may run (in_progress, completed) only when the permission
        answer allowed it by its id, or when it is a search of the tools, which reads no file (probe RO of 30 November
        2026). Any other run trips: a call that the hook denied or that the answer refused and that runs all the same, a
        status of no known kind, an id that is no string, and a second run of an id that ended. A call that fails
        (failed) never ran, a denied one included. A trip ends the program's whole group FIRST, then writes its error
        record, and its conversation is not kept. What can leave before the kill: the output of the one call that ran;
        Landlock alone keeps a file of the machine out of it. True for an update that tripped or comes after a trip."""
        call, status = update.get("toolCallId"), update.get("status")
        if self.tripped:
            return True
        if not isinstance(call, str):
            return self.trip(call)
        if update.get("sessionUpdate") == "tool_call" and update.get("title") == "search_tool":
            self.searches.add(call)
        if status is None or status == "pending":
            return False
        if status not in STATUSES:
            return self.trip(call)
        ended = self.finished.get(call)
        if status == "failed":
            # A call fails with no run when the hook denied it, the answer refused it, or the program could not read
            # its file. One that the hook let go and that no permission request asked for RAN: at 1.0.77 a use_tool run
            # has no in_progress, and a call that the route refused ends as only `failed` (Door's read of part 3, MUST
            # 1). The limits that stay: such a call's arguments reached the route once, before the trip; and a call
            # that the answer REFUSED, that the program runs all the same and that the route then refuses ends as only
            # `failed` too, with no trip (Door's read of round 4, SHOULD 3): its arguments reach the route, which
            # refuses the tool, and nothing comes back to the model but the refusal
            if call in self.hook_passed and call not in self.asked_ids and call not in self.searches:
                return self.trip(call)
            self.finished[call] = "failed"
            return False
        if status == "in_progress" and ended or status == "completed" and ended == "failed":
            return self.trip(call)              # a second run of a call that ended
        if status == "completed" and ended == "completed":
            return False                        # the same end again, with more of its output
        if call not in self.allowed and call not in self.searches:
            return self.trip(call)
        if status == "completed":
            self.finished[call] = "completed"
            self.allowed.discard(call)
            self.searches.discard(call)
        return False

    def trip(self, call):
        if not self.tripped:
            self.tripped = True
            self.cancelled_at = time.monotonic()
            self.stopping.set()                 # no later turn: the runner ends with 1
            if self.client:
                self.client.kill()              # first: a fault of the record below never leaves it running
            try:
                self.records.add({"type": "error", "code": "error", "retryable": False,
                                  "message": f"the chat's program ran a tool call that the chat did not allow "
                                             f"({str(call)[:80]}), so it was stopped and its conversation is not kept"})
                self.records.send()
                print("Fleet: the program ran a tool call that this chat did not allow, so it was stopped", flush=True)
            except Exception:
                pass
        return True

    def model_record(self, model, effort):
        """A model record when the session's model or effort is not the one of the newest record: at its start, and at
        each change that the program tells of (until 30 November 2026 only the start's went: the chat and files audit,
        item 5)."""
        if self.reported is None or (model, effort) == self.reported or not (model or effort):
            return
        self.reported = (model, effort)
        self.records.add({"type": "model", "requested_model": self.model, "requested_effort": self.effort,
                          "model": model, "effort": effort})

    def start(self, gone):
        """From initialize to a session with its model and effort. Raises Refused, Failed, Ended or TimeoutError."""
        init = self.client.call("initialize", {"protocolVersion": 1, "clientCapabilities": {
            "fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}}, stop=gone)
        capabilities = init.get("agentCapabilities") or {}
        if not (capabilities.get("mcpCapabilities") or {}).get("http"):
            raise Refused("the agent cannot reach the fleet tools over HTTP (mcpCapabilities.http)")
        self.adapter.model_options(init, None)      # the adapter keeps what it needs of the model list
        methods = [m.get("id") for m in init.get("authMethods") or [] if isinstance(m, dict)]
        if self.auth:
            if self.stored and self.stored != self.auth and self.stored in methods:
                # The last check: a stored sign-in would win over the key for some of the program's calls
                raise Refused(f"{self.label} holds a sign-in of its own on this server, which would win over the "
                              f"account's key.")
            if self.auth not in methods:
                raise Refused("the program offers no sign-in of the kind that this account needs")
            self.client.call("authenticate", {"methodId": self.auth}, stop=gone)
        params = {"cwd": self.cwd, "mcpServers": [
            {"type": "http", "name": "fleet", "url": self.mcp_url, "headers": self.headers}, *self.servers]}
        # a standing form's own fields, at its start and again at each resume: a lock that a resume dropped would
        # give a continued owner chat its program's tools again
        meta = self.adapter.standing_meta(self.form) if self.form else {}
        folder = self.adapter.folder(self.home) if self.home else None
        if self.form and not self.adapter.is_locked(meta, folder, self.form):
            # a form with a lock that would take nothing away starts no session (Door's read of piece 1, SHOULD 6)
            raise Refused(f"{self.label} has no lock of the form {self.form}, so this session does not start")
        if self.resume:
            # Its conversation goes on: session/resume where the program names it, else session/load, which sends the
            # old turns again (no record of them). The system text stays the one that it began with. A new MCP list
            # with this start's own credential.
            head, kinds = None, capabilities.get("sessionCapabilities") or {}
            method = "session/resume" if "resume" in kinds else "session/load" if capabilities.get("loadSession") \
                else None
            if method is None:
                self.resume_refused = True
                raise Refused("the program cannot go on with a conversation in a new process")
            params["sessionId"] = self.resume
            if meta:
                params["_meta"] = meta
            self.loading = method == "session/load"
            try:
                new = self.client.call(method, params, stop=gone)
            except Failed as e:
                # the program's own answer that it cannot go on with this conversation; a fault of the provider (no
                # answer, a refused key, a limit, no credit) says nothing of the conversation, and its keep stays (the
                # chat and files read of round 3, part 2, NIT)
                if self.adapter.failure(e.error).get("code") not in PROVIDER_FAULTS:
                    self.resume_refused = True
                raise
            finally:
                self.loading = False
            self.sid = self.resume
            self.sid_ready = True
        else:
            head = self.adapter.new_session(params, self.system, capabilities)
            if meta:
                params.setdefault("_meta", {}).update(meta)
            new = self.client.call("session/new", params, stop=gone)
            self.sid = new["sessionId"]
        options = options_of(new)
        self.current = (option(options, "model") or {}).get("currentValue")
        effort = None
        if self.model:
            options = self.choose(options, "model", self.model, "model", gone)
            self.current = self.model
        if self.effort and option(options, "thought_level"):
            # the effort's option is read from the list that the model's call answered: a program can offer it only
            # while the current model has efforts. With no such option none is set, and the session goes on: the
            # owner's default effort must not stop a model that has none.
            self.choose(options, "thought_level", self.effort, "effort", gone)
            effort = self.effort
        return head, effort

    def choose(self, options, category, value, word, gone):
        chosen = option(options, category)
        if not chosen or not isinstance(chosen.get("id"), str):
            raise Refused(f"the program has no option for a {word}, so this session cannot run the {word} {value}")
        if value not in values(chosen):
            raise Refused(f"the program does not offer the {word} {value}")
        answer = self.client.call("session/set_config_option", {"sessionId": self.sid, "configId": chosen["id"],
                                                                "value": value}, stop=gone)
        return options_of(answer) or options

    def turn(self, text):
        """One prompt: its stop reason for the result record. A failed prompt is a record with its cause, and the
        turn's stop reason is then `error`."""
        self._flush_signals()
        if self.stopping.is_set():
            return "cancelled"
        self.limited = False
        self.turn_cancel = None
        self._in_turn = True
        try:
            result = self.client.call("session/prompt", {"sessionId": self.sid, "prompt": [
                {"type": "text", "text": text}]}, stop=self.given_up)
        except TimeoutError:
            return "cancelled"
        except Failed as e:
            if not self.limited:
                self.records.add(self.adapter.failure(e.error))
            return "error"
        finally:
            self._in_turn = False
        spent = self.adapter.usage(result, self.current) if self.usage else None
        if spent:
            self.usage.add(spent, self.current)
        return "error" if self.limited else STOPS.get(result.get("stopReason"), "error")

    def run(self):
        self._flush_signals()
        folder = self.adapter.folder(self.home) if self.home else None
        if folder and not os.path.isdir(folder):
            # The helper makes the session's own folder new, with its files, before the window starts. Without it
            # the program would read what it stored in its own home, so it does not start.
            words = "the session's own folder is not there, so the program does not start"
            self.records.add({"type": "error", "code": "error", "message": words, "retryable": False})
            self.records.send()
            print(f"Fleet: {words}", flush=True)
            return 1
        if self.keep and not self.hold_keep():
            return 1                    # stopped while an earlier runner of the conversation still held its keep
        self._flush_signals()
        if self.stopping.is_set():
            self.state.set(state="ended")
            self.close_keep()
            if self.home:
                self.adapter.remove(self.home)
            return 0
        if self.resume:
            # only the conversation of its keep, held to its manifest, into the new folder (acp_programs.KEEP_MOST)
            try:
                if not (self.keep and folder):
                    raise ValueError("this start names no keep")
                self.adapter.carry_in(self.keep, folder, self.resume, self.form)
            except (OSError, ValueError) as e:
                words = f"the kept conversation was not taken in: {e}"
                self.records.add({"type": "error", "code": "error", "message": words[:500], "retryable": False})
                self.records.send()
                self.leave_keep()
                self.close_keep()
                print(f"Fleet: {words}", flush=True)
                return 1
        child, env = None, self.env
        if self.form == "chat":
            try:
                child, env = self.chat_start(folder)
            except (OSError, ValueError) as e:
                words = f"the chat's program cannot be held to its own folders here, so it does not start: {e}"
                self.records.add({"type": "error", "code": "error", "message": words[:500], "retryable": False})
                self.records.send()
                self.close_keep()
                print(f"Fleet: {words}", flush=True)
                return 1
        self._flush_signals()
        if self.stopping.is_set():
            if hasattr(child, "close"):
                child.close()
            self.state.set(state="ended")
            self.close_keep()
            if self.home:
                self.adapter.remove(self.home)
            return 0
        try:
            self.client = Client(self.argv, self.cwd, self.update, self.request, env=env,
                                 on_notice=self.adapter.notified, child=child)
        finally:
            if hasattr(child, "close"):
                child.close()           # the child has the ruleset: the runner needs it no more
        # plan C7: no clock on the start. The screen says that it waits, so the helper's screen watch sees a start
        # that hangs; a stop or the agent's own exit ends the wait.
        print("Fleet: waiting for the agent to start", flush=True)
        # the helper's word that no listing came ends a start that still waits for the program, too
        def gone():
            self._flush_signals()
            return self.stopping.is_set() or self.unlisted.is_set() or self.client.proc.poll() is not None
        try:
            try:
                head, effort = self.start(gone)
                # The hub files a session's tokens under the task whose `session` record names the session as the
                # usage report names it (hub.session_kind, goal_tokens): the Fleet session here, which the usage file
                # names (Usage), as a Claude Code session's record and transcript do. The program's own id of the
                # session named neither, so each task session's tokens counted as a standing session's (decision D13).
                # a standing session's record names the program's own id too, by which a later start goes on with it
                self.records.add(dict({"type": "session", "runtime": self.runtime,
                                       "session_id": str(self.session or self.sid)[:80]},
                                      **({"program_session": str(self.sid)[:80]} if self.keep else {}),
                                      **({"landlock": self.landlock} if self.landlock else {})))
                self.reported = (self.current, effort)
                if self.model or effort or self.current:
                    self.records.add({"type": "model", "requested_model": self.model, "requested_effort": self.effort,
                                      "model": self.current, "effort": effort})
                if not self.adapter.tools_ready(self.sid):
                    print("Fleet: waiting for the agent's tools", flush=True)
                    while not self.adapter.tools_ready(self.sid):       # an event of the program, never a time
                        if gone():
                            raise Ended("the agent ended before its tools were there")
                        time.sleep(0.1)
                text, shown = (None, None) if self.prompt is None else \
                    (self.prompt if not head else head + "\n\n" + self.prompt, self.prompt)
                if self.adapter.first_prompt_waits and self.prompt is not None:
                    # The program gives no sign when its tools are there. The helper's first signal comes when the hub
                    # saw the session list the fleet's tools: that line is the event, and the task's prompt goes then.
                    self.records.send()
                    print("Fleet: waiting for the helper's signal that the agent's tools are there", flush=True)
                    if self.next_line(until=self.unlisted) is None:
                        if self.client.proc.poll() is not None and not self.stopping.is_set():
                            raise Ended("the agent ended before its tools were there")
                        text = None
                    elif self.adapter.settle:
                        self._wait_settle(self.adapter.settle)     # the program's own last step has no sign
                if self.unlisted.is_set():
                    raise Unlisted(acp_programs.NO_LISTING_CAUSE)
            except (Refused, Failed, Ended, TimeoutError, Unlisted, KeyError, OSError, ValueError) as e:
                if self.resume_refused:
                    # Only the program's own refusal of the conversation puts its keep aside, and the next start is a
                    # new one. A failed initialize or sign-in, a slow tool list or a closed window keeps it, and the
                    # next start goes on with it (the chat and files read of round 2, SHOULD)
                    self.leave_keep()
                if self.unlisted.is_set() and not isinstance(e, (Refused, Failed)):
                    # The helper counted its polls and the hub saw no listing: no prompt goes, and the start ends as a
                    # failed turn ends, with its cause and the result `error`, so the hub pauses the task once. A
                    # refusal or the program's own error came first and keeps its own words.
                    self.records.add(acp_programs.record(acp_programs.ERROR, acp_programs.NO_LISTING_CAUSE))
                    self.records.add({"type": "result", "stop_reason": "error"})
                    print(f"Fleet: {acp_programs.NO_LISTING_CAUSE}", flush=True)
                    return 1
                words, code = str(e), "error"
                if isinstance(e, Failed):       # a refused value of a start: the program's own words
                    words = f"{e}: {acp_programs.words_of(e.error)}" if e.error.get("data") else words
                    # a fault of the provider keeps its own code, which the helper reads: such an end does not count
                    # towards a chat's new conversation (fleet.acp_provider_end; the chat and files read of part 3)
                    found = self.adapter.failure(e.error).get("code")
                    code = found if found in PROVIDER_FAULTS else code
                self.records.add({"type": "error", "code": code, "message": words[:500], "retryable": False})
                print(f"Fleet: {words}", flush=True)
                return 1
            self.state.set(session=str(self.session or self.sid)[:80])
            self._flush_signals()
            if self.prompt is None and not self.stopping.is_set():
                # a standing session with no first prompt: the helper's first line is its first prompt
                self.records.send()
                if self.lines.empty():      # it waits for its first line, as a continued Codex thread does
                    self.state.set(state="idle")
                print("Fleet: waiting for the first message.", flush=True)
                shown = self.next_line()
                if shown is not None and self.adapter.first_prompt_waits and self.adapter.settle:
                    # the helper typed it at the listing (fleet.Helper.first_line_due), and the program's own last step
                    # has no sign, after a resume too
                    self._wait_settle(self.adapter.settle)
                text = shown if shown is None or not head else head + "\n\n" + shown
            while text is not None:
                self._flush_signals()
                if self.stopping.is_set():
                    break
                self.records.add({"type": "user_message", "text": shown[:4000]})
                self.records.send()
                self._flush_signals()
                if self.stopping.is_set():
                    break
                if self.client.proc.poll() is not None:
                    self.log.write("error", text="the agent ended before its next prompt went")
                    break                   # as in next_line: a turn could only fail now
                self.state.set(state="running")
                self.log.write("prompt", text=shown, bytes=len(text.encode("utf-8")))
                print("Fleet: the agent is working. Ctrl-C stops the turn.", flush=True)
                try:
                    stop = self.turn(text)
                except (Ended, OSError, ValueError) as e:       # the agent's process is gone: nothing takes a prompt
                    if not self.tripped:                        # a trip wrote its own record of why
                        self.records.add({"type": "error", "code": "error", "message": str(e)[:500],
                                          "retryable": False})
                    self.records.add({"type": "result", "stop_reason": "error"})
                    self.log.write("error", text=str(e))
                    print(f"Fleet: {e}", flush=True)
                    return 1
                if self.tripped:
                    stop = "error"              # the program was stopped in the middle of this turn
                self.records.add({"type": "result", "stop_reason": stop})
                self.records.send()
                self.carry()
                self.log.write("result", stop=stop)
                self.state.count("turns")
                if self.turn_cancel is not None:
                    self.turn_cancel = None
                    self.state.count("cancels")
                if self.lines.empty():          # a line that waits runs its turn next: no idle state between
                    self.state.set(state="idle")
                print(f"Fleet: turn ended ({stop}). Waiting for the next message.", flush=True)
                text = shown = self.next_line()
            return 1 if self.tripped else 0
        finally:
            self.client.stop()
            self.records.send()
            self.state.set(state="ended")
            self.log.write("ended")
            self.carry()
            with self.carrying:
                # a copy of the background (after a read of the fleet's messages) that still waits does not run
                # after this, when the keep may go aside and the home goes (the chat and files read of round 2, NIT 1;
                # Door's read of round 3, SHOULD 3)
                self.closing = True
            if self.tripped:
                self.leave_keep()               # a conversation with a call that the chat did not allow goes aside
            if self.home:
                self.adapter.remove(self.home)          # the session's own folder goes with its window
            self.close_keep()                           # the next start of the conversation may go on now

    def carry(self):
        """A standing session's conversation, out of its folder into its keep, after each turn, after each read of the
        fleet's messages and at its end, so that a later start goes on with it (acp_programs.KEEP_MOST). A copy that
        fails keeps the keep before it. Only while this runner holds the keep's lock (hold_keep)."""
        if not (self.keep and self.sid and self.home and self.keep_lock) or self.tripped:
            return
        with self.carrying:
            if self.closing or self.keep_lock is None:
                return
            try:
                self.adapter.carry_out(self.adapter.folder(self.home), self.keep, self.sid, self.form)
            except (OSError, ValueError) as e:
                print(f"Fleet: the conversation was not kept: {e}", flush=True)

    def chat_start(self, folder):
        """(child, env) of an owner chat's program: its folder (cwd) emptied now, after the keep's lock, when no
        earlier runner of the chat still runs in it (the chat and files read of round 2, NIT 2); its TMPDIR inside its
        session's folder (Grok Build 1.0.77 makes its own folders in it); a CA variable only where it names the system's
        own CA files (Door's read of round 3, MUST 1: no rule ever comes of a variable); and the kernel's limit of what
        it runs, reads, writes and reaches (confine): the program's own file, its two folders, and the TCP ports of the
        provider (443), of DNS (53), of the fleet's route and of each address that its command or a proxy names.
        Raises OSError or ValueError."""
        if not (folder and self.cwd and os.path.isabs(self.argv[0]) and os.path.isabs(self.cwd)):
            raise ValueError("the chat names no folder of its own or no program by its path")
        if self.env is None:
            raise ValueError("the chat names no environment of its own")
        st = os.lstat(self.cwd) if os.path.lexists(self.cwd) else None
        if st and (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid()):
            raise ValueError("the chat's folder is no folder of this user")
        if st:
            for entry in os.scandir(self.cwd):
                if entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.path)
                else:
                    os.remove(entry.path)
        os.makedirs(self.cwd, mode=0o700, exist_ok=True)
        tmp = os.path.join(folder, "tmp")
        os.makedirs(tmp, mode=0o700, exist_ok=True)
        env = dict(self.env, TMPDIR=tmp)
        for name, kind in (("SSL_CERT_FILE", stat.S_ISREG), ("SSL_CERT_DIR", stat.S_ISDIR)):
            if name in env and not system_ca(env[name], kind):
                env.pop(name)
                print(f"Fleet: {name} names no CA file of the system, so the chat's program does not get it",
                      flush=True)
        # a proxy on this machine's loopback would open that port of 127.0.0.1 too (Door's read of part 3, NIT): its
        # port is left out, with a line on the screen (the chat and files read of round 4, NIT)
        ports = {443, 53, url_port(self.mcp_url)} | {url_port(word) for word in self.argv[1:] if "://" in word}
        for name in PROXIES:
            if env.get(name) and loopback(env[name]):
                print(f"Fleet: {name} names this machine or no address, so the chat's program cannot reach its port",
                      flush=True)
            elif env.get(name):
                ports.add(url_port(env[name]))
        child = self.confine(program=os.path.realpath(self.argv[0]), writes=[folder, self.cwd],
                             ports=sorted(p for p in ports if p))
        self.landlock = getattr(child, "abi", None)
        return child, env

    def hold_keep(self):
        """The keep's lock, for this runner's whole life: a new start of the same conversation (the helper closes a
        window and starts the next one in one pass) waits here until the runner before it made its last copy, and
        never takes a keep in the middle of a copy (the chat and files read of piece 1). An event, never a time: the
        lock comes when that runner ends, and a stop ends the wait. False when stopped first."""
        try:
            os.makedirs(os.path.dirname(self.keep), mode=0o700, exist_ok=True)
            fd = os.open(f"{self.keep}.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except OSError as e:
            print(f"Fleet: the keep's lock cannot be made: {e}", flush=True)
            return False
        printed = False
        while not self.stopping.is_set():
            self._flush_signals()
            if self.stopping.is_set():
                break
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.keep_lock = fd
                return True
            except BlockingIOError:
                if not printed:
                    print("Fleet: waiting for the session before this one to keep its conversation", flush=True)
                    printed = True
                self.stopping.wait(0.2)
        os.close(fd)
        return False

    def close_keep(self):
        if self.keep_lock is not None:
            os.close(self.keep_lock)
            self.keep_lock = None

    def leave_keep(self):
        """A keep that its start could not go on with goes aside, so that the helper's next start is a new
        conversation with the hub's recap, and not the same refused resume at each poll (the chat and files read)."""
        if self.keep and self.keep_lock and os.path.isdir(self.keep):
            try:
                os.rename(self.keep, f"{self.keep}.left-{int(time.time())}")
            except OSError:
                pass

    def next_line(self, until=None):
        """The next prompt: the next typed line, and every line already queued behind it, as one prompt (plan C5).
        Lines that waited while a turn ran each asked for a read, so one turn reads them all. until: a
        threading.Event that ends the wait with None, as a stop does. None too once the program ended: between two
        turns nothing else says so. A line that comes then runs no turn, which could only fail: what it asks to read
        stays unread in the hub, and the next session reads it."""
        while not self.stopping.is_set() and not (until is not None and until.is_set()):
            self._flush_signals()
            if self.stopping.is_set():
                return None
            try:
                line = self.lines.get(timeout=0.1)
            except queue.Empty:
                line = ""
            if self.client.proc.poll() is not None:
                self._flush_signals()       # a window that closes ends its program too, and that is no fault
                if not self.stopping.is_set():
                    self.log.write("error", text="the agent ended while its session waited for a line")
                return None
            if line is None:
                return None
            if not line.strip():
                continue
            merged = [line.strip()]
            while True:
                try:
                    more = self.lines.get_nowait()
                except queue.Empty:
                    break
                if more is None:
                    self.lines.put(None)        # the end comes after this prompt
                    break
                if more.strip() and more.strip() not in merged:
                    merged.append(more.strip())
            return "\n".join(merged)
        return None


# A standing session keeps the start of each tool's output in its journal: the first line of an answer of read_messages
# names each message that it gave (fleet.read_ids), up to 256 of them (fleet.HANDOVER_MAX), which 800 characters cut.
JOURNAL_OUTPUT = 8000


def journal_post(path):
    """The `post` of a standing session's Records: each record one line of its journal, mode 600 and no link, with
    its time also as `timestamp`, as the helper's readers of a conversation file take a row's time. It answers as the
    hub does."""
    def post(batch):
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            for record in batch:
                f.write(json.dumps(dict(record, timestamp=record.get("ts"))) + "\n")
        return 200, {}
    return post


def program_env(environ, prefixes, own, keep=()):
    """The environment that the program starts with: this process's own, without the session's credential and without
    each variable whose name starts with one of the program's own prefixes (lifecycle.RUNTIMES `own_env`), but the
    names of `keep`; then `own`, the variables that the fleet's start sets. So a setting of the program that stands
    in the window's or the service's environment does not reach it."""
    prefixes = tuple(prefixes or ())
    env = {name: value for name, value in environ.items()
           if name in keep or not (prefixes and name.startswith(prefixes))}
    env.pop("FLEET_SESSION_TOKEN", None)
    env.update(own)
    return env


# The system's own CA folders: SYSTEM_READS holds each, so a CA variable that names a file or a folder in them needs
# no rule of its own
CA_FOLDERS = ("/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/usr/share/ca-certificates",
              "/usr/local/share/ca-certificates", "/usr/lib/ssl")
PROXIES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")


def system_ca(value, kind):
    """True when a CA variable's path is, by its real path, a file or a folder (kind) in the system's CA folders."""
    if not isinstance(value, str) or not os.path.isabs(value):
        return False
    real = os.path.realpath(value)
    try:
        if not kind(os.stat(real).st_mode):
            return False
    except OSError:
        return False
    return any(real == folder or real.startswith(folder + "/") for folder in CA_FOLDERS)


def loopback(url):
    """True for an address whose host may be this machine (Door's reads of part 3 and round 4, NITs): a host that
    resolves to a loopback or an unspecified address (0.0.0.0, 127.1, a name of 127.0.0.1, and each of them in IPv6's
    form, ::ffff:127.0.0.1, which Python's is_loopback does not know: the chat and files read of round 5, NIT 3), and
    one that does not resolve at all, whose port then opens nothing."""
    import ipaddress
    import urllib.parse

    def local(text):
        one = ipaddress.ip_address(text.split("%")[0])
        one = getattr(one, "ipv4_mapped", None) or one
        return one.is_loopback or one.is_unspecified
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
        found = {info[4][0] for info in socket.getaddrinfo(host, None)} if host else set()
        return not found or any(local(a) for a in found)
    except (ValueError, OSError, UnicodeError):
        return True


def url_port(url):
    """The TCP port of an address (its own, else its scheme's), or None."""
    import urllib.parse
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.port or {"https": 443, "http": 80, "socks5": 1080, "socks5h": 1080}.get(parts.scheme)
    except (ValueError, TypeError):
        return None


# The variables of the window that an owner chat's program gets, beside the start's own and the key's (Door's read of
# round 2, SHOULD 5): no read key of an agent whose Shell box is on (GH_TOKEN and the others of its env file), no
# XDG_CONFIG_HOME or XDG_DATA_HOME that would name another folder of settings
CHAT_ENV = ("PATH", "LANG", "LANGUAGE", "TZ",
            # the way to the provider behind a proxy, as a task keeps it (the chat and files read of round 2, NIT 3)
            "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "no_proxy", "all_proxy",
            "SSL_CERT_FILE", "SSL_CERT_DIR")


def started_env(runtime, adapter, session, auth, environ=None, form=None, home=None):
    """program_env for one start of a runtime of the table: what the fleet's own start sets is the table's acp_quiet
    and memory_off, and the adapter's variables of the session's folder. The key's variable stays only for a start
    whose sign-in is the key's: one that names the key's method, or a program with no sign-in method at all. form and
    home: a standing form's own variables (the adapter's standing_env), and the program's HOME, an empty folder of the
    chat's own in place of the user's (Door's read of piece 1, SHOULD 4: the user's ~/.claude/agents and
    ~/.agents/skills are two sources that no variable closes). An owner chat gets of the window's own variables only
    CHAT_ENV and LC_*."""
    import lifecycle
    fact = lambda name: lifecycle.runtime_fact(runtime, name)
    environ = os.environ if environ is None else environ
    own = dict(fact("acp_quiet") or {}, **((fact("memory_off") or {}).get("env") or {}))
    own.update(adapter.session_env(session) if session else {})
    own.update(adapter.standing_env(form) if form else {})
    own.update({"HOME": home} if home else {})
    methods = fact("acp_auth")
    by_key = methods is None or (auth is not None and auth == methods.get("key"))
    if form == "chat":
        environ = {name: value for name, value in environ.items() if name in CHAT_ENV or name.startswith("LC_") or
                   (by_key and name == fact("key_env"))}
    return program_env(environ, fact("own_env"), own, keep=(fact("key_env"),) if by_key and fact("key_env") else ())


def read_models(argv, cwd, env, adapter, how, auth=None, timeout=60):
    """(options, error): the model options of an ACP program, read with no prompt, from where the table's acp_models
    says: "initialize", the answer of that call, or "session", the options of a new session, which is closed again
    where the program offers that. Each option is (model, efforts, default effort, is the current model)."""
    def nothing(method, params, wait=True):
        raise LookupError(method)       # a reading offers the program nothing and answers no question
    try:
        client = Client(argv, cwd, lambda update: None, nothing, env=env, on_notice=adapter.notified)
    except OSError as e:
        return None, f"the program did not start: {type(e).__name__}"
    try:
        init = client.call("initialize", {"protocolVersion": 1, "clientCapabilities": {
            "fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}}, timeout=timeout)
        if how == "initialize":
            return adapter.model_options(init, None), None
        methods = [m.get("id") for m in init.get("authMethods") or [] if isinstance(m, dict)]
        if auth and auth in methods:
            client.call("authenticate", {"methodId": auth}, timeout=timeout)
        new = client.call("session/new", {"cwd": cwd, "mcpServers": []}, timeout=timeout)
        listed = adapter.model_options(None, new)
        if "close" in ((init.get("agentCapabilities") or {}).get("sessionCapabilities") or {}):
            try:
                client.call("session/close", {"sessionId": new.get("sessionId")}, timeout=10)
            except (Failed, Ended, TimeoutError):
                pass
        return listed, None
    except Failed as e:
        return None, f"the program refused the reading: {str(acp_programs.words_of(e.error))[:200]}"
    except (Ended, TimeoutError, OSError, ValueError, KeyError, AttributeError, TypeError) as e:
        return None, f"the program gave no model list: {type(e).__name__}"
    finally:
        client.stop()


def stdin_lines(unlisted=None, stream=None):
    """A queue of the lines typed into the window, None at their end. The helper's word acp_programs.NO_LISTING is no
    line of it: it sets `unlisted`, a threading.Event, at once, also while the runner's start still waits for the
    program. stream: sys.stdin, or a test's own."""
    lines = queue.Queue()

    def read():
        for line in stream or sys.stdin:
            if line.strip() == acp_programs.NO_LISTING:
                if unlisted is not None:
                    unlisted.set()
                continue                # never a prompt
            lines.put(line)
        lines.put(None)
    threading.Thread(target=read, daemon=True, name="typed-lines").start()
    return lines


def inbox_lines(folder, unlisted=None, cancel=None, every=0.1, stop=None, state=None):
    """stdin_lines for a runner of the helper: a queue of the lines of the window's inbox (runner_io), in their order.
    The helper's word that no listing came (kind "no_listing", or acp_programs.NO_LISTING as a line) sets `unlisted`
    at once and is never a line; a cancel calls `cancel`. stop: a threading.Event that ends the reading. state: the
    runner's State, which says "running" for a line that waits for its turn before the line's file leaves the inbox,
    so that the helper never reads the session as idle with a line on its way."""
    lines, inbox = queue.Queue(), runner_io.Inbox(folder)

    def one(message):
        if message["kind"] == "no_listing" or message["text"].strip() == acp_programs.NO_LISTING:
            if unlisted is not None:
                unlisted.set()
        elif message["kind"] == "cancel":
            if cancel is not None:
                cancel()
        elif message["text"].strip():
            if state is not None and state.data.get("state") == "idle":
                state.set(state="running")
            lines.put(message["text"])
        if state is not None:
            state.count("taken")

    def read():
        while not (stop is not None and stop.is_set()):
            inbox.take(one)
            time.sleep(every)
    threading.Thread(target=read, daemon=True, name="inbox-lines").start()
    return lines


def taken(path):
    """The text of one of the session's mode-600 files, which is removed once it is read: a prompt, the system text,
    the MCP servers with their credentials."""
    if not path:
        return None
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        os.remove(path)
    except OSError:
        pass
    return text


def main(argv=None):
    import fleet
    import lifecycle
    import shlex
    ap = argparse.ArgumentParser(description="Run one Fleet task with an ACP agent")
    ap.add_argument("--agent-command", required=True, help='for example "grok agent stdio"')
    ap.add_argument("--runtime", required=True)
    ap.add_argument("--mcp-url", required=True)
    ap.add_argument("--session", required=True, help="the Fleet session UUID of this task attempt, or of a standing "
                                                     "session's conversation")
    ap.add_argument("--prompt-file", help="the first prompt: a window command carries 16 KiB at most; a standing "
                                          "session may have none, and its first typed line is its first prompt")
    ap.add_argument("--system-file", help="the session's stable text")
    ap.add_argument("--model")
    ap.add_argument("--effort")
    ap.add_argument("--auth", help="the ACP sign-in method of this start")
    ap.add_argument("--mcp-file", help='{"servers": [...]}: the agent\'s own MCP servers, in the shapes of ACP')
    ap.add_argument("--usage-file", help="where the session's tokens are kept for the usage collector")
    ap.add_argument("--policy", choices=("full", "ask", "chat"), default="ask")
    ap.add_argument("--runner-dir", help="the window's control folder (runner_io), whose name is the window's")
    # a standing session (the manager's window, an owner chat): its records stay on its machine, in its journal, which
    # the helper reads as it reads a Claude or a Codex conversation file (fleet.chat_binding)
    ap.add_argument("--journal", help="a standing session's record file; with it, no record goes to the hub")
    ap.add_argument("--home", help="this start's own folder of the program, when it is not the session's")
    ap.add_argument("--resume", help="the program's own id of the conversation that a standing session goes on with")
    ap.add_argument("--keep", help="the folder that holds a standing session's conversation between two starts")
    ap.add_argument("--form", choices=acp_programs.FORMS, help="a standing form with a lock of its own")
    ap.add_argument("--cwd", help="a standing form's own working folder and HOME of the program: empty, and the same at "
                                  "each start, as the program's own record of the session names it")
    ap.add_argument("--chat-tools", help="an owner chat's tools that its route serves, by name and with commas "
                                         "(fleet.chat_hook_tools); never one beyond fleet.CHAT_TOOLS")
    args = ap.parse_args(argv)
    agent = os.environ["FLEET_AGENT"]
    fleet.AGENT = agent                 # its hub calls send the agent key (owner API 1.12)
    # T-11478: the session's own tokens, its credential too, before it leaves the environment: masked in its records
    # and its permission requests (fleet.SessionMask)
    mask = fleet.SessionMask(os.environ)
    token = os.environ.pop("FLEET_SESSION_TOKEN", None)     # only in the MCP headers; the agent's process never sees it
    adapter = acp_programs.adapter(lifecycle.runtime_fact(args.runtime, "acp_adapter"))
    if args.journal:
        continues = bool(lifecycle.runtime_fact(args.runtime, "continues"))
        need_keep = continues or args.form != "chat"
        if (need_keep and not args.keep) or (args.resume and not args.keep) or args.policy == "ask" \
                or (args.form == "chat") != (args.policy == "chat") or (args.form == "chat" and not args.cwd):
            ap.error("a standing session takes --keep (unless a chat runtime starts from recap), the policy full or "
                     "chat, and --form chat goes with --policy chat and --cwd only")
        records = Records(journal_post(args.journal), adapter, output=JOURNAL_OUTPUT, mask=mask)
    else:
        task, attempt, generation = os.environ["FLEET_TASK"], int(os.environ["FLEET_ATTEMPT"]), \
            os.environ["FLEET_GENERATION"]
        if not args.prompt_file or args.policy == "chat" or args.resume or args.keep or args.form or args.cwd:
            ap.error("a task session takes --prompt-file, and no standing session's options")
        records = Records(lambda batch: fleet.http("POST", f"/helper/events/{agent}", {
            "task": task, "attempt": attempt, "generation": generation, "session": args.session, "events": batch},
            timeout=15), adapter, mask=mask)

    def permission(tool, tool_input):
        # plan C7: asked again until a decision, a hold or the end of the task, with no limit of its own. Only a task
        # session asks ("ask"): a standing session has the policy "full" or "chat", which its adapter answers
        data = fleet.ask_permission(f"/hook/permission/{agent}/{task}", {
            "attempt": attempt, "generation": generation, "tool_name": tool, "tool_input": tool_input},
            stopped=lambda: runner.stopping.is_set(), mask=mask)
        decision = ((data or {}).get("hookSpecificOutput") or {}).get("decision") or {}
        return decision.get("behavior") == "allow"

    folder = args.runner_dir or None
    # a runner started by hand names its log by its task, or a standing session's by its conversation
    window = os.path.basename(folder) if folder else args.session if args.journal else task
    state = runner_io.State(folder, "acp", session=args.session)
    log = runner_io.RingLog(runner_io.log_path(agent, window), session=args.session)
    prompt, system = taken(args.prompt_file), taken(args.system_file)
    servers = (json.loads(taken(args.mcp_file)).get("servers") or []) if args.mcp_file else []
    if not args.journal:    # T-12358: each token that the helper renews into a server's file, masked in its records
        mask.watch_mints(agent, task, [server.get("name") for server in servers if isinstance(server, dict)])
    usage = Usage(args.usage_file, args.session, os.path.realpath(fleet.KIT), args.runtime) if args.usage_file else None
    if usage and args.resume:
        usage.go_on()                   # the same conversation: its file of the earlier starts goes on
    methods = lifecycle.runtime_fact(args.runtime, "acp_auth") or {}
    unlisted = threading.Event()        # the helper's word that the program did not list the fleet's tools
    cancels = []                        # the runner, for the inbox's cancel (it is made after the reader starts)
    stopping = threading.Event()        # the session's end ends the inbox's reader: a new window's lines stay there
    lines = inbox_lines(folder, unlisted, lambda: cancels and cancels[0].cancel_turn(), stop=stopping, state=state) \
        if folder else stdin_lines(unlisted)    # a runner started by hand reads its lines from its terminal
    runner = Runner(shlex.split(args.agent_command), prompt, args.mcp_url, args.cwd or fleet.KIT, args.runtime, records,
                    permission, lines, token=token, system=system, model=args.model, effort=args.effort,
                    auth=args.auth, stored=methods.get("plan"),
                    label=lifecycle.runtime_fact(args.runtime, "label", args.runtime), servers=servers, usage=usage,
                    policy=args.policy, adapter=adapter, session=args.session,
                    env=started_env(args.runtime, adapter, args.home or args.session, args.auth, form=args.form,
                                    home=args.cwd), unlisted=unlisted,
                    state=state, log=log, stopping=stopping,
                    home=args.home, resume=args.resume, keep=args.keep, form=args.form,
                    chat_tools=fleet.chat_hook_tools(None if args.chat_tools is None else args.chat_tools.split(","))
                    if args.form == "chat" else (), mask=mask)
    cancels.append(runner)
    signal.signal(signal.SIGINT, runner.cancel_turn)            # Ctrl-C ends the turn; the session stays
    for one in (signal.SIGTERM, signal.SIGHUP):                 # a window that is closed ends the session
        signal.signal(one, runner.cancel)
    return runner.run()


if __name__ == "__main__":
    sys.exit(main())
