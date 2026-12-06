"""What each Agent Client Protocol (ACP) program does in its own way: one adapter for each program.

The runtime table (lifecycle.RUNTIMES) holds what a program IS, as data: its command, its sign-in methods, the
variables that keep it quiet, the name of its key's variable. This module holds what a program DOES that standard
ACP does not say, which is code: the folder of a session with its files and its variables, the road of the system
text, the sign that its tools are there, the tokens of a turn, its limit and each other failure, and a tool call's own
name. The entry of a runtime names its adapter with the fact `acp_adapter`, and acp_runner.py, fleet.session_command
and lifecycle.Lifecycle call the adapter. No file but this one holds code for one program, and none compares a
runtime to a name for it (test_runtime_table): a fifth program is a row of the table, an adapter here and a pin.

Each fact below was read from the program at its pin, Grok Build 1.0.77 and OpenCode 2.2.5, against a stand-in model
with no account (step 0 of the AI providers build, 12 November 2026). A pin that moves runs those probes again.

The thread record of a failed prompt, as the hub's intake takes it (hub.clean_record):
    {"type": "error", "code", "message", "retryable", "resets_at"}
with one of these codes:
    usage_limit     a window of the provider that opens again by itself: the hub holds the agent (start_limit)
    no_credit       a person must act at the provider before a call works again
    refused         the provider refused the key or the call
    no_answer       the model's address gave no answer that the program could use
    error           each other error of a prompt, as before
"""
import datetime
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys

FLEET_DIR = ".fleet"
LIMIT = "usage_limit"
NO_CREDIT, REFUSED, NO_ANSWER, ERROR = "no_credit", "refused", "no_answer", "error"
# A program that tries a limited call again by itself tells its client of each wait. A wait of more than this many
# seconds is the limit, and the runner ends the turn; a shorter one is the provider's own throttle, and the program's
# next try is right (the AI providers spec, section 3.11 item 2).
LIMIT_WAIT = 60
SESSION = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"      # a Fleet session's id, a folder's name
# **A standing session goes on in a new process, in a NEW home** (the parity plan of 30 November 2026, section 3.3). The
# manager's window and an owner chat keep one conversation over many starts. Each start makes a new home for the
# program, as a task's does, and takes in only the files of that one conversation, which the runner copied out of the
# home before (carry_out) into the conversation's keep, with a manifest of each file's SHA-256. Nothing else of an
# earlier home comes in: a configuration, a hook, a rule, a stored sign-in or a program that a start would run, each of
# which a session with a shell could have written there. A keep whose files are not the manifest's, whose manifest
# names a path outside the conversation, a file of another owner, or another form, is never taken in (carry_in raises
# ValueError): the session then starts a new conversation. The SHA-256 list is a check that the keep is the copy that
# its runner made, against a fault and a half copy; it is no seal against a writer of the same OS user, who can change
# a file and its sum together, as such a writer can change a Claude or a Codex transcript. These are the bounds of one
# keep.
KEEP_MOST = 256 * 1024 * 1024
KEEP_FILES = 4096
MANIFEST = "manifest.json"
FORMS = ("chat",)               # the standing forms with a lock of their own: an owner chat


def copied(source, target, dir_fd=None, most=None):
    """Copy one regular file of this OS user that is no link to a new file of mode 600, and give its SHA-256; with no
    target, only its SHA-256. Raises OSError, and ValueError for a source that is no regular file or another user's.
    O_NONBLOCK: a FIFO in its place opens at once, and is refused, where a plain open would wait for a writer. dir_fd:
    the open folder that `source` is a name in (carry_out), so that no link in its path is followed. most: the bytes
    that the copy may take; a file that the program grew past them after its size was read raises ValueError (the chat
    and files read of part 3, NIT 2)."""
    fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{source} is no regular file")
        if st.st_uid != os.getuid():
            raise ValueError(f"{source} is another user's file")
        digest = hashlib.sha256()
        dst = open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600),
                   "wb") if target else None
        try:
            taken = 0
            for block in iter(lambda: src.read(1 << 20), b""):
                taken += len(block)
                if most is not None and taken > most:
                    raise ValueError("the conversation is larger than a keep holds")
                digest.update(block)
                if dst:
                    dst.write(block)
        finally:
            if dst:
                dst.close()
    return digest.hexdigest()


def opened_beneath(home, parts):
    """An open folder <home>/<parts...>, each part opened in the one before it with O_NOFOLLOW: a link anywhere in
    the path, also one that the program put there after a check, is OSError (ELOOP or ENOTDIR) and never followed."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(home, flags)
    try:
        for part in parts:
            inner = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = inner
    except BaseException:
        os.close(fd)
        raise
    return fd


def glob_one(root, name):
    """The folders <root>/<any one folder>/<name> that are folders and no links (a program's sessions of one id)."""
    out = []
    try:
        groups = sorted(os.listdir(root)) if not os.path.islink(root) else []
    except OSError:
        return out
    for group in groups:
        path = os.path.join(root, group, name)
        if not os.path.islink(os.path.join(root, group)) and os.path.isdir(path) and not os.path.islink(path):
            out.append(path)
    return out


# A tool of an MCP server as Grok Build names it, <server>__<tool>: the server's name as lifecycle.MCP_NAME has it, and
# a tool's name with no "__" of its own and no "_" first, so that "fleet___x" and "fleet__a__b" are no fleet tool
MCP_TOOL = re.compile(r"([a-z][a-z0-9-]{0,30})__((?!_)(?:(?!__)[A-Za-z0-9_.-]){1,100})")
HOOK_METHODS = ("_x.ai/hooks/run", "x.ai/hooks/run")
# The kinds of a permission request that an owner chat never allows, whatever tool asks: Grok Build's use_tool asks for
# a Read before it reads the file of its file forms (Door's read of piece 1, MUST 1)
CHAT_NEVER = ("read", "edit", "delete", "move", "execute", "fetch")


def plain_parts(rel):
    """The parts of a relative path that has no empty part, no `.` and no `..`, or None."""
    parts = rel.split("/") if isinstance(rel, str) else []
    if not parts or rel.startswith("/") or any(p in ("", ".", "..") or "\0" in p for p in parts):
        return None
    return parts
# **A start with no listing sends no prompt** (the AI providers spec, section 6 item 6). The first prompt of a program
# whose adapter has first_prompt_waits goes at the helper's first signal, which comes when the hub saw the session list
# the fleet's tools. A session that never lists them never has them, so the helper counts its polls of the hub
# (fleet.NO_LISTING_POLLS) and then types this word into the window in place of that signal, one time. The word is no
# prompt: the runner ends the start with NO_LISTING_CAUSE, as a failed turn ends (an error record and the result
# `error`), and exits with 1. The hub's intake pauses the task once, with that cause, for its requester.
NO_LISTING = "fleet:no-listing"
# Proposed, not approved: the words of that error record, which the hub's pause gives the task's requester.
NO_LISTING_CAUSE = "the program did not list the fleet's tools, so no prompt was sent"


def record(code, message, resets_at=None):
    """The thread record of a failed prompt. Only a limit is tried again by the fleet."""
    return {"type": "error", "code": code, "message": str(message or "The program gave no reason.")[:500],
            "retryable": code == LIMIT, "resets_at": resets_at if code == LIMIT else None}


def tool_name(name):
    """A name as OpenCode puts it into the name of a tool: each character that is not a letter, a digit, `_` or `-`
    becomes `_` (at 2.2.5, a tool's name is its namespace, with each dot as `_`, then `_` and its own name)."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", str(name))


def whole(value):
    """A count of tokens or of calls as the usage file takes it: a whole number, and one below 0 as 0."""
    return max(0, int(value)) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def words_of(error):
    """The program's own words of a JSON-RPC error: what its data says, else its message."""
    data = error.get("data")
    if isinstance(data, str) and data.strip():
        return data
    if isinstance(data, dict) and isinstance(data.get("message"), str) and data["message"].strip():
        return data["message"]
    return error.get("message")


class Program:
    """A program that does nothing in a way of its own: standard ACP. It is the adapter of a runtime that names none,
    and each other adapter changes only what its program does differently."""
    folder_name = None              # the folder of its sessions' folders in ~/.fleet; None for a program with none
    # the first prompt goes at the helper's first signal, not at once (tools_ready), and the helper gives that signal
    # only when the session listed the fleet's tools (fleet.Helper.first_line_due), else it gives NO_LISTING
    first_prompt_waits = False
    settle = 0                      # seconds between that signal and the first prompt
    needs_account = False           # no session of it starts for an agent with no model account
    # What the start text of a task session says for the agent's boxes Shell and Web, and for how its model calls the
    # fleet's tools (hub.acp_tool_words; the coordinator's decision D31, the sixth review's P3). A box's name is no
    # tool of the program: the start text said "you can use shell", and a model called a tool `shell` that the code
    # of OpenCode's `execute` does not have. The standard program's words name no tool of its own.
    tool_words = {"shell": "you run commands with your program's own tool for them",
                  "web": "you read the web with your program's own tools for it",
                  "fleet": "you call the fleet's tools, which this text and RULES.md name, as your program calls the "
                           "tools of an MCP server: that server's name is `fleet`"}
    own_web_words = None            # the words for the Web box where the helper has no fleet_web, when they differ

    # The names of the session's MCP servers, the fleet's first: the runner sets them at its start
    # (acp_runner.Runner), and an adapter whose program names a tool by its server reads them (OpenCode.tool).
    servers = ("fleet",)

    def __init__(self, home=None):
        self.home = home or os.path.expanduser("~")

    # ---- the folder of one session: made new before the program starts, removed when its window ends
    def folder(self, session):
        """The session's own folder, ~/.fleet/<program>/<session>, or None for a program with none. Nothing that the
        program stored outside it reaches the session, so no stored credential can win over the account's key."""
        return os.path.join(self.home, FLEET_DIR, self.folder_name, session) if self.folder_name else None

    def session_env(self, session):
        """{NAME: value} of the variables that hold a path of this session. They are not in the table's acp_quiet,
        because each session has its own."""
        return {}

    def files(self, system, account, form=None):
        """{name: text} of the files of a new session's folder. system: the session's stable text; account: what the
        helper knows of the agent's model account (fleet.acp_account), or None for an agent with none. form: optional
        standing form ("chat" for owner chat)."""
        return {}

    def carries_system(self):
        """True when the runner gives the program its system text (new_session). False when a file of the session's
        folder is the text's road, and the runner then gets none."""
        return True

    def prepare(self, session, system=None, account=None, form=None):
        """Make the session's folder new, of mode 700, with its files. Raises FileExistsError for a folder that is
        there: a folder of an earlier session is never taken, whatever it holds."""
        folder = self.folder(session)
        if not folder:
            return None
        os.makedirs(os.path.dirname(folder), mode=0o700, exist_ok=True)
        os.mkdir(folder, 0o700)
        for name, text in self.files(system, account, form=form).items():
            with open(os.open(os.path.join(folder, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                      encoding="utf-8") as f:
                f.write(text)
        return folder

    def remove(self, session):
        folder = self.folder(session)
        if folder:
            shutil.rmtree(folder, ignore_errors=True)

    # ---- a standing session: one conversation over many starts (KEEP_MOST)
    def carried(self, home, program_session):
        """The folders inside a session's home, relative to it, that hold this one conversation of the program and
        nothing else, or None for a program that keeps no conversation there. A later start takes them into a new
        home (carry_in). Standard ACP says nothing of where a program keeps its sessions."""
        return None

    def carries(self, parts, program_session):
        """True when a path of a keep's manifest (its parts) is a file of the conversation that `carried` gives."""
        return False

    def conversation_root(self, parts):
        """The folder of the conversation that a path of a keep belongs to: a keep holds one (carry_in)."""
        return None

    def carry_out(self, home, keep, program_session, form=None):
        """Copy the conversation from the session's home into its keep, with a manifest of each file's SHA-256: a new
        folder first, which then takes the keep's place, so that a keep is the copy of one moment. Links and other
        files that are no regular files are left out, and so are a program's lock files. Returns False when the
        program keeps no conversation here; raises OSError or ValueError (a keep over its bounds), and then the keep
        that was there stays. A program whose conversation is no folder of files (OpenCode's database, whose kept copy
        would also keep its permissions) overrides carry_out and carry_in with its own export and import, and keeps
        their rules: a manifest of the keep's files with their SHA-256, nothing else taken in, and carry_in with no
        home as the helper's check with no copy. form: the standing form of the session (None for Fleet's full form,
        "chat"), which the manifest names, so that no keep of one form goes on in another (Door's read of piece 1,
        SHOULD 5)."""
        roots = self.carried(home, program_session) if home else None
        if not roots:
            return False
        files, size = {}, 0
        os.makedirs(os.path.dirname(keep), mode=0o700, exist_ok=True)
        part = f"{keep}.part-{secrets.token_hex(4)}"
        os.mkdir(part, 0o700)
        try:
            # The program can write in its home while the runner copies it, and the runner is not held by the
            # program's limit: so each folder is opened in the one before it, no link is followed at any part, a
            # folder that is a link by the time it is opened is passed over (os.fwalk compares the two), and each file
            # is opened in its open folder with O_NOFOLLOW, then checked on its open file (Door's read of round 3,
            # MUST 3: a link to ~/.fleet that the program swapped in after a check took keys into the keep)
            for root in roots:
                parts = plain_parts(root)
                if not parts:
                    raise ValueError("the conversation's folder is no plain path")
                top = opened_beneath(home, parts)
                try:
                    for folder, dirs, names, dir_fd in os.fwalk(".", dir_fd=top, follow_symlinks=False):
                        dirs.sort()
                        for name in sorted(names):
                            # a lock, and a file that the program writes before it renames it (Grok Build 1.0.77's
                            # summary.json.<id>.tmp, which the live proof of 30 November 2026 met in the middle of a
                            # copy)
                            if name.endswith((".lock", ".tmp")):
                                continue
                            rel = os.path.normpath(os.path.join(root, folder, name))
                            if not self.carries(plain_parts(rel) or [], program_session):
                                continue    # a file of no measured name: the conversation is its measured files only
                            try:
                                st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                            except FileNotFoundError:
                                continue
                            if not stat.S_ISREG(st.st_mode):
                                continue
                            size += st.st_size
                            if size > KEEP_MOST or len(files) >= KEEP_FILES:
                                raise ValueError("the conversation is larger than a keep holds")
                            target = os.path.join(part, rel)
                            os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                            try:
                                files[rel] = copied(name, target, dir_fd=dir_fd, most=KEEP_MOST - size + st.st_size)
                            except FileNotFoundError:
                                continue    # the program took it away meanwhile: the next copy has its files of then
                            except OSError as e:
                                if e.errno != errno.ELOOP:
                                    raise
                                continue    # a link in its place by now: never followed, never kept
                finally:
                    os.close(top)
            with open(os.open(os.path.join(part, MANIFEST), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                      encoding="utf-8") as f:
                json.dump({"version": 1, "program_session": program_session, "form": form, "files": files}, f)
            old = f"{keep}.old-{secrets.token_hex(4)}"
            if os.path.lexists(keep):
                os.rename(keep, old)
            os.rename(part, keep)
            shutil.rmtree(old, ignore_errors=True)
        finally:
            shutil.rmtree(part, ignore_errors=True)
        return True

    def carry_in(self, keep, home, program_session, form=None):
        """Take the conversation of a keep into a new home: each file of the manifest, held to its SHA-256, and only
        when the keep holds no other file, each path is inside the folders of this conversation (carries), and no
        part of the keep is a link. Raises ValueError with the cause, or OSError; then the start goes on with no
        conversation of the keep, as a new one. home None: the same checks, and nothing is copied (the helper's
        choice between going on and a new conversation). form: the form of this start, which must be the keep's."""
        if not os.path.isdir(keep) or os.path.islink(keep):
            raise ValueError("there is no kept conversation")
        with open(os.open(os.path.join(keep, MANIFEST), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                          getattr(os, "O_NONBLOCK", 0)), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ValueError("the keep's manifest is no regular file")
            try:
                manifest = json.loads(f.read(4 << 20))
            except (ValueError, RecursionError):
                raise ValueError("the keep's manifest cannot be read") from None
        files = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(files, dict) or manifest.get("program_session") != program_session or \
                len(files) > KEEP_FILES or not all(isinstance(d, str) for d in files.values()):
            raise ValueError("the keep's manifest is not of this conversation")
        if manifest.get("form") != form:
            raise ValueError("the keep is of another form of the session")
        held = set()
        for folder, dirs, names in os.walk(keep, followlinks=False):
            for name in dirs + names:
                path = os.path.join(folder, name)
                if os.path.islink(path):
                    raise ValueError("the keep holds a link")
                if name in names:
                    held.add(os.path.relpath(path, keep))
        if held != set(files) | {MANIFEST}:
            raise ValueError("the keep holds other files than its manifest names")
        named = [plain_parts(rel) for rel in files]
        if not all(parts and self.carries(parts, program_session) for parts in named):
            raise ValueError("the keep's manifest names a path outside the conversation")
        if len({self.conversation_root(parts) for parts in named}) > 1:
            raise ValueError("the keep's manifest names more than one conversation")
        for rel, digest in sorted(files.items()):
            parts = plain_parts(rel)
            target = os.path.join(home, *parts) if home else None
            if target:
                os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
            if copied(os.path.join(keep, *parts), target) != digest:
                raise ValueError("a file of the keep changed since its session wrote it")
        return True

    def standing_meta(self, form):
        """The fields of `_meta` that a standing session of this form starts with, at session/new and again at its
        resume: for an owner chat ("chat"), this program's own way to take its own tools away. {} for a program that
        has none; such a program has no owner chat (lifecycle.RUNTIMES owner_chat)."""
        return {}

    def locked(self, meta):
        """True when `meta` (standing_meta of a form with a lock) holds that lock: the runner starts no such session
        with a lock that would take nothing away (Door's read of piece 1, SHOULD 6)."""
        return bool(meta)

    def is_locked(self, meta, session_folder=None, form=None):
        """True when this adapter's standing-form lock is active (either via `_meta` or via session config file)."""
        return self.locked(meta)

    def standing_env(self, form):
        """The variables of a standing session of this form, beside the start's own."""
        return {}

    def outside_config(self):
        """Why a configuration of the program outside the session's own folder could undo a chat's lock on this
        machine (a system folder or a managed setting), or None (Door's read of piece 1, SHOULD 4)."""
        return None

    # the exact names of the fleet's tools that an owner chat calls (fleet.CHAT_TOOLS): the runner sets them
    chat_tools = frozenset()

    def permits(self, tool_call, policy):
        """A permission request of the program in a session of `policy`: "full" allows each one (Fleet's worker form);
        "chat" only the fleet's own tools, which a program of no adapter cannot name."""
        return policy == "full"

    def answer(self, method, params, policy):
        """The answer to a request of the program that is no permission request, or LookupError: the runner then
        answers that it does not support it (a file system or a terminal of the client, which it never offers)."""
        raise LookupError(method)

    def denied(self, method):
        """The answer of the chat policy to a request of the program's own whose check failed with an error: a deny in
        the program's own form, or LookupError for a method that takes none."""
        raise LookupError(method)

    def reads_messages(self, update):
        """True for a tool call's update that calls the fleet's read_messages, in this program's own form."""
        return False

    # ---- the start of a session
    def new_session(self, params, system, capabilities):
        """Put the system text into the params of session/new, on this program's own road to its system message.
        Returns the text that has no such road and goes at the head of the first prompt, or None. Standard ACP:
        `systemPrompt`, where the program says that it takes it."""
        if not system:
            return None
        if "systemPrompt" in ((capabilities or {}).get("sessionCapabilities") or {}):
            params["systemPrompt"] = {"mode": "append", "content": [{"type": "text", "text": system}]}
            return None
        return system

    def notified(self, method, params):
        """A notification of the program that is no session/update."""

    def tools_ready(self, session_id):
        """True when the tools of the session's MCP servers are there for the model. The runner waits for it before
        the first prompt: for this event, never for a time."""
        return True

    def model_options(self, initialize, session):
        """[(model, [effort, ...], default effort or None, is the current model)] from the answer of initialize, or
        from the answer of session/new, whichever the table's acp_models names: the other one is None."""
        if session is None:
            return []
        options = session.get("configOptions") if isinstance(session.get("configOptions"), list) else []
        model = next((o for o in options if isinstance(o, dict) and o.get("category") == "model"), None)
        effort = next((o for o in options if isinstance(o, dict) and o.get("category") == "thought_level"), None)
        values = lambda o: [x.get("value") for x in (o or {}).get("options") or [] if isinstance(x, dict)]
        current = (model or {}).get("currentValue")
        # the session gives the efforts of its current model only
        return [(name, values(effort) if name == current else [],
                 (effort or {}).get("currentValue") if name == current else None, name == current)
                for name in values(model)]

    # ---- one turn
    def usage(self, result, model):
        """What the answer of one prompt says the turn spent: {"models": {model: [input, cache_read, cache_write,
        output, calls]}, "context": {"used", "size"} or None}, the order of usage.MODEL_FIELDS; None for an answer
        with no token kinds. Standard ACP names none, so a program without an adapter of its own leaves no usage
        file, and its sessions' tokens stay unknown."""
        return None

    def update(self, update, now):
        """A session/update that is the program's own word for a limit: (the limit's record, True to end the turn),
        else None."""
        return None

    def failure(self, error):
        """The thread record of a prompt that the program answered with a JSON-RPC error."""
        return record(ERROR, words_of(error))

    def tool(self, update, entry):
        """Give a tool call's record the fleet's own name for it, where the program calls the tools of an MCP server
        through a tool of its own. Returns the records of the calls that this one update names beside its own."""
        return []


class Grok(Program):
    """Grok Build (`grok agent stdio`)."""
    folder_name = "grok"
    TOOLS_READY = "_x.ai/mcp_initialized"
    # Its tools at its pin, 1.0.77, as its first model request listed them (step 0 of the AI providers build,
    # 12 November 2026): `run_terminal_command`, `web_search`, and `search_tool` and `use_tool` for the tools of an MCP
    # server (tool, below)
    tool_words = {"shell": "you run commands with Grok Build's own tool `run_terminal_command`",
                  "web": "you search the web with its own tool `web_search`",
                  "fleet": "you call each of the fleet's tools, which this text and RULES.md name, through its tool "
                           "`use_tool` with the name `fleet__<tool>`, for example `fleet__read_messages`; `search_tool` "
                           "lists them"}

    def __init__(self, home=None):
        super().__init__(home)
        self.ready = set()          # the sessions whose MCP tools the program said are there
        self.contexts = {}          # {model: its context size}, from the model list of initialize

    def session_env(self, session):
        # With GROK_HOME at a new folder the program reads nothing of ~/.grok: no stored sign-in, no key of its
        # configuration, no rule, no skill and no MCP server of it. It writes about 55 files there at each start.
        return {"GROK_HOME": self.folder(session)}

    def new_session(self, params, system, capabilities):
        # It ignores `systemPrompt` in silence. `_meta.rules` reaches the end of its system message, and stays with
        # the session; a text at the head of the first prompt is conversation, which a compaction can shorten.
        if system:
            params.setdefault("_meta", {})["rules"] = system
        return None

    def notified(self, method, params):
        if method == self.TOOLS_READY and isinstance(params, dict) and isinstance(params.get("sessionId"), str):
            self.ready.add(params["sessionId"])

    def tools_ready(self, session_id):
        return session_id in self.ready

    def model_options(self, initialize, session):
        if initialize is None:
            return super().model_options(initialize, session)
        state = (initialize.get("_meta") or {}).get("modelState") or {}
        options = []
        for row in state.get("availableModels") if isinstance(state.get("availableModels"), list) else []:
            meta = row.get("_meta") if isinstance(row, dict) and isinstance(row.get("_meta"), dict) else {}
            name = row.get("modelId") if isinstance(row, dict) else None
            if isinstance(meta.get("totalContextTokens"), int):
                self.contexts[name] = meta["totalContextTokens"]
            efforts = [e.get("value") for e in meta.get("reasoningEfforts") or [] if isinstance(e, dict)]
            options.append((name, efforts, meta.get("reasoningEffort"), name == state.get("currentModelId")))
        return options

    def usage(self, result, model):
        """`_meta.usage` of the answer: the turn's sums, and `modelUsage` with the same fields for each model. Its
        inputTokens has the cached tokens in it, and its outputTokens the reasoning tokens."""
        meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
        usage = meta.get("usage") if isinstance(meta.get("usage"), dict) else None
        if usage is None:
            return None

        def row(u):
            return [whole(whole(u.get("inputTokens")) - whole(u.get("cachedReadTokens"))),
                    whole(u.get("cachedReadTokens")), whole(u.get("cacheCreationTokens")),
                    whole(u.get("outputTokens")), whole(u.get("modelCalls"))]
        by_model = usage.get("modelUsage") if isinstance(usage.get("modelUsage"), dict) else {}
        models = {name: row(u) for name, u in by_model.items() if isinstance(name, str) and isinstance(u, dict)}
        if not models:              # no row of a model: the turn's own sums, for the session's model
            models = {meta.get("modelId") if isinstance(meta.get("modelId"), str) else model: row(usage)}
        last = meta.get("modelId") if isinstance(meta.get("modelId"), str) else model
        size = self.contexts.get(last)
        context = {"used": whole(meta.get("totalTokens")), "size": size} \
            if isinstance(meta.get("totalTokens"), int) and size else None
        return {"models": models, "context": context}

    def failure(self, error):
        """A 429 is the JSON-RPC error -32003 with the provider's words as a string, after one more try of the program,
        and with no reset time; "no credit" as a 429 has the same code. Each other refusal is -32603 with the HTTP
        status in its data."""
        code, data = error.get("code"), error.get("data")
        status = data.get("http_status") if isinstance(data, dict) else None
        if code == -32003:
            return record(NO_CREDIT if "insufficient_quota" in str(data) else LIMIT, words_of(error))
        if code == -32603 and status == 402:
            return record(NO_CREDIT, words_of(error))
        if code == -32603 and status in (401, 403):
            return record(REFUSED, words_of(error))
        if code == -32603 and isinstance(status, int) and status >= 500:
            return record(NO_ANSWER, words_of(error))
        return record(ERROR, words_of(error))

    def tool(self, update, entry):
        """The model calls the tool of an MCP server through `use_tool`, with the name <server>__<tool>."""
        raw = update.get("rawInput") if isinstance(update.get("rawInput"), dict) else {}
        own = ((update.get("_meta") or {}).get("x.ai/tool") or {}).get("name") if isinstance(update.get("_meta"), dict) \
            else None
        name = raw.get("tool_name")
        if entry.get("type") == "tool_call" and "use_tool" in (own, update.get("title")) and isinstance(name, str):
            found = MCP_TOOL.fullmatch(name)
            if found:
                # "<server>: <tool>", as OpenCode's calls and as the hub's readers take a server's call
                # (hub.doing_words: until 30 November 2026 each fleet call of Grok read "Using a fleet tool"). A name
                # of another shape is no server's call (Door's read of piece 1, SHOULD 3)
                entry.update(title=f"{found.group(1)}: {found.group(2)}"[:300], server=found.group(1))
            else:
                entry.update(title=name[:300])
        return []

    # ---- a standing session (Program.carried). Measured at 1.0.77 on 30 November 2026 against the stand-in, with no
    # account (the parity plan's probes P1 and P2): a session lives in sessions/<the URL-encoded working folder>/<its
    # id>/ of its home; session/resume in a NEW home that holds only that folder went on with its turns, its model and
    # its system text, listed the fleet's tools again and called them with the bearer of the resume's own MCP list; a
    # resume with no such folder fails ("Path not found"); and a rule file in the new home did not reach the resumed
    # session. `_meta.rules` of a resume is ignored: the session keeps the rules that it began with.
    # The files of one session's folder, as the probes of 30 November 2026 met them (P1, L1), and the folder of its
    # compaction checkpoints, which its own guide names: the conversation is these and nothing else. A lock file and a
    # file of another name stay out of the keep (Door's read of piece 1, SHOULD 8).
    CARRIED = frozenset(("announcement_state.json", "chat_history.jsonl", "events.jsonl", "prompt_context.json",
                         "resources_state.json", "rewind_points.jsonl", "signals.json", "summary.json",
                         "system_prompt.txt", "title_refresh_idx", "tool_definitions.json", "updates.jsonl",
                         "usage.json", "plan.json", "feedback.jsonl"))
    CHECKPOINTS = "compaction_checkpoints"

    def carried(self, home, program_session):
        if not isinstance(program_session, str) or not re.fullmatch(SESSION, program_session):
            return None
        found = [p for p in glob_one(os.path.join(home, "sessions"), program_session)]
        return [os.path.relpath(found[0], home)] if len(found) == 1 else None

    def carries(self, parts, program_session):
        if len(parts) < 4 or parts[0] != "sessions" or parts[2] != program_session:
            return False
        if len(parts) == 4:
            return parts[3] in self.CARRIED
        return len(parts) == 5 and parts[3] == self.CHECKPOINTS and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", parts[4]) \
            is not None and not parts[4].endswith((".lock", ".tmp"))

    def conversation_root(self, parts):
        return tuple(parts[:3])

    # The owner chat's lock (probe P2, 1.0.77): an agent profile in `_meta` of session/new whose `tools` names only the
    # program's two MCP tools leaves the model those two and no other (a call of `run_terminal_command` is "Tool not
    # found", and nothing runs); an EMPTY `tools` list is no limit at all, so the list is never empty. The second line:
    # a client hook before each tool (`x.ai/hooks`), which the program asks with `_x.ai/hooks/run`; it takes `deny`.
    # It lets a call go on at an empty answer, an unknown decision and an error of the client alike, so it never stands
    # alone: the profile is the lock, and the hook stops a call that a later version would add past it. Measured in
    # round 2 (probe P9): an answer after 20 seconds still stops the call, and with no answer at all the program runs
    # the call after about 30 seconds; so the runner answers each hook at once, and the program dies with its runner
    # (acp_runner.Death). And a session that began with all its tools and goes on with this _meta at
    # its resume has the two tools only (probe P8); a keep names its form all the same (carry_in). An "ask" of the hook
    # does not force the permission request at 1.0.77 (probe RO: "client hooks cannot ask yet"), so none is sent; the
    # program asks for each use_tool call all the same, and the kernel's limit (acp_runner.Confine) holds the rest.
    CHAT_PROFILE = {"name": "fleet-chat", "description": "A discussion with the owner, through the fleet's tools only.",
                    "tools": ["search_tool", "use_tool"], "injectDefaultTools": False}
    HOOK = "fleet-pre-tool"
    DENY = {"decision": "deny", "reason": "This chat has only the fleet's tools."}
    # The fields of search_tool's own input that a chat's call may have (its schema at 1.0.77, the live proof of
    # round 2): a search of the tools by words, which reads no file
    SEARCH_INPUT = frozenset(("query", "limit", "max_results"))

    def standing_meta(self, form):
        if form != "chat":
            return {}
        return {"agentProfile": dict(self.CHAT_PROFILE, tools=list(self.CHAT_PROFILE["tools"])),
                "x.ai/hooks": {"PreToolUse": [{"hookCallbackIds": [self.HOOK]}]}}

    def locked(self, meta):
        profile = meta.get("agentProfile") if isinstance(meta, dict) else None
        tools = (profile or {}).get("tools") if isinstance(profile, dict) else None
        return isinstance(tools, list) and bool(tools) and set(tools) <= {"search_tool", "use_tool"} and \
            profile.get("injectDefaultTools") is False and bool(meta.get("x.ai/hooks"))

    def standing_env(self, form):
        # its sub-agents off as well (the plan's section 3.4): the profile names no spawn tool already
        return {"GROK_SUBAGENTS": "0"} if form == "chat" else {}

    def outside_config(self):
        # Its admin layers, which win over a session's own settings (its guide; the strings of 1.0.77): /etc/grok/
        # (requirements.toml, managed_config.toml) and, on a Mac, the managed and the user's domain ai.x.grok
        found = []
        try:
            found += [os.path.join("/etc/grok", n) for n in sorted(os.listdir("/etc/grok"))]
        except OSError:
            pass
        if sys.platform == "darwin":
            user = os.environ.get("USER") or ""
            found += [p for p in ("/Library/Managed Preferences/ai.x.grok.plist",
                                  f"/Library/Managed Preferences/{user}/ai.x.grok.plist",
                                  os.path.join(self.home, "Library", "Preferences", "ai.x.grok.plist"))
                      if os.path.lexists(p)]
        return ("a configuration of Grok outside its session's own folder could undo the chat's lock: "
                + ", ".join(found)) if found else None

    def chat_call(self, name, given):
        """True for a call that an owner chat makes: search_tool with its own fields only, or use_tool's inline form,
        exactly {tool_name, tool_input}, for a tool of the chat's own list (chat_tools). use_tool's file forms
        ({tool_name, tool_input_file} and {file}) read a file of the machine, whose text would reach the hub or the
        model (Door's read of piece 1, MUST 1): never in a chat."""
        if not isinstance(given, dict):
            return False
        if name == "search_tool":
            return set(given) <= self.SEARCH_INPUT and all(
                isinstance(v, (str, int)) and not isinstance(v, bool) for v in given.values())
        return isinstance(name, str) and name in {f"fleet__{t}" for t in self.chat_tools} and \
            set(given) == {"tool_name", "tool_input"} and given["tool_name"] == name and \
            isinstance(given["tool_input"], dict)

    # The variant that 1.0.77 names in a permission request's rawInput for use_tool's inline form, beside its two
    # fields (the live proof of round 2: a request with it was refused, and a refused permission cancels the turn)
    INLINE = "UseTool"

    def permits(self, tool_call, policy):
        if policy == "full":
            return True
        if policy != "chat" or tool_call.get("kind") in CHAT_NEVER:
            return False
        raw = tool_call.get("rawInput")
        title = tool_call.get("title")
        if isinstance(raw, dict) and "variant" in raw:
            if raw["variant"] != self.INLINE:
                return False            # another form of use_tool: a file's
            raw = {k: v for k, v in raw.items() if k != "variant"}
        name = title if title == "search_tool" else (raw or {}).get("tool_name") if isinstance(raw, dict) else None
        # The title is the tool's exact name. MEASURED AT 1.0.77 (the live proof of round 2): the program reads the
        # file of use_tool's file forms BEFORE it asks the hook, whose input is then the file's text as an inline call;
        # only this request names the file, in its title ("<tool> — source file: <path>"), so a title that is not
        # the name is refused here, and the call with it
        return title == name and self.chat_call(name, raw)

    def answer(self, method, params, policy):
        if method not in HOOK_METHODS:
            raise LookupError(method)
        if policy != "chat":
            return {}
        if params.get("hookEventName") == "pre_tool_use":
            return {} if self.chat_call(params.get("toolName"), params.get("toolInput")) else dict(self.DENY)
        # Only PreToolUse is registered (standing_meta). An event of another name that names a tool or its input is
        # denied all the same, as a call that the chat does not make; one that names neither gets {}, so that a Stop
        # never gets a "block" that would keep its turn going (Door's read of round 2, SHOULD 1)
        return dict(self.DENY) if "toolName" in params or "toolInput" in params else {}

    def denied(self, method):
        if method not in HOOK_METHODS:
            raise LookupError(method)
        return dict(self.DENY)

    def reads_messages(self, update):
        raw = update.get("rawInput") if isinstance(update.get("rawInput"), dict) else {}
        return raw.get("tool_name") == "fleet__read_messages"


class OpenCode(Program):
    """OpenCode (`opencode acp`)."""
    folder_name = "opencode"
    # A prompt that comes at once after session/new does not have the tools of its MCP servers yet, and the program
    # gives its client no sign when they are there. The hub knows when the session listed the fleet's tools on its own
    # route, and the helper's first signal follows that (fleet.Helper.first_line_due): the first prompt goes then.
    first_prompt_waits = True
    # Measured at 2.2.5 on 12 November 2026, with the real program against a stand-in MCP server: 0.04 seconds after
    # the server got the program's tools/list call the model's tool list did not have the server's tools, and 0.1
    # seconds after it had them. And a session keeps the tool list of its first prompt: one whose first prompt came
    # too early did not get the fleet's tools at a prompt 8 seconds later either. The program gives no sign of that
    # last step, so the first prompt waits this long after the signal. It is the one wait here that is a time: an
    # event of the program in its place is the better rule, when a later version gives one.
    settle = 2.0
    # Without the configuration of an account the program offers hosted models that need no key, so no session of it
    # starts without one.
    needs_account = True
    RETRY = "opencode/retry"
    LIMITS = ("provider.rate-limit", "provider.free-limit", "provider.go-limit")
    NO_CREDITS = ("provider.quota", "provider.budget-limit", "provider.model-budget-limit")
    # A 5xx after the program's own tries, and an address that refuses or drops each connection (a model server that
    # stopped: at 2.2.5, after about 89 seconds of its own tries, `ECONNREFUSED` with this kind; measured by lane S3
    # on 14 November 2026 with a real model server)
    NO_ANSWERS = ("provider.internal", "provider.transport")
    CONTEXT, OUTPUT = 64000, 8000       # a model of the owner's own server, where the server names no size
    # Its tools at its pin, 2.2.5 (step 0 of the AI providers build, 12 November 2026): `shell`, `webfetch` and
    # `websearch` of its own. Its Code Mode puts the tools of an MCP server only in the JavaScript of its tool
    # `execute`, and `shell` only outside it, and gpt-oss-20b failed at that split (0 of 3 tasks delivered, lane S3's
    # note, section 14.2). The session's configuration turns Code Mode off (config, the coordinator's decision D32), so
    # each tool of an MCP server is a tool of its own, named `<server>_<tool>`: 1 of 1 delivered with these words.
    tool_words = {"shell": "you run commands with OpenCode's own tool `shell`",
                  "web": "you read pages with `fleet_web_WebFetch` and search with `websearch`",
                  "fleet": "you call each of the fleet's tools, which this text and RULES.md name, as a tool of its "
                           "own named `fleet_<tool>`, for example `fleet_read_messages`"}
    # A helper without the feature web_mcp starts OpenCode with its own webfetch and no fleet_web (hub.acp_tool_words)
    own_web_words = "you read the web with its own tools `webfetch` and `websearch`"

    def session_env(self, session):
        # Its configuration folder is a source of its own (its AGENTS.md, its skills and its plugins load, and a plugin
        # is code), so it is this new folder. Its database holds its saved accounts, and one of them wins over the key
        # of the configuration: in a new folder there is none.
        folder = self.folder(session)
        return {"OPENCODE_CONFIG_DIR": folder, "OPENCODE_DB": os.path.join(folder, "db.sqlite")}

    def carries_system(self):
        return False                # AGENTS.md of its configuration folder is in its system message

    CHAT_DENY_TAIL = (
        {"action": "execute", "resource": "*", "effect": "deny"},
        {"action": "opencode_*", "resource": "*", "effect": "deny"},
        {"action": "webfetch", "resource": "*", "effect": "deny"},
        {"action": "websearch", "resource": "*", "effect": "deny"},
    )

    def files(self, system, account, form=None):
        files = {"AGENTS.md": system} if system else {}
        if account:
            files["opencode.json"] = json.dumps(self.config(account, form=form), indent=1) + "\n"
        return files

    def config(self, account, form=None):
        """The session's configuration, with the exact keys of OpenCode 2.2.5. account: {provider, the provider's
        name in the program; model, "<provider>/<model>" or None; key_env, the variable that holds the key, or None
        for a server with no key; address, title and models (the names of its own models), of the owner's own model
        server only}.

        The policy is what keeps each other provider out: without it the program offers hosted models that need no
        key, and each provider whose key is in the environment under the program's own name. The last line that
        matches decides, so the order of the two lines matters.

        The rules (`permissions`, the coordinator's decision D32 + Wave 4A V5-M3): for full task sessions, a rule
        that wholly denies `execute` turns Code Mode off, `opencode_*` denies internal tools, and `webfetch` keeps
        web fetches inside `fleet_web`. For `form == "chat"`, permissions default-deny `*` first, then allow ONLY
        the exact `fleet_<tool>` tools in `self.chat_tools`, followed by the explicit deny tail."""
        provider, model = account["provider"], account.get("model")
        settings = {"apiKey": "{env:%s}" % account["key_env"]} if account.get("key_env") else {}
        entry = {"settings": settings}
        if account.get("address"):
            # A provider that the program does not know: without `package` its model is listed and each prompt fails,
            # and without `limit.context` the program takes 200,000 tokens as the model's context
            names = [n.partition("/")[2] if n.startswith(provider + "/") else n
                     for n in ([model] if model else []) + list(account.get("models") or [])]
            entry = {"name": account.get("title") or provider, "package": "@ai-sdk/openai-compatible",
                     "settings": dict({"baseURL": account["address"]}, **settings),
                     "models": {name: {"name": name, "limit": {"context": account.get("context") or self.CONTEXT,
                                                               "output": self.OUTPUT}}
                                for name in dict.fromkeys(names) if name}}
        if form == "chat":
            allowed_tools = sorted(t for t in self.chat_tools if isinstance(t, str) and t)
            if not allowed_tools:
                raise ValueError("OpenCode chat lock requires a non-empty chat_tools allowlist")
            permissions = (
                [{"action": "*", "resource": "*", "effect": "deny"}]
                + [{"action": f"fleet_{t}", "resource": "*", "effect": "allow"} for t in allowed_tools]
                + [dict(r) for r in self.CHAT_DENY_TAIL]
            )
        else:
            permissions = [
                {"action": "execute", "resource": "*", "effect": "deny"},
                {"action": "opencode_*", "resource": "*", "effect": "deny"},
                {"action": "webfetch", "resource": "*", "effect": "deny"},
            ]
        config = {"update": "disable", "providers": {provider: entry},
                  "permissions": permissions,
                  "policies": [{"action": "provider.use", "resource": "*", "effect": "deny"},
                               {"action": "provider.use", "resource": provider, "effect": "allow"}]}
        return dict({"model": model}, **config) if model else config

    def is_locked(self, meta, session_folder=None, form=None):
        """Verify OpenCode's on-disk `opencode.json` enforces default-deny `*` with only `fleet_<chat_tools>` allowed."""
        if form != "chat" or not session_folder or not self.chat_tools:
            return False
        path = os.path.join(session_folder, "opencode.json")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    return False
                data = json.loads(fh.read(1 << 20))
        except (OSError, ValueError):
            return False
        perms = data.get("permissions") if isinstance(data, dict) else None
        if not isinstance(perms, list) or not perms:
            return False
        if perms[0] != {"action": "*", "resource": "*", "effect": "deny"}:
            return False
        expected_allowed = {f"fleet_{t}" for t in self.chat_tools if isinstance(t, str) and t}
        if not expected_allowed:
            return False
        allowed_seen = set()
        for rule in perms[1:]:
            if not isinstance(rule, dict) or rule.get("resource") != "*":
                return False
            effect, action = rule.get("effect"), rule.get("action")
            if effect == "allow":
                if not isinstance(action, str) or action not in expected_allowed:
                    return False
                allowed_seen.add(action)
            elif effect != "deny":
                return False
        if not allowed_seen:
            return False
        return all(req in perms for req in self.CHAT_DENY_TAIL)

    def outside_config(self):
        found = []
        for root in ("/etc/opencode",):
            try:
                found += [os.path.join(root, n) for n in sorted(os.listdir(root))]
            except OSError:
                pass
        return ("a configuration of OpenCode outside its session's own folder could undo the chat's lock: "
                + ", ".join(found)) if found else None

    def permits(self, tool_call, policy):
        if policy == "full":
            return True
        if policy != "chat" or not isinstance(tool_call, dict) or not self.chat_tools:
            return False
        title = tool_call.get("title")
        if not isinstance(title, str):
            return False
        allowed = {f"fleet_{t}" for t in self.chat_tools} | {f"fleet: {t}" for t in self.chat_tools}
        return title in allowed

    def reads_messages(self, update):
        if not isinstance(update, dict):
            return False
        title = update.get("title")
        return title in ("fleet_read_messages", "fleet: read_messages")

    def usage(self, result, model):
        """`usage` of the answer. Its inputTokens and outputTokens have neither the cached nor the reasoning tokens in
        them, and it gives no count of model calls: one for each answer with usage."""
        usage = result.get("usage") if isinstance(result.get("usage"), dict) else None
        if usage is None:
            return None
        return {"models": {model: [whole(usage.get("inputTokens")), whole(usage.get("cachedReadTokens")),
                                   whole(usage.get("cachedWriteTokens")),
                                   whole(usage.get("outputTokens")) + whole(usage.get("thoughtTokens")), 1]},
                "context": None}    # its usage_update gives the context, which the runner keeps

    def update(self, update, now):
        """The program tries a limited call again by itself, for up to 15 minutes before each try, and tells of each
        wait in a session_info_update. A wait of more than LIMIT_WAIT seconds for a limit of the provider is the
        limit: the turn ends there, with the reset time that the provider's Retry-After header gave, if any."""
        if update.get("sessionUpdate") != "session_info_update" or not isinstance(update.get("_meta"), dict):
            return None
        retry = update["_meta"].get(self.RETRY)
        error = retry.get("error") if isinstance(retry, dict) and isinstance(retry.get("error"), dict) else None
        if not error or error.get("type") != "provider.rate-limit":
            return None
        try:
            at = datetime.datetime.fromisoformat(str(retry.get("nextRetryAt")).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
        if at - now <= LIMIT_WAIT:
            return None
        after = error.get("retryAfterMs")
        resets = now + after / 1000 if isinstance(after, (int, float)) and not isinstance(after, bool) and after > 0 \
            else None
        return record(LIMIT, error.get("message") or "The provider's limit was reached.", resets), True

    def failure(self, error):
        """The error after its last try, -32603 with the kind in data.errorName; a refused key is -32000."""
        data = error.get("data") if isinstance(error.get("data"), dict) else {}
        kind = data.get("errorName")
        if error.get("code") == -32000:
            return record(REFUSED, error.get("message"))
        if kind in self.LIMITS:
            return record(LIMIT, error.get("message"))
        if kind in self.NO_CREDITS:
            return record(NO_CREDIT, error.get("message"))
        if kind in self.NO_ANSWERS:
            return record(NO_ANSWER, error.get("message"))
        return record(ERROR, error.get("message"))

    def tool(self, update, entry):
        """With Code Mode off (config, D32) the model calls each tool of an MCP server as a tool of its own, which the
        program names `<server>_<tool>`, the server's name cleaned (tool_name). Such a record gets the server and the
        title "<server>: <tool>", as the hub's readers take a call of a server's tool: a fleet call by its server
        `fleet` (hub.history_fleet_call, record_outcome_rows, tool_work_line, doing_words). The server is the longest
        of the session's own server names (servers) that the name begins with, never a split at the first `_`: a fleet
        tool's own name has one, and a server's name can.

        In Code Mode the model calls them with code in the tool `execute`, as tools.<server>.<tool>(...). The update
        that ends the call names each tool that the code called: each one is a record of its own."""
        title = entry.get("title")
        if entry.get("type") == "tool_call" and not entry.get("server") and isinstance(title, str):
            for server in sorted(self.servers, key=lambda name: len(tool_name(name)), reverse=True):
                prefix = tool_name(server) + "_"
                if title.startswith(prefix) and len(title) > len(prefix):
                    entry.update(server=server[:60], title=f"{server}: {title[len(prefix):]}"[:300])
                    break
        output = update.get("rawOutput") if isinstance(update.get("rawOutput"), dict) else {}
        calls = (output.get("metadata") or {}).get("toolCalls") if isinstance(output.get("metadata"), dict) else None
        records = []
        for number, call in enumerate(calls[:20] if isinstance(calls, list) else [], 1):
            name = call.get("tool") if isinstance(call, dict) else None
            if not isinstance(name, str) or not name.strip():
                continue
            server, found, tool = name.partition(".")
            records.append({"type": "tool_call", "tool_call_id": f"{entry['tool_call_id']}/{number}"[:300],
                            "title": (tool if found and tool else name)[:300], "kind": "other",
                            "status": "failed" if call.get("status") in ("failed", "error") else "completed",
                            **({"server": server[:60]} if found and tool else {})})
        return records


ADAPTERS = {"grok": Grok, "opencode": OpenCode}


def adapter(name, home=None):
    """The adapter that an entry of the runtime table names with `acp_adapter`; the standard one for None. Raises
    KeyError for a name with no adapter here."""
    return (ADAPTERS[name] if name else Program)(home)
