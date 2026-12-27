#!/usr/bin/env python3
"""One Fleet session in a Codex app-server; standard library only.

Every Codex session of the fleet runs here (architecture item R18, 1 December 2026): a screen task in the installed
screen runtime, every other task of a Codex agent ("none", "browser") in the agent's primary Codex, with its primary
model, effort, account and usage, and the agent's standing sessions, the manager and the owner chat, as threads that
are saved and continued (--resume). Until then a Codex session that was no screen task ran Codex's terminal interface,
whose screen the helper read and into which it typed each line, and whose rollout it found by a marker at the end of
the first prompt. The helper owns the process. Fleet owns task/attempt fences and permission decisions. Native UI
operations stay inside the installed cua_repl plugin. The runner appends the app-server notifications for thread
records to ~/.fleet/screen-<FLEET_SESSION>.jsonl, with the thread's id ("fleet/thread"), by which the helper finds a
saved thread's rollout; the helper reads that file.

The helper's lines come from the window's inbox (runner_io), never from the terminal: a line while a turn runs waits
for the turn's end, and goes then with every other line that waited, as one turn. A cancel (the inbox's, or SIGINT)
interrupts the turn and keeps the thread for the next line; one that comes before Codex named the turn sends its
turn/interrupt as soon as the turn's id comes. SIGINT only sets a flag that the loop reads, so no signal handler writes
to the app-server's stdin. SIGTERM and SIGHUP end the session. The runner says its state in the window's state file and
writes its structured events into the session's ring-buffered log.

Codex's sub-agents (features.multi_agent) stay off only in an app-server task, whose thread has no fleet address of its
own (app_server_task: as before R18), and in the owner chat, whose start turns them off itself. A task of the agent's
own start policy and the manager keep them, as their terminal sessions did (RULES.md: "Sub-agents are yours").
"""
import argparse
import base64
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import queue
import selectors
import signal
import sqlite3
import subprocess
import sys
import threading
import time

import fleet
import hook_clean
import lifecycle
import runner_io
from lifecycle import EFFORT_NAME, MODEL_NAME
from threads import APP_TEXT, UUID, Translator
from usage import record_screen_usage
from desktop import Publisher

# The notifications that the helper turns into thread records (threads.py, runtime "codex_app").
RECORDED = ("item/started", "item/completed", "turn/completed", "turn/plan/updated", "error", "account/rateLimits/updated")
CLIP = APP_TEXT                     # longer text is clipped; the translator then gives no line counts for it
# A task of the primary route turns these features off at its process start, and gets no thread until Codex's own
# feature list gives each one as off. Full CDP access stays off by the owner's direction; a task without a desktop
# also gets no browser and no computer tools. A screen task starts as before, with no such check.
PRIMARY_OFF = {"browser": ("browser_use_full_cdp_access",),
               "none": ("browser_use", "browser_use_external", "browser_use_full_cdp_access", "computer_use")}


class JsonLines:
    def __init__(self):
        self.buffer = b""

    def feed(self, part):
        self.buffer += part
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            if line.strip():
                yield json.loads(line)


def media(key, value, parent):
    """True for base64 media: MCP image or audio data, a resource blob, a data: URL."""
    return key == "blob" or (key == "data" and parent.get("type") in ("image", "audio")) or \
        (isinstance(value, str) and value.startswith("data:") and ";base64," in value[:200])


def slim(value):
    """A notification as one record line: no base64 media (screenshots are saved as files) and long text clipped."""
    if isinstance(value, dict):
        return {k: slim(v) for k, v in value.items() if not media(k, v, value)}
    if isinstance(value, list):
        return [slim(v) for v in value]
    return value[:CLIP] + "…" if isinstance(value, str) and len(value) > CLIP else value


def permission_reply(method, params, allowed):
    """Do not invent form answers, URL consent, or an unsupported permission grant."""
    if method == "mcpServer/elicitation/request":
        schema = params.get("requestedSchema") or {}
        supported = (params.get("serverName") == "cua_repl"
                     and params.get("mode") in ("form", "openai/form")
                     and not schema.get("required")
                     and not schema.get("properties"))
        if allowed and supported:
            return {"action": "accept", "content": {}, "_meta": {"persist": "session"}}
        return {"action": "decline", "content": None}
    if method in ("item/commandExecution/requestApproval", "item/fileChange/requestApproval"):
        return {"decision": "accept" if allowed else "decline"}
    if method == "item/permissions/requestApproval":
        return {"permissions": params.get("permissions", {}) if allowed else {}, "scope": "turn"}
    return None


def reason(error):
    """The message of a refused request or of a failed turn, as one text."""
    return str(error.get("message") or "") if isinstance(error, dict) else str(error or "")


# What a thread reads between the rules and its instruction, which says to read RULES.md: the rules are already in its
# context (the words of a stable start, fleet.STABLE_RULES). {files}: RULES.md and each part of rules/ after it, by
# the names that its task text gives them to read (rules_above).
RULES_ABOVE = "The fleet's rules ({files}) are above, in your context, so do not read {them} again."


def rule_parts(names):
    """The parts of the rules that the hub named for this task (FLEET_RULES) as (part, text), in fleet.RULES_PARTS order
    and each as fleet.part_texts reads it: a name that is no part, and a part that this checkout lacks, are left out,
    and the thread reads such a file as its task text names it."""
    return [(part, text) for part in fleet.RULES_PARTS if part in names for text in fleet.part_texts([part])]


def rules_above(parts):
    """RULES_ABOVE for a thread whose developer instructions hold RULES.md and, after it, these parts of rules/."""
    files = ["RULES.md"] + [f"rules/{part}.md" for part in parts]
    return RULES_ABOVE.format(files=", ".join(files), them="those files" if parts else "that file")


def primary_instruction(agent, task, needs):
    """The thread instruction of a primary task ("none" or "browser"). It adds only what this route needs: the task,
    the agent's profile, RULES.md and the agent's current permissions decide all else. A lead keeps its Fleet team
    tools within the task; this text gives no other authority."""
    work = ("Use only cua_repl for UI actions, and only in Google Chrome: no other app. Read files, such as RULES.md "
            "and your profile, with your runtime's own file reading, never in the browser. Do the browser work in a "
            "new tab that you open, and never navigate, type into or close a tab that you did not open. Never use "
            "shell UI scripting, AppleScript or synthetic input. Every screenshot returned by cua_repl is saved "
            "automatically in "
            f"outputs/{task}/computer-use/ with a capture-<hash> filename; do not write base64 screenshots yourself. "
            if needs == "browser" else
            "This task has no desktop and no browser: do not use cua_repl, Chrome or any other app, and never use "
            "shell UI scripting, AppleScript or synthetic input. ")
    return (f"You are {agent} running one Fleet {'browser task' if needs == 'browser' else 'task'} {task} on this "
            "machine. Read RULES.md, your profile and the named task, and follow them, with your "
            "current permissions. Use Fleet MCP tools to read the task, report progress, ask the requester and "
            "deliver the result. When your role has Fleet team tools such as create_task, use them only within this "
            "task; they give no other authority. A helper signal means "
            "read_messages, not permission. " + work + "Never read or reveal credentials; pass only login names. "
            "Fleet carries runtime permissions to your requester; never bypass a refusal. Use Fleet ask_my_requester "
            "for questions, not request_user_input. When waiting for an answer, end the turn; the helper will send a "
            "signal in this same thread. A final chat message alone does not deliver a Fleet result.")


STANDING = ("manager", "owner-chat")     # the windows of a standing session, which have no task


class Runner:
    def __init__(self, agent, task, attempt, generation, prompt, command, http=fleet.http, session="", model=None,
                 effort=None, needs="screen", rules=None, web_server=None, *, window=None, url=None, sandbox=None,
                 approval=None, resume=None, instructions=None, saved=None, overrides=(), folder=None, log=None,
                 keep=False, provider=None):
        """window: a standing session's window (STANDING), which has no task, and then url is its fleet address,
        instructions its developer instructions and resume the thread that it continues. sandbox and approval: the
        agent's own start policy (--sandbox, --ask-for-approval); without them a task runs as before
        (workspace-write, on-request). saved: the thread is saved, as every session but a screen task's. overrides:
        more "-c" words of the process start (the agent's catalog servers, its shell's variables). folder and log:
        the window's control folder and its session log (runner_io). keep: a failed turn waits for the next line, as a
        Codex terminal session stayed after one, and only the fence's own refusal ends the session (activity); without
        it, only a usage limit passes by itself. provider: the model provider of a local-model start
        (fleet.codex_local), which the thread gets."""
        if window in STANDING and not task:
            if not agent or not url or needs != "none":
                raise ValueError("A standing Codex session requires an agent and its fleet address")
        elif not agent or not generation or int(attempt) < 1 or \
                not (task == "conversation" or task.startswith("T-") and task[2:].isdigit()):
            raise ValueError("A screen runner requires an agent, task, attempt and generation")
        if needs not in ("none", "browser", "screen"):
            raise ValueError("A runner task needs none, browser or screen")
        self.agent, self.task, self.prompt, self.command, self.needs = agent, task, prompt, command, needs
        self.window = window or task
        self.keep = keep
        self.provider = provider
        self.url, self.sandbox, self.approval, self.resume = url, sandbox, approval, resume
        self.instructions = instructions
        self.saved = needs != "screen" if saved is None else saved
        self.overrides = list(overrides)
        self.inbox = runner_io.Inbox(folder) if folder else None
        self.state = runner_io.State(folder, "codex")
        self.log = log or runner_io.RingLog(None)
        self.cancelling = False     # a cancel waits for its turn's end
        self.interrupted = False    # its turn/interrupt went (a cancel before the turn's id sends it at the id)
        self.cancel_now = threading.Event()     # SIGINT: a cancel, handled in the loop
        self.rules = list(rules or ())      # the parts of the rules that the hub named (FLEET_RULES): none, as before
        # A screen task: the agent's screen settings (owner API 1.11). Another task: its primary settings. None: the
        # default of that runtime's account.
        self.web_server = web_server
        self.model, self.effort = model, effort
        self.models = []                    # without a model: the pages of model/list (default_model)
        # the features that this process must give as off (features_off); a session with instructions of its own (the
        # agent's own start policy, a standing session) keeps Codex's own, as its terminal session did
        self.off = PRIMARY_OFF.get(needs, ()) if task and instructions is None else ()
        self.features = []                  # the pages of experimentalFeature/list
        self.confirmed = not self.off       # a screen task has no feature check
        # The helper's session UUID names the record file; without one (an older helper) there are no records.
        self.records_path = os.path.join(fleet.HOME, f"screen-{session}.jsonl") if UUID.fullmatch(session or "") else None
        self.records = None
        self.context = {"attempt": int(attempt or 0), "generation": generation}
        self.http = http
        self.thread = self.turn = None
        self.thread_model = None            # the model that thread/start reported, for the screen usage records
        self.child = None
        self.stopping = False
        self.replies = queue.Queue()
        self.pending_input = []
        # What the system ended of this window for lack of memory, as told. One that starts in a window with such an end
        # (its session's runner ended before the words were in its thread) tells it, unless a mark says that a session
        # read it. A runner without the helper's session is a test, or by hand, in another session's window: not its own
        window, self.told = hook_clean.killed()
        if self.told and UUID.fullmatch(session or "") and not hook_clean.marked(window, self.told):
            self.told = 0
        self.steers = {}                    # {thread: the turn/steer of tell_killed that has no end yet}
        self.next_id = 10
        self.turn_started = None
        self.artifacts = Path(fleet.KIT) / "outputs" / task / "computer-use"
        self.desktop = Publisher(agent, task, self.context, http) if needs != "none" else None   # no desktop: no live view

    def request(self, method, params):
        self.next_id += 1
        self.send({"id": self.next_id, "method": method, "params": params})

    def send(self, message):
        self.child.stdin.write(json.dumps(message).encode() + b"\n")
        self.child.stdin.flush()

    def activity(self, tool):
        """The hub's fence of this attempt (hook_activity), at the start and at each tool call. A session of the
        agent's own start policy (keep) ends only at the fence's own refusal, a 4xx, which proves the attempt stale or
        closed: a hub that restarts (each release), is full (503 hub_busy) or does not answer in time leaves it
        running, as its terminal session did, and each of its fleet calls meets the fence itself. Every other task,
        whose desktop control needs the hub's word, stops when the hub does not confirm the attempt."""
        if not self.task:
            return                          # a standing session has no task to fence
        try:
            code, _ = self.http("POST", f"/hook/activity/{self.agent}/{self.task}",
                                dict(self.context, tool_name=tool), timeout=8)
        except (OSError, HTTPException) as exc:
            if not self.keep:
                raise
            code = type(exc).__name__
        if code == 200:
            return
        if self.keep and not (isinstance(code, int) and 400 <= code < 500):
            said = f"Fleet did not confirm this task attempt ({code}); the session goes on."
            self.log.write("activity", text=said)
            print(said, flush=True)
            return
        self.stopping = True
        raise RuntimeError("Fleet refused this task attempt; stop")

    def refused(self, message):
        """The refusal of one request of the server, in its method's own form."""
        params = message.get("params")
        denied = permission_reply(message["method"], params if isinstance(params, dict) else {}, False)
        if denied is None:
            return {"id": message["id"], "error": {"code": -32601,
                    "message": "Use Fleet ask_my_requester for questions; this request is not supported"}}
        return {"id": message["id"], "result": denied}

    def decide(self, message):
        method, params = message["method"], message.get("params", {})
        refused = self.refused(message)
        denied = refused.get("result")
        if denied is None:
            return refused
        # A request from a different task or turn must never inherit this task's consent; a standing session has no
        # requester, and its start policy asks nothing.
        if not self.task or params.get("threadId") != self.thread or \
                (params.get("turnId") and params["turnId"] != self.turn):
            return {"id": message["id"], "result": denied}
        shown = {k:v for k,v in params.items() if k not in ("threadId", "turnId", "itemId")}
        if method == "mcpServer/elicitation/request":
            if permission_reply(method, params, True) == denied:
                return {"id": message["id"], "result": denied}
            meta = params.get("_meta") or {}
            shown = {"server": params.get("serverName"), "message": params.get("message"),
                     "tool": meta.get("tool_name"), "tool_input": meta.get("tool_params"),
                     "risk": meta.get("riskLevel"), "scope": "this Fleet task's native app session"}
        # plan C7: asked again until a decision, a hold or the end of the task, with no limit of its own
        result = fleet.ask_permission(f"/hook/permission/{self.agent}/{self.task}",
                                      dict(self.context, tool_name="Codex " + method, tool_input=shown),
                                      stopped=lambda: self.stopping, send=self.http)
        allowed = bool(result) and result.get("hookSpecificOutput", {}).get("decision", {}).get("behavior") == "allow"
        return {"id": message["id"], "result": permission_reply(method, params, allowed)}

    def ask(self, message):
        print("Waiting for Fleet's runtime permission decision.", flush=True)
        once = threading.Lock()         # one answer: a start can fail after its thread runs

        def work():
            if not once.acquire(blocking=False):
                return
            try:
                answer = self.decide(message)
            except Exception as e:      # a failed ask is a refusal (claude_runner's twin): the turn waits for an answer
                print(f"Fleet refused this request: asking for a decision failed ({type(e).__name__}).", flush=True)
                answer = self.refused(message)
            self.replies.put(answer)
        try:
            threading.Thread(target=work, daemon=True, name="permission").start()
        except (RuntimeError, MemoryError):     # no more threads on this system: a refusal, and the session goes on
            if once.acquire(blocking=False):
                print("Fleet refused this request: no thread could start to ask for a decision.", flush=True)
                self.replies.put(self.refused(message))

    def save_images(self, item):
        paths = []
        result = item.get("result") or {}
        for content in result.get("content", []):
            if content.get("type") != "image" or not content.get("data"):
                continue
            extension = {"image/jpeg":"jpg", "image/png":"png", "image/webp":"webp"}.get(content.get("mimeType"))
            if not extension:
                continue
            raw = base64.b64decode(content["data"], validate=True)
            if len(raw) > 15 * 1024 * 1024:
                raise ValueError("Screenshot exceeds the artifact size limit")
            # A content hash is safe for paths and makes duplicate notifications idempotent.
            filename = "capture-" + hashlib.sha256(raw).hexdigest()[:16] + "." + extension
            self.artifacts.mkdir(parents=True, exist_ok=True)
            path = self.artifacts / filename
            if not path.exists():
                with path.open("xb") as f:
                    f.write(raw)
            paths.append(str(path.relative_to(fleet.KIT)))
        return paths

    def start_turn(self, text):
        self.turn_started = time.monotonic()
        self.state.set(state="running")
        self.log.write("prompt", text=text, bytes=len(text.encode("utf-8")))
        self.send({"id": 3, "method": "turn/start", "params": {
            "threadId": self.thread, "input": [{"type":"text", "text":text}]}})

    def take(self):
        """The helper's messages from the window's inbox: a line is the next turn, or waits for the end of the one
        that runs; a cancel interrupts the turn and keeps the thread."""
        if self.inbox:
            self.inbox.take(self.message)

    def message(self, message):
        """One message of the helper's, before its file leaves the inbox (runner_io.Inbox.take)."""
        self.log.write("inbox", text=message["text"] or message["kind"])
        if message["kind"] == "cancel":
            self.cancel_turn()
        elif message["kind"] == "line":
            self.line(message["text"].strip())
        self.state.count("taken")

    def line(self, text):
        if not text:
            return
        if self.turn_started or not self.thread:    # also before the thread exists
            if text not in self.pending_input:
                self.pending_input.append(text)
        else:
            self.start_turn(text)

    def cancel_turn(self, *_):
        """End the turn that runs and keep the thread (chat_stop, a Pause). Lines that wait are dropped: the helper
        tells again what is still unread."""
        self.pending_input.clear()
        if not self.thread and self.prompt:
            # a cancel before the thread's first turn: the first prompt does not go, and the thread waits idle
            self.prompt = None
            self.state.count("cancels")
            self.log.write("cancel", text="the first prompt does not go")
            return
        if not (self.thread and self.turn_started):
            self.log.write("cancel", text="no turn was running")
            return
        self.cancelling = True
        if self.turn:
            self.interrupt_turn()
        else:
            self.log.write("cancel", text="turn/interrupt waits for the turn's id")

    def interrupt_turn(self):
        """turn/interrupt for the turn of a cancel, once: at the cancel, or when Codex names the turn after it."""
        if self.interrupted or not (self.cancelling and self.thread and self.turn):
            return
        self.interrupted = True
        self.request("turn/interrupt", {"threadId": self.thread, "turnId": self.turn})
        self.log.write("cancel", text="turn/interrupt requested")

    def tell_killed(self, params):
        """A tool call ended (`params` of its item/completed). When the system ended something of this session for lack
        of memory, the thread of that call reads why (hook_clean.KILLED, as a Claude session reads it from that hook):
        turn/steer puts it beside the result, in the turn that runs. It starts no turn: Codex refuses it once the turn
        ended, and drops it when a cancel ends the turn before its next request. Then a later call says it.

        One request at a time for each thread: what the system ends while one has no end yet is told by a later call,
        with all that came until then (steer_ended)."""
        (window, kills), thread, turn = hook_clean.killed(), params.get("threadId"), params.get("turnId")
        if not thread or not turn or self.cancelling:
            return
        if thread in self.steers and self.steers[thread]["turn"] != turn:
            self.steer_ended(thread, self.steers[thread]["taken"])      # its turn is over, and nothing else said how
        if thread in self.steers or kills <= max([self.told, *(steer["kills"] for steer in self.steers.values())]):
            return
        try:
            self.request("turn/steer", {"threadId": thread, "expectedTurnId": turn,
                                        "input": [{"type": "text", "text": hook_clean.KILLED}]})
        except OSError:
            return                          # Codex itself ended: the loop reads what it still said, and then its end
        self.steers[thread] = {"id": self.next_id, "turn": turn, "window": window, "kills": kills, "taken": False}
        self.log.write("memory", killed=kills, text="the system ended something of this session: asked by turn/steer")

    def steer_ended(self, thread, told):
        """The turn/steer of tell_killed in `thread` has its end. told: its words are in the thread, so no call says
        them again, and no later runner of this window. Else a later call says them."""
        steer = self.steers.pop(thread)
        if told:
            self.told = max(self.told, steer["kills"])
            hook_clean.mark(steer["window"], steer["kills"])
        else:
            self.log.write("memory", text="it did not reach its thread: a later call says it")

    def steer_of(self, name, value):
        """The thread whose turn/steer without an end has this id or this turn, or None."""
        return next((thread for thread, steer in self.steers.items() if value and steer[name] == value), None)

    def sigint(self, *_):
        """Ctrl-C in the window: a cancel that the loop makes (cancel_now), never a write in the signal handler, which
        could come while the loop itself writes to the app-server's stdin."""
        self.cancel_now.set()

    def failed(self, text):
        """The error of a session that ends with no failed turn of the runtime: a refused request, no default model,
        or a thread with another model or effort. It writes one record of the kind turn/completed, as a failed turn
        has it, so that the helper gives the hub the error and the result, not only this window's last line."""
        params = {"turn": {"id": "fleet-stop", "status": "failed", "error": {"message": text}}}
        if self.thread:
            params["threadId"] = self.thread
        self.record("turn/completed", params)
        return RuntimeError(text)

    def default_model(self, message):
        """Without a screen model the thread gets the one default of the account's current model list, and that
        entry's default effort when no effort was chosen. It never gets a default of the app-server's configuration,
        which can name a model or an effort that the account has no more. This asks for the list, page for page, and
        reads an entry as lifecycle.codex_model_list does. True when self.model has the default; False while a page
        is on its way. No list, a list without an end, no default and more than one are errors: the runner guesses
        nothing."""
        cursor = None
        if message.get("id") == 4:
            result = message.get("result") if isinstance(message.get("result"), dict) else {}
            page, cursor = result.get("data"), result.get("nextCursor")
            if not isinstance(page, list):
                raise self.failed("Codex model/list gave no list of models")
            self.models.append(page)
            if cursor is None:
                defaults = []
                for entry in (e for part in self.models for e in part if isinstance(e, dict)):
                    name = entry.get("model") or entry.get("id")
                    if entry.get("isDefault") is True and entry.get("hidden") is not True \
                            and isinstance(name, str) and MODEL_NAME.fullmatch(name):
                        defaults.append((name, entry.get("defaultReasoningEffort")))
                if len(defaults) != 1:
                    raise self.failed(f"Codex model/list has {len(defaults)} default models, not one")
                self.model, effort = defaults[0]
                if not self.effort and isinstance(effort, str) and EFFORT_NAME.fullmatch(effort):
                    self.effort = effort
                return True
            if not isinstance(cursor, str) or not cursor or len(self.models) >= 20:
                raise self.failed("Codex model/list did not end")
        self.send({"id": 4, "method": "model/list",
                   "params": dict({"limit": 100, "includeHidden": False}, **({"cursor": cursor} if cursor else {}))})
        return False

    def features_off(self, message):
        """The check of a primary task before its thread: Codex's own feature list of this process must give each
        feature that the task turned off at the process start (PRIMARY_OFF) as off. True when it does, and for a
        screen task, which has no such check; False while a page is on its way. A feature that the list does not
        give, a list without an end and a refused list are no confirmation: the runner starts no thread and no turn."""
        if self.confirmed:
            return True
        cursor = None
        if message.get("id") == 5:
            result = message.get("result") if isinstance(message.get("result"), dict) else {}
            page, cursor = result.get("data"), result.get("nextCursor")
            if not isinstance(page, list):
                raise self.failed("Codex experimentalFeature/list gave no list of features")
            self.features.append(page)
            if cursor is None:
                found = [e for part in self.features for e in part if isinstance(e, dict)]
                on = [name for name in self.off if not any(e.get("name") == name for e in found)
                      or any(e.get("name") == name and e.get("enabled") is not False for e in found)]
                if on:
                    raise self.failed("Codex did not confirm that these features are off: " + ", ".join(on))
                self.confirmed = True
                return True
            if not isinstance(cursor, str) or not cursor or len(self.features) >= 20:
                raise self.failed("Codex experimentalFeature/list did not end")
        self.send({"id": 5, "method": "experimentalFeature/list",
                   "params": dict({"limit": 100}, **({"cursor": cursor} if cursor else {}))})
        return False

    def record(self, method, params):
        """Append one notification to the record file before acting on it. A failed write stops the task,
        because records with a gap could hide a running call from the unknown outcomes of a pause or stop. A standing
        session's file holds its thread and its model only: its records come from its saved thread's rollout, and the
        file would grow for the session's whole life. A session of the agent's own start policy (keep) also keeps its
        turns' ends, by which the helper reads how it ended (threads.runner_end), and nothing else, for the same
        reason."""
        if method not in ("fleet/thread", "fleet/model") and \
                (not self.task or self.keep and method != "turn/completed"):
            return
        if self.records and params.get("threadId") in (None, self.thread):
            self.records.write(json.dumps({"timestamp": time.time(), "method": method, "params": slim(params)}) + "\n")
            self.records.flush()

    def handle(self, message):
        method, params = message.get("method"), message.get("params", {})
        if method in RECORDED and "id" not in message:
            self.record(method, params)
        if method and "id" in message:
            self.ask(message)
        elif message.get("id") in (1, 4, 5):    # initialize; a primary task's feature check; without a model, model/list
            if message.get("error"):
                raise self.failed("Codex initialize failed" if message["id"] == 1 else
                                  ("Codex model/list failed: " if message["id"] == 4 else
                                   "Codex experimentalFeature/list failed: ") + reason(message["error"]))
            if message["id"] == 1:
                self.send({"method":"initialized", "params":{}})
            if not self.features_off(message):
                return
            if not self.model and not self.default_model(message):
                return
            url = self.url or \
                f"{fleet.HUB}/mcp/{self.agent}/{self.context['generation']}/{self.task}/{self.context['attempt']}"
            instruction = (
                f"You are {self.agent} running one Fleet screen task {self.task} on this machine. "
                "Use Fleet MCP tools to read the task, report progress, ask the requester and deliver the result. "
                "Read RULES.md, your profile and the named task. A helper signal means read_messages, not permission. "
                "Use only cua_repl for all UI actions, including Google Chrome as a native app if the browser "
                "extension is unavailable. Never use shell UI scripting, AppleScript or synthetic input. "
                "Use only apps, websites and files needed by the assigned task. Do not use other connectors, "
                "read credentials, change system settings, install software or delegate. "
                "Fleet carries runtime permissions to your requester; never bypass a refusal. "
                "Use Fleet ask_my_requester for questions, not request_user_input. "
                f"Every screenshot returned by cua_repl is saved automatically in outputs/{self.task}/computer-use/ "
                "with a capture-<hash> filename; do not write base64 screenshots yourself. The assigned task decides "
                "its output: its limits on shell use and files come before the output steps of RULES.md. Only when "
                "the task allows it, copy the screenshot that shows the result from that directory into "
                f"outputs/{self.task}/ with the shell and name its path in deliver_result: when you deliver, your "
                f"helper sends the files of outputs/{self.task}/ to the hub, but never its computer-use/ directory. "
                "Do not commit or push. Otherwise leave the automatic captures where they are and deliver the result "
                "in the form that the task asks for. Do not edit the helper, hub, profiles or settings. "
                "When waiting for an answer, end the turn; the helper will send a signal in this same thread. "
                "A final chat message alone does not deliver a Fleet result."
            )
            if self.needs != "screen":      # a primary task: its own instruction, not the screen task's limits
                instruction = primary_instruction(self.agent, self.task, self.needs) if self.task else ""
            # RULES.md first, whole, as every Codex session of the fleet has it (fleet.codex_instructions): until 17
            # November 2026 the thread read it as the folder's AGENTS.md, which Codex cut at 32 KiB. After it, the parts
            # of rules/ that the hub named for this task (FLEET_RULES, hub.stable_extra), as a terminal session's
            # developer instructions have them: Codex builds these again when it compacts the thread, and until 20
            # November 2026 the thread read its parts only as the files that its task text names, which a compaction
            # lost. RULES_ABOVE names the files that are here. The words after it still say to read RULES.md, which a
            # thread without it does; such a thread gets no part either, as a session gets none from codex_instructions.
            rules = fleet.rules_text() if self.instructions is None else ""
            if self.instructions is not None:       # a standing session's own: RULES.md and its parts in it
                instruction = self.instructions
            elif rules:
                parts = rule_parts(self.rules)
                instruction = "\n\n".join([rules] + [text for _, text in parts] +
                                          [rules_above([part for part, _ in parts]), instruction])
            # The owner's direction excludes full Chrome DevTools Protocol access for the browser tools. No AGENTS.md
            # of the folder (fleet.CODEX_NO_FOLDER_RULES): the published one is for a person's coding agent.
            config = {"mcp_servers.fleet.url":url,"mcp_servers.fleet.tool_timeout_sec":120,
                      "mcp_servers.fleet.default_tools_approval_mode":"approve",
                      "features.browser_use_full_cdp_access":False,"project_doc_max_bytes":0}
            if self.web_server is not None:
                config.update(fleet.codex_options(fleet.WEB_SERVER, {fleet.WEB_SERVER: self.web_server}))
            if not self.url:
                # an app-server task (no fleet address of its own) has no sub-agents, as before R18; a task of the
                # agent's own policy and the manager keep Codex's own, and the owner chat turns them off at its start
                config["features.multi_agent"] = False
            if os.environ.get("FLEET_SESSION_TOKEN"):     # owner API 1.12: the session credential, from the environment
                config["mcp_servers.fleet.bearer_token_env_var"] = "FLEET_SESSION_TOKEN"
            # A primary task's thread is a saved session of the primary Codex, which the primary usage reading counts
            # (usage.transcript_tokens). A screen thread stays ephemeral; its token notifications are its count.
            # In the box of a Mac task session (fleet.MAC_BOX_MARK), which allows no second sandbox in it, Codex's own
            # would fail each command ("sandbox_apply: Operation not permitted"): the box is the thread's sandbox there,
            # as the start policy of each Codex task outside the app-server runner names it (--sandbox
            # danger-full-access: lifecycle.start_forms). A primary task's box keeps the write limits of workspace-write
            # (fleet.mac_task_sandbox_profile, confined); a write outside them fails in the box and asks nobody, where
            # workspace-write asked the requester to escalate
            boxed = os.environ.get("FLEET_MAC_BOX") == "1"
            params = {"cwd":fleet.KIT,"approvalPolicy":self.approval or "on-request",
                      "sandbox":"danger-full-access" if boxed else self.sandbox or "workspace-write",
                      "ephemeral":not self.saved,"developerInstructions":instruction,"config":config}
            if self.model:              # the task's own settings (screen or primary), set for the whole thread
                params["model"] = self.model
            if self.provider:           # a local model's server (fleet.codex_local)
                params["modelProvider"] = self.provider
            if self.effort:
                config["model_reasoning_effort"] = self.effort
            if self.resume:                 # a standing session's thread, continued with the same settings
                params.pop("ephemeral")
                params["threadId"] = self.resume
            self.send({"id":2,"method":"thread/resume" if self.resume else "thread/start","params":params})
        elif message.get("id") == 2:
            if message.get("error"):
                raise self.failed(f"Codex {'thread/resume' if self.resume else 'thread/start'} failed: " +
                                  reason(message["error"]))
            result = message["result"]
            self.thread = result["thread"]["id"]
            print("Fleet screen thread " + self.thread, flush=True)
            # the thread's id, by which the helper finds a saved thread's rollout (threads.runner_thread)
            self.record("fleet/thread", {"threadId": self.thread})
            self.state.set(session=self.thread)
            self.log.write("thread", id=self.thread, resumed=bool(self.resume) or None)
            # The runtime's own report of the thread's model and effort; never the requested values.
            model, effort = result.get("model"), result.get("reasoningEffort")
            if isinstance(model, str):
                self.record("fleet/model", {"threadId": self.thread, "model": model, "effort": effort})
            self.thread_model = model if isinstance(model, str) and model else None
            if self.model and model != self.model:
                raise self.failed(f"Codex started the thread with model {model}, not the requested {self.model}")
            if self.effort and effort != self.effort:
                raise self.failed(f"Codex started the thread with effort {effort}, not the requested {self.effort}")
            if self.prompt:
                self.start_turn(self.prompt)
            elif self.pending_input:
                self.start_turn("\n".join(self.pending_input))
                self.pending_input.clear()
            else:
                self.state.set(state="idle")    # a continued thread waits for its first line
        elif message.get("id") == 3:
            if message.get("error"):
                raise self.failed("Codex turn/start failed: " + reason(message["error"]))
            self.turn = message["result"]["turn"]["id"]
            self.interrupt_turn()           # a cancel that came before the turn's id
        elif thread := self.steer_of("id", message.get("id")):
            self.steers[thread]["taken"] = not message.get("error")
            if message.get("error"):
                self.steer_ended(thread, False)
        elif method == "turn/started":
            self.turn = params.get("turn", {}).get("id", self.turn)
            self.interrupt_turn()
        elif method == "thread/tokenUsage/updated" and params.get("threadId") == self.thread and self.needs == "screen":
            try:
                record_screen_usage(fleet.KIT, self.agent, self.thread, params["tokenUsage"], model=self.thread_model)
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
                print("Screen token counts could not be saved: " + type(exc).__name__, flush=True)
        elif method == "item/started":
            item = params.get("item", {})
            if item.get("type") in ("mcpToolCall", "commandExecution", "fileChange"):
                self.activity(item.get("tool") or item["type"])
        elif method == "item/completed":
            item = params.get("item", {})
            if item.get("type") == "agentMessage":
                print(runner_io.pane(item.get("text", "")), flush=True)
            elif item.get("type") == "mcpToolCall":
                paths = self.save_images(item)
                print(runner_io.pane("Tool " + str(item.get("tool")) + ": " + str(item.get("status"))), flush=True)
                for path in paths:
                    print("Screenshot: " + path, flush=True)
            elif item.get("type") == "userMessage" and params.get("threadId") in self.steers \
                    and json.dumps(hook_clean.KILLED) in json.dumps(item):
                self.steer_ended(params["threadId"], True)      # it stands in the thread now, however the turn ends
            if item.get("type") in ("mcpToolCall", "commandExecution", "fileChange"):
                self.tell_killed(params)
        elif method == "turn/completed":
            self.turn = None
            self.turn_started = None
            turn = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            self.log.write("result", status=turn.get("status"), text=reason(turn.get("error")) or None)
            thread = self.steer_of("turn", turn.get("id"))
            if thread and (turn.get("status") != "completed" or self.steers[thread]["taken"]):
                # without the answer to its request yet, a turn that completed waits for it: it can be a refusal
                self.steer_ended(thread, turn.get("status") == "completed")
            self.state.count("turns")
            if self.cancelling:
                self.cancelling = self.interrupted = False
                self.state.count("cancels")
                self.pending_input.clear()
            if turn.get("error") or turn.get("status") == "failed":
                # The helper's own rule (threads.py): only a usage limit passes by itself. Each other failed turn
                # ends the session, with the runtime's records of it: a signal that waits or comes later starts no
                # turn, and the task's requester decides.
                if not self.keep and not Translator("codex_app").app_error(turn.get("error"))["retryable"]:
                    raise RuntimeError("Codex turn failed, and the session ends: " + reason(turn.get("error")))
                print("Turn failed; no automatic replay. Waiting for a Fleet signal.", flush=True)
            if self.pending_input:
                text, self.pending_input = "\n".join(self.pending_input), []
                self.start_turn(text)
            else:
                self.state.set(state="idle")

    def close(self):
        self.state.set(state="ended")
        self.log.write("ended")
        if self.desktop:
            self.desktop.close()
        if self.records:
            self.records.close()
            self.records = None
        if not self.child:
            return
        if self.child.poll() is None:
            try:
                if self.thread and self.turn:
                    self.request("turn/interrupt", {"threadId":self.thread,"turnId":self.turn})
                self.child.stdin.close()
                self.child.wait(timeout=5)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                pass
        # Own process group only, including any commands still running after app-server exits.
        try:
            os.killpg(self.child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            self.child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(self.child.pid, signal.SIGKILL)
            self.child.wait(timeout=3)

    def program_argv(self):
        """The app-server's command: the features that this process turns off (none for a screen task); AUTONOMY.md
        decision 41: no request_user_input to refuse (decide) either, so the model never reaches for it; the plan tool
        for a task only, whose turn/plan/updated is the task's plan in the owner's app (a standing session is no task);
        no memory of Codex's own (lifecycle.RUNTIMES "memory_off"), a screen task's included; and then the agent's own
        words (its catalog servers, its shell's variables)."""
        overrides = [x for name in self.off for x in ("-c", f"features.{name}=false")]
        overrides += fleet.CODEX_NO_ASKING + (fleet.CODEX_PLAN if self.task else []) + fleet.CODEX_NO_MEMORY + \
            self.overrides
        return [self.command, "app-server", *overrides, "--stdio"]

    def run(self):
        self.activity("screen runner start")  # Reject a closed/stale task before launching the runtime.
        if self.desktop:
            self.desktop.start()
        if self.records_path:
            os.makedirs(fleet.HOME, mode=0o700, exist_ok=True)
            fd = os.open(self.records_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self.records = os.fdopen(fd, "a", encoding="utf-8")
        # the program never gets the session's credential as a variable of its own: its fleet server reads it by
        # name (bearer_token_env_var), which Codex's own shell does not see (fleet.codex_env)
        self.child = subprocess.Popen(self.program_argv(), cwd=fleet.KIT,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr, start_new_session=True)
        self.log.write("start", program=os.path.basename(self.command), pid=self.child.pid, window=self.window)
        self.state.set(child=self.child.pid)
        def stop(_signum, _frame):
            self.stopping = True
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, stop)
        signal.signal(signal.SIGINT, self.sigint)           # Ctrl-C ends the turn, and the session stays
        selector = selectors.DefaultSelector()
        selector.register(self.child.stdout, selectors.EVENT_READ, "server")
        if not self.inbox:          # a runner started by hand reads its lines from its terminal
            selector.register(sys.stdin, selectors.EVENT_READ, "inbox")
        decoder = JsonLines()
        self.send({"id":1,"method":"initialize","params":{
            "clientInfo":{"name":"agent_fleet_screen","version":"1"},
            "capabilities":{"experimentalApi":True}}})
        try:
            while not self.stopping:
                while not self.replies.empty():
                    self.send(self.replies.get_nowait())
                if self.cancel_now.is_set():
                    self.cancel_now.clear()
                    self.cancel_turn()
                for key, _ in selector.select(0.1 if self.inbox else 0.5):
                    if key.data == "server":
                        part = os.read(self.child.stdout.fileno(),65536)
                        if not part:
                            return self.child.wait(timeout=5)
                        for msg in decoder.feed(part):
                            self.handle(msg)
                    else:
                        self.line(sys.stdin.readline().strip())
                self.take()
            return 0
        finally:
            selector.close()
            self.close()


def prompt_from(path):
    """The task's first prompt from its mode-600 file (fleet.session_command), which is removed once it is read. A
    window command carries 16 KiB at most, and the prompt holds the list of the task's repositories (up to 500). Each
    character as it was written, line ends included, as --prompt gave it."""
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    try:
        os.remove(path)
    except OSError:
        pass
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    given = parser.add_mutually_exclusive_group(required=False)
    given.add_argument("--prompt-file", help="the first prompt, from a file that the runner removes once it read it")
    given.add_argument("--prompt", help="the first prompt itself, as a helper of before 16 November 2026 gives it")
    parser.add_argument("--model")
    parser.add_argument("--effort")
    parser.add_argument("--needs", choices=("none", "browser", "screen"), default="screen")
    parser.add_argument("--window", choices=STANDING, help="a standing session's window, which has no task")
    parser.add_argument("--mcp-url", help="a standing session's fleet address")
    parser.add_argument("--sandbox", help="the agent's start policy: Codex's --sandbox")
    parser.add_argument("--approval", help="the agent's start policy: Codex's --ask-for-approval")
    parser.add_argument("--resume", help="the thread that a standing session continues")
    parser.add_argument("--instructions-file", help="a standing session's developer instructions, from a file that "
                                                    "the runner removes once it read it")
    parser.add_argument("--keep-on-failure", action="store_true", help="a failed turn waits for the next line")
    parser.add_argument("--runner-dir", help="the window's control folder (runner_io), whose name is the window's")
    parser.add_argument("--model-provider", help="a local model's server: the thread's model provider")
    parser.add_argument("--credential", action="store_true",
                        help="the session's credential is in FLEET_SESSION_TOKEN: no start without it")
    web = parser.add_mutually_exclusive_group()
    web.add_argument("--public-web", action="store_true")
    web.add_argument("--allow-hosts")
    parser.add_argument("overrides", nargs="*", help='after "--": more "-c" words of the process start')
    args = parser.parse_args()
    # FLEET_WEB_HOSTS (fleet.session_command): the fleet_web server's hosts as JSON, null for every public host, and
    # empty for no server. A helper gives them as a variable, which a runner from before ignores; the options stay.
    web_server = None
    if args.public_web:
        web_server = {"web_fetch": None}
    elif args.allow_hosts is not None:
        web_server = {"web_fetch": args.allow_hosts.split(",") if args.allow_hosts else []}
    elif os.environ.get("FLEET_WEB_HOSTS"):
        try:
            hosts = json.loads(os.environ["FLEET_WEB_HOSTS"])
        except ValueError:
            hosts = False
        if hosts is not None and not (isinstance(hosts, list) and all(isinstance(h, str) for h in hosts)):
            fleet.die("FLEET_WEB_HOSTS is not null or a list of hosts")
        web_server = {"web_fetch": hosts}
    if args.prompt is None and args.prompt_file:
        try:
            args.prompt = prompt_from(args.prompt_file)
        except (OSError, ValueError) as exc:     # ValueError: text that is not UTF-8
            fleet.die(f"the task's prompt cannot be read from {args.prompt_file}: {exc}")
    if args.credential and not os.environ.get("FLEET_SESSION_TOKEN"):
        fleet.die("the session's credential did not reach its runner")
    if args.prompt is None and not (args.window and args.resume):
        fleet.die("a session that does not continue its thread needs its first prompt")
    instructions = None
    if args.instructions_file:
        try:
            instructions = prompt_from(args.instructions_file)
        except (OSError, ValueError) as exc:
            fleet.die(f"the session's instructions cannot be read from {args.instructions_file}: {exc}")
    agent = os.environ.get("FLEET_AGENT", "")
    fleet.AGENT = agent or None         # its hook calls send the agent key (owner API 1.12)
    # This runner drives one runtime, the one the fleet speaks app-server to (lifecycle.APP_SERVER_RUNTIME), and
    # names it as the owner reads it.
    label = lifecycle.runtime_fact(lifecycle.APP_SERVER_RUNTIME, "label", lifecycle.APP_SERVER_RUNTIME)
    if args.needs == "screen":
        # one of the fixed paths, never a program team.json names
        command = lifecycle.screen_program(fleet.agent_conf(agent))
        if not command or not Path(command).is_file():
            fleet.die(f"the configured {label} screen runner is not installed")
    else:                               # the primary runtime: the executable of the helper's own runtime status
        command = lifecycle.exe(lifecycle.APP_SERVER_RUNTIME)
        if not command:
            fleet.die(f"the {label} runtime is not installed")
    # FLEET_RULES: the parts of the rules that the hub named for this task, joined by commas (fleet.session_command)
    folder = args.runner_dir or None
    window = os.path.basename(folder) if folder else args.window or os.environ.get("FLEET_TASK", "")
    session = os.environ.get("FLEET_SESSION", "")
    log = runner_io.RingLog(runner_io.log_path(agent, window) if agent and window else None, session=session or None)
    task = "" if args.window else os.environ.get("FLEET_TASK", "")
    runner = Runner(agent, task, os.environ.get("FLEET_ATTEMPT", "0"), os.environ.get("FLEET_GENERATION", ""),
                    args.prompt, command,
                    session=session, model=args.model, effort=args.effort, needs=args.needs, web_server=web_server,
                    rules=[part for part in os.environ.get("FLEET_RULES", "").split(",") if part],
                    window=args.window, url=args.mcp_url, sandbox=args.sandbox, approval=args.approval,
                    resume=args.resume, instructions=instructions, overrides=args.overrides, folder=folder, log=log,
                    keep=args.keep_on_failure, provider=args.model_provider)
    try:
        return runner.run()
    except (OSError, ValueError, RuntimeError) as exc:
        print("Fleet screen task stopped: " + str(exc), file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
