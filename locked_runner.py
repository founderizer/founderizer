#!/usr/bin/env python3
"""One locked Codex session in Codex's app-server; standard library only (CHAT-APPS.md 7.2, AUTONOMY.md P10).

A locked session (a closed conversation, or a task of an agent whose Shell box is off) runs Codex at a version that
passed the lockdown test, with only the Fleet tools and only the hub's text. The helper builds its start
(fleet.locked_codex_command) and writes it into a mode-600 file, which this runner reads and removes: the program, the
options that lock it, the features that Codex must give as off, and the first turn's text, if it has one. The
session's own CODEX_HOME is an argument, so that the helper's sweep keeps it while the window lives. The session
credential comes from the window's env file as FLEET_SESSION_TOKEN.

Why the app-server and not Codex's terminal UI: the terminal UI adds its own `codex_tui` tools (create_thread,
send_message_to_thread, create_worktree and more) to every thread, and no option takes them away (Codex 0.171).

The runner:
- starts the program with an environment of its own: LANG, PATH, the session's home as its HOME and its CODEX_HOME,
  and the credential, and no other variable of the window;
- starts no thread until Codex's own feature list gives each feature of the start as off;
- refuses each request of the server (an approval, a question, a form, a dynamic tool call, a sign-in refresh): a
  locked session asks nobody and runs nothing;
- starts a turn for each line that the helper types into its window, in the same thread, one at a time;
- appends the thread's notifications to the record file of the start, when it names one (a task's session), in the
  form of screen_runner.py, which the helper reads (threads.py, runtime "codex_app").
"""
import json
import os
import selectors
import signal
import subprocess
import sys
import time

from threads import APP_TEXT

# The notifications that the helper turns into thread records, as screen_runner.py records them.
RECORDED = ("item/started", "item/completed", "turn/completed", "turn/plan/updated", "error",
            "account/rateLimits/updated")
CHILD_ENV = ("LANG",)               # the only variable of the window that reaches the program, beside its own


def slim(value):
    """A notification as one record line: no base64 media, and long text clipped (screen_runner.slim)."""
    if isinstance(value, dict):
        return {k: slim(v) for k, v in value.items()
                if not (k == "blob" or (k == "data" and value.get("type") in ("image", "audio")) or
                        (isinstance(v, str) and v.startswith("data:") and ";base64," in v[:200]))}
    if isinstance(value, list):
        return [slim(v) for v in value]
    return value[:APP_TEXT] + "…" if isinstance(value, str) and len(value) > APP_TEXT else value


def read_start(path):
    """The start of the helper from its mode-600 file, which this removes at once."""
    try:
        with open(path, encoding="utf-8") as f:
            start = json.load(f)
    finally:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    for key in ("program", "options", "off"):
        if key not in start:
            raise ValueError(f"the locked start has no {key}")
    return start


def child_env(home, environ):
    """The environment of the program: only what it needs, never a key or a variable of the window. Its HOME is its
    own session home too, so that no file of the user's home (~/.agents/skills, a shell's profile) is in its reach."""
    env = {name: environ[name] for name in CHILD_ENV if environ.get(name)}
    env.update(PATH="/usr/bin:/bin", CODEX_HOME=home, HOME=home)
    if environ.get("FLEET_SESSION_TOKEN"):
        env["FLEET_SESSION_TOKEN"] = environ["FLEET_SESSION_TOKEN"]
    return env


class Locked:
    def __init__(self, start, home, out=sys.stdout):
        self.start, self.home, self.out = start, home, out
        self.child = self.records = None
        self.thread = self.turn = None
        self.features, self.waiting, self.stopping = [], [], False
        self.next_id = 10

    def say(self, text):
        print(text, file=self.out, flush=True)

    def send(self, message):
        self.child.stdin.write(json.dumps(message).encode() + b"\n")
        self.child.stdin.flush()

    def record(self, method, params):
        if self.records and params.get("threadId") in (None, self.thread):
            self.records.write(json.dumps({"timestamp": time.time(), "method": method, "params": slim(params)}) + "\n")
            self.records.flush()

    def failed(self, text):
        """An end with no failed turn of the program: one record of the kind turn/completed, so that the helper gives
        the hub the reason (screen_runner.failed)."""
        params = {"turn": {"id": "fleet-stop", "status": "failed", "error": {"message": text}}}
        if self.thread:
            params["threadId"] = self.thread
        self.record("turn/completed", params)
        return RuntimeError(text)

    def refuse(self, message):
        """Each request of the server: refused. A locked session has no approval, question, form or tool of its own
        to answer, and a refusal never runs anything."""
        self.send({"id": message["id"], "error": {"code": -32000,
                                                  "message": "a locked Fleet session refuses this request"}})
        self.say(f"Refused the request {str(message.get('method'))[:80]}.")

    def start_turn(self, text):
        self.next_id += 1
        self.turn = "starting"
        self.send({"id": self.next_id, "method": "turn/start",
                   "params": {"threadId": self.thread, "input": [{"type": "text", "text": text}]}})

    def take(self, text):
        """A line of the helper: a turn now, or after the turn that runs."""
        if self.turn or not self.thread:
            if text not in self.waiting:
                self.waiting.append(text)
        else:
            self.start_turn(text)

    def check_features(self, message):
        """Codex's own feature list of this process must give each feature of the start as off before any thread
        starts. A feature that the list does not give, a list without an end and a refused list are no confirmation.
        True once confirmed; False while a page is on its way."""
        cursor = None
        if message is not None:
            result = message.get("result") if isinstance(message.get("result"), dict) else {}
            page, cursor = result.get("data"), result.get("nextCursor")
            if message.get("error") or not isinstance(page, list):
                raise self.failed("Codex gave no list of its features")
            self.features.append(page)
            if cursor is None:
                found = [e for part in self.features for e in part if isinstance(e, dict)]
                on = [name for name in self.start["off"] if not any(e.get("name") == name for e in found)
                      or any(e.get("name") == name and e.get("enabled") is not False for e in found)]
                if on:
                    raise self.failed("Codex did not confirm that these features are off: " + ", ".join(on))
                return True
            if not isinstance(cursor, str) or not cursor or len(self.features) >= 20:
                raise self.failed("Codex's list of its features did not end")
        self.send({"id": 2, "method": "experimentalFeature/list",
                   "params": dict({"limit": 100}, **({"cursor": cursor} if cursor else {}))})
        return False

    def start_thread(self):
        params = {"cwd": self.start.get("cwd") or os.getcwd(), "approvalPolicy": "never", "sandbox": "read-only",
                  "ephemeral": True}
        if self.start.get("model"):
            params["model"] = self.start["model"]
        if self.start.get("effort"):
            params["config"] = {"model_reasoning_effort": self.start["effort"]}
        self.send({"id": 3, "method": "thread/start", "params": params})

    def handle(self, message):
        method, params = message.get("method"), message.get("params") or {}
        if method in RECORDED and "id" not in message:
            self.record(method, params)
        if method and "id" in message:
            return self.refuse(message)
        if message.get("id") == 1:
            if message.get("error"):
                raise self.failed("Codex refused to start: " + str(message["error"].get("message"))[:200])
            self.send({"method": "initialized", "params": {}})
            if self.check_features(None):
                self.start_thread()
        elif message.get("id") == 2:
            if self.check_features(message):
                self.start_thread()
        elif message.get("id") == 3:
            if message.get("error"):
                raise self.failed("Codex did not start the thread: " + str(message["error"].get("message"))[:200])
            self.thread = message["result"]["thread"]["id"]
            model = message["result"].get("model")
            self.record("fleet/model", {"threadId": self.thread, "model": model,
                                        "effort": message["result"].get("reasoningEffort")})
            if self.start.get("model") and model != self.start["model"]:
                raise self.failed(f"Codex started the thread with model {model}, not {self.start['model']}")
            self.say(f"Locked Fleet session, thread {self.thread}.")
            if self.start.get("first"):
                self.start_turn(self.start["first"])
            elif self.waiting:
                self.start_turn(self.waiting.pop(0))
        elif message.get("id", 0) > 10 and "id" in message:
            if message.get("error"):
                raise self.failed("Codex did not start the turn: " + str(message["error"].get("message"))[:200])
        elif method == "item/completed":
            item = params.get("item") or {}
            if item.get("type") == "agentMessage":
                self.say(item.get("text", ""))
            elif item.get("type") == "mcpToolCall":
                self.say("Tool " + str(item.get("tool")) + ": " + str(item.get("status")))
        elif method == "turn/completed":
            self.turn = None
            turn = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            if turn.get("error") or turn.get("status") == "failed":
                # no replay of its own: the next line of the helper starts the next turn
                self.say("The turn failed; waiting for the next line.")
            if self.waiting:
                self.start_turn(self.waiting.pop(0))

    def run(self, inbox=sys.stdin):
        if self.start.get("records"):
            fd = os.open(self.start["records"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self.records = os.fdopen(fd, "a", encoding="utf-8")
        self.child = subprocess.Popen([self.start["program"], "app-server", *self.start["options"], "--stdio"],
                                      cwd=self.start.get("cwd") or None, env=child_env(self.home, os.environ),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      start_new_session=True)

        def stop(_signum, _frame):
            self.stopping = True
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, stop)
        selector = selectors.DefaultSelector()
        selector.register(self.child.stdout, selectors.EVENT_READ, "server")
        selector.register(inbox, selectors.EVENT_READ, "inbox")
        self.send({"id": 1, "method": "initialize", "params": {
            "clientInfo": {"name": "agent_fleet_locked", "version": "1"}, "capabilities": {"experimentalApi": True}}})
        buffer = b""
        try:
            while not self.stopping:
                for key, _ in selector.select(0.5):
                    if key.data == "server":
                        part = os.read(self.child.stdout.fileno(), 65536)
                        if not part:
                            return self.child.wait(timeout=5)
                        buffer += part
                        while b"\n" in buffer:
                            line, buffer = buffer.split(b"\n", 1)
                            if line.strip():
                                self.handle(json.loads(line))
                    else:
                        text = inbox.readline()
                        if not text:
                            selector.unregister(inbox)
                        elif text.strip():
                            self.take(text.strip())
            return 0
        finally:
            selector.close()
            self.close()

    def close(self):
        if self.records:
            self.records.close()
        if self.child and self.child.poll() is None:
            try:
                self.child.stdin.close()
            except OSError:
                pass
            try:
                self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
                    try:
                        os.killpg(self.child.pid, sig)
                        self.child.wait(timeout=wait)
                        break
                    except (ProcessLookupError, subprocess.TimeoutExpired):
                        continue


def main():
    if len(sys.argv) != 5 or sys.argv[1] != "--home" or sys.argv[3] != "--start":
        print("usage: locked_runner.py --home DIR --start FILE", file=sys.stderr)
        return 2
    try:
        return Locked(read_start(sys.argv[4]), sys.argv[2]).run()
    except (OSError, ValueError, RuntimeError) as exc:
        print("The locked Fleet session stopped: " + str(exc)[:300], file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
