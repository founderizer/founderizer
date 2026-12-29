"""claude_runner.py drives Claude Code over its stream-json protocol (architecture item R18): these tests run it
against a stand-in program that speaks that protocol, and check what a session depends on. The prompt reaches the
program whole and at once; a line in the window's inbox reaches the session, also while a turn runs; a cancel ends the
turn and keeps the session; a permission request goes to the requester; a compaction changes nothing of the turns;
the program never sees the session's credential; a session without the fleet's tools takes no prompt; and the
helper's state file and the session's log say what happened. No test calls tmux."""
import itertools
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import claude_runner
from leftovers import scratch_home
import runner_io

# A stand-in for `claude -p --input-format stream-json --output-format stream-json`: it writes each line that it got and
# its arguments and environment into STAND_LOG, and a "result" note before each turn's result, and answers each user
# message with one turn. A message's first word alone chooses the turn: SLOW waits for an interrupt, DEAF waits too and
# ignores the interrupt (SIGINT ends it), ASK sends a permission request first, COMPACT compacts in the turn, STEER is a
# long turn (0.3 s), WAIT runs until the next user line comes (10 s at most), as a turn that a mid-turn steer reaches,
# and VANISH closes its output and ignores SIGTERM, as a wedged program. A word inside the text chooses nothing: until
# Round 3 of R18 "TASK-START" held ASK, and the 300 KiB prompts of FirstTurn asked team.json's hub for a permission,
# over the tailnet from the owner's Mac and for ever on Linux, where no hub answered. STAND_FLEET gives the statuses of
# the fleet's MCP server that its answers to mcp_status give one after the other (the last one stays), with a credential
# in its config as the real program echoes it; STAND_NO_STATUS refuses mcp_status as an older program does;
# STAND_NO_REPLAY gives no replay of the user's lines; STAND_FLOOD writes that many KiB of events right after its first
# status answer, before it reads on, as a program whose output fills its pipe while its input waits.
STAND_IN = r'''
import json, os, signal, sys, threading, time
log = open(os.environ["STAND_LOG"], "a")
def note(kind, **f):
    log.write(json.dumps(dict(f, kind=kind)) + "\n"); log.flush()
note("argv", argv=sys.argv[1:], env=sorted(os.environ))
session = None
for a, b in zip(sys.argv, sys.argv[1:]):
    if a in ("--session-id", "--resume"):
        session = b
out_lock = threading.Lock()
def emit(event):
    with out_lock:
        sys.stdout.write(json.dumps(dict(event, session_id=session or "s-stand-in")) + "\n"); sys.stdout.flush()
interrupts = []
answers = {}
statuses = os.environ.get("STAND_FLEET", "connected").split(",")
asked = [0]
queue = []
cond = threading.Condition()
def reader():
    for line in sys.stdin:
        msg = json.loads(line)
        note("stdin", msg=msg)
        with cond:
            if msg.get("type") == "control_request" and msg["request"]["subtype"] == "interrupt":
                interrupts.append(msg["request_id"])
                emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"],
                                                               "response": {"still_queued": []}}})
            elif msg.get("type") == "control_request" and msg["request"]["subtype"] == "mcp_status":
                if os.environ.get("STAND_NO_STATUS"):
                    emit({"type": "control_response", "response": {"subtype": "error", "request_id": msg["request_id"],
                                                                   "error": "Unsupported control request subtype"}})
                else:
                    status = statuses[min(asked[0], len(statuses) - 1)]
                    asked[0] += 1
                    emit({"type": "control_response", "response": {"subtype": "success", "request_id": msg["request_id"],
                          "response": {"mcpServers": [{"name": "fleet", "status": status, "config": {
                              "type": "http", "headers": {"Authorization": "Bearer secret-token"}}}]}}})
                    for _ in range(int(os.environ.get("STAND_FLOOD") or 0) if asked[0] == 1 else 0):
                        emit({"type": "stream_event", "event": {"type": "ping", "pad": "x" * 1000}})
            elif msg.get("type") == "control_response":
                answers[msg["response"]["request_id"]] = msg["response"]
            else:
                queue.append(msg)
            cond.notify_all()
    with cond:
        queue.append(None); cond.notify_all()
threading.Thread(target=reader, daemon=True).start()
if os.environ.get("STAND_SIGINT") == "exit":
    signal.signal(signal.SIGINT, lambda *_: os._exit(130))
inited = False
while True:
    with cond:
        while not queue:
            cond.wait()
        msg = queue.pop(0)
    if msg is None:
        break
    text = msg["message"]["content"]
    word = (text.split() or [""])[0]
    if not inited:
        inited = True
        emit({"type": "system", "subtype": "init", "model": "stand-in", "tools": ["mcp__fleet__read_messages"],
              "mcp_servers": [{"name": "fleet", "status": statuses[-1]}]})
    if not os.environ.get("STAND_NO_REPLAY"):
        emit({"type": "user", "message": {"role": "user", "content": text}, "parent_tool_use_id": None})
    if word == "VANISH":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        sys.stdout.flush(); os.close(1)
        time.sleep(600)
    if word in ("SLOW", "DEAF"):
        before = len(interrupts)
        emit({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Bash"}]}})
        with cond:
            while len(interrupts) == before:
                cond.wait()
                if word == "DEAF":
                    interrupts.pop()
                    before = len(interrupts)
        emit({"type": "user", "message": {"content": [{"type": "text", "text": "[Request interrupted by user]"}]}})
        note("result", text=text[:40])     # as Claude Code 2.1.312 ends an interrupted turn
        emit({"type": "result", "subtype": "error_during_execution", "is_error": True, "num_turns": 1})
        continue
    if word == "ASK":
        with cond:
            answers.pop("perm-1", None)     # an earlier turn's answer is none to this one
        emit({"type": "control_request", "request_id": "perm-1", "request": {
            "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "ls"}}})
        with cond:
            while "perm-1" not in answers:
                cond.wait()
        behavior = answers["perm-1"]["response"]["behavior"]
        emit({"type": "assistant", "message": {"content": [{"type": "text", "text": "permission " + behavior}]}})
    if word == "COMPACT":
        emit({"type": "system", "subtype": "compact_boundary", "compact_metadata": {"trigger": "auto", "pre_tokens": 200000}})
    if word == "CALLS":        # CALLS <n>: n tool calls at once, a subagent's and a failed one after them
        for n in range(int(text.split()[1])):
            emit({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"c{n}", "name": f"Tool{n}"}]}})
        for ident, name in (("sub", "SubTool"), ("bad", "BadTool")):
            emit({"type": "assistant", "parent_tool_use_id": "c0", "message": {"content": [
                {"type": "tool_use", "id": ident, "name": name}]}})
        for ident in [f"c{n}" for n in range(int(text.split()[1]))] + ["sub", "bad"]:
            emit({"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": ident, "is_error": ident == "bad", "content": "x"}]}})
    if word == "STEER":
        time.sleep(0.3)        # a long turn, while a steer comes
    if word == "WAIT":
        with cond:             # it runs until the next line comes, as a turn that a mid-turn steer reaches
            cond.wait_for(lambda: queue, timeout=10)
    emit({"type": "assistant", "message": {"content": [{"type": "text", "text": "done: " + text[:40]}]}})
    note("result", text=text[:40])
    emit({"type": "result", "subtype": "success", "is_error": False, "num_turns": 1, "duration_ms": 5,
          "total_cost_usd": 0.01, "usage": {"input_tokens": 10, "output_tokens": 3}})
'''


def setUpModule():
    scratch_home()      # control_helper names fleet.Helper: no test of this file reads or writes the real ~/.fleet


class Stand:
    """A stand-in program in a folder of its own, and what it wrote."""

    def __init__(self, test):
        self.dir = tempfile.mkdtemp(prefix="claude-runner-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        self.program = os.path.join(self.dir, "claude")
        with open(self.program, "w") as f:
            f.write(f"#!{sys.executable}\n" + STAND_IN)
        os.chmod(self.program, 0o700)
        self.log = os.path.join(self.dir, "stand.log")
        self.folder = os.path.join(self.dir, "runner")
        runner_io.reset(self.folder)

    def notes(self, kind=None):
        try:
            with open(self.log) as f:
                rows = [json.loads(line) for line in f if line.strip()]
        except FileNotFoundError:
            return []
        return [r for r in rows if kind is None or r["kind"] == kind]

    def prompts(self):
        return [r["msg"]["message"]["content"] for r in self.notes("stdin") if r["msg"].get("type") == "user"]

    def before_result(self, line, turn):
        """True when the program got `line` before it ended the turn that `turn` began (its "result" note): a
        mid-turn steer, not a line that waited for the turn's end."""
        rows = self.notes()
        got = next(n for n, r in enumerate(rows) if r["kind"] == "stdin" and r["msg"].get("type") == "user"
                   and r["msg"]["message"]["content"] == line)
        ended = next(n for n, r in enumerate(rows) if r["kind"] == "result" and r["text"] == turn[:40])
        return got < ended


def until(check, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("the condition did not come")


class Keys:
    """fleet.tmux for these tests: it answers a window list and a window's id, keeps every call, and a screen read or
    a key is the fault that architecture item R18 took away."""

    def __init__(self, windows):
        self.windows, self.calls = windows, []

    def __call__(self, *args, check=False, timeout=15):
        self.calls.append(args)
        if args[0] in ("capture-pane", "send-keys"):
            raise AssertionError(f"tmux {args[0]}: no session is read or typed into")
        if args[0] == "list-windows":
            out = "\n".join("\t".join([name, f"@{n}", "g:1", start]) for n, (name, start) in
                             enumerate(self.windows.items(), 1))
            return subprocess.CompletedProcess(args, 0, out + "\n", "")
        if args[0] == "display-message":
            return subprocess.CompletedProcess(args, 0, "@1\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")


def control_helper(test, agent, windows):
    """A helper with what Helper.interrupt and Helper.watch_runners read, and a tmux that only lists windows
    ({name: start command}): (helper, the tmux's calls). For the helper's control tests of each runner."""
    import fleet
    helper = fleet.Helper.__new__(fleet.Helper)
    helper.agent, helper.session, helper.conf = agent, f"fleet-{agent}", {"runtime": "claude", "role": "worker"}
    helper.tailer = fleet.Tailer("claude", lambda: [], lambda batch: (200, {}))
    helper.screens, helper.last_class, helper.idle_at, helper.typed_at = {}, {}, {}, {}
    helper.hub_turns = None
    helper.look_sure = lambda: list(windows)
    helper.gone = lambda window: False
    keys = Keys(windows)
    patcher = mock.patch.object(fleet, "tmux", keys)
    patcher.start()
    test.addCleanup(patcher.stop)
    return helper, keys


class RunnerTest(unittest.TestCase):
    def setUp(self):
        # A task's permission that a test does not answer itself asks a dead loopback port, never team.json's hub.
        import fleet
        patcher = mock.patch.object(fleet, "HUB", "http://127.0.0.1:9")
        patcher.start()
        self.addCleanup(patcher.stop)

    def runner(self, prompt=None, env=None, session="0b9b3b5e-1111-4222-8333-944444444444", **kw):
        self.stand = Stand(self)
        environ = dict(os.environ, STAND_LOG=self.stand.log, **(env or {}))
        log = runner_io.RingLog(os.path.join(self.stand.dir, "T-7.log"), session=session)
        argv = [self.stand.program, "--session-id", session, "--model", "opus"]
        runner = claude_runner.Runner(argv, prompt, self.stand.folder, log, agent="scout", task="T-7",
                                      context={"attempt": "1", "generation": "g"}, env=environ, **kw)
        runner.cancel_wait, runner.end_wait = 0.3, 1
        result = {}
        thread = threading.Thread(target=lambda: result.setdefault("code", runner.run()), daemon=True)
        thread.start()

        def finish():
            runner.stop()
            thread.join(15)
        self.addCleanup(finish)
        self.thread, self.result = thread, result
        return runner

    def state(self):
        return runner_io.read_state(self.stand.folder) or {}

    def idle_after(self, turns):
        return until(lambda: self.state().get("state") == "idle" and self.state().get("turns", 0) >= turns)


class FirstTurn(RunnerTest):
    def test_a_300_kib_prompt_arrives_whole_as_the_first_turn(self):
        """A task's prompt of 300 KiB was cut in its middle (fit_argument: one argument of at most 128 KiB on Linux).
        Over stdin it reaches the program byte for byte, in the first turn, with no line of the helper first."""
        head, tail = "TASK-START\n", "\nTASK-END: deliver the result"
        body = ("".join(f"line {n:06d} with words é and 中文\n" for n in range(9000)))
        prompt = head + body + tail
        self.assertGreater(len(prompt.encode("utf-8")), 300 * 1024)
        self.runner(prompt)
        self.idle_after(1)
        self.assertEqual(self.stand.prompts(), [prompt])
        self.assertNotIn("bytes of the middle of this text are not here", self.stand.prompts()[0])

    def test_a_300_kib_prompt_goes_while_the_program_writes_more_than_a_pipe_holds(self):
        """A pipe holds 64 KiB on Linux. Here the program writes 256 KiB of events after its status answer, before it
        reads on, while the runner's 300 KiB prompt waits for room in its stdin. A runner that writes the prompt with a
        blocking write stands still in that write, and so does the program in its own (neither reads the other's pipe),
        and the turn never comes. The runner writes what the pipe takes and reads on."""
        prompt = "TASK-START\n" + "".join(f"line {n:06d} with words é and 中文\n" for n in range(9000)) + "TASK-END"
        self.assertGreater(len(prompt.encode("utf-8")), 300 * 1024)
        self.runner(prompt, env={"STAND_FLOOD": "256"})
        self.idle_after(1)
        self.assertEqual(self.stand.prompts(), [prompt])

    def test_cold_start_to_first_turn_is_under_one_and_a_half_seconds(self):
        """From the runner's start to the first prompt on the program's stdin: no wait for a screen or a signal."""
        began = time.monotonic()
        self.runner("New fleet messages. Call read_messages(task_id=\"T-7\") now.")
        until(lambda: self.stand.prompts())
        self.assertLess(time.monotonic() - began, 1.5)

    def test_the_program_runs_headless_and_resumable(self):
        runner = self.runner("hello")
        self.idle_after(1)
        argv = self.stand.notes("argv")[0]["argv"]
        for flag in ("-p", "--input-format", "--output-format", "--verbose", "--replay-user-messages"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--permission-prompt-tool") + 1], "stdio")
        self.assertEqual(argv[argv.index("--session-id") + 1], runner.session)
        self.assertEqual(claude_runner.resumed(["claude", "--session-id", "x", "-m"], "x"),
                         ["claude", "--resume", "x", "-m"])
        self.assertEqual(claude_runner.resumed(["env", "A=1", "claude", "--session-id", "x"], "x"),
                         ["env", "A=1", "claude", "--resume", "x"])

    def test_the_program_never_sees_the_credential(self):
        """own_env: the session's credential stays in the MCP configuration; the program's environment lacks it."""
        self.runner("hello", env={"FLEET_SESSION_TOKEN": "secret-token"})
        self.idle_after(1)
        self.assertNotIn("FLEET_SESSION_TOKEN", self.stand.notes("argv")[0]["env"])
        self.assertNotIn("GROK_X", claude_runner.child_env({"GROK_X": "1", "A": "2"}, ("GROK_",)))

    def test_no_prompt_without_a_first_one(self):
        """A session that starts with no first prompt waits for its inbox, idle."""
        self.runner(None)
        until(lambda: self.state().get("state") == "idle")
        self.assertEqual(self.stand.prompts(), [])


class Lines(RunnerTest):
    def test_an_inbox_line_is_the_next_turn(self):
        self.runner("first")
        self.idle_after(1)
        runner_io.post(self.stand.folder, "line", "New fleet messages. Call read_messages now.")
        self.idle_after(2)
        self.assertEqual(self.stand.prompts()[1], "New fleet messages. Call read_messages now.")
        self.assertEqual(runner_io.waiting(self.stand.folder), [])
        self.assertGreaterEqual(self.state()["taken"], 1)

    def test_a_steer_while_a_turn_runs_reaches_the_session(self):
        """A mid-turn steer goes at once to a program that replays lines: the program has it before the turn that
        runs ends (a runner that held it to the turn's end gives the same prompts in the same order), and the state
        stays running until the program ran it."""
        runner = self.runner("WAIT work")
        until(lambda: runner.replays)          # Claude Code took the first line: a line now goes at once
        runner_io.post(self.stand.folder, "line", "steer: use the other branch")
        self.idle_after(2)
        self.assertEqual(self.stand.prompts(), ["WAIT work", "steer: use the other branch"])
        self.assertTrue(self.stand.before_result("steer: use the other branch", "WAIT work"))

    def test_a_program_with_no_replay_gets_held_lines_at_the_turn_end(self):
        self.runner("STEER work", env={"STAND_NO_REPLAY": "1"})
        until(lambda: self.stand.prompts())
        runner_io.post(self.stand.folder, "line", "one")
        runner_io.post(self.stand.folder, "line", "two")
        until(lambda: len(self.stand.prompts()) == 2)
        self.idle_after(2)
        self.assertEqual(self.stand.prompts(), ["STEER work", "one\ntwo"])


class Cancel(RunnerTest):
    def test_a_cancel_ends_the_turn_and_keeps_the_session(self):
        """chat_stop and a Pause: the control request `interrupt`, no key; the session takes the next line."""
        runner = self.runner("SLOW job")
        until(lambda: self.state().get("state") == "running" and self.stand.notes("stdin"))
        runner_io.post(self.stand.folder, "cancel")
        until(lambda: self.state().get("cancels") == 1 and self.state().get("state") == "idle")
        requests = [r["msg"]["request"]["subtype"] for r in self.stand.notes("stdin")
                    if r["msg"].get("type") == "control_request"]
        self.assertEqual(requests, ["mcp_status", "interrupt"])
        self.assertIsNone(self.state()["error"], "a cancel is no error of the session")
        runner_io.post(self.stand.folder, "line", "after the stop")
        until(lambda: "after the stop" in self.stand.prompts())
        self.assertEqual(len(self.stand.notes("argv")), 1, "the same program took the next line")
        self.assertTrue(self.thread.is_alive())
        self.assertIsNone(runner.ended_with)

    def test_a_program_deaf_to_the_interrupt_is_signalled_and_resumed(self):
        """No turn end after the interrupt: SIGINT to its process group, and the next line starts the program again
        with --resume on the same conversation."""
        runner = self.runner("DEAF job", env={"STAND_SIGINT": "exit"})
        until(lambda: self.state().get("state") == "running" and self.stand.notes("stdin"))
        runner_io.post(self.stand.folder, "cancel")
        until(lambda: self.state().get("cancels") == 1 and self.state().get("state") == "idle")    # idle comes second
        runner_io.post(self.stand.folder, "line", "go on")
        until(lambda: len(self.stand.notes("argv")) == 2)
        argv = self.stand.notes("argv")[1]["argv"]
        self.assertEqual(argv[argv.index("--resume") + 1], runner.session)
        self.assertNotIn("--session-id", argv)
        self.idle_after(1)
        # AUD-12b (1): respawn after cancel must re-verify mcp_status before sending the next prompt
        status_reqs = [r["msg"]["request"]["subtype"] for r in self.stand.notes("stdin")
                       if r["msg"].get("type") == "control_request" and r["msg"]["request"].get("subtype") == "mcp_status"]
        self.assertGreaterEqual(len(status_reqs), 2, "respawn skipped mcp_status readiness check")

    def test_a_program_that_ended_at_a_cancel_does_not_start_again_while_the_sign_in_is_held(self):
        """fleet.hold_file: another Claude account can be signed in now. The lines wait in their order, and go to the
        session once the hold ended."""
        runner = self.runner("DEAF job", env={"STAND_SIGINT": "exit"})
        until(lambda: self.state().get("state") == "running" and self.stand.notes("stdin"))
        hold = os.path.join(runner_io.fleet_home(), "signin-renew", "hold")
        os.makedirs(os.path.dirname(hold), exist_ok=True)
        with open(hold, "w"):
            pass
        self.addCleanup(lambda: os.path.exists(hold) and os.unlink(hold))
        runner_io.post(self.stand.folder, "cancel")
        until(lambda: self.state().get("cancels") == 1 and self.state().get("state") == "idle")
        for line in ("go on", "and on"):
            runner_io.post(self.stand.folder, "line", line)
        until(lambda: self.state().get("taken", 0) >= 3 and self.state().get("state") == "starting")
        time.sleep(0.5)
        self.assertEqual(len(self.stand.notes("argv")), 1, "it started on an account that nobody read")
        os.unlink(hold)
        until(lambda: self.stand.prompts()[-1:] == ["go on\nand on"])
        argv = self.stand.notes("argv")
        self.assertEqual((len(argv), argv[1]["argv"][argv[1]["argv"].index("--resume") + 1]), (2, runner.session))

    def test_the_first_program_waits_for_the_end_of_a_hold_too(self):
        """The hold began after the helper's gate and before the runner's start. The first prompt waits with it."""
        hold = os.path.join(runner_io.fleet_home(), "signin-renew", "hold")
        os.makedirs(os.path.dirname(hold), exist_ok=True)
        with open(hold, "w"):
            pass
        self.addCleanup(lambda: os.path.exists(hold) and os.unlink(hold))
        runner = self.runner("first job")
        until(lambda: self.state().get("state") == "starting")
        time.sleep(0.5)
        self.assertEqual(self.stand.notes("argv"), [], "it started on an account that nobody read")
        self.assertIs(self.state()["starts"], False)            # so a pause does not wait for it
        os.unlink(hold)
        until(lambda: self.stand.prompts() == ["first job"])
        self.assertIn(runner.session, self.stand.notes("argv")[0]["argv"])
        self.assertEqual(len(self.stand.notes("argv")), 1)

    def test_a_start_is_said_before_the_last_look_at_the_hold(self):
        """A pause writes its hold first and then reads who starts (fleet.runner_rests). Here it comes between the
        runner's two looks, and ends at the sixth one."""
        seen = []

        def held():
            seen.append((self.state().get("starts"), len(self.stand.notes("argv"))))
            return 1 < len(seen) < 6
        with mock.patch.object(claude_runner, "sign_in_held", held):
            self.runner("first job")
            until(lambda: self.stand.prompts() == ["first job"])
            until(lambda: self.state().get("starts") is False)
        self.assertEqual(seen, [(False, 0), (True, 0), (False, 0), (False, 0), (False, 0), (False, 0), (True, 0)])

    def test_aud12b_cancel_sigkill_eof_flush_and_dropped_steer(self):
        """AUD-12b: cancel_step escalates SIGINT -> SIGTERM -> SIGKILL (and repeats SIGKILL on pace); respawn sets
        state='starting' and listed=None while waiting for mcp_status; EOF flushes partial JSON without clobbering
        cancel/respawn or sending to dead stdin; dropped steers clear on error, later replay, or silence timeout
        without killing active slow turns or active cancels."""
        r = claude_runner.Runner(["claude"], None, None, runner_io.RingLog(None))
        sigs = []
        r.signal_child = lambda sig: sigs.append(sig)
        r.cancel_wait = 0.0
        r.cancel = (0.0, 0)
        r.cancel_step()
        r.cancel = (0.0, r.cancel[1])
        r.cancel_step()
        r.cancel = (0.0, r.cancel[1])
        r.cancel_step()
        # step >= 3 repeats SIGKILL only after cancel_wait elapses (not every 0.1s tick)
        r.cancel_wait = 60.0
        r.cancel_step()
        self.assertEqual(sigs, [signal.SIGINT, signal.SIGTERM, signal.SIGKILL])
        r.cancel_wait = 0.0
        r.cancel = (0.0, r.cancel[1])
        r.cancel_step()
        self.assertEqual(sigs, [signal.SIGINT, signal.SIGTERM, signal.SIGKILL, signal.SIGKILL])

        # EOF flush of trailing complete JSON event without trailing newline: does not clear active cancel or flush held
        r_eof = claude_runner.Runner(["claude"], None, None, runner_io.RingLog(None))
        r_eof.cancel = (time.monotonic(), 1)
        r_eof.buffer = b'{"type":"result","subtype":"success"}'
        rd, wr = os.pipe()
        os.close(wr)
        r_eof.child = mock.Mock(stdout=os.fdopen(rd, "rb"))
        self.addCleanup(r_eof.child.stdout.close)
        self.assertFalse(r_eof.read())
        self.assertEqual(r_eof.state.data["turns"], 1, "EOF result must be processed")
        self.assertIsNotNone(r_eof.cancel, "EOF result must preserve active cancel so child_ended sets respawn=True")

        # Non-cancel EOF result must also not flush self.held to a dead pipe (SHOULD-B)
        r_eof2 = claude_runner.Runner(["claude"], None, None, runner_io.RingLog(None))
        r_eof2.held = ["must not write to dead pipe"]
        writes = []
        r_eof2.write = lambda msg: writes.append(msg) or True
        r_eof2.buffer = b'{"type":"result","subtype":"success"}'
        rd2, wr2 = os.pipe()
        os.close(wr2)
        r_eof2.child = mock.Mock(stdout=os.fdopen(rd2, "rb"))
        self.addCleanup(r_eof2.child.stdout.close)
        self.assertFalse(r_eof2.read())
        self.assertEqual(r_eof2.state.data["turns"], 1)
        self.assertEqual(writes, [], "EOF result must not send held lines to dead child")

        # user_event popping a dropped earlier steer when a later steer replays
        r_pop = claude_runner.Runner(["claude"], None, None, runner_io.RingLog(None))
        r_pop.sent = ["dropped earlier steer", "later steer"]
        r_pop.steer_wait = time.monotonic()
        r_pop.user_event({"type": "user", "message": {"content": "later steer"}})
        self.assertEqual(r_pop.sent, [])
        self.assertIsNone(r_pop.steer_wait)

        # Dropped steer on is_error result must not wedge turn=True forever
        r2 = claude_runner.Runner(["claude"], None, None, runner_io.RingLog(None))
        r2.replays = True
        r2.turn = True
        r2.sent = ["dropped steer"]
        r2.result({"type": "result", "subtype": "error_during_execution", "is_error": True, "result": "err"})
        self.assertFalse(r2.turn)
        self.assertEqual(r2.sent, [])
        self.assertIsNone(r2.steer_wait)

        # steer_wait is cleared on active-turn liveness signals (compact/stream/rate_limit/control), send(),
        # begin_cancel(), and cancelled() (MUST-5 & MUST-6)
        r3 = claude_runner.Runner(["claude"], None, None, runner_io.RingLog(None))
        r3.replays = True
        for ev in ({"type": "stream_event"}, {"type": "system", "subtype": "compact_boundary"},
                   {"type": "rate_limit_event"}, {"type": "user", "message": {"content": "merged A\nB"}}):
            r3.steer_wait = 1.0
            r3.handle(ev)
            self.assertIsNone(r3.steer_wait, ev)
        r3.steer_wait = 1.0
        r3.cancelled("test")
        self.assertIsNone(r3.steer_wait)
        r3.ready = True
        r3.child = mock.Mock(poll=lambda: None)
        r3.write = lambda _m: True
        r3.steer_wait = 1.0
        r3.send("fresh prompt")
        self.assertIsNone(r3.steer_wait)
        r3.steer_wait = 1.0
        r3.begin_cancel()
        self.assertIsNone(r3.steer_wait)

        # Respawn branch resets state='starting' and listed=None while waiting for mcp_status (MUST-4)
        r4 = claude_runner.Runner(["claude"], None, None, runner_io.RingLog(None))
        r4.ready = True
        r4.listed = True
        r4.respawn = True
        r4.child = mock.Mock(poll=lambda: 0)
        r4.state.set(state="idle", listed=True)
        spawned = []
        r4.spawn = lambda: spawned.append("spawn")
        r4.ask_status = lambda: spawned.append("mcp_status")
        r4.send("next line")
        self.assertEqual(spawned, ["spawn", "mcp_status"])
        self.assertEqual(r4.state.data["state"], "starting")
        self.assertIsNone(r4.listed)
        self.assertIsNone(r4.state.data["listed"])

    def test_sigint_is_a_cancel(self):
        runner = self.runner("SLOW job")
        until(lambda: self.state().get("state") == "running" and self.stand.notes("stdin"))
        runner.interrupt(signal.SIGINT, None)
        until(lambda: self.state().get("cancels") == 1)
        self.assertTrue(self.thread.is_alive())

    def test_a_cancel_while_idle_cuts_nothing(self):
        self.runner("first")
        self.idle_after(1)
        runner_io.post(self.stand.folder, "cancel")
        until(lambda: self.state().get("taken") == 1)
        self.assertEqual(self.state()["cancels"], 0)


class Permissions(RunnerTest):
    def test_a_permission_request_goes_to_the_requester(self):
        asked = []
        self.runner("ASK first", permission=lambda tool, args: asked.append((tool, args)) or True)
        self.idle_after(1)
        self.assertEqual(asked, [("Bash", {"command": "ls"})])
        answer = [r["msg"]["response"] for r in self.stand.notes("stdin") if r["msg"].get("type") == "control_response"]
        self.assertEqual(answer[0]["response"]["behavior"], "allow")

    def test_a_refused_request_is_denied(self):
        self.runner("ASK first", permission=lambda tool, args: False)
        self.idle_after(1)
        answer = [r["msg"]["response"] for r in self.stand.notes("stdin") if r["msg"].get("type") == "control_response"]
        self.assertEqual(answer[0]["response"]["behavior"], "deny")

    def test_a_request_whose_thread_cannot_start_is_refused_and_the_session_goes_on(self):
        """The bug (B-498): on a server that can make no more threads, Thread.start raised in the runner's own loop,
        and the session ended with its turn. The one call is refused, with the true cause and nobody asked, and the
        next turn asks again."""
        start, short, asked = threading.Thread.start, [RuntimeError("can't start new thread"), MemoryError()], []

        def starts(thread):
            if thread.name == "permission" and short:
                raise short.pop(0)
            return start(thread)
        with mock.patch.object(threading.Thread, "start", starts):
            self.runner("ASK first", permission=lambda tool, args: asked.append(tool) or True)
            for turn in (1, 2, 3):
                self.idle_after(turn)
                self.assertEqual(asked, ["Bash"] if turn == 3 else [])
                if turn < 3:
                    runner_io.post(self.stand.folder, "line", "ASK again")
        answers = [r["msg"]["response"]["response"] for r in self.stand.notes("stdin")
                   if r["msg"].get("type") == "control_response"]
        self.assertEqual([a["behavior"] for a in answers], ["deny", "deny", "allow"])
        self.assertIn("no more threads", answers[0]["message"])

    def test_a_start_that_fails_after_its_thread_runs_gives_one_answer(self):
        """Thread.start can raise MemoryError in its own wait, when the thread runs already: a refusal must not get the
        requester's yes behind it. The one of the two that comes first answers."""
        start, gate, late, asked = threading.Thread.start, threading.Event(), [], []

        def starts(thread):
            if thread.name != "permission":
                return start(thread)
            target, first = thread._target, not late
            if not first:
                thread._target = lambda: (gate.wait(20), target())
            late.append(thread)
            start(thread)
            if first:
                thread.join(20)
            raise MemoryError()
        with mock.patch.object(threading.Thread, "start", starts):
            self.runner("ASK first", permission=lambda tool, args: asked.append(tool) or True)
            self.idle_after(1)
            runner_io.post(self.stand.folder, "line", "ASK again")
            self.idle_after(2)
            gate.set()
            late[1].join(20)
            runner_io.post(self.stand.folder, "line", "the last turn")
            self.idle_after(3)
        answers = [r["msg"]["response"]["response"]["behavior"] for r in self.stand.notes("stdin")
                   if r["msg"].get("type") == "control_response"]
        self.assertEqual((answers, asked), (["allow", "deny"], ["Bash"]))

    def test_the_hub_route_is_the_hooks_route(self):
        """Without a decider of its own, the request takes the PermissionRequest hook's route of the hub."""
        import fleet
        with mock.patch.object(fleet, "ask_permission", return_value={
                "hookSpecificOutput": {"decision": {"behavior": "allow"}}}) as ask:
            self.runner("ASK first")
            self.idle_after(1)
        self.assertEqual(ask.call_args[0][0], "/hook/permission/scout/T-7")
        self.assertEqual(ask.call_args[0][1]["tool_name"], "Bash")
        self.assertEqual(ask.call_args[0][1]["attempt"], "1")


class Listing(RunnerTest):
    def test_no_prompt_goes_to_a_session_whose_fleet_server_failed(self):
        """NO_LISTING: the runner asks for the MCP servers' status before the first prompt; a fleet server that
        failed ends the start with the cause, and no prompt at all goes."""
        self.runner("first", env={"STAND_FLEET": "failed"})
        self.thread.join(15)
        self.assertEqual(self.result.get("code"), 1)
        self.assertEqual(self.stand.prompts(), [])
        self.assertEqual(self.state()["error"], claude_runner.NO_LISTING_CAUSE)
        self.assertEqual(self.state()["state"], "ended")

    def test_the_first_prompt_waits_for_a_pending_fleet_server_and_the_log_holds_no_credential(self):
        self.runner("first", env={"STAND_FLEET": "pending,pending,connected"})
        runner_io.post(self.stand.folder, "line", "a line that came meanwhile")
        self.idle_after(1)
        self.assertEqual(self.stand.prompts(), ["first\na line that came meanwhile"])
        self.assertTrue(self.state()["listed"])
        with open(os.path.join(self.stand.dir, "T-7.log")) as f:
            self.assertNotIn("secret-token", f.read())

    def test_a_program_with_no_status_gets_its_prompt_and_its_init_decides(self):
        self.runner("first", env={"STAND_FLEET": "failed", "STAND_NO_STATUS": "1"})
        self.thread.join(15)
        self.assertEqual(self.result.get("code"), 1)
        self.assertEqual(self.stand.prompts(), ["first"])
        self.assertEqual(self.state()["error"], claude_runner.NO_LISTING_CAUSE)

    def test_the_helpers_word_ends_the_start(self):
        self.runner(None)
        until(lambda: self.state().get("state") == "idle")
        runner_io.post(self.stand.folder, "no_listing")
        self.thread.join(15)
        self.assertEqual(self.result.get("code"), 1)
        self.assertEqual(self.stand.prompts(), [])


KEY = "stand-in-agent-key-0123456789abcdefghij"


class StandHub:
    """A hub that keeps each request to it. mode: "fast" answers at once, "silent" never, "trickle" sends one byte of
    a status line that never ends every 0.05 s, "refuse" answers 409 and "redirect" names another address."""

    def __init__(self, test, mode="fast"):
        self.mode, self.requests, self.spans = mode, [], []
        self.server = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.url = f"http://127.0.0.1:{self.server.getsockname()[1]}"
        test.addCleanup(self.server.close)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                sock, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(sock,), daemon=True).start()

    def one(self, sock):
        began = time.monotonic()
        try:
            with sock, sock.makefile("rb") as f:
                first, headers = f.readline().decode().strip(), {}
                for line in iter(f.readline, b"\r\n"):
                    name, _, value = line.decode().partition(":")
                    headers[name.lower()] = value.strip()
                self.requests.append((first, headers, json.loads(f.read(int(headers["content-length"])))))
                if self.mode == "silent":
                    f.read()                # until the runner closes
                elif self.mode == "trickle":
                    while True:
                        sock.sendall(b"H")
                        time.sleep(0.05)
                else:
                    sock.sendall({"fast": b"HTTP/1.1 200 OK\r\n", "refuse": b"HTTP/1.1 409 Conflict\r\n",
                                  "redirect": b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\n"}
                                 [self.mode] + b"Content-Length: 2\r\n\r\n{}")
        except OSError:
            pass
        self.spans.append(time.monotonic() - began)

    def names(self):
        return [name for _, _, body in list(self.requests) for name in body["tool_names"]]


class ActivityOfTheCalls(RunnerTest):
    """The runner sends the activity of the tool calls itself: no program for each call, one request at a time, each
    request with its own end, and each call that the runner read sent or counted as lost."""

    def setUp(self):
        super().setUp()
        self.home = tempfile.mkdtemp(prefix="runner-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patcher = mock.patch.object(runner_io, "fleet_home", lambda: self.home)
        patcher.start()
        self.addCleanup(patcher.stop)
        with open(os.path.join(self.home, "agent-scout.key"), "w") as f:
            f.write(KEY + "\n")
        self.now, self.peak, self.lock, post = 0, 0, threading.Lock(), claude_runner.Activity.post

        def counted(activity, names):       # at the sender: a busy machine can end the hub's side of a request late
            with self.lock:
                self.now += 1
                self.peak = max(self.peak, self.now)
            try:
                return post(activity, names)
            finally:
                with self.lock:
                    self.now -= 1
        patcher = mock.patch.object(claude_runner.Activity, "post", counted)
        patcher.start()
        self.addCleanup(patcher.stop)

    def session(self, hub, calls, limit=None):
        runner = self.runner(hub=hub.url)
        if limit:
            runner.activity.limit = limit
        until(lambda: self.state().get("state") == "idle")
        self.say(f"CALLS {calls}")
        self.idle_after(1)
        return runner

    def say(self, line):
        """As the helper does. Runner.send from the test's thread races with the runner's loop, which can read the end of
        the turn before send has noted its start: the session then never reads as idle."""
        runner_io.post(self.stand.folder, "line", line)

    def told(self):
        return self.state().get("activity_sent", 0), self.state().get("activity_lost", 0)

    def end(self, runner):
        runner.stop()
        self.thread.join(15)
        self.assertFalse(self.thread.is_alive())
        return self.told()

    def log_text(self):
        with open(os.path.join(self.stand.dir, "T-7.log")) as f:
            return f.read()

    def test_each_finished_call_arrives_one_request_at_a_time(self):
        hub = StandHub(self)
        runner = self.session(hub, 40)
        until(lambda: len(hub.names()) >= 41)
        self.assertEqual(hub.names(), [f"Tool{n}" for n in range(40)] + ["SubTool"])     # not the failed call
        self.assertEqual(self.peak, 1)
        for first, headers, body in hub.requests:
            self.assertEqual(first, "POST /hook/activity/scout/T-7 HTTP/1.1")
            self.assertEqual(headers["authorization"], f"Bearer {KEY}")
            self.assertEqual((body["attempt"], body["generation"]), ("1", "g"))
            self.assertEqual(body["tool_name"], body["tool_names"][-1])
        self.assertEqual(self.end(runner), (41, 0))

    def test_a_burst_against_a_silent_hub_starts_no_program_and_loses_nothing_unseen(self):
        hub = StandHub(self, "silent")
        with mock.patch.object(claude_runner.subprocess, "Popen", side_effect=subprocess.Popen) as started:
            runner = self.session(hub, 40, limit=0.5)
            until(lambda: self.told()[1] >= 41)
            self.assertEqual(started.call_count, 1)         # Claude Code's own, and nothing for a call
        self.assertEqual(sum(t.name == "activity" for t in threading.enumerate()), 1)
        self.assertLessEqual(len(hub.requests), 3)
        self.assertEqual(self.peak, 1)
        self.assertEqual(self.end(runner), (0, 41))
        self.assertIn('"kind": "activity", ', self.log_text())
        self.assertIn('"why": "TimeoutError"', self.log_text())

    def test_a_request_ends_at_its_limit_while_the_hub_sends_a_byte_at_a_time(self):
        hub = StandHub(self, "trickle")
        self.session(hub, 1, limit=0.6)
        until(lambda: self.told()[1] >= 2)
        self.assertLess(max(until(lambda: list(hub.spans))), 1.5)

    def test_a_refusal_and_a_redirect_are_losses_and_the_key_goes_nowhere_else(self):
        for mode, why in (("refuse", "409"), ("redirect", "307")):
            with self.subTest(mode):
                hub = StandHub(self, mode)
                runner = self.session(hub, 3)
                until(lambda: self.told()[1] >= 4)
                self.assertEqual(self.end(runner), (0, 4))
                self.assertIn(f'"why": "{why}"', self.log_text())
                self.assertEqual({r[0] for r in hub.requests}, {"POST /hook/activity/scout/T-7 HTTP/1.1"})

    def test_the_key_is_in_no_file_of_the_session(self):
        hub = StandHub(self, "refuse")
        self.end(self.session(hub, 3))
        for folder, _, files in os.walk(self.stand.dir):
            for name in files:
                with open(os.path.join(folder, name), errors="replace") as f:
                    self.assertNotIn(KEY, f.read(), name)

    def test_the_end_of_a_session_waits_a_moment_and_counts_what_did_not_go(self):
        hub = StandHub(self, "silent")
        with mock.patch.object(claude_runner, "ACTIVITY_END", 0.3):
            runner = self.session(hub, 5)
            began = time.monotonic()
            self.assertEqual(self.end(runner), (0, 6))
        self.assertLess(time.monotonic() - began, 4)
        self.assertIn('"why": "the session ended"', self.log_text())

    def test_the_names_that_wait_are_bounded_and_the_rest_is_counted(self):
        activity = claude_runner.Activity(StandHub(self, "silent").url, "scout", "T-7", {}, limit=30, most=5)
        activity.add("first")
        until(lambda: activity.going)
        for n in range(20):
            activity.add("x" * 100)
        self.assertEqual({len(name) for name in activity.names}, {40})
        activity.finish(0)
        told = [activity.told.get_nowait() for _ in range(activity.told.qsize())]
        self.assertEqual(sum(lost for _, lost, _ in told), 21)

    def test_a_thread_that_cannot_start_loses_its_calls_and_not_the_session(self):
        """On a server that can make no more threads, Thread.start raises RuntimeError, or MemoryError where it has no
        memory for one, in the runner's own loop, where it would end the session. The calls are counted as lost, the next turn runs, and a later call sends again."""
        hub, start, short = StandHub(self), threading.Thread.start, [True]
        faults = itertools.cycle([RuntimeError("can't start new thread"), MemoryError()])

        def starts(thread):
            if thread.name == "activity" and short[0]:
                raise next(faults)
            return start(thread)
        with mock.patch.object(threading.Thread, "start", starts):
            runner = self.session(hub, 3)
            until(lambda: self.told() == (0, 4))
            self.say("the next turn")
            self.idle_after(2)
            self.assertEqual(hub.requests, [])
            self.assertIn('"why": "no thread could start"', self.log_text())
            short[0] = False
            self.say("CALLS 2")
            self.idle_after(3)
            until(lambda: len(hub.names()) >= 3)
        self.assertEqual(hub.names(), ["Tool0", "Tool1", "SubTool"])     # and none of the lost ones
        self.assertEqual(self.end(runner), (3, 4))

    def test_a_call_after_the_end_is_counted_and_starts_nothing(self):
        activity = claude_runner.Activity("http://127.0.0.1:9", "scout", "T-7", {})
        activity.finish(0)
        activity.add("late")
        self.assertEqual((activity.told.get_nowait(), activity.names, activity.thread),
                         ((0, 1, "the session ended"), [], None))

    def test_a_session_with_no_task_sends_nothing(self):
        self.assertIsNone(claude_runner.Runner(["claude"], agent="scout", task="", hub="http://h").activity)

    def test_the_settings_of_a_task_start_no_program_for_the_activity(self):
        import fleet
        conf = {"role": "worker", "runtime": "claude", "machine": "m", "can": []}
        with mock.patch.object(fleet, "CLAUDE_USER_SETTINGS", os.path.join(self.home, "settings.json")):
            self.assertNotIn(" activity ", fleet.settings_arg("scout", conf, "T-7"))


class Compaction(RunnerTest):
    def test_a_compaction_in_a_turn_keeps_the_turns_and_is_logged(self):
        self.runner("COMPACT now")
        self.idle_after(1)
        runner_io.post(self.stand.folder, "line", "after the compaction")
        self.idle_after(2)
        kinds = [r["kind"] for r in runner_io.read_log(os.path.join(self.stand.dir, "T-7.log"))]
        self.assertIn("compact", kinds)
        self.assertEqual(kinds.count("result"), 2)


class Ending(RunnerTest):
    def test_a_stop_ends_the_program_and_the_runner(self):
        runner = self.runner("first")
        self.idle_after(1)
        child = runner.child
        runner.stop()
        self.thread.join(15)
        self.assertEqual(self.result.get("code"), 0)
        self.assertIsNotNone(child.poll())
        self.assertEqual(self.state()["state"], "ended")

    def test_a_program_that_closes_its_output_and_ignores_sigterm_ends_by_sigkill(self):
        """No wait for the program's end is without a limit: a program that closed its output and ignores SIGTERM gets
        SIGKILL end_wait seconds later, and the runner ends with the session's error. A runner that waited for it after
        SIGTERM with no limit stood still for ever, and so did its window."""
        runner = self.runner("VANISH now")
        self.thread.join(15)
        self.assertFalse(self.thread.is_alive())
        self.assertEqual(runner.child.poll(), -signal.SIGKILL)
        self.assertEqual(self.result.get("code"), -signal.SIGKILL)
        self.assertEqual(self.state()["state"], "ended")
        self.assertIn("ended in a turn", self.state()["error"])

    def test_main_reads_and_removes_the_prompt_file(self):
        stand = Stand(self)
        path = os.path.join(stand.dir, "prompt.md")
        with open(path, "w", newline="") as f:
            f.write("line one\r\nline two\n")
        env = dict(os.environ, STAND_LOG=stand.log, HOME=stand.dir)
        folder = os.path.join(stand.dir, "runners", "scout", "T-7")
        runner_io.reset(folder)
        proc = subprocess.Popen([sys.executable, claude_runner.__file__, "--runner-dir", folder, "--prompt-file", path,
                                 "--", "env", "FLEET_AGENT=scout", "FLEET_TASK=T-7", stand.program, "--session-id",
                                 "0b9b3b5e-1111-4222-8333-944444444444"], env=env, stdout=subprocess.DEVNULL)
        try:
            until(lambda: (runner_io.read_state(folder) or {}).get("turns") == 1)
            self.assertFalse(os.path.exists(path))
            self.assertEqual(stand.prompts(), ["line one\r\nline two\n"])
        finally:
            proc.send_signal(signal.SIGTERM)
            self.assertEqual(proc.wait(15), 0)
        log = runner_io.read_log(runner_io.log_path("scout", "T-7", home=os.path.join(stand.dir, ".fleet")))
        self.assertIn("result", [r["kind"] for r in log])


class Ring(unittest.TestCase):
    def test_the_log_ring_stays_bounded(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "T-1.log")
        log = runner_io.RingLog(path, most=2000, files=3, session="s1")
        for n in range(400):
            log.write("assistant", text=f"message {n} " + "x" * 40)
        files = runner_io.ring_files(path)
        self.assertEqual(len(files), 3)
        self.assertTrue(all(os.path.getsize(p) <= 2000 for p in files))
        rows = runner_io.read_log(path)
        self.assertEqual(rows[-1]["text"], "message 399 " + "x" * 40)
        numbers = [int(r["text"].split()[1]) for r in rows]
        self.assertEqual(numbers, sorted(numbers), "oldest first, across the ring")
        self.assertEqual(runner_io.read_log(path, session="other"), [])

    def test_an_inbox_message_is_taken_once_in_order(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        for text in ("a", "b", "c"):
            runner_io.post(folder, "line", text)
        with open(os.path.join(folder, "inbox", "junk.json"), "w") as f:
            f.write("{not json")
        inbox = runner_io.Inbox(folder)
        self.assertEqual([m["text"] for m in inbox.take()], ["a", "b", "c"])
        self.assertEqual(inbox.take(), [])
        runner_io.post(folder, "line", "old")
        runner_io.State(folder, "claude")
        runner_io.reset(folder)
        self.assertEqual(runner_io.waiting(folder), [])
        self.assertIsNone(runner_io.read_state(folder))
        with self.assertRaises(ValueError):
            runner_io.post(folder, "keys", "Escape")

    def test_a_closed_windows_runner_writes_no_state_over_the_next_ones(self):
        """A closed window's runner can still be stopping (15 s at most) when the helper made the folder new and the
        next window of the name started. Its last word, "ended", went over the new runner's state, and the helper read
        the new window as ended: no line went to it, and a Pause said that its session had ended. A runner writes its
        state only while the file is its own, and an "ended" of another process than the window's is no state."""
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        old = runner_io.State(folder, "claude", pid=os.getpid() + 100000)      # the closed window's runner
        old.set(state="running")
        runner_io.reset(folder)                         # the helper starts the next window of the name
        old.set(state="ended")
        self.assertIsNone(runner_io.read_state(folder))
        runner_io.State(folder, "claude").set(state="idle")     # the new runner
        self.assertEqual(runner_io.read_state(folder)["state"], "idle")
        older = runner_io.State(folder, "claude", pid=os.getpid() + 100001)   # and with no reset between them,
        runner_io.State(folder, "claude").set(state="idle")     # the new runner's first write takes the file
        older.set(state="ended")
        self.assertEqual((runner_io.read_state(folder)["state"], runner_io.read_state(folder)["pid"]),
                         ("idle", os.getpid()))
        stale = runner_io.State(folder, "claude", pid=os.getpid() + 100000, state="ended")     # before any fence
        self.assertIsNone(runner_io.live_state(folder, pid=os.getpid()))
        self.assertEqual(runner_io.live_state(folder, pid=stale.data["pid"])["state"], "ended")

    def test_no_file_goes_through_a_link_and_a_shown_line_has_no_control_character(self):
        """The runner folders and the logs are the agent's own: a symbolic link at an inbox or at a log's name is never
        followed (the reset removes the link and never what it points to, and a log line through it is lost), and
        `fleet.py logs` prints no control character of a line, which holds text that strangers wrote (a tool's output
        with an escape sequence would act in the terminal of the person who reads it)."""
        folder, outside = tempfile.mkdtemp(), tempfile.mkdtemp()
        for one in (folder, outside):
            self.addCleanup(shutil.rmtree, one, True)
        kept = os.path.join(outside, "0001-ab.json")
        with open(kept, "w") as f:
            f.write('{"kind": "line", "text": "not the window\'s"}')
        window = os.path.join(folder, "T-1")
        os.makedirs(window)
        os.symlink(outside, os.path.join(window, "inbox"))
        os.symlink(kept, os.path.join(window, runner_io.LOCK_FILE))
        runner_io.reset(window)
        self.assertTrue(os.path.exists(kept))
        self.assertFalse(os.path.islink(os.path.join(window, "inbox")))
        runner_io.State(window, "claude").set(state="idle")
        self.assertEqual(runner_io.read_state(window)["state"], "idle")
        with open(kept) as f:
            self.assertIn("not the window", f.read())
        target = os.path.join(outside, "target.txt")
        open(target, "w").close()
        os.symlink(target, os.path.join(folder, "T-1.log"))
        runner_io.RingLog(os.path.join(folder, "T-1.log")).write("assistant", text="words of a person")
        with open(target) as f:
            self.assertEqual(f.read(), "")
        self.assertEqual(runner_io.read_log(os.path.join(folder, "T-1.log")), [])
        shown = runner_io.show({"ts": 1, "kind": "tool_done\x1b[2J", "text": "a\x1b]52;c;QUJD\x07b\x1b[31mc\nd\x9b"})
        self.assertNotRegex(shown, "[\x00-\x1f\x7f-\x9f]")
        self.assertIn("tool_done", shown)
        # a model's words in the window (runner_io.pane): their lines stay, and nothing in them acts
        self.assertEqual(runner_io.pane("a\x1b]52;c;QUJD\x07b\r\x1b[31mc\nd\x9b"), "a ]52;c;QUJD b  [31mc\nd ")


    def test_the_helper_gives_no_line_and_reads_no_state_through_a_link_in_a_windows_folder(self):
        """A task's session writes its own runner folder (its box allows it, fleet.mac_task_sandbox_profile), so it can
        make that folder, its inbox, its state file or a message in it a link to another window's: the owner chat's,
        which runs outside every box. The helper's line and cancel (post), its look at the inbox (waiting) and at the
        state (read_state), and the runner's take never go through such a link: nothing lands in the owner chat's
        inbox, its state is not read as the task's, and its files stay; the reset then removes the link, never what it
        points to. Bug (architecture item R18, round 6): post followed a link at the inbox, so that the helper's signal
        started a turn of the owner chat and its cancel ended the owner chat's running turn."""
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        chat, task = (os.path.join(root, "runners", "agent", window) for window in ("owner-chat", "T-12"))
        runner_io.reset(chat)
        runner_io.State(chat, "claude").set(state="running")
        kept = os.path.join(chat, "inbox", runner_io.post(chat, "line", "the owner's own line"))
        for plant in ("folder", "inbox", "state", "message"):
            runner_io.reset(task)
            if plant == "folder":
                shutil.rmtree(task)
                os.symlink(chat, task)
            elif plant == "inbox":
                shutil.rmtree(os.path.join(task, "inbox"))
                os.symlink(os.path.join(chat, "inbox"), os.path.join(task, "inbox"))
            elif plant == "state":
                os.symlink(os.path.join(chat, "state.json"), os.path.join(task, "state.json"))
            else:
                os.symlink(kept, os.path.join(task, "inbox", os.path.basename(kept)))
            if plant in ("folder", "inbox"):
                for kind in ("line", "cancel"):
                    with self.assertRaises(OSError, msg=(plant, kind)):
                        runner_io.post(task, kind, "New fleet messages.")
                self.assertEqual((runner_io.has_inbox(task), runner_io.waiting(task)), (False, []), plant)
            self.assertIsNone(runner_io.read_state(task), plant)
            self.assertIsNone(runner_io.live_state(task), plant)
            if plant == "message":
                self.assertEqual(runner_io.Inbox(task).take(), [])      # the link goes, never the file it names
            self.assertEqual((runner_io.waiting(chat), runner_io.read_state(chat)["state"]),
                             ([os.path.basename(kept)], "running"), plant)
            runner_io.reset(task)
            self.assertEqual((os.path.islink(task), os.path.islink(os.path.join(task, "inbox")),
                              runner_io.waiting(task), runner_io.read_state(task)), (False, False, [], None), plant)
            self.assertEqual((runner_io.waiting(chat), runner_io.read_state(chat)["state"]),
                             ([os.path.basename(kept)], "running"), plant)
        with open(kept) as f:
            self.assertIn("the owner's own line", f.read())


if __name__ == "__main__":
    unittest.main()
