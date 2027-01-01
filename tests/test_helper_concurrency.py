"""R17: one session's slow work holds back no other window of its agent (per-window workers), each window's poll
counts keep the loop's rhythm, a job's outside count ends, and a task's outputs go to the hub before its deliver_result
(its hook), so the call waits for no helper. Real Helper, real Lifecycle, the real loop (poll_once) and a real hub.
TheThreadsOfATestEndBeforeItsDatabaseCloses: a test's threads and Timers end before hub.DB closes, on every path."""
import argparse
import base64
import contextlib
import errno
import hashlib
import http.client
import io
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import fleet
import hub
import lifecycle
import runner_io
from leftovers import scratch_home
from test_ui_api import OwnerAPI

TEAM = {
    "hub": {"machine": "hub", "port": 8765},
    "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
    "agents": {
        "manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
        "vps": {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell"]},
    },
}
VPS = TEAM["addresses"]["vps"]


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    """Run only this module's concurrency cases, not OwnerAPI's inherited suite."""
    return unittest.TestSuite(
        kind(name) for kind in (HelperConcurrencyTests, TheThreadsOfATestEndBeforeItsDatabaseCloses)
        for name in kind.__dict__ if name.startswith("test_")
    )


def _git(*args, cwd=None):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout.strip()


def _make_kit_repo(root, files):
    seed = root / "seed"
    for rel, content in files.items():
        full = seed / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    _git("init", "-q", str(seed))
    _git("add", "-A", cwd=seed)
    _git("commit", "-q", "-m", "seed", cwd=seed)
    _git("branch", hub.CONFIG_BRANCH, cwd=seed)
    _git("clone", "-q", "--bare", str(seed), str(root / "origin.git"))
    _git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(root / "origin.git"), str(root / "kit"))
    return root / "kit"


class _LeftOpen:
    """hub.DB during OwnerAPI.tearDown while a thread of the test still runs: its close() closes nothing, so that thread
    meets no closed connection (the connection ends with the process). Every other use goes to the connection."""

    def __init__(self, db):
        self._db = db

    def close(self):
        pass

    def __enter__(self):                # `with hub.DB:` looks these up on the class, never through __getattr__
        return self._db.__enter__()

    def __exit__(self, *exc):
        return self._db.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._db, name)


class HelperConcurrencyTests(OwnerAPI):
    # A test's threads and Timers, and the release of what holds them, end in tearDown BEFORE OwnerAPI.tearDown stops
    # the hub and closes hub.DB, on every path of the test: an addCleanup runs only after that close. A thread that ran
    # on into the close crashed a run in sqlite3 (SIGSEGV), and a late Timer wrote to a closed database.
    thread_patience = 40        # seconds for all of them: longer than hub.OUTPUTS_WAIT (30), a call's wait for files

    def before_close(self, fn, *args, **kwargs):
        """fn(*args, **kwargs) in tearDown, before the test's threads are joined and before hub.DB closes, on every
        path of the test; the last one added runs first."""
        self._before_close.callback(fn, *args, **kwargs)

    def own_thread(self, thread):
        """Starts `thread` (a Thread or a Timer), which ends before hub.DB closes: tearDown cancels a Timer, then joins
        it, within thread_patience."""
        self._own_threads.append(thread)
        thread.start()
        return thread

    def _end_own_threads(self):
        """The names of the test's threads that still run after the cancel of its Timers and the joins."""
        for thread in self._own_threads:
            if isinstance(thread, threading.Timer):
                thread.cancel()
        deadline = time.monotonic() + self.thread_patience
        for thread in self._own_threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        return [thread.name for thread in self._own_threads if thread.is_alive()]

    def tearDown(self):
        db, alive = hub.DB, []
        try:
            try:
                self._before_close.close()
            finally:
                alive = self._end_own_threads()
        finally:
            if not alive:
                super().tearDown()              # hub.DB stays what OwnerAPI.tearDown leaves
            else:
                left = hub.DB = _LeftOpen(db)   # closing it under a running thread can crash the process
                try:
                    super().tearDown()
                finally:
                    if hub.DB is left:          # only the _LeftOpen goes
                        hub.DB = db
                raise RuntimeError(f"still running at tearDown, so hub.DB was left open: {', '.join(alive)}")

    def setUp(self):
        self._before_close, self._own_threads = contextlib.ExitStack(), []
        super().setUp()
        self.db = "a1b2c3d4e5f6"
        hub.kv_set("db_id", self.db)
        hub.TEAM = json.loads(json.dumps(TEAM))
        self.root = Path(tempfile.mkdtemp(prefix="fleet-r17-conc-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.kit = _make_kit_repo(
            self.root,
            {
                ".gitignore": "*.log\n__pycache__/\n",
                "team.json": json.dumps(TEAM, indent=2) + "\n",
                "RULES.md": "# Rules\n",
                "profiles/vps.md": "# VPS Worker\n",
                "hub.py": "# hub\n",
            },
        )
        hub.CFG["team_path"] = str(self.kit / "team.json")
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()
        self.addCleanup(self._restore_hub_cfg)

        self.fleet_home = self.root / "fleet-home"
        self.sessions_dir = self.fleet_home / "sessions"
        self.work_dir = self.root / "fleet-work"
        self.agent_kit = self.root / "agent-kit"
        shutil.copytree(str(self.kit), str(self.agent_kit))
        self.sessions_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.work_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

        for p in (
            patch.object(fleet, "HOME", str(self.fleet_home)),
            patch.object(fleet, "SESSIONS", str(self.sessions_dir)),
            patch.object(fleet, "WORK", str(self.work_dir)),
            patch.object(fleet, "KIT", str(self.agent_kit)),
            patch.object(fleet, "TEAM", json.loads(json.dumps(TEAM))),
        ):
            p.start()
            self.addCleanup(p.stop)

        hub.q(
            "INSERT INTO machine_status(agent,data,reported) VALUES('vps',?,?) "
            "ON CONFLICT(agent) DO UPDATE SET data=excluded.data",
            (json.dumps({"features": ["mcp_program", "task_outputs", "outputs_early", "chat_stop", "chat_turns"]}),
             hub.now()),
        )

    def _restore_hub_cfg(self):
        hub.CFG.pop("team_path", None)
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()

    def command(self, **changes):
        return super().command(**dict({"db": self.db}, **changes))

    def _hub_http(self, method, path, data=None, timeout=40):
        body = None if method == "GET" else (data if data is not None else {})
        return self.request(path, body, source=VPS)

    def _fake_tmux_env(self):
        """Thread-safe in-memory tmux simulator so `poll_once` runs real `one_window_each`, `sweep_sessions`,
        `watch_screens`, `Helper.start`, and `signal` without touching the host's tmux server."""
        lock = threading.RLock()
        wins = {}
        kills = []
        typed = {}
        seq = [0]

        def fake_tmux(*args, check=False, **kwargs):
            with lock:
                cmd = args[0] if args else ""
                if cmd == "has-session":
                    return subprocess.CompletedProcess(args, 0, "", "")
                if cmd == "new-window":
                    idx = args.index("-n")
                    name = args[idx + 1]
                    start_cmd = args[idx + 4]
                    seq[0] += 1
                    opts = {}
                    rest = list(args[idx + 5:])
                    i = 0
                    while i + 6 < len(rest):
                        if rest[i] == ";" and rest[i + 1] == "set-option":
                            opts[rest[i + 5]] = rest[i + 6]
                            i += 7
                        else:
                            i += 1
                    wins[name] = {"wid": f"@{seq[0]}", "cmd": start_cmd, "opts": opts, "screen": "> "}
                    return subprocess.CompletedProcess(args, 0, "", "")
                if cmd == "set-option":
                    target = args[args.index("-t") + 1]
                    wname = target.rsplit(":=", 1)[-1]
                    opt, val = args[-2], args[-1]
                    if wname in wins:
                        wins[wname]["opts"][opt] = val
                    return subprocess.CompletedProcess(args, 0, "", "")
                if cmd == "show-options":
                    target = args[args.index("-t") + 1]
                    wname = target.rsplit(":=", 1)[-1]
                    opt = args[-1]
                    if wname not in wins:
                        return subprocess.CompletedProcess(args, 1, "", "no window")
                    return subprocess.CompletedProcess(args, 0, wins[wname]["opts"].get(opt, "") + "\n", "")
                if cmd == "list-windows":
                    fmt = args[args.index("-F") + 1] if "-F" in args else "#{window_name}"
                    lines = []
                    for wname, info in sorted(wins.items()):
                        row = fmt
                        row = row.replace("#{window_name}", wname)
                        row = row.replace("#{window_id}", info["wid"])
                        row = row.replace("#{pane_start_command}", info["cmd"])
                        row = row.replace("#{@fleet_attempt}", info["opts"].get("@fleet_attempt", ""))
                        row = row.replace("#{@fleet_needs}", info["opts"].get("@fleet_needs", ""))
                        row = row.replace("#{@fleet_session}", info["opts"].get("@fleet_session", ""))
                        row = row.replace("#{@fleet_conversation}", info["opts"].get("@fleet_conversation", ""))
                        lines.append(row)
                    return subprocess.CompletedProcess(args, 0, "\n".join(lines), "")
                if cmd in ("display-message", "list-panes"):
                    target = args[args.index("-t") + 1]
                    wname = target.rsplit(":=", 1)[-1]
                    fmt = args[-1]
                    if wname not in wins:
                        return subprocess.CompletedProcess(args, 1, "", "no window")
                    out = fmt.replace("#{window_id}", wins[wname]["wid"]).replace("#{pane_in_mode}", "0")
                    out = out.replace("#{pane_active}", "1").replace("#{pane_dead}", "0")
                    out = out.replace("#{pane_pid}", str(os.getpid())).replace("#{pane_start_command}", wins[wname]["cmd"])
                    for opt in ("@fleet_session", "@fleet_account"):
                        out = out.replace("#{" + opt + "}", wins[wname]["opts"].get(opt, ""))
                    return subprocess.CompletedProcess(args, 0, out + "\n", "")
                if cmd == "capture-pane":
                    target = args[args.index("-t") + 1]
                    wname = target.rsplit(":=", 1)[-1]
                    if wname not in wins:
                        return subprocess.CompletedProcess(args, 1, "", "no window")
                    return subprocess.CompletedProcess(args, 0, wins[wname]["screen"] + "\n", "")
                if cmd == "kill-window":
                    target = args[args.index("-t") + 1]
                    kills.append(target)
                    if target.startswith("@"):
                        for k in [k for k, v in wins.items() if v["wid"] == target]:
                            wins.pop(k, None)
                    else:
                        wins.pop(target.rsplit(":=", 1)[-1], None)
                    return subprocess.CompletedProcess(args, 0, "", "")
                if cmd in ("load-buffer", "paste-buffer", "send-keys"):
                    if "-t" in args:
                        target = args[args.index("-t") + 1]
                        wname = target.rsplit(":=", 1)[-1]
                        typed[wname] = typed.get(wname, 0) + 1
                    return subprocess.CompletedProcess(args, 0, "", "")
                return subprocess.CompletedProcess(args, 0, "", "")

        return lock, wins, kills, typed, fake_tmux

    def _make_helper_with_lifecycle(self, fake_tmux, real_sync=False):
        """A real Helper with a real Lifecycle. The loop's rounds of its own key and tmux session (enroll,
        keep_session, register_key) reach no hub key and no tmux server here. real_sync: Helper.sync_checkout runs,
        with KIT_LOCK, and the test makes its fetch (follow_config_ref) slow."""
        helper = fleet.Helper("vps", dict(TEAM["agents"]["vps"]))
        helper.say = lambda *_: None
        helper.enroll = lambda: True
        helper.keep_session = lambda: False
        keyed = patch.object(fleet, "register_key", lambda agent: True)
        keyed.start()
        self.addCleanup(keyed.stop)
        if not real_sync:
            helper.sync_checkout = lambda *_: None
        lc = lifecycle.Lifecycle(
            str(self.agent_kit), "vps", dict(TEAM["agents"]["vps"]),
            lambda payload: (200, {}), busy=helper.update_busy,
            run=lambda argv, **kw: (1, "", ""), models=lambda command: (None, "none"),
            home=str(self.root / "user-home"), kit_lock=helper.kit_lock,
        )
        lc.last_report = time.monotonic()
        helper.lifecycle = lc
        return helper, lc

    def _run_loop(self, helper, *gates, polls=None):
        """The helper's loop (poll_once, the body of cmd_run) in a thread, with its workers; cleanup opens `gates`
        and stops both. polls: a list that gets the time of each poll of /events."""
        if polls is not None:
            asked = self._hub_http

            def counted(method, path, data=None, timeout=40):
                if path.startswith("/events/"):
                    polls.append(time.monotonic())
                return asked(method, path, data, timeout)
            counting = patch.object(fleet, "http", counted)
            counting.start()
            self.addCleanup(counting.stop)
        helper.start_workers()
        stop_loop = threading.Event()

        def run_loop():
            while not stop_loop.is_set():
                try:
                    helper.poll_once(wait=0)
                except Exception:
                    time.sleep(0.02)
        loop_thread = self.own_thread(threading.Thread(target=run_loop, daemon=True))

        def cleanup_loop():
            stop_loop.set()
            for gate in gates:
                gate.set()
            helper.loop_wake.set()
            helper.stop_workers(timeout=2.0)
            loop_thread.join(timeout=2.0)
        self.before_close(cleanup_loop)

    def _task(self, title, state="working"):
        tid = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt) "
                      "VALUES(?,?,?,?,?,?,?,?,1)", (title, "", "done", "none", "vps", "manager", state, hub.now()))
        return tid, hub.tref(tid)

    def _stored(self, ref):
        """{name: text} of task `ref`'s folder in the hub's store (R15: task_output_files and its blobs)."""
        return {path.rsplit("/", 1)[1]: hub.blob_bytes(sha).decode().strip()
                for path, (sha, _) in hub.outputs_rows(int(ref[2:])).items()}

    def _blobs_to_hub(self):
        """The helper's PUT /helper/blobs (fleet.send_blob, R15) reaches this test's hub from the agent's machine, as
        its other requests do (_hub_http)."""
        self.server.machines = True             # a request with no X-Test-Source comes from its agent's machine
        p = patch.object(fleet, "HUB", self.base)
        p.start()
        self.addCleanup(p.stop)

    def _runners(self, *windows):
        """An idle runner for each of `windows` (runner_io: its folder and a state that says idle), and
        self.lines_sent: (when, window, kind, what send_line said) of each line or word that the helper gives a
        window's runner (architecture item R18: no key goes into a window)."""
        for window in windows:
            folder = fleet.runner_folder("vps", window)
            runner_io.reset(folder)
            runner_io.State(folder, "claude").set(state="idle")
        self.lines_sent = []
        send = fleet.send_line

        def recorded(agent, window, text, kind="line"):
            got = send(agent, window, text, kind)
            self.lines_sent.append((time.monotonic(), window, kind, got))
            return got
        p = patch.object(fleet, "send_line", recorded)
        p.start()
        self.addCleanup(p.stop)

    def _first_line_at(self, window):
        """When the first line that its runner took went to `window`, or None."""
        return next((at for at, name, kind, got in list(self.lines_sent)
                     if name == window and kind == "line" and got == "typed"), None)

    def test_slow_prepare_repos_keeps_sibling_starts_chat_and_tokens_healthy_under_400ms(self):
        """Blocking T-1 inside a slow 5s `prepare_repos` during `Helper.start` with real `Lifecycle` and real
        `poll_once` (`manage`, `sweep_sessions`, `watch_screens`) lets T-2 start concurrently with zero false
        `Updating()` errors, preserves T-1's `.tokens` & `.git-credentials` in `SESSIONS`, and delivers `owner-chat`
        + `chat_stop` in `<400 ms`."""
        _, wins, _, _, fake_tmux = self._fake_tmux_env()
        wins["owner-chat"] = {
            "wid": "@100", "cmd": "claude",
            "opts": {"@fleet_attempt": f"{hub.kv_get('db_id')}:1"},
            "screen": "Working (4s - esc to interrupt)",
        }

        t1_fetch_entered = threading.Event()
        t1_fetch_gate = threading.Event()
        t2_started = threading.Event()
        signalled = {}
        sig_lock = threading.Lock()
        sig_wake = threading.Event()

        db_gen = str(hub.kv_get("db_id"))
        t1_id = hub.ins("INSERT INTO tasks(title,owner,requester,state,created,attempt) VALUES(?,?,?,?,?,1)",
                        ("Slow repo fetch task", "vps", "manager", "working", hub.now()))
        t2_id = hub.ins("INSERT INTO tasks(title,owner,requester,state,created,attempt) VALUES(?,?,?,?,?,1)",
                        ("Fast sibling task", "vps", "manager", "working", hub.now()))
        t1_ref, t2_ref = f"T-{t1_id}", f"T-{t2_id}"
        t1_place = fleet.task_place("vps", db_gen, t1_ref)
        self.assertIsNotNone(t1_place)
        tok = "ghs_" + "D" * 36
        now_s = int(time.time())
        t1_paths = {}

        def slow_prepare_repos(repos, values, place=None):
            if place == t1_place:
                t1_paths["tok"] = fleet.tokens_file(
                    "vps", t1_ref,
                    {"tokens": {"acme/web": tok}, "first": tok, "repos": {"acme/web": "write"},
                     "until": {"acme/web": now_s + 600}, "ends": now_s + 600, "waits": [], "asks": now_s + 300},
                    place=t1_place,
                )
                fleet.sync_task_credentials(t1_place, {"FLEET_GIT_TOKENS": json.dumps({"acme/web": tok})})
                t1_paths["cred"] = fleet.session_credentials_file("vps", t1_ref)
                t1_fetch_entered.set()
                t1_fetch_gate.wait(5.0)
            return {}

        for p in (
            patch.object(fleet, "tmux", fake_tmux),
            patch.object(fleet, "http", self._hub_http),
            patch.object(fleet, "start_refusal", lambda *_: None),
            patch.object(fleet, "programs_wait", lambda *_: None),
            patch.object(fleet, "session_credential", lambda *_, **__: "cred-tok"),
            patch.object(fleet, "mint_tokens", lambda *_, **__: None),
            patch.object(fleet, "session_command", lambda *_, **__: "claude --print"),
            patch.object(fleet, "account_now", lambda *_: "acct"),
        ):
            p.start()
            self.addCleanup(p.stop)

        def fake_session_env(agent, conf, kind, place=None, closed=False, attempt=None, window=None):
            slow_prepare_repos({"acme/web": "write"}, {}, place=place)
            return {}

        patch_env = patch.object(fleet, "session_env", fake_session_env)
        patch_env.start()
        self.addCleanup(patch_env.stop)

        helper, lc = self._make_helper_with_lifecycle(fake_tmux)
        orig_start = helper.start

        def tracked_start(name, *args, **kwargs):
            res = orig_start(name, *args, **kwargs)
            if name == t2_ref:
                t2_started.set()
            return res

        helper.start = tracked_start
        helper.chat_turn_stop = lambda window, extra: (True, "interrupted; the session is idle", True)
        helper.cut_reads = lambda window, generation, until=None: ([], None, None)

        def record_signal(window, ids=()):
            with sig_lock:
                signalled.setdefault(window, set()).update(ids)
                sig_wake.set()

        helper.signal = record_signal
        self._run_loop(helper, t1_fetch_gate)

        # Dispatch T-1: it enters `Helper.start` -> `session_start()` -> blocks inside 5s `prepare_repos`.
        hub.emit("vps", "task", "Clone repo", task=t1_id,
                 extra={"generation": db_gen, "attempt": 1, "needs": "none"})
        self.assertTrue(t1_fetch_entered.wait(5.0), "T-1 did not enter slow prepare_repos")
        self.assertGreaterEqual(lc.active_starts, 1)

        # Force another full housekeeping `sweep_sessions` tick while T-1 is mid-prepare_repos before `new-window`!
        helper._last_rhythm_at = None
        helper.sweep_sessions()
        self.assertTrue(os.path.exists(t1_paths["tok"]), "sweep_sessions deleted T-1 .tokens mid-start!")
        self.assertTrue(os.path.exists(t1_paths["cred"]), "sweep_sessions deleted T-1 .git-credentials mid-start!")
        self.assertEqual(list(self.work_dir.rglob(".git-credentials")), [],
                         ".git-credentials must live in ~/.fleet/sessions/, never in $FLEET_WORK")

        # Now start T-2 AND send an owner-chat message while T-1 is still blocked in `prepare_repos`:
        # T-2 must start via `Lifecycle.session_start()` with ZERO false `Updating()` errors, and both T-2 start +
        # owner-chat signal must complete in <400 ms!
        t0 = time.monotonic()
        hub.emit("vps", "task", "Fast task", task=t2_id,
                 extra={"generation": db_gen, "attempt": 1, "needs": "none"})
        code_send, sent_chat = self.request("/ui/messages", self.command(recipient="vps", text="Hello while T-1 fetches"))
        self.assertEqual(code_send, 200, sent_chat)
        chat_ev_id = sent_chat["event_id"]

        deadline = t0 + 0.4
        got_chat = False
        while time.monotonic() < deadline:
            with sig_lock:
                got_chat = chat_ev_id in signalled.get("owner-chat", set())
            if t2_started.is_set() and got_chat:
                break
            sig_wake.wait(0.02)
            sig_wake.clear()
        elapsed_sibling = time.monotonic() - t0
        self.assertTrue(t2_started.is_set(), f"T-2 failed to start while T-1 fetched; start_reports={helper.start_reports}")
        self.assertTrue(got_chat, f"owner-chat was not signalled; signalled={signalled}")
        self.assertLess(elapsed_sibling, 0.4)
        self.assertEqual(helper.start_reports, {}, "concurrent Helper.start must never report false Updating failure")

        # Mark owner-chat message read via real `read_messages` and press Stop (`chat_stop`) while T-1 is STILL blocked:
        # `chat_stop` must settle in <400 ms!
        hub.call_tool("vps", "read_messages", {}, (db_gen, "owner-chat", "1"))
        t_stop0 = time.monotonic()
        code_stop, stop_resp = self.request(
            "/ui/chats/vps/stop",
            {"request_id": str(uuid.uuid4()), "db": db_gen, "message": sent_chat["request_id"]},
        )
        self.assertEqual(code_stop, 200, stop_resp)
        stop_id = stop_resp["stop"]["id"]
        settled = False
        while time.monotonic() < t_stop0 + 0.4:
            row = hub.q1("SELECT state FROM chat_stops WHERE id=?", (stop_id,))
            if row and row["state"] == "stopped":
                settled = True
                break
            time.sleep(0.02)
        self.assertTrue(settled, "chat_stop did not settle under 400 ms while T-1 was blocked")
        self.assertLess(time.monotonic() - t_stop0, 0.4)

        t1_fetch_gate.set()
        self.assertTrue(helper.wait_windows(timeout=2.0))
        self.assertEqual(lc.active_starts, 0)
        self.assertIn(t1_ref, wins)
        self.assertIn(t2_ref, wins)

    def test_inflight_task_does_not_accelerate_chat_proof_or_kill_owner_chat(self):
        """A 3.1s in-flight `T-1` operation (`> 25 * 0.1s = 2.5s`) must NOT advance `chat_proof` at 10 Hz or kill
        `owner-chat` prematurely."""
        _, wins, kills, _, fake_tmux = self._fake_tmux_env()
        db_gen = str(hub.kv_get("db_id"))
        wins["owner-chat"] = {
            "wid": "@77", "cmd": "claude",
            "opts": {"@fleet_attempt": f"{db_gen}:1"},
            "screen": "Working (3s - esc to interrupt)",
        }

        t1_entered = threading.Event()
        t1_gate = threading.Event()
        t1_id = hub.ins("INSERT INTO tasks(title,owner,requester,state,created,attempt) VALUES(?,?,?,?,?,1)",
                        ("Long background task", "vps", "manager", "working", hub.now()))

        for p in (
            patch.object(fleet, "tmux", fake_tmux),
            patch.object(fleet, "http", self._hub_http),
        ):
            p.start()
            self.addCleanup(p.stop)

        helper, _ = self._make_helper_with_lifecycle(fake_tmux)
        helper.signal = lambda *_, **__: None

        orig_handle = helper.handle

        def slow_t1_handle(ev):
            if ev.get("kind") == "task" and ev.get("task") == f"T-{t1_id}":
                t1_entered.set()
                t1_gate.wait(5.0)
                return
            return orig_handle(ev)

        helper.handle = slow_t1_handle
        self._run_loop(helper, t1_gate)

        # Put an unread owner-chat message on the hub AND start a 3.1s in-flight T-1 event.
        code_send, sent_msg = self.request("/ui/messages", self.command(recipient="vps", text="Unread during T-1 work"))
        self.assertEqual(code_send, 200, sent_msg)
        hub.emit("vps", "task", "Slow T-1", task=t1_id,
                 extra={"generation": db_gen, "attempt": 1, "needs": "none"})
        self.assertTrue(t1_entered.wait(5.0))

        # Wait 3.1s (> 2.5s = 25 * 0.1s): at 10 Hz `chat_proof` would have hit CHAT_PROOF_POLLS=25 and killed @77!
        time.sleep(3.1)
        self.assertEqual(kills, [], f"owner-chat was prematurely killed by accelerated chat_proof: {kills}")
        self.assertIn("owner-chat", wins)
        self.assertLessEqual(helper.chat_wait.get("polls", 0), 3)

        t1_gate.set()
        self.assertTrue(helper.wait_windows(timeout=2.0))

    def test_a_slow_checkout_sync_holds_back_no_signal_or_chat_stop_of_another_window(self):
        """T-1's start holds KIT_LOCK through a slow sync of the checkout (the real Helper.sync_checkout, whose fetch
        from the hub is slow). The real signal() of a message to the idle owner chat and to the running T-2 reads
        team.json on its way (restart_fresh, fresh_task): with KIT_LOCK in checkout_team both waited for that fetch,
        and the owner chat's Stop waited behind them (the first read of R17, round 2). Each line goes in under 400 ms,
        and the Stop settles in under 400 ms, while T-1 still syncs."""
        _, wins, _, _, fake_tmux = self._fake_tmux_env()
        db_gen = str(hub.kv_get("db_id"))
        wins["owner-chat"] = {"wid": "@100", "cmd": "claude", "opts": {"@fleet_attempt": f"{db_gen}:1"}, "screen": "> "}
        t1_id, t1_ref = self._task("Slow checkout sync")
        t2_id, t2_ref = self._task("Running sibling")
        wins[t2_ref] = {"wid": "@102", "cmd": "claude", "opts": {"@fleet_attempt": f"{db_gen}:1"}, "screen": "> "}
        self._runners("owner-chat", t2_ref)
        syncing, release = threading.Event(), threading.Event()

        def slow_follow(*_args, **_kwargs):         # the fetch of T-1's checkout sync, from the hub
            syncing.set()
            release.wait(10)
            return None
        for p in (
            patch.object(fleet, "tmux", fake_tmux),
            patch.object(fleet, "http", self._hub_http),
            patch.object(fleet, "follow_config_ref", slow_follow),
            patch.object(fleet, "start_refusal", lambda *_: None),
            patch.object(fleet, "programs_wait", lambda *_: None),
            patch.object(fleet, "session_credential", lambda *_, **__: "cred-tok"),
            patch.object(fleet, "mint_tokens", lambda *_, **__: None),
            patch.object(fleet, "session_command", lambda *_, **__: "claude --print"),
            patch.object(fleet, "session_env", lambda *_, **__: {}),
            patch.object(fleet, "account_now", lambda *_: "acct"),
        ):
            p.start()
            self.addCleanup(p.stop)
        helper, _ = self._make_helper_with_lifecycle(fake_tmux, real_sync=True)
        helper.chat_turn_stop = lambda window, extra: (True, "interrupted; the session is idle", True)
        helper.cut_reads = lambda window, generation, until=None: ([], None, None)
        self._run_loop(helper, release)
        hub.emit("vps", "task", "Sync first", task=t1_id, extra={"generation": db_gen, "attempt": 1, "needs": "none"})
        self.assertTrue(syncing.wait(5), "T-1 did not reach its checkout sync")
        self.assertFalse(fleet.KIT_LOCK.acquire(blocking=False), "T-1's sync holds KIT_LOCK")

        t0 = time.monotonic()
        code, sent_chat = self.request("/ui/messages", self.command(recipient="vps", text="Hello while T-1 syncs"))
        self.assertEqual(code, 200, sent_chat)
        hub.emit("vps", "say", "A note for the running sibling", task=t2_id)
        while time.monotonic() < t0 + 0.4 and not (self._first_line_at("owner-chat") and self._first_line_at(t2_ref)):
            time.sleep(0.01)
        chat_at, t2_at = self._first_line_at("owner-chat"), self._first_line_at(t2_ref)
        self.assertIsNotNone(chat_at, f"no line reached the owner chat; lines: {self.lines_sent}")
        self.assertIsNotNone(t2_at, f"no line reached {t2_ref}; lines: {self.lines_sent}")
        self.assertLess(chat_at - t0, 0.4)
        self.assertLess(t2_at - t0, 0.4)
        self.assertFalse(release.is_set())

        # The owner chat's worker gives its line to its runner (send_line); then the owner presses Stop, and the Stop
        # settles while T-1 still syncs.
        for _ in range(500):
            if not helper.window_busy("owner-chat"):
                break
            time.sleep(0.01)
        hub.call_tool("vps", "read_messages", {}, (db_gen, "owner-chat", "1"))
        t_stop0 = time.monotonic()
        code, stop = self.request("/ui/chats/vps/stop", {"request_id": str(uuid.uuid4()), "db": db_gen,
                                                          "message": sent_chat["request_id"]})
        self.assertEqual(code, 200, stop)
        settled = False
        while time.monotonic() < t_stop0 + 0.4 and not settled:
            row = hub.q1("SELECT state FROM chat_stops WHERE id=?", (stop["stop"]["id"],))
            settled = bool(row and row["state"] == "stopped")
            time.sleep(0.01)
        self.assertTrue(settled, "the owner chat's Stop did not settle in 400 ms while T-1 synced")
        self.assertTrue(syncing.is_set() and not release.is_set())
        release.set()
        self.assertTrue(helper.wait_windows(timeout=3.0))

    def test_no_listing_counts_one_poll_each_loop_pause_with_the_real_signal(self):
        """While T-1's event is in flight the loop polls every ASYNC_POLL_PAUSE seconds, and each window's worker runs
        the real signal() at each poll. T-9's program, which has not listed the fleet's tools, counts one poll each
        LOOP_PAUSE towards NO_LISTING_POLLS, and gets no line and no word before them. With one flag of the loop's own,
        a worker read it as due between two rounds, and NO_LISTING went ten times too soon (the first read of R17,
        round 2). Until R18 the same count gave a line that an input box still held its Enter again (ENTER_LATER): a
        runner takes its line into its inbox, and no key goes into a window."""
        _, wins, _, _, fake_tmux = self._fake_tmux_env()
        db_gen = str(hub.kv_get("db_id"))
        t1_id, t1_ref = self._task("In flight")
        t9_id, t9_ref = self._task("Its program lists nothing")
        wins[t9_ref] = {"wid": "@9", "cmd": "claude", "opts": {"@fleet_attempt": f"{db_gen}:1"}, "screen": "> "}
        self._runners(t9_ref)
        entered, gate = threading.Event(), threading.Event()
        for p in (
            patch.object(fleet, "tmux", fake_tmux),
            patch.object(fleet, "http", self._hub_http),
            # T-9 runs a program whose first prompt waits for the fleet's tools (acp_programs, first_prompt_waits)
            patch.object(fleet.acp_programs, "adapter", lambda name, home=None: types.SimpleNamespace(
                first_prompt_waits=True)),
        ):
            p.start()
            self.addCleanup(p.stop)
        helper, _ = self._make_helper_with_lifecycle(fake_tmux)
        handle = helper.handle

        def slow_t1(ev):
            if ev.get("kind") == "task" and ev.get("task") == t1_ref:
                entered.set()
                gate.wait(10)
                return None
            return handle(ev)
        helper.handle = slow_t1
        hub.emit("vps", "say", "A message for T-9", task=t9_id)
        helper.ready_base[t9_ref], helper.signalled[t9_ref] = 0, time.monotonic()      # as Helper.start does
        polls = []
        self._run_loop(helper, gate, polls=polls)
        hub.emit("vps", "task", "In flight", task=t1_id, extra={"generation": db_gen, "attempt": 1, "needs": "none"})
        self.assertTrue(entered.wait(5))
        began = time.monotonic()
        time.sleep(1.5)
        counted = (helper.__dict__.get("unlisted") or {}).get(t9_ref, (None, 0, False))[1]
        fast = [at for at in polls if at >= began]
        self.assertGreaterEqual(len(fast), 5, "the loop did not poll fast while T-1 was in flight")
        self.assertIn(counted, (1, 2), f"{counted} polls counted towards NO_LISTING_POLLS in 1.5 s")
        self.assertEqual([one for one in self.lines_sent if one[1] == t9_ref], [])     # no word, no line
        gate.set()
        self.assertTrue(helper.wait_windows(timeout=3.0))

    def test_the_deliver_result_hook_stages_the_folder_and_the_delivery_waits_for_no_helper(self):
        """Claude Code runs the PreToolUse hook of deliver_result (settings_arg, stage_hook) with the session's
        variables: it asks the helper's mode-0600 socket, the helper sends the task's folder to the hub (R15: each
        file's bytes to the hub's store, then the list), which keeps it, and deliver_result then keeps nothing and waits
        for no helper: no second commit of the store, well under a helper's wait, with no `outputs` event (the first
        read of R17, round 2: nothing called the stage). Only the session of that task's window, in its attempt, with
        the token of its start, has a folder staged; a hub that answers taken false staged nothing."""
        _, wins, _, _, fake_tmux = self._fake_tmux_env()
        self._blobs_to_hub()
        for p in (patch.object(fleet, "tmux", fake_tmux), patch.object(fleet, "http", self._hub_http)):
            p.start()
            self.addCleanup(p.stop)
        db_gen = str(hub.kv_get("db_id"))
        tid, ref = self._task("Build manifest")
        other_id, other = self._task("Another task")
        wins[ref] = {"wid": "@3", "cmd": "claude", "opts": {"@fleet_attempt": f"{db_gen}:1"}, "screen": "> "}
        out_dir = self.agent_kit / "outputs" / ref
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "manifest.md").write_text("# Manifest\nReady.\n", encoding="utf-8")
        (out_dir / "summary.json").write_text('{"ok": true}\n', encoding="utf-8")
        settings = json.loads(shlex.split(fleet.settings_arg("vps", TEAM["agents"]["vps"], ref))[1])
        hook = settings["hooks"]["PreToolUse"]
        self.assertEqual(hook, [fleet.stage_hook("vps", ref)])
        self.assertEqual(hook[0]["matcher"], "mcp__fleet__deliver_result")
        self.assertIn(f" hook stage vps {ref} ", hook[0]["hooks"][0]["command"])
        self.assertNotIn("PreToolUse", json.loads(shlex.split(fleet.settings_arg(
            "vps", TEAM["agents"]["vps"], "conversation"))[1])["hooks"])      # a task's session alone

        helper, _ = self._make_helper_with_lifecycle(fake_tmux)
        helper.start_workers()
        self.before_close(helper.stop_workers, 2.0)
        st = os.lstat(helper.ipc_sock_path)
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        self.assertEqual(st.st_mode & 0o777, 0o600)
        env = {"FLEET_HELPER_SOCK": helper.ipc_sock_path, "FLEET_GENERATION": db_gen, "FLEET_ATTEMPT": "1",
               "FLEET_HELPER_TOKEN": fleet.ipc_token("vps", db_gen, ref, 1)}
        refused = {"ok": False, "taken": False, "error": "not this task's session"}
        for wrong in ({"FLEET_HELPER_TOKEN": fleet.ipc_token("vps", db_gen, other, 1)},        # another task's
                      {"FLEET_HELPER_TOKEN": ""},
                      {"FLEET_ATTEMPT": "2", "FLEET_HELPER_TOKEN": fleet.ipc_token("vps", db_gen, ref, 2)}):
            with self.subTest(wrong=sorted(wrong)), patch.dict(os.environ, dict(env, **wrong)):
                self.assertEqual(fleet.request_preupload(ref), refused)
        self.assertNotIn(("vps", tid), hub.OUTPUTS_STAGED)

        def run_hook(task_id):
            said = io.StringIO()
            payload = json.dumps({"tool_name": "mcp__fleet__deliver_result", "tool_input": {"task_id": task_id}})
            with patch.dict(os.environ, env), patch("sys.stdin", io.StringIO(payload)), \
                    contextlib.redirect_stdout(said):
                fleet.cmd_hook(argparse.Namespace(kind="stage", agent="vps", task=ref))
            return said.getvalue()
        self.assertEqual(run_hook(other), "")           # a delivery of another task stages nothing
        self.assertNotIn(("vps", tid), hub.OUTPUTS_STAGED)
        self.assertEqual(run_hook(ref), "")             # the hook prints nothing: the call goes on as it is
        self.assertIn(("vps", tid), hub.OUTPUTS_STAGED)

        kept_again, commit_outputs = [], hub.commit_outputs

        def counted_commit(*args, **kwargs):            # calls through: the delivery is the product's own
            kept_again.append(args[:2])
            return commit_outputs(*args, **kwargs)
        t0 = time.monotonic()
        with patch.object(hub, "commit_outputs", counted_commit):
            said = hub.call_tool("vps", "deliver_result", {
                "task_id": ref, "outcome": "completed", "what_was_done": "Built manifest and summary.",
                "where_output_is": f"outputs/{ref}/manifest.md", "how_checked": "Verified JSON and markdown."},
                (db_gen, ref, 1))[0]
        deliver_s = time.monotonic() - t0
        self.assertEqual(len(kept_again), 0, "check 2: deliver_result kept the files again after the stage")
        self.assertEqual(hub.q("SELECT id FROM events WHERE agent='vps' AND kind='outputs'"), [])
        self.assertLess(deliver_s, 5.0, f"check 3: deliver_result took {deliver_s:.2f} s after the stage "
                                        f"(a helper's wait is up to OUTPUTS_WAIT, {hub.OUTPUTS_WAIT} s)")
        self.assertIn(f"outputs/{ref}/manifest.md", said)
        self.assertIn(f"outputs/{ref}/summary.json", said)
        self.assertEqual(self._stored(ref), {"manifest.md": "# Manifest\nReady.", "summary.json": '{"ok": true}'})
        self.assertNotIn(f"outputs/{ref}/", _git("ls-tree", "-r", "--name-only", hub.CONFIG_BRANCH,
                                                 cwd=str(self.root / "origin.git")))   # R15: never the ref's
        self.assertNotIn(("vps", tid), hub.OUTPUTS_STAGED)
        # a hub from before the stage answers 200 with taken false: no stage, and the command says so
        with patch.object(fleet, "http", return_value=(200, {"taken": False})), patch.dict(os.environ, env):
            self.assertEqual(fleet.request_preupload(ref), {"ok": True, "taken": False,
                                                            "error": "the hub did not stage the files"})
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                fleet.cmd_preupload_outputs(argparse.Namespace(task=ref, agent="vps"))

    def test_a_stage_serves_only_the_delivery_that_follows_it(self):
        """A stage is the folder as it was at one hook (the second read of R17, round 2): a deliver_result that its
        checks refuse drops it, a later send of the folder (an early one) drops it, and a delivery takes it only
        while the hub's store holds the folder that it kept; else the delivery asks the helper for the folder as it is
        now. Stages count towards OUTPUTS_EARLY_MAX, so a loop of them makes no endless writes of the store."""
        _, wins, _, _, fake_tmux = self._fake_tmux_env()
        self._blobs_to_hub()
        for p in (patch.object(fleet, "tmux", fake_tmux), patch.object(fleet, "http", self._hub_http)):
            p.start()
            self.addCleanup(p.stop)
        db_gen = str(hub.kv_get("db_id"))
        tid, ref = self._task("Report")
        wins[ref] = {"wid": "@4", "cmd": "claude", "opts": {"@fleet_attempt": f"{db_gen}:1"}, "screen": "> "}
        folder = self.agent_kit / "outputs" / ref
        folder.mkdir(parents=True, exist_ok=True)
        helper, _ = self._make_helper_with_lifecycle(fake_tmux)
        helper.start_workers()
        self.before_close(helper.stop_workers, 2.0)
        env = {"FLEET_HELPER_SOCK": helper.ipc_sock_path, "FLEET_GENERATION": db_gen, "FLEET_ATTEMPT": "1",
               "FLEET_HELPER_TOKEN": fleet.ipc_token("vps", db_gen, ref, 1)}

        def stage(text):
            (folder / "report.md").write_text(text, encoding="utf-8")
            with patch.dict(os.environ, env):
                return fleet.request_preupload(ref)["taken"]

        def on_ref():
            return self._stored(ref).get("report.md")

        def delivered_by_helper(call):
            """`call` in a thread, which waits for the helper's files: its `outputs` event is answered by the real
            Helper.send_outputs, which reads the folder as it is now. The answer of the call."""
            got = []
            caller = self.own_thread(threading.Thread(target=lambda: got.append(call())))
            event = None
            for _ in range(300):
                event = hub.q1("SELECT * FROM events WHERE agent='vps' AND kind='outputs' AND helper_ack IS NULL "
                               "ORDER BY id DESC")
                if event:
                    break
                time.sleep(0.01)
            self.assertIsNotNone(event, "the delivery did not ask the helper for the folder")
            helper.send_outputs(json.loads(event["extra"]))
            hub.q("UPDATE events SET helper_ack=? WHERE id=?", (hub.now(), event["id"]))
            caller.join(10)
            return got[0]

        self.assertTrue(stage("draft one\n"))
        self.assertEqual(on_ref(), "draft one")
        refused = hub.call_tool("vps", "deliver_result", {"task_id": ref, "outcome": "completed", "what_was_done": "x"},
                                (db_gen, ref, 1))[0]
        self.assertIn("needs where_output_is", refused)          # its checks refuse it: the stage goes with it
        self.assertNotIn(("vps", tid), hub.OUTPUTS_STAGED)
        self.assertTrue(stage("draft two\n"))
        (folder / "report.md").write_text("draft three\n", encoding="utf-8")
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (tid,))
        early = delivered_by_helper(lambda: hub.deliver_outputs("vps", dict(t), early=True)[0])   # report_progress
        self.assertIn("draft", on_ref() + early)
        self.assertEqual(on_ref(), "draft three")
        self.assertNotIn(("vps", tid), hub.OUTPUTS_STAGED, "a later send must drop the stage")
        # a stage whose folder the store no longer holds is not taken: the delivery reads the folder as it is now
        self.assertTrue(stage("draft four\n"))
        hub.kv_set(hub.OUTPUTS_SENT + str(tid), "f" * 64 + " " + "e" * 64)      # another send's keep came after it
        (folder / "report.md").write_text("final\n", encoding="utf-8")
        said = delivered_by_helper(lambda: hub.call_tool("vps", "deliver_result", {
            "task_id": ref, "outcome": "completed", "what_was_done": "Wrote the report.",
            "where_output_is": f"outputs/{ref}/report.md", "how_checked": "Read it."}, (db_gen, ref, 1))[0])
        self.assertIn(f"outputs/{ref}/report.md", said)
        self.assertEqual(on_ref(), "final")
        # the count of early sends holds stages too
        tid2, ref2 = self._task("Loop")
        wins[ref2] = {"wid": "@6", "cmd": "claude", "opts": {"@fleet_attempt": f"{db_gen}:1"}, "screen": "> "}
        env.update(FLEET_HELPER_TOKEN=fleet.ipc_token("vps", db_gen, ref2, 1))
        ref, folder = ref2, self.agent_kit / "outputs" / ref2
        folder.mkdir(parents=True, exist_ok=True)
        hub.kv_set(hub.OUTPUTS_EARLY_SENDS + str(tid2), f"1:{hub.OUTPUTS_EARLY_MAX - 1}")
        self.assertTrue(stage("one\n"))
        self.assertTrue(stage("one\n"))                 # the same files: no write, nothing counted
        self.assertEqual(hub.kv_get(hub.OUTPUTS_EARLY_SENDS + str(tid2)), f"1:{hub.OUTPUTS_EARLY_MAX}")
        self.assertFalse(stage("two\n"))
        self.assertEqual(on_ref(), "one")

    def test_a_stage_of_a_refused_call_never_becomes_the_next_calls_delivery(self):
        """The hub's check of a staged folder can outlast its deliver_result call (a long search for logins), and
        the call's own checks can refuse it meanwhile. That stage (v1) is stale from then on: the next call's stage
        (v2, with the files that a subagent wrote since) is a check of its own, not v1's answer, and v1 keeps
        nothing, stages nothing and answers no call: when call 2 waits for its files as v1 ends, when it takes v2's
        stage after v1 ended, and when call 2 had no hook at all. Else the task closes with v1 in the hub's store and
        in its result (the second read of R17, round 3). v1's list, or since R15 its files' bytes, which go before the
        list, can also come only after call 1 was refused (a large folder on a slow link: the hook stops waiting, the
        upload goes on): its epoch is the one of its first step, before its helper read the folder, so it is stale
        then, is never searched for logins, and call 2 takes v2, whose own bytes or list come after call 2's send
        began (the first read of R17, round 4, F1). And a stage that call 2's send began after, which the helper's own
        answer beat, never lands over that answer's keep before the task closes."""
        _, wins, _, _, fake_tmux = self._fake_tmux_env()
        self._blobs_to_hub()
        db_gen = str(hub.kv_get("db_id"))
        # gates: {a file's first word: (its check began, it may go on)}; bodies: {a file's first word: (half of its
        # stage's list came, the rest may come)}; uploads: {a file's first word: (its stage's upload of its bytes
        # began, they may come)}; marks: {a file's SHA-256: its first word}; searched: the first words that the search
        # for logins read; kept: (task id, {path: text}) of each keep of a task's folder in the hub's store; written:
        # (call 2 kept its files, its task may close), new for each path
        gates, bodies, uploads, marks, searched, kept, written = {}, {}, {}, {}, set(), [], [None]
        real_search, real_outputs, real_keep, real_blob = (hub.LoginSearch, hub.deliver_outputs, hub.commit_outputs,
                                                           fleet.send_blob)

        class HeldSearch(real_search):
            """The search for logins of a send's files: a file whose first word is in `gates` waits in it."""
            def file(self, name, pieces, facts):
                pieces = list(pieces)
                text = b"".join(pieces).decode("utf-8", "replace")
                for mark, (began, go) in list(gates.items()):
                    if mark in text:
                        searched.add(mark)
                        began.set()
                        go.wait(10)
                return super().file(name, iter(pieces), facts)

        def keep(agent, t, files, early=False, facts=None):
            kept.append((t["id"], {path: (data if isinstance(data, bytes) else hub.blob_bytes(data["sha256"])).decode()
                                   for path, data in files.items()}))
            return real_keep(agent, t, files, early, facts)

        def blob(agent, full, sha, size, timeout=120):
            """A file's bytes to the hub's store (R15). Those of a file whose first word is in `uploads` wait, as on a
            slow link, with the bytes that the helper read: the file changes meanwhile."""
            hold = uploads.get(marks.get(sha))
            if hold is None:
                return real_blob(agent, full, sha, size, timeout)
            read = self.root / f"upload-{sha}"
            read.write_bytes(Path(full).read_bytes())
            hold[0].set()
            hold[1].wait(10)
            return real_blob(agent, str(read), sha, size, timeout)

        def sent(method, path, data=None, timeout=40):
            """The helper's request to the hub. A stage whose file's first word is in `bodies` stops halfway through
            its list, as on a slow link: the hub has its request line and half of its body until the test lets the
            rest come."""
            words = [marks.get(one.get("sha256")) for one in data.get("files") or []] \
                if method == "POST" and path.startswith("/helper/outputs/") and isinstance(data, dict) else []
            hold = next((bodies[word] for word in words if word in bodies), None)
            if hold is None:
                return self._hub_http(method, path, data, timeout)
            raw = json.dumps(data).encode()

            def body():
                yield raw[:len(raw) // 2]
                hold[0].set()
                hold[1].wait(10)
                yield raw[len(raw) // 2:]
            link = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=30)
            try:
                link.request("POST", path, body=body(), headers={
                    "Content-Type": "application/json", "Content-Length": str(len(raw)), "X-Test-Source": VPS})
                answer = link.getresponse()
                return answer.status, json.load(answer)
            finally:
                link.close()

        def held_outputs(agent, t, completed=False, early=False):
            said = real_outputs(agent, t, completed, early)
            began, go = written[0]
            if not go.is_set():                 # its files are kept, and the task is not closed yet
                began.set()
                go.wait(10)
            return said
        for p in (patch.object(fleet, "tmux", fake_tmux), patch.object(fleet, "http", sent),
                  patch.object(fleet, "send_blob", blob), patch.object(hub, "LoginSearch", HeldSearch),
                  patch.object(hub, "commit_outputs", keep), patch.object(hub, "deliver_outputs", held_outputs)):
            p.start()
            self.addCleanup(p.stop)
        self.before_close(lambda: [pair[1].set() for pair in [*gates.values(), *bodies.values(), *uploads.values(),
                                                            written[0]] if pair])
        helper, _ = self._make_helper_with_lifecycle(fake_tmux)
        helper.start_workers()
        self.before_close(helper.stop_workers, 2.0)
        env = patch.dict(os.environ, {"FLEET_HELPER_SOCK": helper.ipc_sock_path, "FLEET_GENERATION": db_gen,
                                      "FLEET_ATTEMPT": "1"})
        env.start()
        self.addCleanup(env.stop)

        def in_thread(call):
            got = []
            thread = self.own_thread(threading.Thread(target=lambda: got.append(call()), daemon=True))
            return thread, got

        for call_2 in ("waits", "takes v2", "had no hook", "is answered first", "follows v1's late body",
                       "follows v1's late upload"):
            with self.subTest(call_2=call_2):
                tid, ref = self._task("Report")
                wins[ref] = {"wid": f"@{tid}", "cmd": "claude", "opts": {"@fleet_attempt": f"{db_gen}:1"},
                             "screen": "> "}
                os.environ["FLEET_HELPER_TOKEN"] = fleet.ipc_token("vps", db_gen, ref, 1)
                folder = self.agent_kit / "outputs" / ref
                folder.mkdir(parents=True, exist_ok=True)
                old, new = f"old-{tid} draft", f"new-{tid} final"
                last = new
                written[0] = (threading.Event(), threading.Event())
                if call_2 != "is answered first":
                    written[0][1].set()
                # late: which part of a stage comes only after its call was refused (bodies or uploads)
                late = {"follows v1's late body": bodies, "follows v1's late upload": uploads}.get(call_2)

                def stage(text, held, late=None):
                    word = text.split()[0]
                    marks[hashlib.sha256((text + "\n").encode()).hexdigest()] = word
                    gates[word] = (threading.Event(), threading.Event())
                    if not held:
                        gates[word][1].set()
                    before = hub.OUTPUTS_STAGE_EPOCH.get(("vps", tid))
                    if late is not None:
                        late[word] = hold = (threading.Event(), threading.Event())
                    (folder / "report.md").write_text(text + "\n", encoding="utf-8")
                    staged = in_thread(lambda: fleet.request_preupload(ref)["taken"])
                    if late is not None:    # its bytes or half its list came: its epoch moved at its first step
                        self.assertTrue(hold[0].wait(5), "the stage's bytes or list did not begin")
                        self.assertNotEqual(hub.OUTPUTS_STAGE_EPOCH.get(("vps", tid)), before,
                                            "the stage had no epoch before its helper read the folder")
                    return staged

                def deliver():
                    return hub.call_tool("vps", "deliver_result", {
                        "task_id": ref, "outcome": "completed", "what_was_done": "Wrote the report.",
                        "where_output_is": f"outputs/{ref}/report.md", "how_checked": "Read it."}, (db_gen, ref, 1))[0]

                v1 = stage(old, held=late is None, late=late)      # call 1's hook
                if late is None:
                    self.assertTrue(gates[f"old-{tid}"][0].wait(5), "v1's check did not begin")
                self.assertIn("needs where_output_is", hub.call_tool("vps", "deliver_result", {
                    "task_id": ref, "outcome": "completed", "what_was_done": "x"}, (db_gen, ref, 1))[0])
                if late is not None:                # the rest of v1 comes after call 1 was refused
                    late[f"old-{tid}"][1].set()
                    v1[0].join(5)
                    self.assertEqual(v1[1], [False], "v1 came after its call was refused, and it was staged")
                    self.assertNotIn(f"old-{tid}", searched, "a stale stage was searched for logins")
                if call_2 == "had no hook":
                    v2 = None
                    (folder / "report.md").write_text(new + "\n", encoding="utf-8")
                else:                               # call 2's hook, after the subagent's files
                    v2 = stage(new, held=call_2 in ("waits", "is answered first"), late=late)
                if call_2 == "takes v2":            # v2 is staged, and v1 ends before call 2
                    v2[0].join(5)
                    self.assertEqual(v2[1], [True], "v2 must be staged by a check of its own")
                    gates[f"old-{tid}"][1].set()
                    v1[0].join(5)
                    self.assertEqual(v1[1], [False], "v1 was staged over v2")
                    call = in_thread(deliver)
                else:                               # call 2 waits for its files (its hook ran out of time, or none)
                    if v2 and late is None:
                        self.assertTrue(gates[f"new-{tid}"][0].wait(5), "v2 must be a check of its own, not v1's")
                    call = in_thread(deliver)
                    for _ in range(300):
                        event = hub.q1("SELECT * FROM events WHERE agent='vps' AND kind='outputs' AND extra LIKE ?",
                                       (f'%"{ref}"%',))
                        if event:
                            break
                        time.sleep(0.01)
                    else:
                        self.fail("call 2 did not ask the helper for its files")
                    gates[f"old-{tid}"][1].set()
                    v1[0].join(5)
                    self.assertEqual(v1[1], [False], "v1 answered call 2")
                    self.assertTrue(call[0].is_alive(), "call 2 took v1's files")
                    if call_2 == "waits":
                        gates[f"new-{tid}"][1].set()            # its own hook's stage answers it
                    elif late is not None:
                        late[f"new-{tid}"][1].set()             # the rest of its own hook's stage answers it
                    else:                                       # the helper answers the `outputs` event
                        if call_2 == "is answered first":
                            last = f"last-{tid} final"
                            (folder / "report.md").write_text(last + "\n", encoding="utf-8")
                        helper.send_outputs(json.loads(event["extra"]))
                        if call_2 == "is answered first":
                            self.assertTrue(written[0][0].wait(5), "call 2 did not keep the helper's files")
                            gates[f"new-{tid}"][1].set()
                            v2[0].join(5)
                            self.assertEqual(v2[1], [False], "v2 came before call 2's send, which the helper answered")
                            written[0][1].set()
                call[0].join(10)
                if call_2 in ("waits", "takes v2") or late is not None:
                    v2[0].join(5)
                    self.assertEqual(v2[1], [True])
                self.assertIn(f"outputs/{ref}/report.md", call[1][0])
                self.assertEqual(hub.q1("SELECT state FROM tasks WHERE id=?", (tid,))["state"], "completed")
                self.assertEqual(self._stored(ref), {"report.md": last})
                history = [text for task, files in kept if task == tid for text in files.values()]
                self.assertNotIn(f"old-{tid}", "".join(history), "v1 reached the hub's store")
                if last != new:
                    self.assertNotIn(new, "".join(history), "v2 landed after the helper's answer")

    def test_a_job_that_ran_in_handle_ends_its_outside_count_so_updates_run_again(self):
        """handle() counts a job as outside work before its ack (begin_outside). A create or handover job that ran in
        handle() itself never ended that count, so update_busy() said busy for good and no Fleet or runtime update
        ran again (the first read of R17, round 2). Each job ends its count once: in handle() when it ran there, in
        its own thread when it runs in one, at once when the hub took no ack; and during an update nothing is
        acknowledged and nothing stays held."""
        _, _, _, _, fake_tmux = self._fake_tmux_env()
        tmux_patch = patch.object(fleet, "tmux", fake_tmux)
        tmux_patch.start()
        self.addCleanup(tmux_patch.stop)
        helper, lc = self._make_helper_with_lifecycle(fake_tmux)
        posted, ack = [], [200]

        def http(method, path, data=None, timeout=40):
            posted.append(path)
            return (ack[0] if path.startswith("/helper/ack/") else 200), {}
        with patch.object(fleet, "http", http), \
                patch.object(fleet, "do_save", lambda agent, job, kind: "saved"), \
                patch.object(fleet, "do_handover", lambda login, agent, to, task, job: "handed over"), \
                patch.object(fleet, "do_request", lambda agent, job, limit=None: {"ok": True, "status": 200,
                                                                                    "text": "HTTP 200"}):
            for number, kind in enumerate(("create", "handover", "capture")):
                with self.subTest(kind):
                    helper.handle({"id": 100 + number, "kind": kind, "task": "T-3",
                                   "extra": {"job": 10 + number, "login": "bws://x", "to": "T-4"}})
                    self.assertEqual(helper.outside, 0)
                    self.assertFalse(helper.update_busy())
                    self.assertIn(f"/helper/job/vps/{10 + number}", posted)
            helper.handle({"id": 103, "kind": "request", "task": "T-3", "extra": {"job": 13}})
            for _ in range(300):                        # its own thread ends the count
                if helper.outside == 0 and "/helper/job/vps/13" in posted:
                    break
                time.sleep(0.01)
            self.assertEqual((helper.outside, helper.update_busy()), (0, False))
            ack[0] = 500                                # the hub takes no ack: nothing runs, nothing stays counted
            with self.assertRaises(fleet.Refused):
                helper.handle({"id": 104, "kind": "create", "task": "T-3", "extra": {"job": 14}})
            self.assertEqual((helper.outside, 14 in helper.jobs_held), (0, False))
            ack[0] = 200
            posted.clear()
            with lc.gate:                               # an update runs: Updating before any ack, nothing held
                with self.assertRaises(lifecycle.Updating):
                    helper.handle({"id": 105, "kind": "request", "task": "T-3", "extra": {"job": 15}})
            self.assertEqual((posted, helper.jobs_held, helper.outside), ([], {}, 0))

    def test_a_stop_takes_no_place_among_slow_task_starts(self):
        """At most TASK_WORKER_LIMIT task windows run a heavy item (a start) at once. A stop, a control or a
        chat_stop is light: it runs at once, also while every place is taken by a slow start, so the stop of a task
        never waits for the starts of sixteen others (the first read of R17, round 2)."""
        _, _, _, _, fake_tmux = self._fake_tmux_env()
        for p in (patch.object(fleet, "tmux", fake_tmux), patch.object(fleet, "http", lambda *a, **k: (200, {}))):
            p.start()
            self.addCleanup(p.stop)
        helper, _ = self._make_helper_with_lifecycle(fake_tmux)
        helper.task_worker_sem = threading.BoundedSemaphore(1)         # one place, as if the limit were reached
        gate, ran = threading.Event(), {}
        handle = helper.handle

        def recorded(ev):
            ran[ev["id"]] = time.monotonic()
            if ev["kind"] == "task":
                gate.wait(10)
                return None
            return handle(ev) if ev["kind"] not in fleet.LIGHT_EVENTS else None
        helper.handle = recorded
        helper._async_event_window = lambda ev: ev.get("task")
        helper.start_workers()
        self.before_close(lambda: (gate.set(), helper.stop_workers(timeout=2.0)))
        helper.handle_events([{"id": 1, "kind": "task", "task": "T-1", "extra": {}}])
        for _ in range(200):
            if 1 in ran:
                break
            time.sleep(0.01)
        t0 = time.monotonic()
        helper.handle_events([{"id": 2, "kind": "task", "task": "T-2", "extra": {}},
                              {"id": 3, "kind": "stop", "task": "T-3", "extra": {}},
                              {"id": 4, "kind": "control", "task": "T-4", "extra": {}}])
        for _ in range(100):
            if 3 in ran and 4 in ran:
                break
            time.sleep(0.01)
        self.assertLess(max(ran.get(3, 99e9), ran.get(4, 99e9)) - t0, 0.4)
        self.assertNotIn(2, ran)                        # the second start waits for the one place
        gate.set()
        self.assertTrue(helper.wait_windows(timeout=3.0))
        self.assertIn(2, ran)

    def test_an_item_that_raises_ends_no_window_worker(self):
        """An item of a window's worker that raises is said in the journal with its window and its traceback, and the
        next item of that window runs. An exception that left the worker's loop ended its thread while the next item
        stayed in window_queues for good: has_inflight() and update_busy() stayed True, so no update ran again, and
        manage() never started the manager's session again (worker-8, 7 December 2026: start_manager's read of the
        hub timed out with a signal queued behind it). An item with none behind it was not said at all. The same fault
        again gives one short line, so an item that fails at each round does not fill the journal."""
        _, _, _, _, fake_tmux = self._fake_tmux_env()
        for p in (patch.object(fleet, "tmux", fake_tmux), patch.object(fleet, "http", lambda *a, **k: (200, {}))):
            p.start()
            self.addCleanup(p.stop)
        helper, _ = self._make_helper_with_lifecycle(fake_tmux)
        said, ran, gate = [], [], threading.Event()
        helper.say = said.append
        helper.start_workers()
        self.before_close(lambda: (gate.set(), helper.stop_workers(timeout=2.0)))

        def times_out(text):
            gate.wait(10)
            raise TimeoutError(text)

        def timing_out(text):                           # one call line, so both items fail on the same path
            return lambda: times_out(text)

        def exits():
            raise SystemExit(1)                         # die(): in a worker thread it ends only that thread
        helper.dispatch_window("manager", timing_out("timed out"), event_id=7)
        helper.dispatch_window("manager", exits, event_id=8)                        # both wait behind the first
        helper.dispatch_window("manager", lambda: ran.append("next"), event_id=9)
        gate.set()
        self.assertTrue(helper.wait_windows(timeout=3.0))
        self.assertEqual(ran, ["next"])
        self.assertEqual((helper.has_inflight(), helper.update_busy(), helper.inflight_events & {7, 8, 9}),
                         (False, False, set()))
        for fault in ("TimeoutError: timed out", "SystemExit: 1"):
            self.assertTrue(any(line.startswith("manager: ") and "Traceback (most recent call last)" in line and
                                fault in line for line in said), (fault, said))
        helper.dispatch_window("manager", timing_out("alone"))                         # none behind it
        self.assertTrue(helper.wait_windows(timeout=3.0))
        self.assertIn("manager: an item of this window failed again: TimeoutError: alone", said)
        helper.dispatch_window("manager", lambda: times_out("other call"))        # another path to the same raise
        self.assertTrue(helper.wait_windows(timeout=3.0))
        self.assertTrue(any(line.startswith("manager: ") and "Traceback (most recent call last)" in line and
                            "TimeoutError: other call" in line for line in said), said)
        self.assertFalse(helper.has_inflight())

    def test_the_socket_is_this_users_own(self):
        """The socket's folder in /tmp, used when ~/.fleet is too long a path, is used only when it is a real folder of
        this user's, mode 0700: another user can make a folder or a link of that name first (the second read of R17,
        round 2). When /tmp refuses the folder, the helper starts with no socket: the error stopped each start of it
        (the second read of R17, round 3). A connection's peer is a user, which the helper compares with its own, and
        a peer that the system does not name is None, which no user id equals (screen_picture reads it too)."""
        with tempfile.TemporaryDirectory(prefix="fleet-ipc-") as tmp:
            short = os.path.join(tmp, "ipc-{uid}")
            mine = short.format(uid=os.getuid())
            with patch.object(fleet, "HOME", os.path.join(tmp, "h" * 120)), patch.object(fleet, "IPC_SHORT_DIR", short):
                path = fleet.helper_sock_path("vps")
                self.assertEqual(os.path.dirname(path), mine)
                self.assertEqual(stat.S_IMODE(os.lstat(mine).st_mode), 0o700)
                os.chmod(mine, 0o755)
                self.assertEqual(fleet.helper_sock_path("vps"), path)
                self.assertEqual(stat.S_IMODE(os.lstat(mine).st_mode), 0o700)
                os.rmdir(mine)
                os.symlink(tmp, mine)                   # a link of that name: no socket there
                self.assertIsNone(fleet.helper_sock_path("vps"))
                os.unlink(mine)
                for refused in (PermissionError(errno.EACCES, "Permission denied"),
                                OSError(errno.EROFS, "Read-only file system")):
                    with self.subTest(refused=refused.strerror), patch.object(fleet.os, "mkdir", side_effect=refused):
                        self.assertIsNone(fleet.helper_sock_path("vps"))
                        helper = fleet.Helper("vps", dict(TEAM["agents"]["vps"]))
                        helper._start_ipc()             # cmd_run's start_workers: no socket, and no error
                        self.assertIsNone(helper.ipc_sock)
            one, two = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            with one, two:
                self.assertEqual(fleet.peer_uid(one), os.getuid())
            gone = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            gone.close()
            self.assertIsNone(fleet.peer_uid(gone))

    def test_the_poll_is_held_while_only_the_events_in_work_are_pending(self):
        """While a worker handles an event's work, its event stays pending, and each poll came back at once with it:
        the loop polled the hub six or seven times a second (the first read of R17, round 2). With `seen`, the hub
        holds the answer while it has no event that the helper's last answer did not have, and gives a new one at
        once. A worker's short item (a signal) keeps no fast pace at all: only an event's work in flight does."""
        db_gen = str(hub.kv_get("db_id"))
        tid, _ = self._task("In work")
        started = hub.emit("vps", "task", "Start", task=tid, extra={"generation": db_gen, "attempt": 1, "needs": "none"})
        base = "/events/vps?delivery=1&after=0&alive_unknown=1&jobs=&checks="

        def poll(query):
            t0 = time.monotonic()
            code, data = self.request(base + query, None, source=VPS)
            self.assertEqual(code, 200, data)
            return time.monotonic() - t0, [ev["id"] for ev in data["events"]]
        took, ids = poll("&wait=1")
        self.assertLess(took, 0.5)                      # an event pends: the answer comes at once, as before
        self.assertIn(started, ids)
        took, ids = poll(f"&wait=1&seen={started}")
        self.assertGreaterEqual(took, 0.9)              # nothing new: held to its end
        self.assertIn(started, ids)
        later = []
        self.own_thread(threading.Timer(0.3, lambda: later.append(hub.emit("vps", "say", "News", task=tid))))
        took, ids = poll(f"&wait=3&seen={started}")
        self.assertLess(took, 1.5)                      # a new event ends the hold
        self.assertIn(later[0], ids)
        # the helper's pause: fast only while an event's work is in flight, and none after a poll that the hub held
        helper = fleet.Helper("vps", dict(TEAM["agents"]["vps"]))
        with helper.window_lock:
            helper.window_queues["owner-chat"] = fleet.collections.deque([(lambda: None, None)])     # a signal
        self.assertEqual(helper.pause([{"id": 1}], 0.01), fleet.LOOP_PAUSE)
        with helper.window_lock:
            helper.inflight_events.add(started)
        self.assertEqual(helper.pause([{"id": 1}], 0.01), fleet.ASYNC_POLL_PAUSE)
        self.assertEqual(helper.pause([{"id": 1}], fleet.LOOP_PAUSE), 0)


class TheThreadsOfATestEndBeforeItsDatabaseCloses(unittest.TestCase):
    """HelperConcurrencyTests.tearDown on the early exits of a test: when OwnerAPI.tearDown begins, no thread or Timer
    of the test runs, each did its database work on an open hub.DB or none, and the test's own failure is the one that
    is reported. Their release, stop and join were addCleanups, which run only after OwnerAPI.tearDown closed hub.DB:
    a thread that ran on into the close crashed a run in sqlite3 (SIGSEGV), and a late Timer wrote to a closed
    database (sqlite3.ProgrammingError)."""

    def run_case(self, body, patience=None):
        """body(case) as the test of a HelperConcurrencyTests: its TestResult, and the names of the case's threads
        that ran and hub.DB when OwnerAPI.tearDown began."""
        at_close, close = {}, OwnerAPI.tearDown

        def closing(case):
            at_close.update(alive=[thread.name for thread in case._own_threads if thread.is_alive()], db=hub.DB)
            close(case)

        class Case(HelperConcurrencyTests):
            def runTest(self):
                body(self)
        if patience is not None:
            Case.thread_patience = patience
        result = unittest.TestResult()
        with patch.object(OwnerAPI, "tearDown", closing):
            Case().run(result)
        return result, at_close

    @staticmethod
    def db_work(done):
        try:
            hub.q("SELECT 1")
            done.append("ok")
        except Exception as error:      # a closed database: sqlite3.ProgrammingError
            done.append(repr(error))

    def test_a_failed_assertion_while_a_thread_waits_at_a_gate(self):
        gate, done = threading.Event(), []

        def body(case):
            case.before_close(gate.set)
            case.own_thread(threading.Thread(target=lambda: (gate.wait(10), self.db_work(done)), name="gated"))
            case.fail("the test's own failure")
        result, at_close = self.run_case(body, patience=2.0)        # the gate's own wait outlasts it
        self.assertEqual((len(result.failures), result.errors), (1, []))
        self.assertIn("AssertionError: the test's own failure", result.failures[0][1])
        self.assertEqual(at_close["alive"], [])
        self.assertEqual(done, ["ok"])

    def test_a_release_that_raises_stops_neither_the_others_nor_the_joins(self):
        gate, done = threading.Event(), []

        def refuses():
            raise OSError("a release failed")

        def body(case):
            case.before_close(gate.set)
            case.before_close(refuses)              # runs first
            case.own_thread(threading.Thread(target=lambda: (gate.wait(10), self.db_work(done)), name="gated"))
        result, at_close = self.run_case(body, patience=2.0)
        self.assertEqual((result.failures, len(result.errors)), ([], 1))
        self.assertIn("OSError: a release failed", result.errors[0][1])
        self.assertEqual(at_close["alive"], [])
        self.assertEqual(done, ["ok"])

    def test_an_exception_while_a_timer_waits(self):
        timers, done = [], []

        def body(case):
            timers.append(case.own_thread(threading.Timer(30, lambda: self.db_work(done))))
            raise KeyError("the test's own error")
        result, at_close = self.run_case(body, patience=1.0)
        self.assertEqual((result.failures, len(result.errors)), ([], 1))
        self.assertIn("KeyError: \"the test's own error\"", result.errors[0][1])
        self.assertEqual(at_close["alive"], [])
        self.assertTrue(timers[0].finished.is_set())
        self.assertEqual(done, [])                  # cancelled: it never ran

    def test_a_failed_assertion_while_the_helpers_loop_runs(self):
        """_run_loop: its loop, which polls on and on, is stopped and joined, and its helper's workers stopped, before
        hub.DB closes."""
        polled, failed, stopped, loops = threading.Event(), [], [], []

        class Helper:
            loop_wake = threading.Event()

            def start_workers(self):
                pass

            def stop_workers(self, timeout=5.0):
                stopped.append(timeout)

            def poll_once(self, wait):
                try:
                    hub.q("SELECT 1")
                except Exception as error:      # the loop says nothing of a raise: keep it here
                    failed.append(repr(error))
                    raise
                polled.set()
                time.sleep(0.01)

        def body(case):
            case._run_loop(Helper())
            loops.extend(case._own_threads)
            self.assertTrue(polled.wait(5), "the loop did not poll")
            case.fail("the test's own failure")
        result, at_close = self.run_case(body, patience=2.0)
        self.assertEqual((len(result.failures), result.errors), (1, []))
        self.assertIn("AssertionError: the test's own failure", result.failures[0][1])
        self.assertEqual(len(loops), 1)
        self.assertEqual(at_close["alive"], [])
        self.assertEqual(stopped, [2.0])
        self.assertEqual(failed, [])

    def test_the_left_open_database_is_a_context_manager_as_the_connection_is(self):
        calls = []

        class Connection:
            def __enter__(self):
                calls.append("enter")
                return self

            def __exit__(self, *exc):
                calls.append(("exit", exc[0]))
                return False
        conn = Connection()
        with _LeftOpen(conn) as entered:
            pass
        with self.assertRaises(KeyError):
            with _LeftOpen(conn):
                raise KeyError("in the block")
        self.assertIs(entered, conn)
        self.assertEqual(calls, ["enter", ("exit", None), "enter", ("exit", KeyError)])

    def test_with_a_thread_alive_hub_db_goes_back_only_if_it_is_still_the_left_open_one(self):
        db, marker, close, late, seen = hub.DB, object(), OwnerAPI.tearDown, threading.Event(), {}

        def closing(case):
            seen["db"] = hub.DB
            close(case)
            hub.DB = marker

        class Case(HelperConcurrencyTests):
            thread_patience = 0.05

            def runTest(self):
                self.own_thread(threading.Thread(target=late.wait, args=(10,), name="stuck", daemon=True))
        result = unittest.TestResult()
        try:
            with patch.object(OwnerAPI, "tearDown", closing):
                Case().run(result)
            after = hub.DB
        finally:
            late.set()
            hub.DB = db
        if isinstance(seen.get("db"), _LeftOpen):
            self.addCleanup(seen["db"]._db.close)
        self.assertEqual((result.failures, len(result.errors)), ([], 1))
        self.assertIn("RuntimeError: still running at tearDown, so hub.DB was left open: stuck", result.errors[0][1])
        self.assertIsInstance(seen["db"], _LeftOpen)
        self.assertIs(after, marker)

    def test_with_no_thread_alive_hub_db_is_what_the_hubs_teardown_left(self):
        db, marker, close = hub.DB, object(), OwnerAPI.tearDown

        def closing(case):
            close(case)
            hub.DB = marker

        class Case(HelperConcurrencyTests):
            def runTest(self):
                self.own_thread(threading.Thread(target=lambda: None, name="quick"))
        result = unittest.TestResult()
        try:
            with patch.object(OwnerAPI, "tearDown", closing):
                Case().run(result)
            after = hub.DB
        finally:
            hub.DB = db
        self.assertEqual((result.failures, result.errors), ([], []))
        self.assertIs(after, marker)

    def test_a_thread_that_outlives_its_patience_keeps_the_database_open(self):
        late, done, threads = threading.Event(), [], []

        def body(case):
            threads.append(case.own_thread(threading.Thread(target=lambda: (late.wait(10), self.db_work(done)),
                                                            name="stuck", daemon=True)))
        try:
            result, at_close = self.run_case(body, patience=0.05)
        finally:
            late.set()
        threads[0].join(10)
        db = at_close.get("db")
        if isinstance(db, _LeftOpen):
            self.addCleanup(db._db.close)
        self.assertEqual((result.failures, len(result.errors)), ([], 1))
        self.assertIn("RuntimeError: still running at tearDown, so hub.DB was left open: stuck", result.errors[0][1])
        self.assertEqual(at_close["alive"], ["stuck"])
        self.assertIsInstance(db, _LeftOpen)
        self.assertEqual(done, ["ok"])


if __name__ == "__main__":
    unittest.main()
