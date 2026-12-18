"""A named restart uses a temporary host, real file locks and a fake service manager.
Only the HTTP transport tests open a socket. They use a loopback server."""
import contextlib
import fcntl
import http.server
import json
import os
from pathlib import Path
import signal
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from door_targets import OPS_ROOT as ROOT


SHA = "a" * 40
STANDBY = "shop-spare.service"
API = "shop-api.service"
SPARE_URL = "http://127.0.0.1:8001/internal/ready"
API_URL = "http://[::1]:8002/internal/ready"
PUBLIC_URL = "https://shop.example.org/health"
READY = {"status": "ready", "checks": {"store": True, "cache": True}, "releaseSha": SHA}
CONFIG = dict(lock_file="/run/shop.lock", lock_wait=1, standby_unit=STANDBY, api_unit="shop-api",
              standby_url=SPARE_URL, api_url=API_URL, public_url=PUBLIC_URL, current_link="/srv/shop/current",
              release_env="/srv/shop/current/.release.env", tries=45, pause=2, timeout=10)
START = ("restart", STANDBY)
SWITCH = ("restart", API)
STOP = ("stop", STANDBY)


class RestartSequence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.file = self.root / "etc/ops-root/sequences/shop.json"
        self.file.parent.mkdir(parents=True)
        self.configure()
        self.lock = self.root / "run/shop.lock"
        self.lock.parent.mkdir()
        self.lock.touch()
        self.link = self.root / "srv/shop/current"
        release = self.link.parent / "releases" / SHA
        release.mkdir(parents=True)
        self.link.symlink_to("releases/" + SHA)
        self.env = release / ".release.env"
        self.env.write_text(f"APP_RELEASE_SHA={SHA}\n")
        self.actions, self.asked, self.waits = [], [], []
        self.timeouts = []
        self.reset_services()
        self.on_action = lambda op, unit: None
        self.on_get = lambda url: None
        self.show_errors = 0
        for p in (patch.object(ROOT, "ROOT", str(self.root)), patch.object(ROOT, "systemctl", self.systemctl),
                  patch.object(ROOT, "seq_get", self.get), patch.object(ROOT.time, "sleep", self.waits.append)):
            p.start()
            self.addCleanup(p.stop)

    def reset_services(self):
        self.state = {unit: dict(Id=unit, LoadState="loaded", MainPID=pid, ActiveState="active",
                                 ExecMainStartTimestamp="Fri 2026-01-02 01:02:03 UTC",
                                 ExecMainStartTimestampMonotonic=1, NRestarts=0)
                      for unit, pid in ((STANDBY, 101), (API, 102))}

    def configure(self, **changes):
        self.file.write_text(json.dumps(dict(CONFIG, **changes)))

    def call(self, *args, data=None):
        return ROOT.call({"v": 1, "op": "restart-seq", "args": list(args or ("shop",))}, data)

    def systemctl(self, op, *args, timeout):
        self.timeouts.append(timeout)
        unit = args[-1]
        state = self.state[unit]
        if op == "show":
            if self.show_errors:
                self.show_errors -= 1
                return 1, "temporary error"
            return 0, "\n".join(f"{key}={value}" for key, value in state.items())
        self.actions.append((op, unit))
        if op == "restart":
            state.update(MainPID=201 if unit == STANDBY else 202, ActiveState="active",
                         ExecMainStartTimestamp="Fri 2026-01-02 02:03:04 UTC",
                         ExecMainStartTimestampMonotonic=time.monotonic_ns() // 1000 + 1, NRestarts=2)
        elif op == "stop":
            state.update(MainPID=0, ActiveState="inactive")
        return self.on_action(op, unit) or (0, "")

    def get(self, url, timeout):
        self.timeouts.append(timeout)
        self.asked.append(url)
        body = self.on_get(url)
        if body is not None:
            return body
        return b"outside" if url == PUBLIC_URL else json.dumps(READY).encode()

    def test_only_one_safe_name_no_content(self):
        form = ROOT.FORMS["restart-seq"]
        self.assertEqual((form["kind"], form["write"], form["window"]), ("rule", True, "restart"))
        for args in ([], ["-shop"], ["Shop"], ["a" * 64], ["shop.json"], ["../shop"], [""], ["a\n"],
                     ["shop", API], [API_URL], [CONFIG["lock_file"]]):
            with self.subTest(args=args), self.assertRaises(ROOT.Refused):
                ROOT.check_args("restart-seq", args)
        self.assertEqual(ROOT.check_args("restart-seq", ["a" * 63]), ["a" * 63])
        with self.assertRaisesRegex(ROOT.Refused, "stdin"):
            self.call(data=b"{}")
        self.assertEqual(self.actions, [])

    def test_success_in_order_under_the_release_lock(self):
        def locked(*args):
            with self.lock.open() as other, self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.on_action = self.on_get = locked
        self.state[STANDBY].update(ActiveState="inactive", MainPID=0, ExecMainStartTimestamp="",
                                   ExecMainStartTimestampMonotonic=0)
        out = self.call()
        self.assertEqual(self.actions, [START, SWITCH, STOP])
        self.assertEqual(self.asked, [API_URL, SPARE_URL, API_URL, PUBLIC_URL, API_URL])
        self.assertEqual(self.waits, [])
        for field in (SHA, STANDBY, API, "MainPID=201", "MainPID=202", "ExecMainStartTimestamp=",
                      "02:03:04 UTC", "ActiveState=active", "NRestarts=2"):
            self.assertIn(field, out)
        for line in out.splitlines():
            self.assertRegex(line, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ")
        with self.lock.open() as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_standby_never_ready_stops_only_standby(self):
        self.on_get = lambda url: b'{"status":"starting"}' if url == SPARE_URL else None
        with self.assertRaisesRegex(ROOT.Failed, "standby stopped"):
            self.call()
        self.assertEqual(self.asked, [API_URL] + [SPARE_URL] * 45)
        self.assertEqual(self.waits, [2] * 44)
        self.assertEqual(self.actions, [START, STOP])

    def test_failed_commands_and_failed_cleanup_are_reported(self):
        for fail, actions, message in (([START], [START, STOP], "standby stopped"),
                                       ([START, STOP], [START, STOP], "stop failed"),
                                       ([SWITCH], [START, SWITCH], "standby left running"),
                                       ([STOP], [START, SWITCH, STOP], "stop failed")):
            self.actions.clear()
            self.reset_services()
            self.on_action = lambda op, unit: (1, "command error") if (op, unit) in fail else None
            with self.subTest(fail=fail), self.assertRaisesRegex(ROOT.Failed, message):
                self.call()
            self.assertEqual(self.actions, actions)

    def test_api_never_answers_on_target_sha(self):
        def old(url):
            if url == API_URL and SWITCH in self.actions:
                return json.dumps(dict(READY, releaseSha="b" * 40)).encode()
        self.on_get = old
        with self.assertRaisesRegex(ROOT.Failed, "standby left running"):
            self.call()
        self.assertEqual(self.actions, [START, SWITCH])
        self.assertNotIn(PUBLIC_URL, self.asked)
        self.assertEqual(self.waits, [2] * 44)

    def test_missing_or_inconsistent_release_changes_nothing(self):
        for value in ("", "APP_RELEASE_SHA=" + "b" * 40, "APP_RELEASE_SHA=short",
                      f"APP_RELEASE_SHA={SHA}\nAPP_RELEASE_SHA={SHA}"):
            self.env.write_text(value)
            with self.subTest(value=value), self.assertRaises(ROOT.Failed):
                self.call()
        self.env.unlink()
        with self.assertRaises(ROOT.Failed):
            self.call()
        self.env.write_text(f"APP_RELEASE_SHA={SHA}\n")
        self.link.unlink()
        with self.assertRaises(ROOT.Failed):
            self.call()
        self.assertEqual((self.actions, self.asked), ([], []))

    def test_separate_env_cannot_validate_a_dangling_current_link(self):
        self.configure(release_env="/srv/shop/.release.env")
        self.env.rename(self.link.parent / ".release.env")
        self.env.parent.rmdir()
        with self.assertRaises(ROOT.Failed):
            self.call()
        self.assertEqual((self.actions, self.asked), ([], []))

    def test_absolute_release_link_uses_the_test_host(self):
        self.link.unlink()
        self.link.symlink_to("/srv/shop/releases/" + SHA)
        self.call()
        self.assertEqual(self.actions, [START, SWITCH, STOP])

    def test_busy_release_lock_changes_nothing(self):
        with self.lock.open() as lock, patch.object(ROOT.time, "monotonic", side_effect=[0, .8, 1, 1]):
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(ROOT.Failed, "busy"):
                self.call()
        self.assertLessEqual(sum(self.waits), 1)
        self.assertEqual((self.actions, self.asked), ([], []))

    def test_release_lock_available_only_after_deadline_is_too_late(self):
        with self.lock.open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            times = iter((0, .9))
            with patch.object(ROOT.time, "monotonic", lambda: next(times, 1.1)), \
                    patch.object(ROOT.time, "sleep", lambda delay: fcntl.flock(lock, fcntl.LOCK_UN)):
                with self.assertRaisesRegex(ROOT.Failed, "busy"):
                    self.call()
        self.assertEqual((self.actions, self.asked), ([], []))

    def test_replaced_lock_does_not_authorize_a_restart(self):
        real = fcntl.flock

        def swap(fd, flags):
            real(fd, flags)
            if flags & fcntl.LOCK_NB:
                self.lock.unlink()
                self.lock.touch()
        with patch.object(fcntl, "flock", swap), self.assertRaisesRegex(ROOT.Failed, "changed"):
            self.call()
        self.assertEqual((self.actions, self.asked), ([], []))

    def test_no_symlink_or_special_file_as_lock(self):
        self.lock.unlink()
        self.lock.symlink_to(self.file)
        with self.assertRaises((ROOT.Refused, ROOT.Failed)):
            self.call()
        self.lock.unlink()
        os.mkfifo(self.lock)
        with self.assertRaises((ROOT.Refused, ROOT.Failed)):
            self.call()
        self.lock.unlink()
        self.lock.touch()
        (self.root / "alias").symlink_to(self.lock.parent)
        self.configure(lock_file="/alias/shop.lock")
        with self.assertRaises((ROOT.Refused, ROOT.Failed)):
            self.call()
        self.assertEqual((self.actions, self.asked), ([], []))

    def test_live_api_guard_requires_an_actual_ready_answer(self):
        for body in (b"{}", b"[]", b"unreadable", b'{"status":"ready"}',
                     json.dumps(dict(READY, status="starting")).encode(),
                     json.dumps(dict(READY, releaseSha="b" * 40)).encode(),
                     *(json.dumps(dict(READY, checks=checks)).encode()
                       for checks in ({}, [], {"cache": False}, {"cache": 1}, {"cache": "true"}))):
            self.on_get = lambda url: body
            with self.subTest(body=body), self.assertRaisesRegex(ROOT.Failed, "API"):
                self.call()
        self.assertEqual(self.actions, [])
        self.assertEqual(set(self.asked), {API_URL})

    def test_active_new_process_must_have_started_after_restart(self):
        for change in (dict(MainPID=101), dict(MainPID=0), dict(ActiveState="activating"),
                       dict(ExecMainStartTimestampMonotonic=2), dict(ExecMainStartTimestamp="")):
            self.actions.clear()
            self.state[STANDBY].update(MainPID=101, ActiveState="active", ExecMainStartTimestampMonotonic=1)
            self.on_action = lambda op, unit: self.state[unit].update(change) if op == "restart" else None
            with self.subTest(change=change), self.assertRaisesRegex(ROOT.Failed, "standby stopped"):
                self.call()
            self.assertEqual(self.actions, [START, STOP])

    def test_refuse_untrusted_sequence_file_and_directory(self):
        real = os.fstat
        for path in (self.file, self.file.parent):
            for bit in (0o020, 0o002):
                mode = path.stat().st_mode
                path.chmod(mode | bit)
                with self.subTest(path=path, bit=bit), self.assertRaises(ROOT.Refused):
                    self.call()
                path.chmod(mode)

            def wrong_owner(fd):
                st = real(fd)
                if os.path.samestat(st, path.stat()):
                    fields = list(st)
                    fields[4] = st.st_uid + 1
                    return os.stat_result(fields)
                return st
            with patch.object(os, "fstat", wrong_owner), self.assertRaises(ROOT.Refused):
                self.call()
            other = path.with_suffix(".other")
            path.rename(other)
            with self.assertRaises(ROOT.Refused):
                self.call()
            path.symlink_to(other)
            with self.assertRaises(ROOT.Refused):
                self.call()
            path.unlink()
            other.rename(path)
        self.file.unlink()
        os.mkfifo(self.file)
        with self.assertRaises(ROOT.Refused):
            self.call()
        self.assertEqual(self.actions, [])

    def test_malformed_unknown_missing_and_duplicate_settings(self):
        good = json.dumps(CONFIG)
        for text in ("{", "null", "[]", "{}", good[:-1] + ', "tries": 45}', good[:-1] + ', "extra": 0}',
                     *(json.dumps({k: v for k, v in CONFIG.items() if k != key}) for key in CONFIG)):
            self.file.write_text(text)
            with self.subTest(text=text), self.assertRaises(ROOT.Refused):
                self.call()
        self.assertEqual(self.actions, [])

    def test_refuse_invalid_settings_before_any_restart(self):
        bad = dict(lock_wait=[True, 0, 233], tries=[44, 51, 45.0], pause=[1, "2", 100], timeout=[9, 12, None],
                   standby_unit=["shop-api", "shop-api.service", "ops-sshd", "ops-root-run-1", "rescue", "/x"],
                   api_unit=["systemd-poweroff", "-f", "shop.socket", "shop.target", 1],
                   lock_file=["relative", "//run/shop", "/run/../shop", "/run/\0"], current_link=["x", None],
                   release_env=[False, "./file"], public_url=["file:///etc/hosts", "http://", API_URL],
                   standby_url=["http://localhost:9001/ready", "http://192.0.2.1:8001/ready",
                                "http://127.0.0.1:8002/ready", "http://127.0.0.1:8001/health?ready",
                                "http://127.0.0.1:8001/internal/health", "http://[::1]:8001/%68ealth/",
                                "http://name@127.0.0.1:8001/ready", "http://[::1]:99999/ready",
                                "http://[::1]extra:8001/ready", "http://127.0.0.1:0/ready"],
                   api_url=["http://[::2]:9001/ready", "http://shop.example.org:8002/ready", "ftp://[::1]/ready"])
        for key, values in bad.items():
            for value in values:
                self.configure(**{key: value})
                with self.subTest(key=key, value=value), self.assertRaises(ROOT.Refused):
                    self.call()
        self.assertEqual((self.actions, self.asked), ([], []))

    def test_budget_includes_both_rechecks(self):
        for changes in (dict(lock_wait=232), dict(tries=50, lock_wait=12), dict(timeout=11, lock_wait=137)):
            self.configure(**changes)
            ROOT.seq_file("shop")
            self.configure(**dict(changes, lock_wait=changes["lock_wait"] + 1))
            with self.subTest(changes=changes), self.assertRaises(ROOT.Refused):
                ROOT.seq_file("shop")
        self.configure(tries=50, timeout=11)
        with self.assertRaises(ROOT.Refused):
            ROOT.seq_file("shop")

    def test_all_poll_and_recheck_limits_fit_with_the_longest_lock_wait(self):
        def delayed(*args):
            if args in (START, SWITCH):
                self.show_errors = 44
            if args in ((PUBLIC_URL,), STOP):
                self.show_errors = 2
        self.on_action = self.on_get = delayed
        self.configure(lock_wait=232)
        self.call()
        self.assertEqual(self.actions, [START, SWITCH, STOP])
        self.assertEqual(self.waits, [2] * (2 * 44 + 4))
        self.assertEqual(self.asked.count(API_URL), 1 + 45 + 3)
        self.assertLess(232 + sum(self.waits) + sum(self.timeouts), 2950)

    def test_restart_s_busy_runner_guard_also_applies_to_a_service_alias(self):
        self.state[API]["Id"] = ROOT.EGRESS_UNIT
        with patch.object(ROOT, "runners", return_value=[("shop", "shop.service", "/srv/shop", True)]):
            with self.assertRaisesRegex(ROOT.Refused, "between jobs"):
                self.call()
        self.assertEqual(self.actions, [])

    def test_both_units_must_exist_and_cannot_be_aliases_of_one_another(self):
        for unit in (STANDBY, API):
            self.state[unit]["LoadState"] = "not-found"
            with self.subTest(unit=unit), self.assertRaises((ROOT.Refused, ROOT.Failed)):
                self.call()
            self.state[unit]["LoadState"] = "loaded"
        self.state[STANDBY]["Id"] = API
        with self.assertRaises((ROOT.Refused, ROOT.Failed)):
            self.call()
        self.assertEqual(self.actions, [])

    def test_public_failure_leaves_standby_running(self):
        def unavailable(url):
            if url == PUBLIC_URL:
                raise ROOT.Failed("HTTP 503")
        self.on_get = unavailable
        with self.assertRaisesRegex(ROOT.Failed, "standby left running"):
            self.call()
        self.assertEqual(self.actions, [START, SWITCH])
        self.assertEqual(self.asked[-1], PUBLIC_URL)

    def test_death_or_changed_process_during_public_check_fails_without_retry(self):
        for change in (dict(ActiveState="failed", MainPID=0), dict(MainPID=999), dict(ExecMainStartTimestamp="later")):
            self.actions.clear()
            self.asked.clear()
            self.reset_services()
            self.on_get = lambda url: self.state[API].update(change) if url == PUBLIC_URL else None
            with self.subTest(change=change), self.assertRaisesRegex(ROOT.Failed, "standby left running"):
                self.call()
            self.assertEqual(self.actions, [START, SWITCH])
            self.assertEqual(self.waits, [])
            self.assertEqual(self.asked[-2:], [PUBLIC_URL, API_URL])

    def test_retry_one_503_but_never_retry_a_changed_pid_even_with_503(self):
        def transient(url):
            if url == API_URL and self.asked[-2:] == [PUBLIC_URL, API_URL]:
                raise ROOT.Failed("HTTP 503")
        self.on_get = transient
        self.call()
        self.assertEqual(self.actions, [START, SWITCH, STOP])
        self.assertEqual(self.waits, [2])
        self.assertEqual(self.asked[-3:], [PUBLIC_URL, API_URL, API_URL])

        def changed(url):
            if url == PUBLIC_URL:
                self.state[API]["MainPID"] += 1
            transient(url)
        self.on_get = changed
        self.actions.clear()
        self.waits.clear()
        self.reset_services()
        with self.assertRaisesRegex(ROOT.Failed, "standby left running"):
            self.call()
        self.assertEqual(self.actions, [START, SWITCH])
        self.assertEqual(self.waits, [])

    def test_three_not_ready_answers_keep_standby(self):
        self.on_get = lambda url: b"{}" if url == API_URL and PUBLIC_URL in self.asked else None
        with self.assertRaisesRegex(ROOT.Failed, "standby left running"):
            self.call()
        self.assertEqual(self.actions, [START, SWITCH])
        self.assertEqual(self.asked[-4:], [PUBLIC_URL] + [API_URL] * 3)
        self.assertEqual(self.waits, [2, 2])

    def test_transient_show_errors_before_and_after_stop(self):
        def twice(*args):
            if args in ((PUBLIC_URL,), STOP):
                self.show_errors = 2
        self.on_get = self.on_action = twice
        self.call()
        self.assertEqual(self.waits, [2] * 4)
        self.assertEqual(self.actions, [START, SWITCH, STOP])
        self.assertEqual(self.asked[-4:], [PUBLIC_URL] + [API_URL] * 3)

    def test_a_transient_show_os_error_is_retried(self):
        def show(op, *args, **kwargs):
            if op == "show" and self.asked[-2:] == [PUBLIC_URL, API_URL]:
                raise OSError("temporarily unavailable")
            return self.systemctl(op, *args, **kwargs)
        with patch.object(ROOT, "systemctl", show):
            self.call()
        self.assertEqual(self.actions, [START, SWITCH, STOP])
        self.assertEqual(self.waits, [2])

    def test_post_stop_show_errors_exhaust_three_tries(self):
        def unavailable(op, unit):
            if op == "stop":
                self.show_errors = 3
        self.on_action = unavailable
        with self.assertRaisesRegex(ROOT.Failed, "standby stopped") as failure:
            self.call()
        self.assertNotIn("standby left running", str(failure.exception))
        self.assertEqual(self.show_errors, 0)
        self.assertEqual(self.waits, [2, 2])
        self.assertEqual(self.actions, [START, SWITCH, STOP])

    def test_post_stop_process_change_is_immediate_and_reports_stopped(self):
        def died(op, unit):
            if op == "stop":
                self.state[API].update(MainPID=0, ActiveState="failed")
        self.on_action = died
        with self.assertRaisesRegex(ROOT.Failed, "standby stopped") as failure:
            self.call()
        self.assertNotIn("standby left running", str(failure.exception))
        self.assertEqual(self.actions, [START, SWITCH, STOP])
        self.assertEqual(self.waits, [])


class SequenceHTTP(unittest.TestCase):
    def setUp(self):
        self.asked = []
        self.end = threading.Event()
        asked, end = self.asked, self.end

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append((self.path, self.headers.get("User-Agent")))
                with contextlib.suppress(OSError):
                    if self.path == "/moved":
                        self.send_response(302)
                        self.send_header("Location", "/ready")
                        self.end_headers()
                        return
                    self.send_response(503 if self.path == "/down" else 200)
                    self.end_headers()
                    if self.path == "/slow":
                        for _ in range(100):
                            self.wfile.write(b"x")
                            if end.wait(.02):
                                return
                    else:
                        self.wfile.write(b"x" * 70000 if self.path == "/large" else b"ok")

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(self.end.set)
        self.late = []
        self.mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        self.previous = lambda *args: self.late.append(True)
        before = signal.signal(signal.SIGALRM, self.previous)
        self.addCleanup(signal.signal, signal.SIGALRM, before)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)

    def check_timer(self):
        self.assertIs(signal.getsignal(signal.SIGALRM), self.previous)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), self.mask)
        self.assertEqual(self.late, [])

    def test_direct_bounded_get_no_redirects(self):
        with patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "no_proxy": ""}):
            self.assertEqual(ROOT.seq_get(self.url + "/ready?test=1", 2), b"ok")
            for path in ("/moved", "/large", "/down"):
                with self.subTest(path=path), self.assertRaises(ROOT.Failed):
                    ROOT.seq_get(self.url + path, 2)
                self.check_timer()
        self.assertEqual(self.asked, [(p, "ops-root") for p in ("/ready?test=1", "/moved", "/large", "/down")])

    def test_trickle_does_not_extend_the_deadline(self):
        start = time.monotonic()
        with self.assertRaisesRegex(ROOT.Failed, "timeout"):
            ROOT.seq_get(self.url + "/slow", .15)
        self.assertLess(time.monotonic() - start, 1.5)
        self.check_timer()

    def test_alarm_at_disarm_cannot_escape_or_replace_the_result(self):
        calls = []

        def fire_at_cancel(which, seconds):
            calls.append((which, seconds))
            if not seconds:
                signal.getsignal(signal.SIGALRM)(signal.SIGALRM, None)
        with patch.object(signal, "setitimer", fire_at_cancel):
            self.assertEqual(ROOT.seq_get(self.url + "/ready", 1), b"ok")
            self.check_timer()
            with self.assertRaisesRegex(ROOT.Failed, "503"):
                ROOT.seq_get(self.url + "/down", 1)
            self.check_timer()
        self.assertEqual(calls, [(signal.ITIMER_REAL, 1), (signal.ITIMER_REAL, 0)] * 2)

    def test_short_real_alarms_never_escape_or_leak(self):
        # Exercise the boundary between the body read and timer cancellation without a network timing dependency.
        class Answer:
            status = 200
            length = 0

            def read1(self, limit):
                end = time.monotonic() + .0002
                while time.monotonic() < end:
                    pass
                return b""

            def close(self):
                pass

        class Connection:
            def __init__(self, *args, **kwargs):
                pass

            def request(self, *args, **kwargs):
                pass

            def getresponse(self):
                return Answer()

            def close(self):
                pass

        with patch("http.client.HTTPConnection", Connection):
            for i in range(500):
                try:
                    ROOT.seq_get(self.url, .0001 + .00005 * (i % 5))
                except ROOT.Failed as error:
                    self.assertIn("HTTP timeout", str(error))
                self.check_timer()
