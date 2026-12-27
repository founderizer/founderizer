"""The log filter that sends only known lines (G-6 step 7, B-283), in the real Vector: 0.63.0, which log-ship pins, and
0.61.0, an older one that a host's own Vector can be. Each binary is checked against its published SHA-256, and a
missing one fails the test. A made-up journalctl gives the entries, so the journal source, both filter steps and their
wiring are Vector's own. Only the store is made up: a file here, and in one test a web server.

Each entry has its own time, which is its number: it must come out once, and as a whole it must be what this file
expects. The first seven tests are those of the design's page. Known and ordinary lines are compared with text written
by hand; the large tests with the table read by Python (`reference`), and with rules that do not use the table: no
planted secret, no value of the stranger's, no word that the line does not have. ZQ marks a planted secret."""
import contextlib
import gzip
import hashlib
import http.server
import io
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.request
from calendar import timegm

import door_targets
import leftovers

ROOT = door_targets.OPS_ROOT
# From vector-<version>-SHA256SUMS of Vector's own GitHub releases
VECTORS = {"0.61.0": "e1609b8a55ef1c1fc4fd88633e2bc6366e9a4022f6f1ae846cadd27af5237621",
           "0.63.0": "f69d412daca83eb4bd7bf561c92202b2ddf29123a8766412866a3d3a9a11f2cf"}
FILTER_SHA256 = "adfd045fcf4cba0c0c57b719e8b8286f283b8291fbc1099c80fd3484f23253a9"        # the one file of both uses: a new filter needs a new number here
FORMS_SHA256 = "420258919913d573fdb8578f91075b6ab575be2b765942f3f41ddc69ff92324f"       # the design's own list
WITHHELD = "message withheld"
WAYS = "ann : a sudo line that can be read in two ways"
BASE = 1_800_000_000 * 10**6    # entry number i has this time plus i microseconds
OUTER = ("unit", "priority", "pid", "uid")
P43 = "Ab3/" * 10 + "abc"
KEY = "SHA256:" + P43
BINARIES, TIMES = {}, []


def setUpModule():
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        why = "the pinned Vector of this test is the Linux x86_64 one"
        if os.environ.get("CI"):        # a skip there would pass with nothing checked
            raise AssertionError(f"{why}, and this CI machine is another")
        raise unittest.SkipTest(f"{why}; CI runs it there")
    folder = tempfile.mkdtemp(prefix="vectors-")
    unittest.addModuleCleanup(shutil.rmtree, folder, True)

    def get(version, digest):
        url = f"{ROOT.LOG_SHIP_RELEASES}/v{version}/vector-{version}-x86_64-unknown-linux-musl.tar.gz"
        for last in (False, False, True):
            try:
                with urllib.request.urlopen(url, timeout=60) as answer:
                    data = answer.read()
                break
            except OSError:
                if last:
                    raise
                time.sleep(2)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Vector {version} does not have its published SHA-256")
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            member = next(m for m in t if m.isfile() and m.name.endswith("/bin/vector"))
            path = os.path.join(folder, version)
            with t.extractfile(member) as source, open(path, "wb") as f:
                shutil.copyfileobj(source, f)
        os.chmod(path, 0o755)
        BINARIES[version] = path
    each(get, VECTORS.items())
    if set(BINARIES) != set(VECTORS):
        raise AssertionError(f"Vector is missing: {sorted(set(VECTORS) - set(BINARIES))}")


def each(work, args):
    """Runs work(*one) for each at the same time; the first error is raised here."""
    errors = []

    def run(one):
        try:
            work(*one)
        except BaseException as e:      # noqa: BLE001 - raised again below
            errors.append(e)
    threads = [threading.Thread(target=run, args=(one,)) for one in args]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise errors[0]


# ---- what must leave

def text(value):
    """A field as Vector's journal source hands it on: bytes become text, and a field that is there twice the text of
    a JSON list."""
    if isinstance(value, list):
        if all(isinstance(b, int) for b in value):
            return bytes(value).decode("utf-8", "replace")
        return json.dumps(value, separators=(",", ":"))
    return value


class Reference:
    """The table, read by Python as the design's prototype reads it."""
    def __init__(self):
        table = ROOT.log_lines()
        self.alias, self.pam = table["alias"], table["pam_programs"]
        self.outer = [(name, field, re.compile(table["outer"][field]))
                      for name, field in zip(OUTER, ("_SYSTEMD_UNIT", "PRIORITY", "_PID", "_UID"))]
        self.rows = {who: [(re.compile(p, re.S), out, *once) for _, p, out, *once in rows]
                     for who, rows in table["lines"].items()}
        self.pam_rows = [(re.compile(p, re.S), out) for _, p, out in table["pam"]]
        self.hits = set()

    def message(self, entry):
        how, who = entry.get("_TRANSPORT"), text(entry.get("_COMM", ""))
        who = how if how in ("kernel", "audit") else self.alias.get(who, who)
        said, raw = text(entry.get("MESSAGE", "")), text(entry.get("SYSLOG_RAW", ""))
        if who == "sshd" and (max(len(said.encode()), len(raw.encode())) >= 500 or raw.startswith("[") or
                              re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f\ufffd]", raw)):
            return WITHHELD
        if who == "sudo" and said.endswith(" [...]") and (m := re.match(r"\s*([a-z_][a-z0-9_-]{0,31}) : ", said)):
            return f"{m[1]} : sudo cut this line, it is no proof"
        pam = self.pam_rows if who in self.pam else ()
        for at, (pattern, out, *once) in enumerate((*self.rows.get(who, ()), *pam)):
            m = pattern.fullmatch(said)
            if not m:
                continue
            self.hits.add((who, at))
            groups = m.groupdict()
            if once and any(said.count(word) != 1 for word in once[0]):
                return f"{m['user']} : a sudo line that can be read in two ways"
            try:
                for slot in ("ip", "to"):
                    if groups.get(slot):
                        ipaddress.ip_address(groups[slot])
            except ValueError:
                return WITHHELD
            return " ".join(re.sub(r"\{([a-z]+)\|?([a-z ]*)\}", lambda s: m[s[1]] or s[2], out).split())
        return WITHHELD

    def outside(self, entry):
        return {name: value if form.fullmatch(value := text(entry.get(field, ""))) else ""
                for name, field, form in self.outer}


def case(who, said, **fields):
    """One entry of the journal: `who` is the program as journald names it, or the kernel's or audit's transport."""
    by = {"_TRANSPORT" if who in ("kernel", "audit") else "_COMM": who} if who else {}
    return {**by, "MESSAGE": said, **fields}


# ---- the runs in Vector

def journalctl(folder, files):
    """A journalctl that gives each namespace its entries and then waits, as `--follow` does."""
    path = os.path.join(folder, "journalctl")
    lines = "".join(f'*--namespace={name}*) file="{file}";;\n' for name, file in files.items() if name)
    with open(path, "w") as f:
        f.write(f'#!/bin/sh\ncase "$*" in\n*--version*) echo "systemd 255 (255)"; exit 0;;\n{lines}'
                f'*) file="{files[""]}";;\nesac\ncat "$file"\nexec sleep 600\n')
    os.chmod(path, 0o755)
    return path


def swap(said, old, new, times=1):
    if said.count(old) != times:
        raise AssertionError(f"{old!r} stands {said.count(old)} times in the settings, not {times}")
    return said.replace(old, new)


SOURCE = "    batch_size: 1000\n"


def ship_settings(folder, files, filter_file):
    """log-ship's own settings, with the journal of this test, and the variables of its unit."""
    said = ROOT.log_ship_settings("web-1", "logs-bucket-1", "us-west-004").decode()
    said = swap(said, f'"{ROOT.LOG_SHIP_DATA}"', f'"{folder}/data"')
    path = journalctl(folder, files)
    said = swap(said, "    type: journald\n", f'    type: journald\n    journalctl_path: "{path}"\n{SOURCE}')
    said = swap(said, ROOT.LOG_SHIP_FILTER, filter_file, 2)
    env = re.findall(r"^Environment=(\w+)=(.*)$", ROOT.log_ship_unit("/b", "/c", "web-1").decode(), re.M)
    return said, dict(env)


def door_settings(folder, files, filter_file):
    """log-ship's own settings, with the journal and the store of this test."""
    said, env = ship_settings(folder, files, filter_file)
    said, sink = said.split("\nsinks:\n")
    feeds = re.findall(r"^    inputs: (\[.*\])$", sink, re.M)
    if len(feeds) != 1 or "type: aws_s3" not in sink:
        raise AssertionError("log-ship's settings do not have the one store")
    return f'{said}\nsinks:\n  store:\n    type: file\n    inputs: {feeds[0]}\n    path: "{folder}/out"\n' \
           "    encoding:\n      codec: json\n", env


def own_settings(folder, files, filter_file):
    """A host's own Vector: other names, and a second journal."""
    source = f'    type: journald\n    journalctl_path: "{journalctl(folder, files)}"\n{SOURCE}'
    return f"""data_dir: "{folder}/data"
sources:
  main_journal:
{source}  ai_journal:
{source}    journal_namespace: "ai"
transforms:
  only_known:
    type: remap
    inputs: ["main_journal", "ai_journal"]
    file: "{filter_file}"
    drop_on_error: true
    drop_on_abort: true
    reroute_dropped: true
  the_rest:
    type: remap
    inputs: ["only_known.dropped"]
    file: "{filter_file}"
    drop_on_error: true
    drop_on_abort: true
sinks:
  archive:
    type: file
    inputs: ["only_known", "the_rest"]
    path: "{folder}/out"
    encoding:
      codec: json
""", {"LOG_SHIP_HOST": "own-2"}


def journal_words(systemd):
    """What log-ship's own settings make the pinned Vector ask of the journalctl of this systemd: the words of a first
    start, and of the start after it."""
    with tempfile.TemporaryDirectory(prefix="log-filter-") as folder:
        os.mkdir(folder + "/data")
        with open(folder + "/in", "w") as f:
            f.write(json.dumps({"__CURSOR": "s=1", "__REALTIME_TIMESTAMP": str(BASE), **case("sshd", "x")}) + "\n")
        with open(folder + "/known-lines.vrl", "wb") as f:
            f.write(ROOT.log_filter())
        settings, env = door_settings(folder, {"": folder + "/in"}, folder + "/known-lines.vrl")
        with open(folder + "/vector.yaml", "w") as f:
            f.write(settings)
        with open(folder + "/journalctl") as f:
            said = swap(f.read(), "systemd 255 (255)", f"systemd {systemd} ({systemd})")
        with open(folder + "/journalctl", "w") as f:
            f.write(swap(said, "\ncat ", f'\necho "$*" >> "{folder}/words"\ncat '))
        for lines in (1, 2):            # the made-up journal gives its line at each start
            process = start(BINARIES[ROOT.LOG_SHIP_VERSION], folder, env, "--config", folder + "/vector.yaml")
            try:
                until = time.monotonic() + 25
                while time.monotonic() < until and process.poll() is None:
                    time.sleep(0.05)
                    if os.path.exists(folder + "/out"):
                        with open(folder + "/out", "rb") as f:
                            if f.read().count(b"\n") >= lines:
                                break
            finally:
                stop(process)
        with open(folder + "/words") as f:
            return [line.split() for line in f]


def refused_first(answer):
    """The messages that reach a store which refuses its first request with `answer` and takes each later one. The
    journal gives its second line after that refusal, and log-ship's own store step sends both; the store's address
    and the time that a batch is collected are the test's."""
    refused, taken, both = threading.Event(), [], threading.Event()

    class Store(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_PUT(self):
            body = gzip.decompress(self.rfile.read(int(self.headers["Content-Length"])))
            first = not refused.is_set()
            if not first:
                taken.extend(json.loads(line)["message"] for line in body.splitlines())
            self.send_response(answer if first else 200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            if first:
                refused.set()
                with open(folder + "/refused", "w"):
                    pass
            if len(set(taken)) == 2:
                both.set()

        def log_message(self, *args):
            pass
    with tempfile.TemporaryDirectory(prefix="log-filter-") as folder, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Store) as server:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            os.mkdir(folder + "/data")
            for i, name in enumerate(("one", "two"), 1):
                with open(f"{folder}/{name}", "w") as f:
                    f.write(json.dumps({"__CURSOR": f"s={i}", "__REALTIME_TIMESTAMP": str(BASE + i),
                                        **case("sshd", f"User child is on pid {i}")}) + "\n")
            with open(folder + "/known-lines.vrl", "wb") as f:
                f.write(ROOT.log_filter())
            settings, env = ship_settings(folder, {"": folder + "/one"}, folder + "/known-lines.vrl")
            settings = swap(settings, "https://s3.us-west-004.backblazeb2.com",
                            f"http://127.0.0.1:{server.server_address[1]}")
            packed = "    compression: gzip\n"
            settings = swap(settings, packed, packed + "    batch:\n      timeout_secs: 1\n")
            with open(folder + "/vector.yaml", "w") as f:
                f.write(settings)
            with open(folder + "/journalctl") as f:
                said = swap(f.read(), "\nexec sleep", f'\nwhile [ ! -e "{folder}/refused" ]; do sleep 0.1; done\n'
                                                       f'cat "{folder}/two"\nexec sleep')
            with open(folder + "/journalctl", "w") as f:
                f.write(said)
            env = {**env, "AWS_ACCESS_KEY_ID": "made-up", "AWS_SECRET_ACCESS_KEY": "made-up"}
            process = start(BINARIES[ROOT.LOG_SHIP_VERSION], folder, env, "--config", folder + "/vector.yaml")
            try:
                both.wait(20)
            finally:
                stop(process)
            if not refused.is_set():
                with open(folder + "/log", errors="replace") as f:
                    raise AssertionError(f"Vector sent nothing: {f.read()[:1500]}")
            return taken
        finally:
            server.shutdown()


def printed_filter():
    """What `ops-root log-filter` prints, which is the file for a host's own Vector: (its SHA-256 line, the file)."""
    first, _, body = (ROOT.call({"v": 1, "op": "log-filter", "args": []}, None) + "\n").partition("\n")
    return first, body.encode()


def start(binary, folder, env, *args):
    log = open(os.path.join(folder, "log"), "ab")
    with log:
        return subprocess.Popen([binary, *args], env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                                      "VECTOR_LOG": "warn", **env},
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=folder, start_new_session=True)


def stop(process):
    for sign in (signal.SIGTERM, signal.SIGKILL):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, sign)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(15)


def vector(version, entries, count, own=False, broken=None):
    """Sends the entries through Vector and returns the raw lines that it wrote. `broken` changes the filter's text."""
    with tempfile.TemporaryDirectory(prefix="log-filter-") as folder:
        os.mkdir(folder + "/data")
        filter_file = folder + "/known-lines.vrl"
        said = printed_filter()[1] if own else ROOT.log_filter()
        with open(filter_file, "wb") as f:
            f.write(broken(said.decode()).encode() if broken else said)
        files = {"": folder + "/in"}
        if own:
            files["ai"] = folder + "/in-ai"
        for part, file in enumerate(files.values()):
            with open(file, "w") as f:
                f.writelines(entries[part::len(files)])
        settings, env = (own_settings if own else door_settings)(folder, files, filter_file)
        with open(folder + "/vector.yaml", "w") as f:
            f.write(settings)
        begun = time.monotonic()
        process = start(BINARIES[version], folder, env, "--config", folder + "/vector.yaml")
        out, lines, changed = folder + "/out", 0, begun
        try:
            at = 0
            while lines < count and time.monotonic() - changed < 25 and process.poll() is None:
                time.sleep(0.05)
                if os.path.exists(out):
                    with open(out, "rb") as f:
                        f.seek(at)
                        more = f.read()
                    if more:
                        at, lines, changed = at + len(more), lines + more.count(b"\n"), time.monotonic()
            TIMES.append((version, count, round(time.monotonic() - begun, 1)))
            time.sleep(1)               # an entry that comes twice comes now
        finally:
            stop(process)
        if not lines:
            with open(folder + "/log", errors="replace") as f:
                raise AssertionError(f"Vector {version} wrote nothing: {f.read()[:1500]}")
        with open(out, "rb") as f:
            return f.read().splitlines()


def number(stamp, seconds={}):
    """The microseconds of a time as Vector writes it: with no fraction, or with three or six digits."""
    whole, _, part = stamp.rstrip("Z").partition(".")
    if whole not in seconds:
        seconds[whole] = timegm(time.strptime(whole, "%Y-%m-%dT%H:%M:%S"))
    return seconds[whole] * 10**6 + int((part or "0").ljust(6, "0"))


def wrong(cases, versions, judge=None, wants=None, secret=None, **how):
    """Sends the cases through each version. Returns {version: faults}: an entry that is missing, there twice or not as
    a whole what `wants` (or the reference) says, the marker `secret` anywhere in what left, and what
    judge(messages) finds. One of `wants` is the message, or a dict of the message and each field beside it."""
    reference, host = Reference(), "own-2" if how.get("own") else "web-1"
    entries, faults, results = [], {version: [] for version in versions}, {}
    for i, one in enumerate(cases):
        at = str(BASE + i)
        entries.append(json.dumps({"__CURSOR": f"s=1;i={i}", "__REALTIME_TIMESTAMP": at, "_HOSTNAME": "ZQ1-other",
                                   **one}) + "\n")
    lost = {i for i, one in enumerate(cases) if None in one.values()}       # Vector's source drops a JSON null's record

    def run(version):
        results[version] = vector(version, entries, len(cases) - len(lost), **how)
    each(run, [(version,) for version in versions])
    said = [one if isinstance(one, dict) else {"message": one} for one in wants or map(reference.message, cases)]
    wanted = [{"host": host, **reference.outside(one), **said[i]} if i not in lost else None
              for i, one in enumerate(cases)]
    for version, lines in results.items():
        bad, got = faults[version], [None] * len(cases)
        for line in lines:
            if secret and secret in line:
                bad.append(f"a secret left: {line[:200]}")
            one = json.loads(line)
            i = number(one.pop("timestamp")) - BASE
            if not 0 <= i < len(cases) or got[i] is not None:
                bad.append(f"an entry that is there twice, or that nobody sent: {line[:200]}")
                continue
            got[i] = one
        for i, (one, want) in enumerate(zip(got, wanted)):
            if one != want:
                bad.append(f"{str(cases[i])[:300]}\n    left as {one}\n    and not {want}")
        if judge:
            bad += judge([one and one.get("message", "") for one in got])
    return faults


# ---- the lines

SSHD = [        # (what sshd writes, what must leave)
    (f"Accepted publickey for ann from 192.0.2.1 port 22 ssh2: ED25519 {KEY}",
     f"Accepted publickey for ann from 192.0.2.1 port 22 ED25519 {P43}"),
    (f"Accepted publickey for ann from 192.0.2.1 port 22 ssh2: RSA-CERT {KEY} ID ZQ1 (serial 0) CA RSA {KEY}",
     f"Accepted publickey for ann from 192.0.2.1 port 22 RSA-CERT {P43}"),
    ("Accepted password for ann from 2001:db8::1 port 50000 ssh2",
     "Accepted password for ann from 2001:db8::1 port 50000"),
    ("Failed password for root from 192.0.2.1 port 22 ssh2", "Failed password for root from 192.0.2.1 port 22"),
    (f"Failed publickey for ann from 192.0.2.1 port 22 ssh2: ED25519 {KEY}",
     f"Failed publickey for ann from 192.0.2.1 port 22 ED25519 {P43}"),
    ("Failed password for invalid user ZQ1 from 192.0.2.1 port 22 ssh2",
     "Failed password for an unknown user from 192.0.2.1 port 22"),
    ("Failed none for invalid user  from 192.0.2.1 port 22 ssh2",
     "Failed none for an unknown user from 192.0.2.1 port 22"),
    ("Failed keyboard-interactive/pam for invalid user ZQ1 ZQ2 from 192.0.2.1 port 22 ssh2",
     "Failed keyboard-interactive/pam for an unknown user from 192.0.2.1 port 22"),
    # names of a stranger that hold the end of a line: the address is the one that sshd wrote
    ("Failed password for invalid user x from 10.9.9.9 port 1 ssh2: ZQ1 from 192.0.2.1 port 4 ssh2",
     "Failed password for an unknown user from 192.0.2.1 port 4"),
    ("Connection closed by invalid user x 10.9.9.9 port 1: ZQ1 192.0.2.1 port 4 [preauth]",
     "Connection closed by invalid user 192.0.2.1 port 4"),
    ("Invalid user root from 10.9.9.9 port 1 from 192.0.2.1 port 4", "Invalid user from 192.0.2.1 port 4"),
    ("Invalid user ZQ1 from 192.0.2.1 port 22", "Invalid user from 192.0.2.1 port 22"),
    ("Invalid user  from 192.0.2.1 port 22", "Invalid user from 192.0.2.1 port 22"),
    ("User ann from 192.0.2.1 not allowed because not listed in AllowUsers", "User ann from 192.0.2.1 not allowed"),
    ("Connection closed by authenticating user root 192.0.2.1 port 22 [preauth]",
     "Connection closed by authenticating user root 192.0.2.1 port 22"),
    ("Disconnected from user ann 192.0.2.1 port 22", "Disconnected from user ann 192.0.2.1 port 22"),
    ("Connection reset by invalid user ZQ1 192.0.2.1 port 22 [preauth]",
     "Connection reset by invalid user 192.0.2.1 port 22"),
    ("Connection closed by 192.0.2.1 port 22 [preauth]", "Connection closed by 192.0.2.1 port 22"),
    ("Received disconnect from 192.0.2.1 port 22:11: ZQ1 [preauth]", "Received disconnect from 192.0.2.1 port 22"),
    ("error: maximum authentication attempts exceeded for invalid user ZQ1 from 192.0.2.1 port 22 ssh2 [preauth]",
     "maximum authentication attempts exceeded for an unknown user from 192.0.2.1 port 22"),
    ("error: maximum authentication attempts exceeded for root from 192.0.2.1 port 22 ssh2 [preauth]",
     "maximum authentication attempts exceeded for root from 192.0.2.1 port 22"),
    # OpenSSH 9.6p1, then 10.2p1
    ("fatal: Timeout before authentication for 192.0.2.1 port 22", "Timeout before authentication for 192.0.2.1"),
    ("Timeout before authentication for connection from 192.0.2.1 to 192.0.2.2, pid = 4321",
     "Timeout before authentication for 192.0.2.1"),
    ("error: kex_exchange_identification: Connection closed by remote host ZQ1", "kex_exchange_identification"),
    ("banner exchange: Connection from 192.0.2.1 port 22: invalid format", "banner exchange"),
    ("Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: ZQ1 [preauth]",
     "Unable to negotiate with"),
    ('Connection from 192.0.2.1 port 22 on 192.0.2.2 port 2222 rdomain "ZQ1"',
     "Connection from 192.0.2.1 port 22 on 192.0.2.2 port 2222"),
    (f"Accepted key ED25519 {KEY} found at /home/ZQ1/.ssh/authorized_keys:3", f"Accepted key ED25519 {P43}"),
    ("Postponed publickey for ann from 192.0.2.1 port 22 ssh2 [preauth]",
     "Postponed publickey for ann from 192.0.2.1 port 22"),
    ("Postponed publickey for invalid user ZQ1 from 192.0.2.1 port 22 ssh2 [preauth]",
     "Postponed publickey for an unknown user from 192.0.2.1 port 22"),
    ("User child is on pid 4321", "User child is on pid 4321"),
    ("Starting session: forced-command (key-option) 'x ZQ1' for ann from 192.0.2.1 port 22 id 0",
     "Starting session: forced-command for ann from 192.0.2.1 port 22 id 0"),
    ("Starting session: shell on pts/0 for ann from 192.0.2.1 port 22 id 0",
     "Starting session: shell for ann from 192.0.2.1 port 22 id 0"),
    ("Close session: user ann from 192.0.2.1 port 22 id 0", "Close session: user ann from 192.0.2.1 port 22 id 0"),
    ("Server listening on 0.0.0.0 port 22.", "Server listening on"),
    ("Received signal 15; terminating.", "Received signal"),
    ("pam_unix(sshd:session): session opened for user ann(uid=1000) by ann(uid=0)",
     "sshd: session opened for user ann by ann uid=0"),
    ("pam_unix(sshd:session): session opened for user ann(uid=1000) by (uid=0)",
     "sshd: session opened for user ann by uid=0"),
    ("pam_unix(sshd:session): session closed for user ann", "sshd: session closed for user ann by uid="),
    ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1  user=root",
     "sshd: authentication failure from 192.0.2.1"),
    ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1 ",
     "sshd: authentication failure from 192.0.2.1"),
    ("Certificate invalid: ZQ1", WITHHELD), ("Accepted ZQ1 for ann from 192.0.2.1 port 22 ssh2", WITHHELD),
    ("Invalid user ZQ1 from 999.0.2.1 port 22", WITHHELD)]
# OpenSSH 9.6p1 of Ubuntu 24.04 logs as sshd. 10.2p1 of 26.04 logs a login as sshd-auth and a session as sshd-session
KNOWN = [(who, *line) for who in ("sshd", "sshd-session", "sshd-auth") for line in SSHD] + [
    # sudo 1.9.15p5
    ("sudo", "     ann : TTY=pts/0 ; PWD=/ZQ1 ; USER=root ; COMMAND=/usr/bin/curl -u 123456:ZQ1 h",
     "ann : ; USER=root ; COMMAND=/usr/bin/curl, its words withheld"),
    ("sudo", "     ann : TTY=pts/0 ; PWD=/ ; USER=root ; ENV=A=ZQ1 ; COMMAND=/srv/ZQ1/x",
     "ann : ; USER=root ; COMMAND=another program, its words withheld"),
    ("sudo", "     ann : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=list",
     "ann : ; USER=root ; COMMAND=list, its words withheld"),
    *(("sudo", f"     ann : {no} ; TTY=pts/0 ; PWD=/ZQ1 ; USER=root ; COMMAND=/usr/bin/id ZQ1",
       f"ann : {no} ; USER=root ; COMMAND=/usr/bin/id, its words withheld")
      for no in ("user NOT in sudoers", "3 incorrect password attempts", "1 incorrect password attempt",
                 "command not allowed", "a password is required", "user NOT authorized on host")),
    ("sudo", "     ann : TTY=pts/0 ; PWD=/tmp/a ; USER=ann ; COMMAND=/usr/bin/true ; USER=root ; COMMAND=/usr/bin/bash",
     WAYS),
    ("sudo", "     ann : TTY=pts/0 ; PWD=/ ; USER=root ; ENV=A=x ; COMMAND=/usr/bin/true ; COMMAND=/usr/bin/bash",
     WAYS),
    ("sudo", "     ann : (command continued) ZQ1 ; USER=root ; COMMAND=/usr/bin/bash",
     "ann : sudo cut its line, the line before it is no proof"),
    # sudo-rs 0.2.13 of Ubuntu 26.04. It tells a refusal only to the user and never the journal
    ("sudo", "ann : TTY=pts/0 ; PWD=/ZQ1 ; USER=root ; COMMAND=/usr/bin/id ZQ1",
     "ann : ; USER=root ; COMMAND=/usr/bin/id, its words withheld"),
    ("sudo", "ann :  PWD=/srv ; USER=root ; COMMAND=/usr/local/sbin/tool ZQ1",
     "ann : ; USER=root ; COMMAND=/usr/local/sbin/tool, its words withheld"),
    ("sudo", "ann : TTY=pts/0 ; PWD=/ ; USER=ann ; COMMAND=/usr/bin/true ZQ1 [...]",
     "ann : sudo cut this line, it is no proof"),
    ("sudo", "[...] ZQ1 ; USER=root ; COMMAND=/usr/bin/bash", "sudo cut its line, the line before it is no proof"),
    ("sudo", "Sorry, user ann may not run '/usr/bin/id ZQ1' as root on web-1.", WITHHELD),
    ("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by ann(uid=1000)",
     "sudo: session opened for user root by ann uid=1000"),
    ("sudo", "pam_unix(sudo:auth): authentication failure; logname=ann uid=1000 euid=0 tty=/dev/pts/0 ruser=ann rhost="
             "  user=ann", "sudo: authentication failure from"),
    ("sudo", "pam_unix(sudo:auth): auth could not identify password for [ZQ1]", WITHHELD),
    ("CRON", "(root) CMD (curl -s -u 123456:ZQ1 h)", "(root) CMD withheld"),
    ("cron", "(root) CMD (x ZQ1)", "(root) CMD withheld"),
    ("CRON", "pam_unix(cron:session): session closed for user root", "cron: session closed for user root by uid="),
    ("su", "(to root) ann on pts/0", "(to root) ann on pts/0"),
    ("su", "FAILED SU (to root) ann on pts/0", "FAILED SU (to root) ann on pts/0"),
    ("su", "pam_unix(su-l:session): session opened for user root(uid=0) by ann(uid=1000)",
     "su-l: session opened for user root by ann uid=1000"),
    ("(sd-pam)", "pam_unix(systemd-user:session): session closed for user ann",
     "systemd-user: session closed for user ann by uid="),
    ("useradd", "new user: name=ann, UID=1001, GID=1001, home=/home/ZQ1, shell=/bin/bash, from=/dev/pts/0",
     "new user: name=ann, UID=1001, GID=1001"),
    ("groupadd", "new group: name=ann, GID=1001", "new group: name=ann, GID=1001"),
    ("groupadd", "group added to /etc/group: name=ann, GID=1001", "new group: name=ann, GID=1001"),
    ("groupadd", "group added to /etc/gshadow: name=ann", "new group: name=ann, GID="),
    ("usermod", "add 'ann' to group 'sudo'", "add ann to group sudo"),
    ("usermod", "add 'ann' to shadow group 'sudo'", "add ann to group sudo"),
    ("usermod", "delete 'ann' from group 'sudo'", "delete ann from group sudo"),
    ("gpasswd", "user ann added by root to group sudo", "user ann added by root to group sudo"),
    ("gpasswd", "user ann removed by root from group sudo", "user ann removed by root from group sudo"),
    ("passwd", "password for 'ann' changed by 'root'", "password for ann changed by root"),
    ("passwd", "pam_unix(passwd:chauthtok): password changed for ann", "password changed for ann"),
    ("groupdel", "group 'ann' removed", "removed group ann"), ("userdel", "delete user 'ann'", "delete user ann"),
    ("userdel", "removed group 'ann' owned by 'ann'", "removed group ann"),
    ("usermod", "lock user 'ann' password", "lock user ann"),
    ("usermod", "unlock user 'ann' password", "unlock user ann"),
    ("usermod", "change user 'ann' UID from '1001' to '0'", "change user ann UID from 1001 to 0"),
    ("usermod", "change user name 'ann' to 'bob'", "change user name ann to bob"),
    ("usermod", "change user 'ann' shell from 'ZQ1' to '/bin/sh'", "change user ann shell"),
    ("usermod", "change user 'ann' home from '/ZQ1' to '/'", "change user ann home"),
    ("systemd-logind", "New session 3 of user ann.", "New session 3 of user ann"),
    ("systemd-logind", "New session '12' of user 'ann' with class 'user' and type 'tty'.",
     "New session 12 of user ann"),
    ("systemd-logind", "Removed session c3.", "Session c3 ended"),
    ("systemd-logind", "Session 3 logged out. Waiting for processes to exit.", "Session 3 ended"),
    ("systemd", "Started nginx.service - ZQ1 server.", "Started nginx.service"),
    ("(systemd)", "Failed to start nginx.service - ZQ1 server.", "Failed to start nginx.service"),
    ("systemd", "nginx.service: Deactivated successfully.", "nginx.service: Deactivated successfully"),
    ("systemd", "nginx.service: Main process exited, code=exited, status=1/FAILURE",
     "nginx.service: Main process exited, code=exited, status=1"),
    ("systemd", "nginx.service: Failed with result 'exit-code'.", "nginx.service: Failed with result exit-code"),
    ("systemd", "nginx.service: Scheduled restart job, restart counter is at 5.",
     "nginx.service: Scheduled restart job, restart counter is at 5"),
    ("systemd", "a\\x2db.service: Consumed 1min 2.5s CPU time over 3s wall clock time, ZQ1 memory peak.",
     "a\\x2db.service: Consumed 1min 2.5s CPU time"),
    ("kernel", "[UFW BLOCK] IN=eth0 OUT= MAC=01:02 SRC=192.0.2.1 DST=192.0.2.2 LEN=60 PROTO=TCP SPT=1 DPT=22 WINDOW=1 ",
     "UFW BLOCK IN=eth0 OUT= 192.0.2.1 to 192.0.2.2 TCP 22"),
    ("kernel", "[   12.345678] [UFW LIMIT BLOCK] IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 LEN=60 PROTO=ICMP TYPE=8 ZQ1",
     "UFW LIMIT BLOCK IN=eth0 OUT= 192.0.2.1 to 192.0.2.2 ICMP"),
    ("kernel", "fleet-egress IN= OUT=eth0 SRC=192.0.2.1 DST=198.51.100.7 LEN=60 PROTO=TCP SPT=40000 DPT=443 WINDOW=1 "
               "SYN URGP=0 UID=1001 GID=1001", "fleet-egress IN= OUT=eth0 192.0.2.1 to 198.51.100.7 TCP 443 UID=1001"),
    ("kernel", "fleet-tripwire-addr IN= OUT=eth0 SRC=2001:db8::1 DST=2001:db8::2 LEN=60 PROTO=TCP SPT=1 DPT=443 UID=10",
     "fleet-tripwire-addr IN= OUT=eth0 2001:db8::1 to 2001:db8::2 TCP 443 UID="),
    ("kernel", "Out of memory: Killed process 98765 (ZQ1) total-vm:1kB", "Out of memory: Killed process 98765"),
    ("kernel", "usb 1-1: SerialNumber: ZQ1", WITHHELD),
    ("fail2ban-server", "2026-12-22 10:00:00,123 fail2ban.actions        [9]: NOTICE  [sshd] Ban 192.0.2.1",
     "[sshd] Ban 192.0.2.1"),
    ("fail2ban-server", "2026-12-22 10:00:00,123 fail2ban.filter         [9]: INFO    [sshd] Found 192.0.2.1 - "
                        "2026-12-22 10:00:00 ZQ1", "[sshd] Found 192.0.2.1"),
    ("node", "password=ZQ1", WITHHELD), ("node", "started\nZQ1", WITHHELD), ("vector", "ZQ1", WITHHELD),
    ("", "Failed password for root from 192.0.2.1 port 22 ssh2", WITHHELD)]
# What a program or its call can write beside the message
BESIDE = {"DB_PASSWORD": "ZQ1", "_CMDLINE": "x --password ZQ1", "SYSLOG_IDENTIFIER": "ZQ1", "_EXE": "/ZQ1",
          "CODE_FILE": "ZQ1", "_SYSTEMD_UNIT": "ssh.service", "PRIORITY": "6", "_PID": "812", "_UID": "0"}
# Whole entries by hand, with their time and host: (entry, what leaves without the host)
WHOLE = [
    (case("sshd", "Failed password for invalid user ZQ1 from 192.0.2.1 port 22 ssh2", **BESIDE,
          _HOSTNAME="ZQ1", __REALTIME_TIMESTAMP="1797933600000001"),
     {"timestamp": "2026-12-22T10:00:00.000001Z", "unit": "ssh.service", "priority": "6", "pid": "812", "uid": "0",
      "message": "Failed password for an unknown user from 192.0.2.1 port 22"}),
    (case("sudo", "ann : a password is required ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id ZQ1",
          __REALTIME_TIMESTAMP="1797933601500000", _UID="1000", _PID="4321", PRIORITY="1",
          _SYSTEMD_UNIT="session-3.scope", _MACHINE_ID="ZQ1"),
     {"timestamp": "2026-12-22T10:00:01.500Z", "unit": "session-3.scope", "priority": "1", "pid": "4321",
      "uid": "1000",
      "message": "ann : a password is required ; USER=root ; COMMAND=/usr/bin/id, its words withheld"}),
    (case("useradd", "new user: name=ann, UID=1001, GID=1001, home=/ZQ1, shell=/bin/sh, from=none",
          __REALTIME_TIMESTAMP="1797933602000000"),
     {"timestamp": "2026-12-22T10:00:02Z", "unit": "", "priority": "", "pid": "", "uid": "",
      "message": "new user: name=ann, UID=1001, GID=1001"}),
    (case("node", "listening, key ZQ1", __REALTIME_TIMESTAMP="1797933609000000",
          _SOURCE_REALTIME_TIMESTAMP="1797933603000009", PRIORITY="3", _PID="77", _UID="1001",
          _SYSTEMD_UNIT="user@1001.service", MESSAGE_ID="ZQ1"),
     {"timestamp": "2026-12-22T10:00:03.000009Z", "unit": "user@1001.service", "priority": "3", "pid": "77",
      "uid": "1001", "message": "message withheld"}),
    (case("kernel", "[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 LEN=60 PROTO=UDP SPT=1 DPT=53 LEN=9",
          __REALTIME_TIMESTAMP="1797933604000000", PRIORITY="4"),
     {"timestamp": "2026-12-22T10:00:04Z", "unit": "", "priority": "4", "pid": "", "uid": "",
      "message": "UFW BLOCK IN=eth0 OUT= 192.0.2.1 to 192.0.2.2 UDP 53"}),
    ({"_COMM": "node", "__REALTIME_TIMESTAMP": "1797933605000000", "_PID": "5"},
     {"timestamp": "2026-12-22T10:00:05Z", "unit": "", "priority": "", "pid": "5", "uid": "",
      "message": "message withheld"})]

# The design's own lists. {} is a place that a stranger, a user or a program fills
FREE = {
    "sshd": ["Failed password for invalid user {} from 192.0.2.1 port 22 ssh2",
             "Invalid user {} from 192.0.2.1 port 22",
             f"Failed publickey for invalid user {{}} from 192.0.2.1 port 22 ssh2: ED25519 {KEY}",
             "Postponed publickey for invalid user {} from 192.0.2.1 port 22 ssh2 [preauth]",
             "Connection closed by invalid user {} 192.0.2.1 port 22 [preauth]",
             "Connection reset by invalid user {} 192.0.2.1 port 22 [preauth]",
             "Disconnected from invalid user {} 192.0.2.1 port 22",
             "Received disconnect from 192.0.2.1 port 22:11: {} [preauth]",
             "error: maximum authentication attempts exceeded for invalid user {} from 192.0.2.1 port 22 ssh2 "
             "[preauth]",
             f"Accepted key ED25519 {KEY} found at {{}}",
             'Connection from 192.0.2.1 port 22 on 192.0.2.2 port 22 rdomain "{}"',
             "Starting session: forced-command (config) '{}' for ann from 192.0.2.1 port 22 id 0",
             "User ann from 192.0.2.1 not allowed because {}",
             f"Accepted publickey for ann from 192.0.2.1 port 22 ssh2: ED25519-CERT {KEY} ID {{}} (serial 0) CA "
             f"ED25519 {KEY}",
             "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1  "
             "user={}"],
    "sudo": ["ann : TTY=pts/0 ; PWD={} ; USER=root ; COMMAND=/usr/bin/x",
             "ann : PWD=/ ; USER=root ; ENV={} ; COMMAND=/usr/bin/x",
             "ann : PWD=/ ; USER=root ; COMMAND=/usr/bin/x {}",
             "ann : user NOT in sudoers ; PWD={} ; USER=root ; COMMAND=/usr/bin/x"],
    "cron": ["(root) CMD ({})"],
    "accounts": ["new user: name=ann, UID=1, GID=1, home={}, shell=/x, from=none",
                 "change user 'ann' home from '{}' to '/'", "delete user 'ann' {}"],
    "systemd": ["Started a.service - {}", "a.service: Consumed 1s CPU time, {}"],
    "systemd-logind": ["Session 3 logged out. {}"],
    "kernel": ["Out of memory: Killed process 9 ({}) total-vm:1kB"],
    "fail2ban-server": ["x fail2ban.actions [9]: NOTICE [sshd] Ban 192.0.2.1 {}"]}
# Lines of the same programs with other values
OTHER = {
    "sshd": ["Failed password for invalid user bob from 10.9.9.9 port 7 ssh2",
             "Connection closed by invalid user bob 10.9.9.9 port 7 [preauth]",
             f"Failed publickey for bob from 10.9.9.9 port 7 ssh2: RSA {KEY}",
             "Starting session: shell for bob from 10.9.9.9 port 7 id 7", "x rhost=10.9.9.9  user=bob",
             "Received disconnect from 10.9.9.9 port 7:11: x", "x ssh2: y from 10.9.9.9 port 7 ssh2 [preauth]"],
    "sudo": ["bob : a password is required ; TTY=pts/7 ; PWD=/x ; USER=bob ; ENV=x ; COMMAND=/usr/bin/bob x"],
    "cron": ["x) (bob) CMD (x"],
    "accounts": ["x' to 'x', new user: name=bob, UID=7, GID=7, home=/x", "x' change user 'bob' UID from '7' to '0'"],
    "systemd": ["Started bob.service - x", "bob.service: Failed with result 'signal'."],
    "systemd-logind": ["New session 7 of user bob."],
    "kernel": ["x) Out of memory: Killed process 7 (x",
               "[UFW BLOCK] IN= OUT= SRC=10.9.9.9 DST=10.9.9.8 PROTO=TCP SPT=7 DPT=7 UID=7 "],
    "fail2ban-server": ["x [7]: NOTICE [bob] Ban 10.9.9.9 x"]}
PEER = "from {} port 22 ssh2"
TYPED = [("sshd", "Accepted password for ann " + PEER), ("sshd", "Failed password for invalid user x " + PEER),
         ("sshd", "Accepted password for ann from 192.0.2.1 port {} ssh2"),
         ("sshd", "Accepted {} for ann from 192.0.2.1 port 1 ssh2"), ("sshd", f"Accepted key {{}} {KEY} found at x"),
         ("sshd", "Accepted key RSA SHA256:{} found at x"), ("sshd", "Received disconnect from {} port 1:11: x"),
         ("sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={}  user=x"),
         ("sshd", "pam_unix({}:session): session opened for user ann"),
         ("sudo", "ann : {} ; PWD=/ ; USER=root ; COMMAND=/bin/x"),
         ("accounts", "new user: name=ann, UID={}, GID=1, home=/"), ("systemd", "a.service: Failed with result '{}'."),
         ("systemd", "a.service: Main process exited, code={}, status=1/FAILURE"),
         ("systemd", "a.service: Main process exited, code=exited, status={}/FAILURE"), ("systemd", "a.service: {}."),
         ("systemd", "{} a.service"), ("systemd", "a.{} - x: Deactivated successfully."),
         ("systemd-logind", "New session {} of user ann."),
         ("kernel", "[UFW {}] IN= OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP"),
         ("kernel", "[UFW BLOCK] IN= OUT= SRC={} DST=192.0.2.2 PROTO=TCP"),
         ("kernel", "[UFW BLOCK] IN= OUT= SRC=192.0.2.2 DST={} PROTO=TCP"),
         ("kernel", "[UFW BLOCK] IN= OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO={}"),
         ("fail2ban-server", "x [9]: NOTICE [sshd] Ban {}"), ("fail2ban-server", "x [9]: NOTICE [sshd] {} 192.0.2.1"),
         ("audit", "{} pid=9"), ("audit", 'SYSCALL arch=1 exe="{}"')]
FILL = ["5f4dcc3b5aa765d61d8327deb882cf99", "deadbeef-1234-ZZ", "deadbeef", "AKIAZQ1ZQ1ZQ1ZQ1ZQ1Z",
        "correct-horse-battery-staple", "hunter2", "Zq1/Zq1+Zq1=", "ab", "a:b", "1.2.3", "999.1.1.1", "zq1:zq2",
        "12345678901", "x y"]
PROGRAMS = ["sshd", "sudo", "cron", "su", "accounts", "systemd-logind", "systemd", "kernel", "fail2ban-server"]
PLACES = [
    "{}", "Failed password for invalid user {} from 192.0.2.1 port 22 ssh2",
    "Failed password for {} from 192.0.2.1 port 22 ssh2", "Invalid user {} from 192.0.2.1 port 22",
    "Connection closed by invalid user {} 192.0.2.1 port 22 [preauth]",
    "Received disconnect from 192.0.2.1 port 22:11: {} [preauth]", "error: kex_exchange_identification: {}",
    "ann : TTY=pts/0 ; PWD=/{} ; USER=root ; COMMAND=/usr/bin/x",
    "ann : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/x {}", "ann : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={}",
    "ann : {} ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/x",
    "ann : TTY=pts/0 ; PWD=/ ; USER=root ; ENV={} ; COMMAND=/bin/x", "(root) CMD ({})", "({}) CMD (x)",
    "new user: name=ann, UID=1, GID=1, home={}", "new user: name={}, UID=1, GID=1, home=/", "delete user 'ann' {}",
    "Started a.service - {}", "Started {}.service - x", "a.service: {}", "a.service: Consumed 1s CPU time, {}",
    "New session 3 of user {}.", "Session 3 logged out. {}",
    "[UFW BLOCK] IN=eth0 OUT= MAC={} SRC=192.0.2.1 DST=192.0.2.2 LEN=1 PROTO=TCP SPT=1 DPT=22 {}",
    "Out of memory: Killed process 9 ({})", "x [sshd] Ban 192.0.2.1 {}",
    "pam_unix(sshd:auth): authentication failure; {} rhost=192.0.2.1  user=root",
    "pam_unix(sudo:session): session opened for user root by {}", 'EXECVE a0="{}" exe="/bin/x"',
    "type=EXECVE msg=audit(1:2): a0={} uid=0", "{} pid=9",
    'Connection from 192.0.2.1 port 22 on 192.0.2.2 port 22 rdomain "{}"', f"Accepted key ED25519 {KEY} found at {{}}",
    "Postponed publickey for {} from 192.0.2.1 port 22 ssh2 [preauth]",
    "Postponed publickey for invalid user {} from 192.0.2.1 port 22 ssh2 [preauth]",
    "Starting session: forced-command (key-option) '{}' for ann from 192.0.2.1 port 22 id 0",
    "Starting session: command {} for ann from 192.0.2.1 port 22 id 0",
    "Starting session: subsystem '{}' for ann from 192.0.2.1 port 22 id 0",
    "Close session: user {} from 192.0.2.1 port 22 id 0", "User child is on pid {}",
    "ann :  PWD=/{} ; USER=root ; COMMAND=/usr/local/sbin/tool {}",
    "New session '1' of user 'ann' with class '{}' and type 'tty'.", "a.service: Consumed 1s CPU time over {}",
    "fleet-egress IN= OUT=eth0 {} SRC=192.0.2.1 DST=192.0.2.2 LEN=60 PROTO=TCP SPT=1 DPT=443 {} UID=0 GID=0",
    "fleet-egress-drop IN= OUT=eth0 SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP {}",
    "fleet-tripwire-addr IN={} OUT=eth0 SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP UID={}"]
# The ordinary lines of the design's list that stay readable, by their place in it. All others are withheld
ORDINARY = {
    0: "Accepted password for ann from 192.0.2.1 port 22",
    1: "Failed password for an unknown user from 192.0.2.1 port 22",
    2: "Failed password for an unknown user from 192.0.2.1 port 22", 3: "Invalid user from 192.0.2.1 port 22",
    4: "Accepted publickey for ann from 192.0.2.1 port 22 ED25519 Qm7Xk2Vb9TzR4nWq8LsYd3HfJ6gCpA5emmmmmmmmmmm",
    5: "Connection closed by authenticating user root 192.0.2.1 port 22",
    6: "maximum authentication attempts exceeded for root from 192.0.2.1 port 22",
    7: "Disconnected from user ann 192.0.2.1 port 22",
    9: "ann : ; USER=root ; COMMAND=/usr/bin/id, its words withheld",
    10: "ann : a password is required ; USER=root ; COMMAND=/usr/bin/id, its words withheld",
    11: "ann : ; USER=root ; COMMAND=/usr/bin/cat, its words withheld",
    12: "ann : command not allowed ; USER=root ; COMMAND=/bin/sh, its words withheld", 13: "(to root) ann on pts/0",
    14: "FAILED SU (to root) ann on pts/0", 15: "add ann to group sudo", 16: "new user: name=ann, UID=1001, GID=1001",
    17: "delete user ann", 20: "Accepted keyboard-interactive/pam for ann from 192.0.2.1 port 22",
    21: "Started nginx.service", 22: "UFW BLOCK IN=eth0 OUT= 192.0.2.1 to 192.0.2.2 TCP", 25: "(root) CMD withheld",
    26: "Received disconnect from 192.0.2.1 port 22",
    32: "Failed password for an unknown user from 2001:db8::1 port 22",
    34: "Accepted password for ann from 192.0.2.1 port 22", 37: "sudo: session opened for user root by ann uid=1000",
    38: "sshd: authentication failure from 192.0.2.1", 39: "new user: name=ann, UID=1001, GID=1001",
    40: "Started session-3.scope", 49: "Reached target basic.target",
    52: "bob : ; USER=root ; COMMAND=/usr/bin/apt, its words withheld",
    53: "bob : 3 incorrect password attempts ; USER=root ; COMMAND=/usr/bin/apt, its words withheld",
    59: "ann : ; USER=root ; COMMAND=/usr/bin/passwd, its words withheld",
    60: "Failed password for an unknown user from 203.0.113.5 port 22", 61: "Invalid user from 203.0.113.5 port 22",
    62: "Failed password for an unknown user from 203.0.113.5 port 22", 63: "Invalid user from 203.0.113.5 port 22",
    64: "sshd: authentication failure from 192.0.2.1",
    67: "ann : user NOT in sudoers ; USER=root ; COMMAND=/usr/bin/id, its words withheld",
    75: "Accepted publickey for ann from 192.0.2.1 port 22 ED25519 Qm7Xk2Vb9TzR4nWq8LsYd3HfJ6gCpA5emmmmmmmmmmm",
    76: "kex_exchange_identification", 78: "User ann from 192.0.2.1 not allowed"}


def fixture(name):
    with open(os.path.join(leftovers.TEST_DIR, "fixtures", "log-filter", name), "rb") as f:
        return f.read()


def forms():
    data = fixture("forms.json")
    lists = json.loads(data)
    if (hashlib.sha256(data).hexdigest(), len(lists["forms"]), len(lists["ordinary"])) != (FORMS_SHA256, 315, 86):
        raise AssertionError("fixtures/log-filter/forms.json is not the design's list")
    return lists


def join(*parts):
    """{version: faults} of several runs as one."""
    return {version: [fault for part in parts for fault in part[version]] for version in parts[0]}


# ---- the eight tests: each returns {version: faults}

def known_lines(versions):
    """1. Each known line leaves as the whole entry that stands here by hand, in both uses of the filter."""
    cases = [case(who, said, **BESIDE) for who, said, _ in KNOWN]
    wants = [want for *_, want in KNOWN]
    reference = Reference()
    for one in cases:
        reference.message(one)
    rows = {(who, at) for who, lines in reference.rows.items() for at in range(len(lines))}
    pam = {at - len(reference.rows[who]) for who, at in reference.hits if at >= len(reference.rows[who])}
    if rows - reference.hits or len(pam) != len(reference.pam_rows):
        raise AssertionError(f"no known line here for the rows {sorted(rows - reference.hits)}, PAM {pam}")
    runs = []
    for own in (False, True):
        runs.append(wrong(cases, versions, wants=wants, secret=b"ZQ", own=own))
        faults = {version: [] for version in versions}

        def run(version, own=own, faults=faults):
            lines = [json.dumps({"__CURSOR": "s=1", "_HOSTNAME": "ZQ1", **one}) + "\n" for one, _ in WHOLE]
            got = sorted(map(json.loads, vector(version, lines, len(WHOLE), own=own)), key=lambda x: x["timestamp"])
            host = "own-2" if own else "web-1"
            want = sorted(({**one, "host": host} for _, one in WHOLE), key=lambda x: x["timestamp"])
            if got != want:
                faults[version] = [f"whole entries: {got}\n    and not {want}"]
        each(run, [(version,) for version in versions])
        runs.append(faults)
    return join(*runs)


def secret_forms(versions):
    """2. Forms of a secret in each place of each line, for each program. For each list these are pinned: how many
    messages have the mark of a form, the sum of those entries with their messages, and how many are readable in part.
    A filter that changes one of them needs a new reading of this test's cases."""
    listed = forms()["forms"]
    # The first list had a blank of no width (U+200B) in three of its forms
    blank = [listed[40].replace("--password", "--password\u200b"), listed[85].replace("key", "key\u200b"),
             listed[237].replace("password", "password\u200b")]
    masked = json.loads(fixture("masked.json"))         # the messages of #375's own test
    parts = []
    for found, marks, *pinned in (
            (listed, ("ZQ1",), 16, "a4eb09052e3032e34e65ca9f67376039010820bcaec65d454ca8f217c0e753d9", 9781),
            (blank, ("ZQ1",), 0, "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945", 93),
            (masked, ("ZQ", "5A51"), 1, "2a378160871e5669a4a28eb3cd927e3e89c26635b0a81515ae2532e1d2031e5b", 8032)):
        cases = [case(who, place.replace("{}", form)) for who in (*PROGRAMS, "node", "audit", "kernel")
                 for place in PLACES for form in found]

        def judge(messages, marks=marks, pinned=pinned, cases=cases):
            marked = [(one, said) for one, said in zip(cases, messages)
                      if said and any(mark in said.upper() for mark in marks)]
            got = [len(marked), hashlib.sha256(json.dumps(marked).encode()).hexdigest(),
                   sum(said != WITHHELD for said in messages)]
            return [] if got == pinned else [f"marked, their sum, readable: {got}, and not {pinned}: {marked[:20]}"]
        parts.append(wrong(cases, versions, judge))
    return join(*parts)


def typed_places(versions):
    """3. Text of another type in each typed place, and in each field beside the message: nothing of it leaves."""
    filled = [(who, line, fill) for who, line in TYPED for fill in FILL]
    cases = [case(who, line.replace("{}", fill), SYSLOG_IDENTIFIER="ZQ1") for who, line, fill in filled]

    def judge(messages):
        return [f"left: {fill} in {line}: {said}" for (_, line, fill), said in zip(filled, messages) if fill in said]
    line = "User child is on pid 4321"
    odd = [*FILL, ["1", "ZQ1"], ["6", "6"], "8x", "1\n", "\x1b[1m", " 6", "-1", "", list(b"6\x00"), list(b"\xff\xfe"),
           list(b"ZQ1\x01")]
    outside = [case("sshd", line, **{field: value}) for field in ("PRIORITY", "_PID", "_UID", "_SYSTEMD_UNIT")
               for value in odd] + [case("sshd", line, PRIORITY=value) for value in ("8", "9", "06", "10")]
    # A name of the program itself never leaves, and Vector's source drops a record that has a field with JSON null
    names = [case("sshd", line, SYSLOG_IDENTIFIER=value) for value in odd]
    nulls = [case("sshd", line, **{field: None}) for field in ("PRIORITY", "SYSLOG_IDENTIFIER", "SYSLOG_RAW")]
    parts = [wrong(cases, versions, judge), wrong(outside + names + nulls, versions, wants=[line] * 1000)]
    faults, empty = {version: [] for version in versions}, dict.fromkeys(OUTER, "")

    def run(version):
        entries = [json.dumps({"__CURSOR": "s=1", "__REALTIME_TIMESTAMP": str(BASE), "_HOSTNAME": "x", **one}) + "\n"
                   for one in outside + names]
        for out in map(json.loads, vector(version, entries, len(entries))):
            if {name: out.get(name) for name in OUTER} != empty:
                faults[version].append(f"a field beside the message left: {out}")
    each(run, [(version,) for version in versions])
    return join(*parts, faults)


CUT_ENDS = [" 10.9.9.9 port 7", " 10.9.9.9 port 7 [preauth]", " from 10.9.9.9 port 7", " from 10.9.9.9 port 7 ssh2",
            " from 10.9.9.9 port 7 ssh2 [preauth]", " for root from 10.9.9.9 port 7 id 0", " rhost=10.9.9.9"]


def sshd_cut(line):
    """sshd ends a line at 500 bytes. journald (journald-syslog.c) strips it, and keeps it as it came in SYSLOG_RAW."""
    line = line[:500]
    said = line.strip()
    return case("sshd", said, **({"SYSLOG_RAW": "<38>Dec 22 10:00:00 sshd[9]: " + line} if said != line else {}))


def sudo_parts(rest, most):
    """How sudo 1.9.15p5 cuts a line (eventlog.c)."""
    out, head = [], "     ann : "
    while rest:
        room = most - len(head)
        at = len(rest) if len(rest) <= room else rest.rfind(" ", 0, room + 1)
        at = room if at < 1 else at
        out.append(head + rest[:at])
        rest, head = rest[at:].lstrip(" "), "     ann : (command continued) "
    return out


def sudo_rs_parts(said, most):
    """How sudo-rs 0.2.13 cuts a line (src/log/syslog.rs)."""
    out, head = [], ""
    while len(head + said) > most:
        room = most - len(head) - 6
        at = said.rfind(" ", 0, room)
        at = room if at < 1 else at
        out.append(head + said[:at] + " [...]")
        said, head = said[at:], "[...] "
    return [*out, head + said]


def free_places(versions):
    """4. Pieces of the same program's lines with other values in each free place, and lines that were cut: the true
    values leave, or nothing, or sudo's fixed words."""
    reference = Reference()
    cases, calms = [], []           # calm: what leaves with a harmless word in the place

    def add(one, calm):
        cases.append(one)
        calms.append(calm)
    for who, lines in FREE.items():
        for line in lines:
            calm = reference.message(case(who, line.replace("{}", "x")))
            if calm == WITHHELD:
                raise AssertionError(f"not a known line: {line}")
            for other in OTHER[who]:
                begins = [m.start() for m in re.finditer(r"\S+", other)]
                ends = [m.end() for m in re.finditer(r"\S+", other)]
                for piece in sorted({other[a:b] for a in begins for b in ends if a < b}):
                    for before, after in (("", ""), ("x ", ""), ("", " y"), ("x ", " y")):
                        add(case(who, line.replace("{}", before + piece + after)), calm)
            if who != "sshd":
                continue
            for end in CUT_ENDS:
                near = 500 - line.index("{}") - len(end)
                fills = range(520) if end == CUT_ENDS[3] else range(near - 3, near + 4)
                for fill in fills:
                    for after in ("", "z" * 500, " " * 500, " " * 9 + "z" * 500):
                        add(sshd_cut(line.replace("{}", "y" * fill + end + after)), calm)
    free = len(cases)
    sshd = "Received disconnect from 192.0.2.1 port 22:11:"
    true = "Received disconnect from 192.0.2.1 port 22"
    fixed = [(sshd_cut(sshd + " "), true), (case("sshd", sshd, SYSLOG_RAW="x" * 440 + " " * 60), WITHHELD),
             (case("sshd", sshd, SYSLOG_RAW="x" * 499), true), (case("sshd", sshd, SYSLOG_RAW=[120, 1]), WITHHELD),
             (case("sshd", sshd, SYSLOG_RAW=[120, 255]), WITHHELD),
             (case("sshd", sshd, SYSLOG_RAW=["a", "b"]), WITHHELD),
             # Also a short text: what Vector can have made of bytes or of two texts is no proof of the line's length
             *((case("sshd", sshd, SYSLOG_RAW=raw), WITHHELD)
               for raw in ("[", "[preauth]", "x\x00", "x\x0b", "x\x1f", "x\x7f", "x\x9f", "x\ufffd")),
             *((case("sshd", sshd, SYSLOG_RAW=raw), true) for raw in ("", "x", "x [", " [", "x\ty\n", "x\xa0")),
             (case("sshd", f"Invalid user {'é' * 240} from 10.9.9.9 port 1"), WITHHELD),        # bytes, not characters
             (case("sshd", f"Invalid user {'é' * 220} from 192.0.2.1 port 22"), "Invalid user from 192.0.2.1 port 22")]
    cases += [one for one, _ in fixed]
    # sudo: a folder or a variable that ends like a whole harmless line; and one long line cut at many lengths
    groups = []                     # (first case, number of cases, which sudo)
    for folder in ("/tmp/a ; USER=ann ; COMMAND=/usr/bin/true ", "/tmp/a ; USER=ann ; COMMAND=/usr/bin/true",
                   "/tmp/a ; USER=ann ;", "/tmp/a"):
        for pad, most in [(pad, 960) for pad in (*range(0, 850, 50), *range(850, 1000))] + \
                         [(400, most) for most in range(60, 961, 13)]:
            for rest in (f"TTY=pts/0 ; PWD={folder}/{'x' * pad} ; USER=root ; COMMAND=/usr/bin/bash",
                         f"TTY=pts/0 ; PWD=/{'x' * pad}{folder} ; USER=root ; COMMAND=/usr/bin/bash",
                         f"TTY=pts/0 ; PWD=/ ; USER=root ; ENV=A=x ; COMMAND=/usr/bin/true {'x' * pad} ; "
                         "COMMAND=/usr/bin/bash"):
                for name, said in (("sudo", sudo_parts(rest, most)), ("sudo-rs", sudo_rs_parts("ann : " + rest, most))):
                    groups.append((len(cases), len(said), name))
                    cases += [case("sudo", one) for one in said]
    # The kernel's lines end at every length: each word that leaves is a word of the whole line
    kernel = []
    for line in ("[UFW BLOCK] IN=eth0 OUT= MAC=01:02 SRC=192.0.2.111 DST=192.0.2.222 LEN=60 PROTO=TCP SPT=40000 "
                 "DPT=443 WINDOW=1 ",
                 "[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.111 DST=192.0.2.222 LEN=60 PROTO=ICMPv6 TYPE=8 ",
                 "[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.111 DST=192.0.2.222 LEN=60 PROTO=132 ",
                 "fleet-egress IN= OUT=eth0 SRC=2001:db8::11 DST=2001:db8::22 LEN=60 PROTO=UDPLITE SPT=40000 DPT=443 "
                 "UID=1001 GID=1001 ", "Out of memory: Killed process 98765 (x) total-vm:1kB"):
        words = {*re.sub(r"[\[\]]|SRC=|DST=|PROTO=|DPT=", " ", line).split(), "to", "UID=", WITHHELD}
        for end in range(len(line)):
            kernel.append((len(cases), words))
            cases.append(case("kernel", line[:end]))

    def judge(messages):
        bad = [f"not true: {cases[i]['MESSAGE'][:300]} left as {messages[i]}" for i in range(free)
               if messages[i] not in (calms[i], WITHHELD) and not (cases[i]["_COMM"] == "sudo" and messages[i] == WAYS)
               or "10.9.9" in messages[i] or "bob" in messages[i]]
        bad += [f"{one} left as {said} and not {want}" for (one, want), said in zip(fixed, messages[free:])
                if said != want]
        for first, count, name in groups:
            got = messages[first:first + count]
            if count == 1:
                good = got[0] in (WITHHELD, WAYS) or ("USER=root" in got[0] and "/usr/bin/bash" in got[0])
            else:
                good = all("no proof" in said for said in (got if name == "sudo-rs" else got[1:]))
            if not good:
                bad.append(f"{name} cut: {cases[first]['MESSAGE'][-90:]}: {got}")
        bad += [f"cut: {cases[i]['MESSAGE']} left as {messages[i]}" for i, words in kernel
                if messages[i] != WITHHELD and not set(messages[i].split()) <= words]
        return bad
    return wrong(cases, versions, judge)


def errors(versions):
    """5. Each entry comes out once, also when the filter meets a real error or aborts: then as a new entry with
    `message withheld`, the same fields beside it, and no word of the error; an entry that has none of these fields
    leaves with each one empty. A filter that does not compile starts nothing and sends nothing."""
    booms = [("sshd", "Invalid user boomZQ1 from 192.0.2.1 port 22"), ("node", "boom ZQ1"), ("kernel", "boom ZQ1"),
             ("sudo", "ann : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/boom ZQ1")]
    lines = [*KNOWN, *((who, said, WITHHELD) for who, said in booms)] * 5
    cases = [case(who, said, **{**BESIDE, "_PID": str(i)}) for i, (who, said, _) in enumerate(lines)]
    wants = [want for *_, want in lines]
    cases += [case(who, said) for who, said in booms]                       # nothing beside the message
    wants += [{"message": WITHHELD, "unit": "", "priority": "", "pid": "", "uid": ""}] * len(booms)
    first = 'said = string(.message) ?? ""\n'
    runs = []
    for fault in ('assert!(!contains(said, "boom"), said)\n', 'if contains(said, "boom") { abort said }\n'):
        for own in (False, True):
            runs.append(wrong(cases, versions, wants=wants, secret=b"ZQ", own=own,
                              broken=lambda text, fault=fault: swap(text, first, first + fault)))
    faults = {version: [] for version in versions}

    def check(version):
        with tempfile.TemporaryDirectory(prefix="log-filter-") as folder:
            os.mkdir(folder + "/data")
            with open(folder + "/in", "w") as f:
                f.write(json.dumps({"__CURSOR": "s=1", "__REALTIME_TIMESTAMP": str(BASE), **cases[0]}) + "\n")
            good = ROOT.log_filter().decode()
            for name, said in (("good", good), ("broken", good + "\nthis is no (program\n"),
                               ("wrong type", good + "\nx = 1 + parse_json(.message)\n")):
                with open(f"{folder}/{name}.vrl", "w") as f:
                    f.write(said)
                # the whole settings of log-ship, its store included, in the check that the unit runs before the start
                real = ROOT.log_ship_settings("web-1", "logs-bucket-1", "us-west-004").decode()
                real = swap(swap(real, ROOT.LOG_SHIP_FILTER, f"{folder}/{name}.vrl", 2), ROOT.LOG_SHIP_DATA,
                            folder + "/data")
                with open(folder + "/real.yaml", "w") as f:
                    f.write(real)
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LOG_SHIP_HOST": "web-1"}
                done = subprocess.run([BINARIES[version], "validate", "--no-environment", folder + "/real.yaml"],
                                      env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=60)
                if (done.returncode == 0) != (name == "good"):
                    faults[version].append(f"the check of the {name} filter ended with {done.returncode}: "
                                           f"{done.stdout[-1500:].decode(errors='replace')}")
                if name == "good":
                    continue
                settings, env = door_settings(folder, {"": folder + "/in"}, f"{folder}/{name}.vrl")
                with open(folder + "/vector.yaml", "w") as f:
                    f.write(settings)
                process = start(BINARIES[version], folder, env, "--config", folder + "/vector.yaml")
                try:
                    if process.wait(20) == 0:
                        faults[version].append(f"Vector started with the {name} filter")
                except subprocess.TimeoutExpired:
                    faults[version].append(f"Vector runs with the {name} filter")
                finally:
                    stop(process)
                if os.path.exists(folder + "/out"):
                    faults[version].append(f"the {name} filter sent something")
    each(check, [(version,) for version in versions])
    return join(*runs, faults)


def ordinary_lines(versions):
    """6. The 86 ordinary lines: which stay readable for their program and which do not, for each program."""
    lines = forms()["ordinary"]
    cases = [case(who, said) for said in lines for who in (*PROGRAMS, "node", "audit")]
    size = len(cases) // len(lines)

    def judge(messages):
        bad = []
        for i, said in enumerate(lines):
            got = set(messages[i * size:(i + 1) * size]) - {WITHHELD}
            if got != ({ORDINARY[i]} if i in ORDINARY else set()):
                bad.append(f"ordinary line {i}, {said!r}, left as {got}")
        return bad
    return wrong(cases, versions, judge)


def audit_entries(versions):
    """7. No audit entry leaves, whatever it says and whatever program it names."""
    made = "type=AKIAZQ1ZQ1ZQ1ZQ1ZQ1Z"
    said = [made, "type=EXECVE", "ZQ1", f'EXECVE argc=2 a0="get" a1="--{made}"', "USER_LOGIN pid=9 uid=0 res=success",
            *(line.replace("{}", fill) for lines in FREE.values() for line in lines for fill in ("x", made))]
    cases = [case("audit", one, _COMM=who) for one in said for who in ("", *PROGRAMS)]
    cases += [case("kernel", "audit: " + one) for one in said]
    if len(cases) != 671:
        raise AssertionError(f"{len(cases)} audit entries, and not 671")
    return wrong(cases, versions, lambda messages: [f"left: {cases[i]} as {one}" for i, one in enumerate(messages)
                                                    if one != WITHHELD])


def sizes(versions):
    """8. Deep nesting and long texts, in the message and beside it, in both uses. An entry leaves once with a message
    that stands here by hand, or it does not leave at all: Vector's source drops a record with an object as a field,
    and one that is nested deeper than 127 with the record itself. Nothing of the text leaves, and each entry after it
    still comes."""
    line, id_line = "User child is on pid 4321", "ann : ; USER=root ; COMMAND=/usr/bin/id, its words withheld"
    records = []                    # (a record's own fields as JSON, the message that leaves or None)

    def add(want, who, said, **fields):
        given = {**{name: json.dumps(value) for name, value in case(who, "").items()}, "MESSAGE": said, **fields}
        records.append((", ".join(f"{json.dumps(name)}: {value}" for name, value in given.items()), want))
    calm, names = json.dumps(line), ("SYSLOG_IDENTIFIER", "OTHER", "_SYSTEMD_UNIT", "PRIORITY", "_PID", "_UID")
    for depth in (1, 2, 126, 127, 128, 1000, 100_000):
        listed, kept = "[" * depth + '"ZQ1"' + "]" * depth, depth < 127
        add(WITHHELD if kept else None, "sshd", listed)
        add(WITHHELD if kept else None, "node", listed)
        for name in ("SYSLOG_RAW", *names):
            add((WITHHELD if name == "SYSLOG_RAW" else line) if kept else None, "sshd", calm, **{name: listed})
            add(None, "sshd", calm, **{name: '{"ZQ1": ' * depth + "1" + "}" * depth})
        add(None, "sshd", '{"ZQ1": ' * depth + "1" + "}" * depth)
    for size in (2**16, 2**20, 2**22):
        long = ("ZQ1 " * size)[:size]
        add(WITHHELD, "sshd", json.dumps(f"Invalid user {long} from 192.0.2.1 port 22"))
        add(WITHHELD, "sshd", calm, SYSLOG_RAW=json.dumps(long))
        add(id_line, "sudo", json.dumps(f"ann : TTY=pts/0 ; PWD=/{long} ; USER=root ; COMMAND=/usr/bin/id"))
        add(id_line, "sudo", json.dumps(f"ann : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id {long}"))
        add("(root) CMD withheld", "cron", json.dumps(f"(root) CMD ({long})"))
        add(WITHHELD, "systemd", json.dumps(f"Started {long}.service - x"))
        add(WITHHELD, "systemd", json.dumps(f"Started {long.replace(' ', '-')}.service - x"))
        for who in ("kernel", "audit", "node", None):
            add(WITHHELD, who, json.dumps(long))
        for name in names:
            add(line, "sshd", calm, **{name: json.dumps(long)})
    add(WITHHELD, "sshd", json.dumps(list(b"ZQ1" * 2**16)))
    add(line, "sshd", calm, **{f"FIELD_{i}": '"ZQ1"' for i in range(10_000)})
    entries = [f'{{"__CURSOR": "s=1;i={i}", "__REALTIME_TIMESTAMP": "{BASE + i}", {fields}}}\n'
               for i, (fields, _) in enumerate(records)]
    runs = []
    for own in (False, True):
        faults, host = {}, "own-2" if own else "web-1"
        want = [(i, {"host": host, **dict.fromkeys(OUTER, ""), "message": said})
                for i, (_, said) in enumerate(records) if said is not None]

        def run(version, own=own, faults=faults, want=want):
            got = []
            for raw in map(json.loads, vector(version, entries, len(want), own=own)):
                got.append((number(raw.pop("timestamp")) - BASE, raw))
            got.sort(key=lambda one: one[0])
            faults[version] = [f"{entries[i][:160]}... of {len(entries[i])} left as {str(one)[:300]}"
                               for i, one in got if (i, one) not in want]
            if [i for i, _ in got] != [i for i, _ in want]:
                faults[version].append(f"left: {[i for i, _ in got]}, and not {[i for i, _ in want]}")
        each(run, [(version,) for version in versions])
        runs.append(faults)
    return join(*runs)


class LogFilter(unittest.TestCase):
    maxDiff = None

    def none(self, test):
        begun = time.monotonic()
        faults = test(tuple(VECTORS))
        print(f"{test.__name__}: {round(time.monotonic() - begun, 1)} s, runs (version, entries, seconds): {TIMES}",
              file=sys.stderr)
        TIMES.clear()
        said = [f"Vector {version}: {len(bad)} faults\n" + "\n".join(bad[:6]) for version, bad in faults.items() if bad]
        if said:
            self.fail("\n".join(said))

    def test_the_filter_is_one_file_with_one_sum_for_both_uses(self):
        """log-ship's file and the file that a host with its own Vector gets are the same bytes. A change of the filter
        changes the number here, so nobody changes it without seeing it."""
        said, body = printed_filter()
        self.assertEqual(body, ROOT.log_filter())
        self.assertEqual(said, f"sha256 {hashlib.sha256(body).hexdigest()}")
        self.assertEqual(hashlib.sha256(body).hexdigest(), FILTER_SHA256)
        self.assertLess(len(body), ROOT.OUT_MAX - 100)          # the door cuts a longer answer

    def test_1_each_known_line_leaves_as_the_whole_entry_written_here(self):
        self.none(known_lines)

    def test_2_forms_of_a_secret_leave_only_what_is_pinned(self):
        self.none(secret_forms)

    def test_3_nothing_of_another_type_leaves_from_a_typed_place_or_field(self):
        self.none(typed_places)

    def test_4_a_free_place_or_a_cut_never_makes_a_false_value(self):
        self.none(free_places)

    def test_5_each_entry_leaves_once_also_after_an_error_or_an_abort(self):
        self.none(errors)

    def test_6_the_ordinary_lines_that_stay_readable(self):
        self.none(ordinary_lines)

    def test_7_no_audit_entry_leaves(self):
        self.none(audit_entries)

    def test_8_a_deep_or_long_entry_leaves_once_as_a_known_message_or_not_at_all(self):
        self.none(sizes)

    def test_lines_that_the_store_refuses_are_sent_again(self):
        """A store that does not know the key answers 403, and by itself Vector never sends such a batch again: the next
        batch that the store takes moves the saved place past it. Bug: the lines of the time in which the key was
        wrong never reach the store, and no start finds them."""
        both = ["User child is on pid 1", "User child is on pid 2"]
        for answer in (400, 403, 404):
            with self.subTest(answer=answer):
                self.assertEqual(sorted(set(refused_first(answer))), both)

    def test_the_journal_is_read_on_from_the_last_sent_line_in_every_boot(self):
        """B-1014. The settings, in the real Vector, ask journalctl for the lines after the last sent one, in each boot
        and not only in the present one, and a first start for no old line. What journalctl does with these words was
        shown on machines with systemd 249, 252 and 255. Bugs: the lines from just before a restart of the host never
        leave; one of the two words alone, with which some systemd reads one boot only or ends journalctl with an error;
        a first start sends the old journal."""
        words = {}

        def run(systemd):
            words[systemd] = journal_words(systemd)
        each(run, [(systemd,) for systemd in (249, 252, 255, 258)])
        for systemd, starts in sorted(words.items()):
            with self.subTest(systemd=systemd):
                self.assertEqual(len(starts), 2, starts)
                for said in starts:
                    self.assertEqual([word for word in said if word.startswith("--boot")][-1:], ["--boot=all"], said)
                    self.assertIn("--merge", said)
                first, later = ([word for word in said if word.startswith(("--since", "--after-cursor"))]
                                for said in starts)
                self.assertEqual((first, later), (["--since=now"], ["--after-cursor=s=1"]))


if __name__ == "__main__":
    unittest.main()
