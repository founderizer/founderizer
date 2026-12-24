"""The hub's ports answer only as their own users (ports.py; VAULT.md limit 29): the kernel rule's text and sets,
the holder that ends another user's listener, the pause of a second claim, and root's step with its units. The parts
that need no root and no Linux kernel: the kernel's part runs in test_port_owners_systemd.py, in a container of its own
and only when its variable asks for it.

    python3 -m unittest test_ports

The holder runs against a /proc and the kernel's two socket tables in a folder of the test. Each process that holds a
listener is a real child of the test (sleep), so a signal really ends it, and the folder loses that process and its
listener when it is gone, as the kernel does. Every name, UID and address is made up."""
import ast
import fcntl
import inspect
import ipaddress
import json
import os
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import gate
import hubsetup
import lifecycle
import ports
from leftovers import ROOT

UIDS = {"fleet": 1100, "founderizer-connect": 999}         # the hub's user and the gate's user of these tests
NAMES = {0: "root", 1100: "fleet", 999: "founderizer-connect", 2001: "fleet-alpha", 2002: "fleet-beta"}
AGENT = 2001
CONF = {"ports": 1, "hub": "fleet", "git": "fleet", "gate": "founderizer-connect"}


def uid(name):
    return UIDS.get(name)


def name(number):
    return NAMES.get(number, str(number))


def row(address, port, owner, inode, state="0A"):
    """One row of /proc/net/tcp or tcp6 as the kernel writes it: each 32-bit word of the address in this machine's
    own byte order, the port in hex, the state, and the socket's uid and inode in their columns."""
    raw = ipaddress.ip_address(address).packed
    if sys.byteorder == "little":
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return (f"   0: {raw.hex().upper()}:{port:04X} {'0' * 2 * len(raw)}:0000 {state} 00000000:00000000 00:00000000 "
            f"00000000 {owner:>5}        0 {inode} 1 0000000000000000 100 0 0 10 0")


class Server:
    """A /proc and the kernel's two socket tables, in a folder. A listener is a row; each process that holds it is a
    real child of the test (sleep), with a folder of its own: its UIDs, its program's name and a descriptor of the
    socket. sleep() does the kernel's part between two looks of the holder: a child that a signal ended loses its
    folder, and a socket that no process holds any more loses its row."""

    HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

    def __init__(self, folder):
        self.proc, self.tcp, self.tcp6 = folder / "proc", folder / "tcp", folder / "tcp6"
        self.proc.mkdir()
        self.rows, self.children, self.inode = {}, {}, 4000
        self.write()

    def tables(self):
        return ((str(self.tcp), False), (str(self.tcp6), True))

    def child(self, owner, program="python3", inode=None, effective=None):
        """A real process, as the process of the (real) UID `owner` that holds the socket `inode`; with `effective`, a
        program with the setuid bit whose other three UIDs are that one."""
        child = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL)
        self.children[child.pid] = child
        folder = self.proc / str(child.pid)
        (folder / "fd").mkdir(parents=True)
        other = owner if effective is None else effective
        (folder / "status").write_text(f"Name:\t{program}\nUid:\t{owner}\t{other}\t{other}\t{other}\n")
        (folder / "comm").write_text(program + "\n")
        os.symlink("/dev/null", folder / "fd" / "0")
        if inode is not None:
            os.symlink(f"socket:[{inode}]", folder / "fd" / "3")
        return child

    def listen(self, address, port, owner, program="python3", also=()):
        """A listener of the UID `owner`, held by a child of that UID and by one more child for each UID of `also`.
        Returns (its inode, its children)."""
        self.inode += 1
        held = [self.child(owner, program, self.inode)] + [self.child(more, "other", self.inode) for more in also]
        self.rows[self.inode] = (address, port, owner, [one.pid for one in held])
        self.write()
        return self.inode, held

    def write(self):
        for path, version in ((self.tcp, 4), (self.tcp6, 6)):
            rows = [row(*listener[:3], inode) for inode, listener in self.rows.items()
                    if ipaddress.ip_address(listener[0]).version == version]
            path.write_text(self.HEAD + "".join(line + "\n" for line in rows))

    def sleep(self, seconds):
        time.sleep(min(seconds, 0.05))
        for pid, child in list(self.children.items()):
            if child.poll() is not None:
                shutil.rmtree(self.proc / str(pid), ignore_errors=True)
        for inode, (_address, _port, _owner, pids) in list(self.rows.items()):
            if not any((self.proc / str(pid)).exists() for pid in pids):
                del self.rows[inode]
        self.write()

    def stop(self):
        for child in self.children.values():
            if child.poll() is None:
                child.kill()
            child.wait()

    def round(self, end=True, pause=False):
        return ports.holder_round(CONF, end=end, uid=uid, proc=str(self.proc), tables=self.tables(), pause=pause,
                                  sleep=self.sleep, name=name)


def alive(child):
    return child.poll() is None


class Rule(unittest.TestCase):
    """The kernel rule: its text, its sets, and one load of the whole table."""

    def test_another_users_answer_from_each_port_is_dropped_in_both_families(self):
        """The output hook of one inet table drops each packet from 8765 and 9418 whose socket is not of a user of the
        port's set, and from 127.0.0.1 and ::1 port 8767 likewise. A packet of the port's own user or root goes first,
        and then each SYN-ACK from the port that no such socket sends is dropped: a SYN cookie's SYN-ACK has no socket,
        so the rule of the user alone lets it out. Bugs it catches: a table of the family ip (an agent's listener on ::
        answers over IPv6), a rule of the gate's port with no ::1 line, a gate rule with no address part, which would
        take 8767 on every address from an agent's own program, and a rule with no line for a cookie (an agent's
        listener that fills its own queue completes a client's handshake by cookie and reads its first data)."""
        text = ports.table_text()
        lines = [line.strip() for line in text.splitlines()]
        self.assertEqual(lines[:3], ["table inet founderizer_ports", "delete table inet founderizer_ports",
                                     "table inet founderizer_ports {"])
        self.assertIn(f'comment "founderizer-ports {ports.TABLE}"', lines)
        self.assertEqual([line for line in lines if line.startswith(("set ", "type ", "tcp ", "ip ", "ip6 "))],
                         ["set hub { type uid; }", "set git { type uid; }", "set gate { type uid; }",
                          "type filter hook output priority 0; policy accept;",
                          "tcp sport 8765 meta skuid @hub accept",
                          "tcp sport 8765 tcp flags & (syn | ack) == syn | ack drop",
                          "tcp sport 8765 meta skuid != @hub drop",
                          "tcp sport 9418 meta skuid @git accept",
                          "tcp sport 9418 tcp flags & (syn | ack) == syn | ack drop",
                          "tcp sport 9418 meta skuid != @git drop",
                          "ip saddr 127.0.0.1 tcp sport 8767 meta skuid @gate accept",
                          "ip saddr 127.0.0.1 tcp sport 8767 tcp flags & (syn | ack) == syn | ack drop",
                          "ip saddr 127.0.0.1 tcp sport 8767 meta skuid != @gate drop",
                          "ip6 saddr ::1 tcp sport 8767 meta skuid @gate accept",
                          "ip6 saddr ::1 tcp sport 8767 tcp flags & (syn | ack) == syn | ack drop",
                          "ip6 saddr ::1 tcp sport 8767 meta skuid != @gate drop"])
        self.assertEqual((ports.HUB_PORT, ports.GIT_PORT, ports.GATE_PORT), (8765, 9418, gate.PORT))

    def test_the_kernel_guard_holds_a_step_port_for_root_and_its_owner_alone(self):
        """The cgroup guard that holds the browser ports while the table reloads also holds each step port: only root
        and the step's owner bind it or connect to it, never the broker or another agent, and a step port with no owner
        is root's alone (finding A of 2 December 2026: without it, another user could bind a step port while no step
        runs and answer the step's Chrome). Each other port of the step range is root's alone, so nobody binds the next
        step's port before a load names it and keeps it past that load (Door's read of the step port's round 8, reader
        A, S1); the ports around the range stay free. The program is run by a small interpreter of its own
        instructions, and browser_guard passes the steps to the kernel's loader."""
        import socket
        broker, owner, other, browser = 700, 2001, 2002, 3210
        rows, steps, kept = [(browser, 9300, 5910)], {9500: owner, 9501: None}, {9550, 8080}

        def run(attach, port, uid, address="127.0.0.1"):
            code = ports.browser_instructions(rows, attach, broker, steps, kept)
            v6 = attach in (9, 11)
            words = (struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, address)) if v6
                     else (0, 0, 0, 0))
            ctx = {4: 0 if v6 else struct.unpack("=I", socket.inet_aton(address))[0],
                   8: words[0], 12: words[1], 16: words[2], 20: words[3],
                   24: socket.htons(port), 36: socket.IPPROTO_TCP}
            return bpf_run(code, ctx, uid, attach=attach)

        for attach in (8, 9):                       # bind4, bind6
            address = "::1" if attach == 9 else "127.0.0.1"
            for uid, allowed in ((0, True), (owner, True), (other, False), (broker, False), (browser, False)):
                self.assertEqual(run(attach, 9500, uid, address), allowed, (attach, uid))
            for uid, allowed in ((0, True), (owner, False), (broker, False)):
                self.assertEqual(run(attach, 9501, uid, address), allowed, (attach, "no owner", uid))
            self.assertTrue(run(attach, 9300, browser, address))
            self.assertFalse(run(attach, 9300, owner, address))
            self.assertTrue(run(attach, 8080, other, address))
            for port in (9502, 9599):                   # the range's ports that no step line names: root's alone
                for uid, allowed in ((0, True), (owner, False), (other, False), (broker, False), (browser, False)):
                    self.assertEqual(run(attach, port, uid, address), allowed, (attach, "unnamed", port, uid))
            for port in (9499, 9600):                   # the ports around the range stay free
                self.assertTrue(run(attach, port, other, address), (attach, port))
            # a kept port in the range (a hub on 9550) stays the hub's, and its neighbour stays root's (round 2, M1)
            self.assertEqual((run(attach, 9550, other, address), run(attach, 9551, other, address)), (True, False))
        for attach, address in ((10, "127.0.0.1"), (11, "::1"), (11, "::ffff:127.0.0.1")):   # connect4, connect6
            for uid, allowed in ((0, True), (owner, True), (other, False), (broker, False)):
                self.assertEqual(run(attach, 9500, uid, address), allowed, (attach, address, uid))
            self.assertFalse(run(attach, 9501, owner, address))
            for uid, allowed in ((0, True), (owner, False), (other, False), (broker, False)):
                self.assertEqual(run(attach, 9502, uid, address), allowed, (attach, address, "unnamed", uid))
            self.assertTrue(run(attach, 9600, other, address))
            self.assertTrue(run(attach, 9550, other, address))      # the clients of a hub on a kept port
            self.assertTrue(run(attach, 9300, broker, address))
            self.assertFalse(run(attach, 9300, owner, address))
        self.assertTrue(run(10, 9500, other, "10.0.0.5"))          # not loopback: no business of this guard
        # steps alone, with no row, are still guarded
        rows[:] = []
        self.assertFalse(run(8, 9500, other))
        self.assertTrue(run(8, 9500, owner))
        # a guard of rows alone still holds the rows (no step: no allow-all program)
        rows[:] = [(browser, 9300, 5910)]
        self.assertFalse(bpf_run(ports.browser_instructions(rows, 8, broker), {24: socket.htons(9300), 36: 6},
                                 other, attach=8))
        self.assertFalse(bpf_run(ports.browser_instructions(rows, 8, broker), {24: socket.htons(9500), 36: 6},
                                 other, attach=8))      # no step line at all: the whole range is root's
        # browser_guard gives the steps to the program through the real kernel loader: its first program is stopped
        # before any bpf call, and its arguments are read
        class Stop(Exception):
            pass
        seen = []

        def program(*args):
            seen.append(args)
            raise Stop

        with tempfile.TemporaryDirectory() as folder, \
                patch.object(ports.platform, "machine", lambda: "x86_64"), \
                patch.object(ports, "browser_instructions", program), \
                patch.object(ports, "uid_of", lambda name: broker):
            with self.assertRaises(Stop):
                ports.browser_guard([(browser, 9300, 5910)], scope=folder, pins=os.path.join(folder, "pins"),
                                    steps={9500: owner}, kept={9550})
        self.assertEqual(seen, [([(browser, 9300, 5910)], 8, broker, {9500: owner}, {9550})])

    def test_browser_units_and_raw_ports_use_the_paired_browser_account(self):
        rules = ports.browser_filter([(3210, 9300, 5910), (3211, 9301, 5911)], 700)
        for uid, cdp, vnc in ((3210, 9300, 5910), (3211, 9301, 5911)):
            self.assertIn(f"tcp dport {{ {cdp}, {vnc} }} meta skuid {{ 0, 700 }} return\n"
                          f"tcp flags & (syn | ack) == syn tcp dport {{ {cdp}, {vnc} }} reject", rules)
            self.assertIn(f"tcp sport {{ {cdp}, {vnc} }} meta skuid != {uid} drop", rules)
        files = ports.browser_unit_files("fleet-alpha")
        for unit in ("fleet-browser@alpha", "fleet-vnc@alpha"):
            text, _ = files[f"{ports.UNITS}/{unit}.service"]
            self.assertIn("User=fleet-browser-alpha\n", text)
            self.assertIn(f"{ports.BROWSER_ADMIN} browser-check fleet-alpha\n", text)
        sudo = files["/etc/sudoers.d/fleet-browser-alpha"][0]
        self.assertNotIn("*", sudo)
        self.assertNotIn("NOPASSWD: ALL", sudo)
        self.assertNotIn("beta", sudo)

    def test_long_agent_names_get_distinct_linux_browser_accounts(self):
        import fleet
        import vault
        for size in (18, 19, 26):
            suffix = "a" * size
            name = ports.browser_account("fleet-" + suffix)
            self.assertEqual(name, fleet.browser_account(suffix))
            self.assertEqual(name, vault.browser_account(suffix))
            self.assertLessEqual(len(name), 32)
            self.assertNotEqual(name, ports.browser_account("fleet-" + suffix[:-1] + "b"))

    def test_each_set_is_root_and_the_ports_own_user_and_a_load_is_one_transaction(self):
        """Root stays in each set: the owner claim and its second claim listen as root or as the hub's user. The git
        service runs as the hub's user. A gate's user that this server does not have yet (no `connect on`) leaves
        root alone on 8767. The load is the whole table with its elements in one nft input, and a load that nft
        refuses says nft's words and keeps the table of before (nft takes a file whole or not at all). Bugs it
        catches: a set without root (the claim gets no answer through), the hub's user in the gate's set, and a set
        that is filled in a second command after the table (a moment with empty sets, which drop every answer)."""
        self.assertEqual(ports.wanted(CONF, uid), {"hub": [0, 1100], "git": [0, 1100], "gate": [0, 999]})
        self.assertEqual(ports.wanted(CONF, lambda user: {"fleet": 1100}.get(user)),
                         {"hub": [0, 1100], "git": [0, 1100], "gate": [0]})
        calls = []
        folder = Path(tempfile.mkdtemp(prefix="fleet-ports-load-"))
        self.addCleanup(shutil.rmtree, str(folder), True)

        def run(argv, input=None, timeout=120):
            calls.append((argv, input))
            return (0, "", "") if len(calls) == 1 else (1, "", "Error: Could not process rule: No such file\n")
        with patch.object(ports, "LOCK", str(folder / "lock")):
            self.assertEqual(ports.load(CONF, run, uid), (True, {"hub": [0, 1100], "git": [0, 1100], "gate": [0, 999]},
                                                          ""))
            self.assertEqual(ports.load(CONF, run, uid)[::2], (False, "Error: Could not process rule: No such file"))
        self.assertEqual(calls[0][0], [ports.NFT, "-f", "-"])
        self.assertEqual(calls[0][1], ports.table_text() + "add element inet founderizer_ports hub { 0, 1100 }\n"
                         "add element inet founderizer_ports git { 0, 1100 }\n"
                         "add element inet founderizer_ports gate { 0, 999 }\n")

    def test_the_kernels_sets_are_read_back_as_uids(self):
        """--check compares the kernel's sets with the users of now: a version of nft may print a user's name in
        place of its UID. The version is the table's comment, which nft 1.0.2 and 1.0.6 (Ubuntu 22.04 and Debian 12)
        give in their text only. Bug it catches: on these systems the table counts as not there, so the step of the
        owner's Mac on the hub's machine stops at each release though the rule holds."""
        listing = {"nftables": [{"metainfo": {"version": "1.0.2"}},
                                {"table": {"family": "inet", "name": "founderizer_ports", "handle": 7}},
                                {"set": {"name": "hub", "type": "uid", "elem": [0, 1100]}},
                                {"set": {"name": "git", "type": "uid", "elem": ["root", "fleet"]}},
                                {"set": {"name": "gate", "type": "uid", "elem": 0}}]}
        listed = 'table inet founderizer_ports {\n\tcomment "founderizer-ports 1"\n\tset hub {\n\t\ttype uid\n'
        run = lambda argv, input=None, timeout=120: (0, json.dumps(listing) if "-j" in argv else text, "")
        sets = {"hub": [0, 1100], "git": [0, 1100], "gate": [0]}
        own = '\tcomment "founderizer-ports 1"\n'
        for line, version in ((own, 1), ("", None), ('\tcomment "another table"\n', None),
                              ('\tcomment "founderizer-ports 1 b"\n', None),       # a longer one is no version
                              ('\t\tcomment "founderizer-ports 1"\n', None)):      # a set's own, not the table's
            text = listed.replace(own, line)
            with self.subTest(line=line):
                self.assertEqual(ports.kernel(run, lambda user: {"root": 0, "fleet": 1100}.get(user)), (version, sets))
        self.assertEqual(ports.kernel(lambda argv, input=None, timeout=120: (1, "", "No such file"), uid), (None, {}))

    def test_a_table_that_is_replaced_between_the_reads_gives_no_version(self):
        """Root's step can load another table while --check reads. Bug it catches: the sets of the one table count with
        the version of the other, and --check says "good" for a table that never was in the kernel."""
        for replaced_after in (1, 2):               # of the reads: the version, the sets, the version
            reads = []

            def run(argv, input=None, timeout=120):
                number, hub = (1, 1100) if len(reads) < replaced_after else (2, 1200)
                reads.append(argv)
                return (0, json.dumps({"nftables": [{"set": {"name": "hub", "type": "uid", "elem": hub}}]}), "") \
                    if "-j" in argv else \
                    (0, f'table inet founderizer_ports {{\n\tcomment "founderizer-ports {number}"\n', "")
            with self.subTest(replaced_after=replaced_after):
                version, sets = ports.kernel(run, uid)
                self.assertEqual((version, sets), (None, {"hub": [1100 if replaced_after == 2 else 1200]}))

    def test_a_text_that_nft_gave_with_an_error_gives_no_version(self):
        """Bug it catches: the part of a text that nft wrote before it failed counts as the whole."""
        for bad in (1, 2):                          # the first text, and the second one
            texts = []

            def run(argv, input=None, timeout=120):
                if "-j" in argv:
                    return 0, json.dumps({"nftables": []}), ""
                texts.append(argv)
                return int(len(texts) == bad), \
                    'table inet founderizer_ports {\n\tcomment "founderizer-ports 1"\n', "netlink: Error"
            with self.subTest(bad=bad):
                self.assertEqual(ports.kernel(run, uid), (None, {}))


    def test_browser_setup_loads_the_guard_of_its_own_code_once_after_a_release(self):
        """Each release puts root's copy of ports.py in place and runs browser-setup from it. Bugs: nothing loads that
        copy's guard until the next browser start, so the kernel guard of the code before goes on (with no step
        port's rule) and a flush of the ruleset stops each agent's browser steps; each browser-setup of the release
        loads it again; a load that failed is taken as done; a server with no browser ports gets a guard."""
        with tempfile.TemporaryDirectory() as folder:
            rows, loaded = os.path.join(folder, "ports"), os.path.join(folder, "loaded")
            Path(rows).write_text("fleet-alpha 9300 5910\n")
            guards = []

            def put(path, data, mode):
                if full:
                    raise OSError(28, "No space left on device")
                Path(path).write_bytes(data)

            def guard(rows, **kwargs):
                if fail:
                    raise ports.Refused("could not install browser connection rules")
                guards.append(rows)
            fail = full = False
            with patch.object(ports, "BROWSER_ROWS", rows), \
                    patch.object(ports, "BROWSER_LOCKS", os.path.join(folder, "locks")), \
                    patch.object(ports.os.path, "ismount", lambda path: True), \
                    patch.object(ports, "browser_assignments", lambda path: ([(2001, 9300, 5910)], {}, ())), \
                    patch.object(ports, "browser_guard", guard), patch.object(ports, "put", put):
                # a copy from before wrote no record; a release puts a newer copy in place while this one loads: the
                # record names the code that ran, as it was imported, never the file's bytes of now
                newer = os.path.join(folder, "browser-ports.py")
                Path(newer).write_text("# a newer copy\n")
                with patch.object(ports, "__file__", newer):
                    ports.guard_of_this_code(loaded)
                self.assertEqual((len(guards), Path(loaded).read_text()), (1, ports.OWN_CODE + "\n"))
                ports.guard_of_this_code(loaded)                # the next agent's browser-setup of the same release
                self.assertEqual(len(guards), 1)
                Path(loaded).write_text("0" * 64 + "\n")      # the guard of the code before runs
                fail = True
                with self.assertRaises(ports.Refused):
                    ports.guard_of_this_code(loaded)
                self.assertEqual(Path(loaded).read_text(), "0" * 64 + "\n")
                fail = False
                ports.guard_of_this_code(loaded)
                self.assertEqual((len(guards), Path(loaded).read_text()), (2, ports.OWN_CODE + "\n"))
                os.remove(loaded)
                full = True                                     # a record that cannot be written: the load stands
                ports.guard_of_this_code(loaded)                # and raises nothing, so no browser start fails on it
                self.assertEqual((len(guards), os.path.exists(loaded)), (3, False))
                ports.guard_of_this_code(loaded)                # with no record, the next check loads again
                self.assertEqual(len(guards), 4)
                full = False
                Path(loaded).write_text(ports.OWN_CODE + "\n")
                os.remove(rows)
                os.remove(loaded)
                ports.guard_of_this_code(loaded)                # no browser ports on this server
                self.assertEqual(len(guards), 4)
        # browser-setup runs it on each pass, also where no unit file changed (the release's own case): a statement of
        # its own body, not of a branch
        body = ast.parse(inspect.getsource(ports.browser_setup)).body[0].body
        self.assertIn("guard_of_this_code()", [ast.unparse(step) for step in body])

    def test_only_root_holds_the_browser_guards_lock_and_its_wait_ends(self):
        """A load of the browser guard and a browser's removal take one lock. Bugs: a lock file that another user can
        open (the old /run/fleet-browser-guard.lock was 0644, and flock locks a descriptor open only to read), so an
        agent with a shell could hold every load and every removal for ever; a folder whose mode changed kept as it is,
        or another user's folder taken; a link in the folder's place followed; a lock taken shared; no wait, or a wait
        with no end, so a browser start or the guard's unit hangs."""
        with tempfile.TemporaryDirectory() as folder:
            locks = os.path.join(folder, "locks")
            with patch.object(ports, "BROWSER_LOCKS", locks):
                with ports.guard_lock():
                    pass
                self.assertEqual((stat.S_IMODE(os.stat(locks).st_mode), stat.S_IMODE(os.stat(locks + "/lock").st_mode)),
                                 (0o700, 0o600))
                os.chmod(locks, 0o755)
                with ports.guard_lock():
                    self.assertEqual(stat.S_IMODE(os.stat(locks).st_mode), 0o700)
                # one holder at a time: a second one, a shared one too, does not get in (a lock taken shared lets two
                # loads write the table at once)
                with ports.guard_lock():
                    with open(locks + "/lock") as other, self.assertRaises(BlockingIOError):
                        fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
                # the wait is a wait: a lock that comes free within it is taken (no wait, or a wait of 0, fails a load
                # that a boot's second start overlapped)
                held = os.open(locks + "/lock", os.O_RDONLY)
                fcntl.flock(held, fcntl.LOCK_EX)
                freed = threading.Timer(0.5, os.close, [held])
                freed.start()
                start = time.monotonic()
                with ports.guard_lock():
                    self.assertGreater(time.monotonic() - start, 0.3)
                    # the install lock is another file of the same folder: a held guard lock does not hold an install
                    with ports.install_lock(wait=0):
                        pass
                freed.join()
                # and the install lock's own default wait is a wait too
                held = os.open(locks + "/install.lock", os.O_RDONLY)
                fcntl.flock(held, fcntl.LOCK_EX)
                freed = threading.Timer(0.5, os.close, [held])
                freed.start()
                start = time.monotonic()
                with ports.install_lock():
                    self.assertGreater(time.monotonic() - start, 0.3)
                freed.join()
                self.assertEqual(stat.S_IMODE(os.stat(locks + "/install.lock").st_mode), 0o600)
                with patch.object(ports.os, "geteuid", lambda: os.getuid() + 1), self.assertRaises(ports.Refused):
                    with ports.guard_lock():
                        pass
                # a holder of a descriptor open only to read: the wait ends with words, and neither a load nor a
                # removal runs a step
                with open(locks + "/lock") as held:
                    fcntl.flock(held, fcntl.LOCK_EX)
                    start = time.monotonic()
                    with self.assertRaises(ports.Refused):
                        with ports.guard_lock(wait=0.3):
                            pass
                    self.assertLess(time.monotonic() - start, 5)
                    steps = []
                    with patch.object(ports, "BROWSER_LOCK_WAIT", 0.3), \
                            patch.object(ports, "browser_guard", lambda *args, **kwargs: steps.append("guard")), \
                            patch.object(ports, "member", lambda name, group: group == ports.BROWSER_GROUP), \
                            patch.object(ports, "browser_uid", lambda agent: 2001), \
                            patch.object(ports, "browser_unit_files", lambda agent: []), \
                            patch.object(ports.subprocess, "run", lambda argv, **kwargs: steps.append(argv[0])):
                        for call in (lambda: ports.load_browser_guard(os.path.join(folder, "loaded")),
                                     lambda: ports.browser_remove("fleet-alpha")):
                            with self.assertRaises(ports.Refused):
                                call()
                    self.assertEqual(steps, [])
            os.symlink(locks, locks + "-link")          # a link in the folder's place is not followed
            with patch.object(ports, "BROWSER_LOCKS", locks + "-link"), self.assertRaises(OSError):
                with ports.guard_lock():
                    pass


class Holder(unittest.TestCase):
    """The fixed root command: it ends another user's listener on the three ports, and never one of root's or of the
    port's own user."""

    def setUp(self):
        folder = Path(tempfile.mkdtemp(prefix="fleet-ports-holder-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        self.server = Server(folder)
        self.addCleanup(self.server.stop)

    def test_the_listeners_are_the_kernels_rows_with_the_sockets_own_uid(self):
        """The holder reads who listens from the kernel's own tables, whose uid column is the socket's user: never
        the text of a process, which that process writes. Only listening sockets of the three ports count, and for
        8767 only an address whose listener a client of 127.0.0.1 or ::1 reaches, or that keeps the gate from its
        bind. Bugs it catches: the timeout column read as the uid, the IPv6 words read in the wrong byte order, a
        connection (not a listener) ended, and an agent's own program on another address of 8767 ended."""
        tcp, tcp6 = self.server.tcp, self.server.tcp6
        tcp.write_text(Server.HEAD + row("127.0.0.1", 8765, 2001, 11) + "\n" + row("100.64.0.1", 8765, 1100, 12, "01")
                       + "\n" + row("0.0.0.0", 22, 0, 13) + "\n" + row("0.0.0.0", 8767, 2002, 14) + "\n")
        tcp6.write_text(Server.HEAD + row("::", 9418, 1100, 21) + "\n" + row("::ffff:127.0.0.1", 8767, 2001, 22) + "\n"
                        + row("fd7a:115c:a1e0::5", 8765, 2001, 23) + "\n")
        got = ports.listeners(self.server.tables())
        self.assertEqual([(port, str(address), owner, inode) for port, address, owner, inode in got],
                         [(8765, "127.0.0.1", 2001, 11), (8767, "0.0.0.0", 2002, 14), (9418, "::", 1100, 21),
                          (8767, str(ipaddress.ip_address("::ffff:127.0.0.1")), 2001, 22),
                          (8765, "fd7a:115c:a1e0::5", 2001, 23)])
        takes = {address: ports.takes(8767, ipaddress.ip_address(address))
                 for address in ("127.0.0.1", "0.0.0.0", "::", "::1", "::ffff:127.0.0.1", "100.64.0.5", "127.0.0.2",
                                 "fd7a:115c:a1e0::5")}
        self.assertEqual(takes, {"127.0.0.1": True, "0.0.0.0": True, "::": True, "::1": True, "::ffff:127.0.0.1": True,
                                 "100.64.0.5": False, "127.0.0.2": False, "fd7a:115c:a1e0::5": False})
        self.assertTrue(ports.takes(8765, ipaddress.ip_address("100.64.0.5")))

    def test_another_users_listener_is_ended_and_roots_and_the_own_users_are_not(self):
        """An agent's user on each port, IPv4 and IPv6, ended, so that the port's own program binds after it. A
        listener of root's (the owner claim, a program of root's) and one of the port's own user (the hub, its git
        service, the gate) are never ended: root's is named, and it holds the port. An agent's own program on another
        address of 8767 is not ended. Bugs it catches: a holder that ends the claim or the hub itself (which a broken
        hub could then ask for), one that ends only IPv4 listeners, and one that ends every listener of 8767."""
        server = self.server
        _, (on_hub,) = server.listen("127.0.0.1", 8765, AGENT)
        _, (claim,) = server.listen("100.64.0.1", 8765, 0, program="python3")
        _, (git_daemon,) = server.listen("100.64.0.1", 9418, 1100, program="git")
        _, (on_git,) = server.listen("::1", 9418, AGENT)
        _, (on_gate,) = server.listen("0.0.0.0", 8767, 2002)
        _, (elsewhere,) = server.listen("100.64.0.5", 8767, AGENT)
        lines, held = server.round()
        self.assertEqual(lines, ["port 8765: root's program python3; ended fleet-alpha",
                                 "port 9418: ended fleet-alpha; own (fleet)",
                                 "port 8767: ended fleet-beta"])
        self.assertTrue(held)                   # root's program holds 8765, and the hub's start stops with its line
        self.assertEqual([alive(one) for one in (on_hub, on_git, on_gate)], [False, False, False])
        self.assertEqual([alive(one) for one in (claim, git_daemon, elsewhere)], [True, True, True])
        self.assertEqual(server.round()[0], ["port 8765: root's program python3", "port 9418: own (fleet)",
                                             "port 8767: free"])

    def test_a_setuid_program_of_the_agent_and_a_child_that_a_fork_gave_the_socket_are_ended_too(self):
        """Only the real UID says whose a process is: an agent's user that leaves its socket open in a waiting program
        with the setuid bit (passwd, whose effective UID is root's) still loses its listener. And a process that forks
        while the holder ends it gives the socket to a child: the holder stops each holder, finds the child and stops
        it, then ends them all. Bugs they catch (the Door area's read of 24 November 2026): a holder that takes any
        UID of a process for its owner, so that a setuid program keeps the agent's listener for ever, and one that
        ends the processes that it found first, so that a program that forks faster than its rounds keeps the port;
        and one that signals a stopped process by its number, which another process may have taken since."""
        server = self.server
        inode, (agent,) = server.listen("::", 8765, AGENT)
        setuid = server.child(AGENT, "passwd", inode, effective=0)
        server.rows[inode][3].append(setuid.pid)
        forked, chain = [], {agent.pid}
        send = ports.send

        def forking(pid, socket_inode, never, sig, proc="/proc", keep=False):
            """Each process of the chain forked once just before its stop, five times in a row: more children than
            the holder has rounds, so only a holder that looks again after each stop finds the last one."""
            done = send(pid, socket_inode, never, sig, proc, keep=keep)
            if sig == signal.SIGSTOP and pid in chain and len(forked) < 5:
                forked.append(server.child(AGENT, "python3", socket_inode))
                server.rows[socket_inode][3].append(forked[-1].pid)
                chain.add(forked[-1].pid)
            return done

        # A stand-in pidfd for each process (this Mac has none): a descriptor of /dev/null that names its process, and
        # each signal through it recorded, so that a later signal by the process's number shows.
        by_fd, through, by_number = {}, [], []

        def pidfd_open(pid, flags=0):
            fd = os.open(os.devnull, os.O_RDONLY)
            by_fd[fd] = pid
            return fd

        kill = os.kill

        def pidfd_send_signal(fd, sig, siginfo=None, flags=0):
            through.append((by_fd[fd], sig))
            kill(by_fd[fd], sig)

        def number(pid, sig):
            by_number.append((pid, sig))
            kill(pid, sig)

        with patch.object(ports, "send", forking), patch.object(os, "pidfd_open", pidfd_open, create=True), \
                patch.object(signal, "pidfd_send_signal", pidfd_send_signal, create=True), \
                patch.object(ports.os, "kill", number):
            lines, held = server.round()
        self.assertEqual(lines[0], "port 8765: ended fleet-alpha")
        self.assertFalse(held)
        self.assertEqual(len(forked), 5)
        self.assertEqual([alive(one) for one in (agent, setuid, *forked)], [False] * 7)
        killed = {pid for pid, sig in through if sig == signal.SIGKILL}
        self.assertEqual(killed, {one.pid for one in (agent, setuid, *forked)}, "each SIGKILL through its stop's pidfd")
        self.assertEqual(by_number, [], "no signal by the process's number, the stop included (after a stop its "
                                        "number may be another process's now)")

    def test_a_hub_on_another_port_keeps_that_port_and_8765_is_none_of_its_own(self):
        """hub.sh --port 8800 (team.json's hub.port): the configuration names the hub's port, the rule's lines and its
        load name that port, and the holder ends another user's listener there and none on 8765, which is no port of
        this hub's. A configuration whose port is another service's, or no port above 1024, is refused. Bugs it
        catches (the coordinator's validator, 24 November 2026): a hub on another port whose own port keeps no rule,
        and a holder that ends other users' programs on 8765 where the hub is not."""
        server = self.server
        moved = dict(CONF, hub_port=8800)
        _, (on_hub,) = server.listen("0.0.0.0", 8800, AGENT)
        _, (elsewhere,) = server.listen("0.0.0.0", 8765, AGENT)
        lines, held = ports.holder_round(moved, uid=uid, proc=str(server.proc), tables=server.tables(), pause=False,
                                         sleep=server.sleep, name=name)
        self.assertEqual((lines[0], held), ("port 8800: ended fleet-alpha", False))
        self.assertEqual([alive(on_hub), alive(elsewhere)], [False, True])
        folder = Path(tempfile.mkdtemp(prefix="fleet-ports-moved-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        given = []
        with patch.object(ports, "LOCK", str(folder / "lock")):
            ports.load(moved, run=lambda argv, input=None, timeout=120: (given.append(input), (0, "", ""))[1], uid=uid)
        self.assertIn("tcp sport 8800 meta skuid @hub accept", given[0])
        self.assertNotIn("8765", given[0])
        with patch.object(ports, "OWNER", os.getuid()):
            for port, ok in ((8800, True), (9418, False), (8767, False), (80, False)):
                path = folder / f"ports-{port}.json"
                path.write_text(ports.conf_text("fleet", hub_port=port))
                path.chmod(0o644)
                if ok:
                    self.assertEqual(ports.config(str(path))["hub_port"], port)
                else:
                    with self.assertRaisesRegex(ports.Refused, "not a port that the hub can have"):
                        ports.config(str(path))

    def test_a_socket_that_root_or_the_own_user_holds_too_is_not_ended_and_a_run_of_another_user_ends_nothing(self):
        """An agent's listening socket that a process of the hub's user holds too (passed to it) stays whatever the
        holder ends, so it ends nothing and says why: it never signals a process of root or of the port's own user.
        A run that is not root's (no sudo) ends nothing and says who holds the port. Bugs it catches: a holder that
        ends the hub's own process, and one that ends the agent's process for nothing while the port stays held."""
        server = self.server
        _, (agent, hubs) = server.listen("::", 8765, AGENT, also=(1100,))
        lines, held = server.round()
        self.assertEqual(lines[0], "port 8765: held by fleet-alpha, not ended (a process of root or of the port's own "
                                   "user holds it too)")
        self.assertTrue(held)
        self.assertEqual([alive(agent), alive(hubs)], [True, True])
        _, (other,) = server.listen("127.0.0.1", 9418, 2002)
        lines, held = server.round(end=False)
        self.assertEqual(lines[1], "port 9418: held by fleet-beta, not ended (only root ends it)")
        self.assertTrue(held)
        self.assertTrue(alive(other))

    def test_the_pause_of_a_second_claim_is_a_lock_that_root_holds_on_its_own_file(self):
        """While root's side of a second claim holds the lock of PAUSE, the line of the claim's listener (the hub's
        user's, or root's) says so, and the port counts as not held: a start of the hub in that time ends quietly.
        Only a lock on a file of root's alone counts: a file of mode 644 (any user could open it and hold a lock), a
        link, and a file whose lock nobody holds (a claim that ended, also by a kill) are no pause. Bugs it catches: a
        pause that an agent's user can make, and one that stays for ever after a claim that was killed."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-ports-pause-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        mark = folder / "pause"
        with patch.object(ports, "OWNER", os.getuid()):
            self.assertFalse(ports.paused(str(mark)))
            mark.write_text("")
            mark.chmod(0o600)
            self.assertFalse(ports.paused(str(mark)))               # no lock: the claim ended
            holder = os.open(mark, os.O_RDWR)
            self.addCleanup(os.close, holder)
            fcntl.flock(holder, fcntl.LOCK_EX)
            self.assertTrue(ports.paused(str(mark)))
            (folder / "link").symlink_to(mark)
            self.assertFalse(ports.paused(str(folder / "link")))
            mark.chmod(0o644)
            self.assertFalse(ports.paused(str(mark)))
            mark.chmod(0o600)
            fcntl.flock(holder, fcntl.LOCK_UN)
            self.assertFalse(ports.paused(str(mark)))
        _, (claim,) = self.server.listen("100.64.0.1", 8765, 1100)
        _, (root_claim,) = self.server.listen("100.64.0.1", 9418, 0)
        lines, held = self.server.round(pause=True)
        self.assertEqual(lines[:2], ["port 8765: own (fleet), paused for the owner claim",
                                     "port 9418: root's program python3, paused for the owner claim"])
        self.assertFalse(held)
        self.assertEqual(self.server.round(pause=False)[1], True)
        self.assertTrue(alive(claim) and alive(root_claim))


class Install(unittest.TestCase):
    """Root's step, in a folder that stands in for /, with a stand-in for each command."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-ports-root-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        (self.root / "usr/sbin").mkdir(parents=True)
        (self.root / "usr/sbin/nft").write_text("#!/bin/sh\n")
        (self.root / "usr/sbin/nft").chmod(0o755)
        for name, value in (("OWNER", os.getuid()), ("LOCK", str(self.root / "lock"))):
            patcher = patch.object(ports, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.calls, self.active, self.nft, self.sshd = [], "inactive", (0, "", ""), (0, "", "")
        self.sshd_settings = "port 22\ndenygroups fleet-agents\n"        # what sshd -T says
        self.sshd_before, self.sshd_reading = (0, "", ""), None          # sshd -t with no file of ours; a failed -T
        self.sshd_other, self.reload = (0, "", ""), (0, "", "")          # with a file of ours of other text; the reload
        self.units_at_load = None

    def run_(self, argv, input=None, timeout=120):
        self.calls.append(argv)
        if argv[:2] == [ports.NFT, "-f"]:
            self.units_at_load = sorted(p.name for p in (self.root / "etc/systemd/system").rglob("*")) \
                if (self.root / "etc/systemd/system").exists() else []
            return self.nft
        if argv[:2] == ["systemctl", "is-active"]:
            return (0 if self.active == "active" else 3), self.active + "\n", ""
        if argv[:2] == ["systemctl", "start"]:
            self.active = "active"
        if argv == ["sshd", "-t"]:
            path = self.root / ports.SSHD_AGENTS.lstrip("/")
            if not path.exists():
                return self.sshd_before
            return self.sshd if path.read_bytes() == ports.SSHD_AGENTS_TEXT.encode() else self.sshd_other
        if argv[:2] == ["systemctl", "try-reload-or-restart"]:
            return self.reload
        if argv == ports.SSHD_READ:      # a server with a Match block answers `sshd -T` only for a connection
            return self.sshd_reading or (0, self.sshd_settings, "")
        if argv[:2] == ["sshd", "-T"]:
            return 255, "", ""
        return 0, "", ""

    def install(self, **more):
        return ports.install("fleet", run=self.run_, root=str(self.root), source=str(Path(ROOT) / "ports.py"),
                             uid=uid, rounds=lambda conf, end=True, uid=None: (["port 8765: free"], False), **more)

    def text(self, path):
        return (self.root / path.lstrip("/")).read_text()

    def test_roots_step_loads_the_rule_first_then_its_units_which_come_before_the_hubs_services(self):
        """The rule loads before any unit is written, so a rule that does not load leaves no unit that keeps the
        hub's services from their start. The boot unit loads it at each start of the server with no default
        dependencies, before the network, the users' sessions, the hub user's manager (which runs the hub and its git
        service) and the gate; every user's manager (one drop-in of user@.service), the gate and this server's vault
        broker require it, so none starts without it. The step starts the units and never restarts one: a restart of
        a required unit restarts the hub. A second run writes nothing, and a drop-in of one user's manager (an earlier
        form) goes. Bugs it catches: a boot unit that the users' services can overtake, a unit whose failure lets the
        hub start anyway, one whose failure lets an agent's services start with no rule (so its program takes the hub's
        free port), a broker that starts with no rule and sends an agent's key to such a program (the Door area, 24
        November 2026), and a step that restarts the hub."""
        answer = self.install()
        self.assertEqual((answer["ok"], answer["state"], answer["lines"]), (True, "made", ["port 8765: free"]))
        self.assertEqual(self.units_at_load, [])
        steps = [argv for argv in self.calls
                 if argv[0] in ("systemctl", "visudo", ports.NFT) and "is-active" not in argv]
        self.assertEqual([argv[:2] for argv in steps],
                         [[ports.NFT, "-f"], ["visudo", "-cqf"], ["systemctl", "daemon-reload"],
                          ["systemctl", "enable"], ["systemctl", "start"]])
        self.assertEqual(steps[-1], ["systemctl", "start", "founderizer-ports.service", "founderizer-ports.path"])
        self.assertFalse([argv for argv in self.calls if "restart" in argv or "stop" in argv])
        rules = "/usr/bin/python3 -I /usr/local/lib/founderizer-ports/ports.py rules"
        boot = self.text("/etc/systemd/system/founderizer-ports.service").splitlines()
        for line in ("DefaultDependencies=no", "After=local-fs.target", "Type=oneshot", "RemainAfterExit=yes",
                     "Before=network-pre.target systemd-user-sessions.service user@1100.service "
                     "founderizer-connect.service shutdown.target", f"ExecStart={rules}", "WantedBy=sysinit.target"):
            self.assertIn(line, boot)
        for path in ("/etc/systemd/system/user@.service.d/founderizer-ports.conf",
                     "/etc/systemd/system/founderizer-connect.service.d/founderizer-ports.conf",
                     "/etc/systemd/system/fleet-vault.service.d/founderizer-ports.conf",
                     "/etc/systemd/system/cron.service.d/founderizer-ports.conf",
                     "/etc/systemd/system/atd.service.d/founderizer-ports.conf"):
            lines = self.text(path).splitlines()
            self.assertIn("Requires=founderizer-ports.service", lines, path)
            self.assertIn("After=founderizer-ports.service", lines, path)
        self.assertIn(f"ExecStartPre=+{rules}",
                      self.text("/etc/systemd/system/founderizer-connect.service.d/founderizer-ports.conf"))
        self.assertEqual([line for line in self.text("/etc/systemd/system/nftables.service.d/founderizer-ports.conf")
                          .splitlines() if line.startswith("Exec")],
                         [f"ExecStartPost=-+{rules}", f"ExecReload=-+{rules}", f"ExecStopPost=-+{rules}"])
        path_unit = self.text("/etc/systemd/system/founderizer-ports.path")
        self.assertIn("PathChanged=/etc/passwd\nUnit=founderizer-ports-reload.service\n", path_unit)
        self.assertIn(f"ExecStart={rules}", self.text("/etc/systemd/system/founderizer-ports-reload.service"))
        self.assertEqual([line for line in self.text(ports.SUDOERS).splitlines() if not line.startswith("#")],
                         ['fleet ALL=(root) NOPASSWD: /usr/local/lib/founderizer-ports/holder ""',
                          'founderizer-connect ALL=(root) NOPASSWD: /usr/local/lib/founderizer-ports/holder ""'])
        self.assertEqual(json.loads(self.text(ports.CONF)), dict(CONF, hub_port=8765))
        self.assertEqual((self.root / ports.PROGRAM.lstrip("/")).read_bytes(), (Path(ROOT) / "ports.py").read_bytes())
        modes = {path: stat.S_IMODE(os.stat(self.root / path.lstrip("/")).st_mode)
                 for path in (ports.PROGRAM, ports.HOLDER, ports.CONF, ports.SUDOERS)}
        self.assertEqual(modes, {ports.PROGRAM: 0o644, ports.HOLDER: 0o755, ports.CONF: 0o644, ports.SUDOERS: 0o440})
        # a second run on a server whose units are active: nothing written, and a drop-in of one user's manager goes
        stale = self.root / "etc/systemd/system/user@1100.service.d/founderizer-ports.conf"
        stale.parent.mkdir()
        stale.write_text("[Unit]\nRequires=founderizer-ports.service\n")
        written = {p: p.stat().st_mtime_ns for p in self.root.rglob("*") if p.is_file() and p != stale}
        self.calls.clear()
        self.assertEqual(self.install()["state"], "made")         # the stale drop-in was a change
        self.assertFalse(stale.exists())
        self.assertEqual({p: p.stat().st_mtime_ns for p in written if p.exists()}, written)
        self.assertNotIn(["visudo", "-cqf"], [argv[:2] for argv in self.calls])
        self.assertEqual(self.install()["state"], "there")

    def test_no_agent_user_logs_in_by_ssh_and_a_file_that_sshd_refuses_is_taken_back(self):
        """Where OpenSSH has a folder of its own files, the step writes one with `DenyGroups fleet-agents`, checks it
        with `sshd -t` and reloads SSH; a second run writes nothing; a file that sshd refuses is taken back and the step
        stops with sshd's words. A server with no OpenSSH gets no file. Bugs it catches (the Door area's read of 24
        November 2026): an agent's user that puts a key of its own in its home and logs in by SSH after a start of the
        server whose rule did not load, so that its program takes the hub's free port, and a file that sshd refuses
        left in place, which keeps SSH from its next start; and a step or a check that says that sshd denies the group
        where sshd_config reads no file of the folder, so the file does nothing. And each failure says its own cause
        (the coordinator's validator, 24 November 2026): settings that sshd refused before the step are not blamed on
        the file, and an `sshd -T` that fails is not "reads no file of the folder" with an Include that fixes
        nothing."""
        self.assertIn("this server has no OpenSSH", " ".join(self.install()["said"]))
        self.assertFalse((self.root / ports.SSHD_AGENTS.lstrip("/")).exists())
        (self.root / "etc/ssh/sshd_config.d").mkdir(parents=True)
        (self.root / "usr/sbin/sshd").write_text("#!/bin/sh\n")
        self.calls.clear()
        self.assertEqual(self.install()["state"], "made")
        self.assertEqual(self.text(ports.SSHD_AGENTS).splitlines()[-1], "DenyGroups fleet-agents")
        self.assertLess(self.calls.index(["sshd", "-t"]),
                        self.calls.index(["systemctl", "try-reload-or-restart", "ssh.service"]))
        self.calls.clear()
        self.assertEqual(self.install()["state"], "there")
        # a run that writes nothing still checks and reloads: sshd -T reads the files, not the running sshd, which a
        # reload that failed before left with the settings of before (the Door area's read of 4b1673182)
        self.assertEqual([argv for argv in self.calls if argv[0] == "sshd" or "try-reload-or-restart" in argv],
                         [["sshd", "-t"], ["systemctl", "try-reload-or-restart", "ssh.service"], ports.SSHD_READ])
        self.reload = (1, "", "Job for ssh.service failed because the control process exited with error code.\n")
        with self.assertRaisesRegex(ports.SSHRefused, "sshd did not take its settings again .*Job for ssh.service "
                                                      "failed.*may still let an agent user log in"):
            self.install()
        self.reload = (0, "", "")
        (self.root / ports.SSHD_AGENTS.lstrip("/")).unlink()
        self.sshd = (255, "", "/etc/ssh/sshd_config.d/10-founderizer-agents.conf line 4: Bad configuration option\n")
        with self.assertRaisesRegex(ports.Refused, "sshd refused .* Bad configuration option.*so it was taken back"):
            self.install()
        self.assertFalse((self.root / ports.SSHD_AGENTS.lstrip("/")).exists())
        # an sshd_config that reads no file of the folder: the file is there, and sshd's own reading must say so
        self.sshd = (0, "", "")
        self.sshd_settings = "port 22\n"
        with self.assertRaisesRegex(ports.Refused, "sshd -T. does not deny fleet-agents"):
            self.install()
        check = self.install(check=True)
        self.assertIn("does not deny fleet-agents", " ".join(check["problems"]))
        self.sshd_settings = "port 22\ndenygroups fleet-agents\n"
        self.assertNotIn("fleet-agents", " ".join(self.install(check=True)["problems"]))
        # sshd -T fails (a privilege separation user that is not there): its words, not the Include's advice
        self.sshd_reading = (255, "", "Privilege separation user sshd does not exist\n")
        with self.assertRaisesRegex(ports.SSHRefused, "sshd -T failed \\(Privilege separation user sshd does not "
                                                      "exist\\)\\. The rule holds") as refused:
            self.install()
        self.assertNotIn("Include", str(refused.exception))
        self.assertIn("sshd -T failed (Privilege separation user sshd does not exist)",
                      " ".join(self.install(check=True)["problems"]))
        self.sshd_reading = None
        # settings that sshd refuses before the step: no file is written, and the words do not blame it
        (self.root / ports.SSHD_AGENTS.lstrip("/")).unlink()
        self.sshd_before = (255, "", "/etc/ssh/sshd_config line 9: Bad configuration option: Foo\n")
        self.calls.clear()
        with self.assertRaisesRegex(ports.SSHRefused, "refuses this server's own settings before any change "
                                                      "\\(/etc/ssh/sshd_config line 9: .*was not written"):
            self.install()
        self.assertFalse((self.root / ports.SSHD_AGENTS.lstrip("/")).exists())
        self.assertNotIn(["systemctl", "try-reload-or-restart", "ssh.service"], self.calls)
        # nor is a file of ours that is right reloaded on such settings: a reload there can end sshd on some systems
        self.sshd_before = (0, "", "")
        self.install()
        self.sshd = self.sshd_other = (255, "", "/etc/ssh/sshd_config line 9: Bad configuration option: Foo\n")
        self.calls.clear()
        with self.assertRaisesRegex(ports.SSHRefused, "before any change \\(/etc/ssh/sshd_config line 9.*so sshd was "
                                                      "not reloaded"):
            self.install()
        self.assertNotIn(["systemctl", "try-reload-or-restart", "ssh.service"], self.calls)
        # a file of ours with other text that sshd refuses (damaged, or of a release before): this step's text mends it
        # (the Vault area's read of 4b1673182); where sshd refuses that too, the fault is the settings', and the file
        # of before goes back, byte for byte: a damaged file need not be UTF-8 (the coordinator's validator)
        file = self.root / ports.SSHD_AGENTS.lstrip("/")
        damaged = b"DenyGroup fleet-agents \xff\n"
        file.write_bytes(damaged)
        self.sshd_other = (255, "", f"{ports.SSHD_AGENTS} line 1: Bad configuration option: DenyGroup\n")
        with self.assertRaisesRegex(ports.SSHRefused, "own settings \\(/etc/ssh/sshd_config line 9.*also with .* as "
                                                      "this step writes it, so the file of before was put back"):
            self.install()
        self.assertEqual(file.read_bytes(), damaged)
        self.sshd = (0, "", "")
        self.assertEqual(self.install()["state"], "made")
        self.assertEqual(file.read_text(), ports.SSHD_AGENTS_TEXT)
        # a file that cannot be written is the SSH part's refusal too, so its words do not say that the ports are open
        file.unlink()
        put = ports.put

        def read_only(path, data, mode):
            if path.endswith(ports.SSHD_AGENTS):
                raise OSError(30, "Read-only file system")
            return put(path, data, mode)

        with patch.object(ports, "put", read_only), \
                self.assertRaisesRegex(ports.SSHRefused, "could not be written or taken back .*Read-only file system"):
            self.install()

    def test_a_rule_that_does_not_load_writes_no_unit_and_says_nfts_words(self):
        """nft refuses the table (an old nft, a kernel with no nf_tables): the step stops with nft's words, and
        writes no unit, no drop-in, no sudoers file and no holder. Bugs it catches: a boot unit that fails at each start
        of the server and so keeps the hub's services down, put there by a step that never saw the rule load, and a
        holder with no sudoers line, which the hub's and the git service's units then run in vain at each start."""
        self.nft = (1, "", "Error: Could not process rule: No such file or directory\n")
        with self.assertRaisesRegex(ports.Refused, "did not load \\(Error: Could not process rule: No such file or "
                                                   "directory\\). No unit of it was written"):
            self.install()
        self.assertFalse((self.root / "etc/systemd").exists())
        self.assertFalse((self.root / ports.SUDOERS.lstrip("/")).exists())
        # nor the holder, which the units run where it is: with no sudoers line each start would log sudo's refusal
        self.assertFalse((self.root / ports.HOLDER.lstrip("/")).exists())
        self.assertFalse([argv for argv in self.calls
                          if argv[0] in ("systemctl", "visudo") and "is-active" not in argv])

    def test_check_changes_nothing_and_says_what_does_not_hold(self):
        """--check: each file that the step would write, a unit that is not active, kernel sets that are not the UIDs
        of the users of now, and a listener of another user. It writes nothing and ends nothing. Bug it catches: a
        check that says that the rule holds while the kernel has the sets of before (a user that came later)."""
        answer = self.install(check=True)
        self.assertFalse(answer["ok"])
        self.assertIn(f"would write {ports.PROGRAM}", answer["problems"])
        self.assertIn("the unit founderizer-ports.service is inactive", answer["problems"])
        self.assertEqual(sorted(p.name for p in self.root.rglob("*")), ["nft", "sbin", "usr"])
        self.install()
        sets = {"hub": [0, 1100], "git": [0, 1100], "gate": [0]}         # loaded before the gate's user came
        listing = {"nftables": [{"set": {"name": key, "elem": value}} for key, value in sets.items()]}
        version = ports.TABLE
        kernel = lambda argv, input=None, timeout=120: (0, json.dumps(listing), "") if argv[:2] == [ports.NFT, "-j"] \
            else (0, f'table inet founderizer_ports {{\n\tcomment "founderizer-ports {version}"\n}}\n', "") \
            if argv[:2] == [ports.NFT, "list"] else self.run_(argv, input, timeout)
        foreign = "port 8765: held by fleet-alpha, not ended (only root ends it)"
        held = lambda conf, end=True, uid=None: ([foreign], True)
        answer = ports.install("fleet", check=True, run=kernel, root=str(self.root), uid=uid, rounds=held,
                               source=str(Path(ROOT) / "ports.py"))
        self.assertFalse(answer["ok"])
        self.assertEqual(len(answer["problems"]), 2, answer)
        self.assertIn("the kernel's sets are", answer["problems"][0])
        self.assertEqual(answer["problems"][1], foreign)
        listing["nftables"][-1]["set"]["elem"] = [0, 999]
        answer = ports.install("fleet", check=True, run=kernel, root=str(self.root), uid=uid,
                               rounds=lambda conf, end=True, uid=None: (["port 8765: own (fleet)"], False),
                               source=str(Path(ROOT) / "ports.py"))
        self.assertEqual((answer["ok"], answer["problems"]), (True, []), answer)
        # the same sets in the table of a release before: its rules are not this release's, so the step is owed
        version = ports.TABLE - 1
        answer = ports.install("fleet", check=True, run=kernel, root=str(self.root), uid=uid,
                               rounds=lambda conf, end=True, uid=None: (["port 8765: own (fleet)"], False),
                               source=str(Path(ROOT) / "ports.py"))
        self.assertFalse(answer["ok"], answer)
        self.assertEqual(answer["problems"], [f"the kernel's table is of version {ports.TABLE - 1}, not {ports.TABLE}, "
                                              f"so root's step is owed"], answer)


class Callers(unittest.TestCase):
    """What the other files of the fleet hold of the port piece."""

    def test_an_ssh_refusal_is_named_as_such_and_not_as_ports_open_to_each_user(self):
        """The SSH part of root's step comes after the rule and its units, so its refusal says that the hub's ports are
        kept: the command's answer names the part, and hubsetup's stop (one-server, hub.sh's firewall step) says so.
        Bug it catches (the coordinator's validator, 24 November 2026): a stop that tells the owner that an agent
        could answer as the hub, where only an agent's SSH login is still open."""
        def stop_of(refusal):
            """The command's answer to the refusal, and hubsetup's stop when the command gives that answer."""
            out = []
            with patch.object(ports.platform, "system", lambda: "Linux"), \
                    patch.object(ports.os, "geteuid", lambda: 0), patch.object(ports, "install", side_effect=refusal), \
                    patch("builtins.print", lambda text, **kw: out.append(text)):
                self.assertEqual(ports.main(["install"]), 1)
            with patch.object(hubsetup, "say", lambda *a, **k: None), self.assertRaises(hubsetup.Stop) as stop:
                hubsetup.ports_install(run=lambda command, timeout=None: (1, "\n".join(out), ""))
            return json.loads(out[-1]), str(stop.exception)

        words = "sshd refused the file (line 4: Bad configuration option), so it was taken back"
        answer, stop = stop_of(ports.SSHRefused(words))
        self.assertEqual(answer, {"ok": False, "reason": words, "part": "ssh"})
        self.assertEqual(stop, f"the hub's ports are kept for their own users, but the SSH part of their step did not "
                               f"hold: {words}")
        # the rule's own refusal keeps its words
        answer, stop = stop_of(ports.Refused("nft did not load it"))
        self.assertEqual(answer, {"ok": False, "reason": "nft did not load it"})
        self.assertIn("not kept for their own users: nft did not load it. An agent's user on this server could answer "
                      "as the hub", stop)

    def test_the_apps_step_installs_the_rule_only_where_it_does_not_hold_and_reads_it_again(self):
        """`hubsetup.py ports --keep`, the root step that the owner's Mac app runs on a hub that runs (FleetCore
        HubPorts): it reads the rule, installs it only when it does not hold, reads it again, and says PORTS_KEPT only
        when that second reading holds, with the hub's port from the hub user's own team.json. Bugs it catches (the
        Door area, 28 November 2026): a hub from before ports.py, or after `nft flush ruleset`, that the step leaves
        with no rule, so an agent's user on the hub's machine answers as the hub in a restart of fleet-hub; a step that
        says the rule holds when its install did not take; a rule made for 8765 on a hub that runs on another port, or
        for the port of another team.json than the hub's own; a running hub whose team.json a later release would
        refuse, which then never gets the rule; and a step that makes a rule for a port that it could not read."""
        folder = Path(tempfile.mkdtemp(prefix="ports-keep-"))
        self.addCleanup(shutil.rmtree, folder, True)
        (folder / "checkout").mkdir()
        team_path = folder / "checkout" / "team.json"         # the hub's checkout in its home (hub_checkout)
        held_in_run = []

        def step(readings, team={"hub": {"port": 8800}, "mcp": {"an-old-entry": {"url": "a later release refuses"}}},
                 lines=(), agents=frozenset(), uid=None):
            """The step against a stand-in of ports.py: each --check answers the next of `readings`, with `lines` as
            the holder's. Gives the commands, what the step said, and its end (its answer or its stop)."""
            commands, said, left = [], [], list(readings)
            if team is not None and not team_path.is_symlink() and not team_path.is_fifo():
                team_path.write_text(team if isinstance(team, str) else json.dumps(team), encoding="utf-8")

            def run(command, timeout=None):
                commands.append(command)
                probe = os.open(folder / "lock", os.O_RDWR)       # the step holds its lock through each command
                try:
                    fcntl.flock(probe, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    held_in_run.append(False)
                except BlockingIOError:
                    held_in_run.append(True)
                finally:
                    os.close(probe)
                if "--check" not in command:       # an install that only ended a listener says "there"
                    return 0, json.dumps({"ok": True, "state": "there", "lines": []}), ""
                ok = left.pop(0)
                return 0, json.dumps({"ok": ok, "state": "there" if ok else "would make", "lines": list(lines),
                                      "problems": [] if ok else ["the kernel's sets are not there"]}), ""
            with patch.object(hubsetup, "say", lambda text: said.append(text)), \
                    patch.object(hubsetup, "hub_checkout", lambda home: os.path.join(home, "checkout")):
                try:
                    end = hubsetup.ports_keep(kit="/kit", run=run, lock=str(folder / "lock"), agents=agents,
                                              account=lambda user: {"home": str(folder),
                                                                    "uid": os.getuid() if uid is None else uid})
                except hubsetup.Stop as e:
                    end = f"stop: {e}"
            return commands, said, end

        install = "python3 -I /kit/ports.py install --hub-user fleet --hub-port 8800"
        # the rule holds: one reading, nothing installed; a team.json entry that a later release refuses is no stop
        commands, said, end = step([True])
        self.assertEqual((commands, end), ([install + " --check"], "there"))
        self.assertEqual(said[-1], hubsetup.PORTS_KEPT + " (port 8800, 9418 and 127.0.0.1:8767; already)")
        # no rule (a hub from before ports.py): read, install, read again
        commands, said, end = step([False, True])
        self.assertEqual((commands, end), ([install + " --check", install, install + " --check"], "made"))
        self.assertTrue(said[-1].startswith(hubsetup.PORTS_KEPT) and said[-1].endswith("; made now)"), said)
        # an install whose reading after it does not hold: a stop with the reading's problems, and no line that says
        # the rule holds
        commands, said, end = step([False, False])
        self.assertEqual(len(commands), 3)
        self.assertEqual(end, "stop: the hub's ports are not kept for their own users after their step: the kernel's "
                              "sets are not there.")
        self.assertFalse([line for line in said if line.startswith(hubsetup.PORTS_KEPT)], said)
        # the port as the hub reads it: none named is 8765, its digits are the number, a hub that is an address
        for team, port in (({"hub": {}}, 8765), ({"hub": {"port": "8800"}}, 8800),
                           ({"hub": "http://100.80.1.2:8801"}, 8801), ({"hub": "http://CHANGE-ME:8801"}, 8765)):
            commands, _, end = step([True], team=team)
            self.assertEqual((commands, end), ([f"python3 -I /kit/ports.py install --hub-user fleet --hub-port {port} "
                                                f"--check"], "there"), team)
        # a port that is no port of a hub's (ports.py's own rule), or no JSON: a stop, and no command at all
        for team in ({"hub": {"port": "8765; reboot"}}, {"hub": {"port": True}}, {"hub": {"port": 70000}},
                     {"hub": {"port": 1024}}, {"hub": {"port": 9418}}, "{not json", "[" * 200000):
            commands, said, end = step([True], team=team)
            self.assertEqual(commands, [], team)
            self.assertTrue(end.startswith("stop: ") and "its ports get no rule" in end, (team, end))
        # root reads a plain file of the hub's user: no file, a link, a pipe, a file of another user, a file too big
        team_path.unlink()
        commands, _, end = step([True], team=None)
        self.assertEqual(commands, [])
        self.assertTrue(end.startswith(f"stop: {team_path} cannot be read"), end)
        good = folder / "good.json"
        good.write_text(json.dumps({"hub": {"port": 8800}}), encoding="utf-8")
        team_path.symlink_to(good)
        commands, _, end = step([True])
        self.assertEqual(commands, [])
        team_path.unlink()
        os.mkfifo(team_path)
        commands, _, end = step([True])
        self.assertEqual(commands, [])
        self.assertIn("is not a plain file of the hub's user", end)
        team_path.unlink()
        commands, _, end = step([True], uid=os.getuid() + 1)
        self.assertEqual(commands, [])
        self.assertIn("is not a plain file of the hub's user", end)
        with patch.object(hubsetup, "TEAM_MOST", 10):
            commands, _, end = step([True])
        self.assertEqual(commands, [])
        self.assertIn("of at most 0 MiB", end)
        # a listener of a user that is neither the hub's nor an agent's: no install, which would end it
        held = ["port 8800: held by postgres, not ended (only root ends it)", "port 9418: own (fleet)", "port 8767: free"]
        commands, said, end = step([False, True], lines=held, agents={"fleet-manager"})
        self.assertEqual(commands, [install + " --check"])
        self.assertTrue(end.startswith("stop: postgres listens on a port of the hub's (8800, 9418 or "
                                       "127.0.0.1:8767)"), end)
        # an agent's listener is what the step is for: the install ends it; so is one of a uid with no account of its
        # own (an agent's process in a user namespace of its sub-uid range), which could else keep the rule away
        for holder in ("fleet-manager", "100001"):
            held = [f"port 8800: held by {holder}, not ended (only root ends it)", "port 9418: own (fleet)"]
            commands, _, end = step([False, True], lines=held, agents={"fleet-manager"})
            self.assertEqual((len(commands), end), (3, "made"), holder)
        # one run at a time: the step holds its lock, alone, through each command, and a second run waits for the
        # first one's lock (two Macs of one owner); a shared lock of another run keeps it out too
        self.assertTrue(held_in_run and all(held_in_run), held_in_run)
        fd = os.open(folder / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_SH)
        got = []
        worker = __import__("threading").Thread(target=lambda: got.append(step([True])))
        worker.start()
        worker.join(0.5)
        self.assertEqual(got, [])
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        worker.join(30)
        self.assertEqual(got[0][2], "there")
        # the words: --keep takes no --check and no --hub-port, and runs the step with the hub's user
        calls, printed = [], []
        with patch.object(hubsetup.platform, "system", lambda: "Linux"), \
                patch.object(hubsetup, "ports_keep", lambda **kw: calls.append(kw)), \
                patch("builtins.print", lambda *a, **k: printed.append(" ".join(map(str, a)))):
            self.assertEqual(hubsetup.main(["ports", "--keep", "--check"]), 1)
            self.assertEqual(hubsetup.main(["ports", "--keep", "--hub-port", "8800"]), 1)
            self.assertEqual(calls, [])
            self.assertEqual(hubsetup.main(["ports", "--keep"]), 0)
        self.assertEqual(calls, [{"hub_user": "fleet"}])
        self.assertTrue(any("--keep reads, installs where it must and reads again" in line for line in printed), printed)
        self.assertTrue(any("so it takes no --hub-port" in line for line in printed), printed)

    def test_the_steps_agents_are_the_members_of_the_agents_group_and_the_users_whose_group_it_is(self):
        """The agents whose listener `ports --keep` ends (agent_user_names): the members of fleet-agents and the users
        whose own group it is; none on a machine with no such group. Bug it catches: a set that misses an agent, so
        that agent's listener on the hub's port stops the step at every release and the hub never gets the rule."""
        group = type("Group", (), {"gr_mem": ["fleet-ana"], "gr_gid": 1003})()
        users = [type("User", (), {"pw_name": name, "pw_gid": gid})() for name, gid in
                 (("fleet-manager", 1003), ("fleet", 1002), ("root", 0))]
        import grp
        import pwd
        with patch.object(grp, "getgrnam", lambda name: group if name == hubsetup.AGENT_GROUP else None), \
                patch.object(pwd, "getpwall", lambda: users):
            self.assertEqual(hubsetup.agent_user_names(), {"fleet-ana", "fleet-manager"})

        def no_group(name):
            raise KeyError(name)
        with patch.object(grp, "getgrnam", no_group), patch.object(pwd, "getpwall", lambda: users):
            self.assertEqual(hubsetup.agent_user_names(), set())

    def test_the_root_command_takes_no_argument_and_its_sudo_line_says_so(self):
        """sudo runs a command written with no argument list with any arguments, so each line ends with "", and the
        command refuses an argument itself as well. Bug it catches: a root command that a broken hub could give a
        word to."""
        text = ports.HOLDER_TEXT.format(python=sys.executable, program="/nonexistent/ports.py")
        done = subprocess.run(["sh", "-c", text, "holder", "--any"], capture_output=True, text=True, timeout=30)
        self.assertEqual((done.returncode, done.stderr.strip()), (2, "founderizer-ports: this command takes no "
                                                                     "argument"))
        for line in ports.sudoers_text(ports.users_of("fleet")).splitlines():
            self.assertTrue(line.startswith("#") or line.endswith(f'NOPASSWD: {ports.HOLDER} ""'), line)

    def test_the_hub_and_its_git_service_run_the_root_command_before_each_start_and_no_other_service_does(self):
        """The hub and git daemon stop when their port is taken, and their units start them again 5 seconds later: the
        command before that start ends another user's listener there, also after a crash, a restart and a start of
        the server. Only where root's step installed the command: a server from before it runs nothing, and sudo logs
        no refusal at each start; a fault goes on ("-"). The line tests the command itself, which the hub's user can
        see: /etc/sudoers.d is root's 0750 on Debian and Ubuntu. Bugs it catches (the Door area's reads of 24
        November 2026): a hub that loops on a taken 8765 after a restart while an agent's program holds it, a git
        service that does the same on 9418, and a line whose test the hub's user can never pass, so that it runs
        nothing at all."""
        path = lifecycle.service_path("/home/fleet")
        line = ('ExecStartPre=-/bin/sh -c "test -x /usr/local/lib/founderizer-ports/holder && exec /usr/bin/sudo -n '
                '/usr/local/lib/founderizer-ports/holder; exit 0"')
        for one, argv in (("hub", lifecycle.hub_start("/usr/bin/python3")), ("git", ["/usr/bin/git", "daemon"])):
            self.assertIn(line + "\n", lifecycle.service_unit(one, argv, "/home/fleet/k", path), one)
        self.assertIn(line + "\n", lifecycle.hub_unit("/home/fleet/k", "/usr/bin/python3", "/home/fleet"))
        for one in ("channels", "dev-lead"):
            self.assertNotIn("ExecStartPre", lifecycle.service_unit(one, ["/usr/bin/python3"], "/home/fleet/k", path))
        # The line's own shell, with a stand-in for the command (and no sudo): it runs the command where the command is
        # there and can run, and nothing where it is not.
        folder = Path(tempfile.mkdtemp(prefix="fleet-ports-pre-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        holder = folder / "holder"
        shell = line.split(" -c ", 1)[1].strip('"').replace("/usr/bin/sudo -n ", "").replace(ports.HOLDER, str(holder))
        done = subprocess.run(["sh", "-c", shell], capture_output=True, text=True, timeout=30)
        self.assertEqual((done.returncode, done.stdout + done.stderr), (0, ""), "no command: nothing runs")
        holder.write_text("#!/bin/sh\necho port 8765: ended fleet-alpha\n")
        holder.chmod(0o755)
        done = subprocess.run(["sh", "-c", shell], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.stdout, "port 8765: ended fleet-alpha\n", "the command is there: it runs")

    def test_each_copy_of_a_name_is_the_port_pieces_own(self):
        """The root command in the git unit, the gate's user, unit and address in hubsetup.py, and apt's wait: one
        value each (hub.sh's copy of the pause's file: test_hub_install.PortStep). Bug it catches: a git unit that
        runs a command that is not there, so a held 9418 stays held."""
        self.assertEqual((lifecycle.PORT_HOLDER, lifecycle.PORT_SUDOERS, hubsetup.CONNECT_USER,
                          hubsetup.CONNECT_SERVICE, hubsetup.APT_LOCK_WAIT, os.path.basename(hubsetup.VAULT_UNIT)),
                         (ports.HOLDER, ports.SUDOERS, ports.GATE_USER, ports.GATE_SERVICE, ports.APT_LOCK_WAIT,
                          ports.BROKER_SERVICE + ".service"))
        self.assertEqual(hubsetup.CONNECT_TARGET, f"http://127.0.0.1:{ports.GATE_PORT}")


def bpf_run(code, ctx, uid, gid=1000, attach=8):
    """A small interpreter of the instructions that ports.browser_instructions emits (cgroup/sock_addr): it answers
    True for allow (1) and False for deny (0). `ctx`: {offset in struct bpf_sock_addr: its u32 as the kernel reads it}.
    As the kernel's verifier: r1 is the context until a call, r1 to r5 are not readable after one, and a hook reads only
    its own family's address words (user_ip4 in bind4 and connect4, user_ip6 in bind6 and connect6)."""
    readable = {24, 36} | ({4} if attach in (8, 10) else {8, 12, 16, 20})
    regs, pc, mask = [0] * 11, 0, 0xffffffff
    regs[1] = "ctx"
    insns = [struct.unpack("=BBhi", code[i:i + 8]) for i in range(0, len(code), 8)]
    for _ in range(10000):
        op, r, off, imm = insns[pc]
        dst, src, pc = r & 0xf, r >> 4, pc + 1
        if op == 0x61:                              # ldx w: dst = *(u32 *)(src + off), src the context
            assert regs[src] == "ctx", "the guard loads from the context only, through r1 before a call"
            assert off in readable, f"offset {off} is not readable in hook {attach}"
            regs[dst] = ctx[off]
        elif op in (0x16, 0x56):                    # jmp32 jeq / jne, an immediate
            equal = regs[dst] & mask == imm & mask
            if equal == (op == 0x16):
                pc += off
        elif op in (0xa6, 0xb6):                    # jmp32 jlt / jle, an immediate
            if (regs[dst] & mask < imm & mask) if op == 0xa6 else (regs[dst] & mask <= imm & mask):
                pc += off
        elif op == 0x05:                            # ja
            pc += off
        elif op == 0xbc:                            # mov32, a register
            regs[dst] = regs[src] & mask
        elif op == 0xdc:                            # be16 on a little-endian machine (the loader refuses another)
            assert imm == 16, "the guard swaps a port's two bytes only"
            regs[dst] = (regs[dst] & 0xff) << 8 | (regs[dst] >> 8) & 0xff
        elif op == 0x54:                            # alu32 and, an immediate
            regs[dst] = regs[dst] & imm & mask
        elif op == 0x85:                            # call
            assert imm == 15, "the guard calls bpf_get_current_uid_gid only"
            regs[0] = gid << 32 | uid
            regs[1:6] = [None] * 5                  # the call clobbers r1 to r5
        elif op == 0xb7:                            # mov64, an immediate
            regs[dst] = imm
        elif op == 0x95:                            # exit
            assert regs[0] in (0, 1)
            return regs[0] == 1
        else:
            raise AssertionError(f"an instruction that the interpreter does not know: {op:#x}")
    raise AssertionError("the program did not end")


if __name__ == "__main__":
    unittest.main()
